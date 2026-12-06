package sso

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"netio.patchman/internal/settings"
	"netio.patchman/internal/store"
)

// OIDC: discovery document and signing keys are cached per issuer (one
// hour; the keys are fetched again at once, at most every minute, when a
// token names an unknown key id).

const (
	cacheTTL  = time.Hour
	clockSkew = 2 * time.Minute
	maxBody   = 1 << 20
)

// Client talks to OpenID Connect providers.
type Client struct {
	HTTP *http.Client
	Now  func() time.Time

	mu   sync.Mutex
	disc map[string]cachedDiscovery
	keys map[string]cachedKeys
}

type cachedDiscovery struct {
	d       discovery
	fetched time.Time
}

type cachedKeys struct {
	keys    []jwk
	fetched time.Time
}

type discovery struct {
	Issuer                string   `json:"issuer"`
	AuthorizationEndpoint string   `json:"authorization_endpoint"`
	TokenEndpoint         string   `json:"token_endpoint"`
	UserinfoEndpoint      string   `json:"userinfo_endpoint"`
	JWKSURI               string   `json:"jwks_uri"`
	TokenAuthMethods      []string `json:"token_endpoint_auth_methods_supported"`
}

// NewClient returns a client with a 15 s timeout.
func NewClient() *Client {
	return &Client{HTTP: &http.Client{Timeout: 15 * time.Second}, Now: time.Now}
}

func (c *Client) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Client) getJSON(ctx context.Context, rawURL, bearer string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	return c.do(req, v)
}

func (c *Client) do(req *http.Request, v any) error {
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %s %s: %v", ErrProvider, req.Method, req.URL.Host, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return fmt.Errorf("%w: %v", ErrProvider, err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: %s %s: HTTP %d", ErrProvider, req.Method, req.URL.Host, resp.StatusCode)
	}
	if err := json.Unmarshal(body, v); err != nil {
		return fmt.Errorf("%w: %s: %v", ErrProvider, req.URL.Host, err)
	}
	return nil
}

// endpointOK accepts https endpoints, or http ones of an http (loopback) issuer.
func endpointOK(issuer, raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return false
	}
	iu, _ := url.Parse(issuer)
	return u.Scheme == "https" || (u.Scheme == "http" && iu != nil && iu.Scheme == "http")
}

func (c *Client) discover(ctx context.Context, issuer string) (discovery, error) {
	c.mu.Lock()
	if d, ok := c.disc[issuer]; ok && c.now().Sub(d.fetched) < cacheTTL {
		c.mu.Unlock()
		return d.d, nil
	}
	c.mu.Unlock()
	var d discovery
	if err := c.getJSON(ctx, issuer+"/.well-known/openid-configuration", "", &d); err != nil {
		return d, err
	}
	if strings.TrimRight(d.Issuer, "/") != issuer || !endpointOK(issuer, d.AuthorizationEndpoint) || !endpointOK(issuer, d.TokenEndpoint) ||
		!endpointOK(issuer, d.JWKSURI) || (d.UserinfoEndpoint != "" && !endpointOK(issuer, d.UserinfoEndpoint)) {
		return d, fmt.Errorf("%w: discovery document of %s does not match the issuer", ErrProvider, issuer)
	}
	c.mu.Lock()
	if c.disc == nil {
		c.disc = map[string]cachedDiscovery{}
	}
	c.disc[issuer] = cachedDiscovery{d: d, fetched: c.now()}
	c.mu.Unlock()
	return d, nil
}

// signingKeys returns the provider's keys; refresh fetches them again when
// the cached copy is older than a minute.
func (c *Client) signingKeys(ctx context.Context, d discovery, refresh bool) ([]jwk, error) {
	c.mu.Lock()
	k, ok := c.keys[d.JWKSURI]
	c.mu.Unlock()
	age := c.now().Sub(k.fetched)
	if ok && age < cacheTTL && (!refresh || age < time.Minute) {
		return k.keys, nil
	}
	var set jwks
	if err := c.getJSON(ctx, d.JWKSURI, "", &set); err != nil {
		return nil, err
	}
	c.mu.Lock()
	if c.keys == nil {
		c.keys = map[string]cachedKeys{}
	}
	c.keys[d.JWKSURI] = cachedKeys{keys: set.Keys, fetched: c.now()}
	c.mu.Unlock()
	return set.Keys, nil
}

// NewVerifier returns a PKCE code verifier (also used for state and nonce).
func NewVerifier() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func challengeS256(verifier string) string {
	h := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

func scopes(cfg settings.OIDC) string {
	f := strings.Fields(cfg.Scopes)
	if !slices.Contains(f, "openid") {
		f = append([]string{"openid"}, f...)
	}
	return strings.Join(f, " ")
}

// AuthURL returns the provider's sign-in address for the authorization code
// flow with PKCE (S256).
func (c *Client) AuthURL(ctx context.Context, cfg settings.OIDC, redirectURI, state, nonce, verifier string) (string, error) {
	d, err := c.discover(ctx, cfg.Issuer)
	if err != nil {
		return "", err
	}
	u, err := url.Parse(d.AuthorizationEndpoint)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrProvider, err)
	}
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", cfg.ClientID)
	q.Set("redirect_uri", redirectURI)
	q.Set("scope", scopes(cfg))
	q.Set("state", state)
	q.Set("nonce", nonce)
	q.Set("code_challenge", challengeS256(verifier))
	q.Set("code_challenge_method", "S256")
	u.RawQuery = q.Encode()
	return u.String(), nil
}

type tokenResponse struct {
	IDToken     string `json:"id_token"`
	AccessToken string `json:"access_token"`
}

// claims of the ID token and the userinfo response.
type claims struct {
	Iss               string          `json:"iss"`
	Sub               string          `json:"sub"`
	Aud               json.RawMessage `json:"aud"`
	Azp               string          `json:"azp"`
	Exp               json.Number     `json:"exp"`
	Iat               json.Number     `json:"iat"`
	Nonce             string          `json:"nonce"`
	Email             string          `json:"email"`
	EmailVerified     json.RawMessage `json:"email_verified"`
	Name              string          `json:"name"`
	PreferredUsername string          `json:"preferred_username"`
	raw               map[string]json.RawMessage
}

func (c *claims) audiences() []string {
	var one string
	if json.Unmarshal(c.Aud, &one) == nil {
		return []string{one}
	}
	var many []string
	_ = json.Unmarshal(c.Aud, &many)
	return many
}

// verified is false only when the provider says the address is unverified.
func (c *claims) unverified() bool {
	s := strings.Trim(strings.TrimSpace(string(c.EmailVerified)), `"`)
	return s == "false"
}

// groups reads a claim holding a list of strings or one string.
func (c *claims) groups(name string) ([]string, bool) {
	raw, ok := c.raw[name]
	if !ok {
		return nil, false
	}
	var list []string
	if json.Unmarshal(raw, &list) == nil {
		return list, true
	}
	var one string
	if json.Unmarshal(raw, &one) == nil && one != "" {
		return []string{one}, true
	}
	return nil, true
}

func parseClaims(b []byte) (claims, error) {
	var c claims
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.UseNumber()
	if err := dec.Decode(&c); err != nil {
		return c, errToken
	}
	if err := json.Unmarshal(b, &c.raw); err != nil {
		return c, errToken
	}
	return c, nil
}

func unixClaim(n json.Number) (time.Time, bool) {
	f, err := n.Float64()
	if err != nil || f <= 0 {
		return time.Time{}, false
	}
	return time.Unix(int64(f), 0), true
}

// Finish exchanges the authorization code, verifies the ID token (issuer,
// audience, expiry, nonce, signature) and returns the user.
func (c *Client) Finish(ctx context.Context, cfg settings.OIDC, redirectURI, code, verifier, nonce string) (Identity, error) {
	d, err := c.discover(ctx, cfg.Issuer)
	if err != nil {
		return Identity{}, err
	}
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirectURI}, "code_verifier": {verifier}}
	basic := cfg.ClientSecret != "" && (len(d.TokenAuthMethods) == 0 || slices.Contains(d.TokenAuthMethods, "client_secret_basic") ||
		!slices.Contains(d.TokenAuthMethods, "client_secret_post"))
	if !basic {
		form.Set("client_id", cfg.ClientID)
		if cfg.ClientSecret != "" {
			form.Set("client_secret", cfg.ClientSecret)
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return Identity{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if basic {
		req.SetBasicAuth(url.QueryEscape(cfg.ClientID), url.QueryEscape(cfg.ClientSecret))
	}
	var tok tokenResponse
	if err := c.do(req, &tok); err != nil {
		return Identity{}, err
	}
	if tok.IDToken == "" {
		return Identity{}, fmt.Errorf("%w: no id_token in the token response", ErrProvider)
	}
	cl, err := c.verifyIDToken(ctx, d, cfg, tok.IDToken, nonce)
	if err != nil {
		return Identity{}, err
	}
	groups, haveGroups := cl.groups(cfg.GroupsClaim)
	if tok.AccessToken != "" && d.UserinfoEndpoint != "" && (cl.Email == "" || !haveGroups || cl.Name == "") {
		var raw json.RawMessage
		if err := c.getJSON(ctx, d.UserinfoEndpoint, tok.AccessToken, &raw); err == nil {
			if ui, err := parseClaims(raw); err == nil && ui.Sub == cl.Sub {
				if cl.Email == "" {
					cl.Email, cl.EmailVerified = ui.Email, ui.EmailVerified
				}
				if cl.Name == "" {
					cl.Name = ui.Name
				}
				if cl.PreferredUsername == "" {
					cl.PreferredUsername = ui.PreferredUsername
				}
				if !haveGroups {
					groups, _ = ui.groups(cfg.GroupsClaim)
				}
			}
		}
	}
	if cl.Email == "" {
		return Identity{}, ErrNoEmail
	}
	if cl.unverified() {
		return Identity{}, ErrUnverify
	}
	name := cl.Name
	if name == "" {
		name = cl.PreferredUsername
	}
	if name == "" {
		name = cl.Email
	}
	return Identity{Source: store.AuthOIDC, ExternalID: cfg.Issuer + "#" + cl.Sub, Email: cl.Email, Name: name, Groups: groups}, nil
}

func (c *Client) verifyIDToken(ctx context.Context, d discovery, cfg settings.OIDC, token, nonce string) (claims, error) {
	h, payload, signed, sig, err := parseJWS(token)
	if err != nil {
		return claims{}, err
	}
	keys, err := c.signingKeys(ctx, d, false)
	if err != nil {
		return claims{}, err
	}
	if !hasKid(keys, h.Kid) {
		if keys, err = c.signingKeys(ctx, d, true); err != nil {
			return claims{}, err
		}
	}
	if err := verifyJWS(h, signed, sig, keys); err != nil {
		return claims{}, err
	}
	cl, err := parseClaims(payload)
	if err != nil {
		return cl, err
	}
	now := c.now()
	exp, ok := unixClaim(cl.Exp)
	aud := cl.audiences()
	switch {
	case strings.TrimRight(cl.Iss, "/") != cfg.Issuer, cl.Sub == "", !slices.Contains(aud, cfg.ClientID),
		len(aud) > 1 && cl.Azp != cfg.ClientID, cl.Azp != "" && cl.Azp != cfg.ClientID,
		!ok || now.After(exp.Add(clockSkew)),
		subtle.ConstantTimeCompare([]byte(cl.Nonce), []byte(nonce)) != 1 || nonce == "":
		return cl, errToken
	}
	if iat, ok := unixClaim(cl.Iat); ok && iat.After(now.Add(clockSkew)) {
		return cl, errToken
	}
	return cl, nil
}
