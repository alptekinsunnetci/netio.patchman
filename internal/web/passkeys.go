package web

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"netio.patchman/internal/brand"
	"netio.patchman/internal/passkey"
	"netio.patchman/internal/store"
)

// Passkeys (WebAuthn) as a second factor. The page carries the request
// options in a data attribute; app.js calls navigator.credentials and puts
// the answer into hidden form fields (pk_*), so the form is posted like any
// other (CSRF token, no JSON endpoint). Challenges live in memory: one per
// sign-in step (key "mfa:<hash>") or session (key "sess:<hash>"), single use.

const passkeyTTL = 5 * time.Minute

type passkeyChallenges struct {
	mu sync.Mutex
	m  map[string]passkeyChallenge
}

type passkeyChallenge struct {
	value   []byte
	expires time.Time
}

// issue stores a fresh challenge under key and returns it.
func (c *passkeyChallenges) issue(key string) []byte {
	ch := passkey.NewChallenge()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[string]passkeyChallenge{}
	}
	now := time.Now()
	for k, v := range c.m {
		if now.After(v.expires) {
			delete(c.m, k)
		}
	}
	c.m[key] = passkeyChallenge{value: ch, expires: now.Add(passkeyTTL)}
	return ch
}

// take returns and removes the challenge stored under key.
func (c *passkeyChallenges) take(key string) []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, ok := c.m[key]
	delete(c.m, key)
	if !ok || time.Now().After(v.expires) {
		return nil
	}
	return v.value
}

// rpFor returns the relying party of the address the browser uses: the
// base URL when the request came to its host, otherwise the request itself.
func (s *Server) rpFor(r *http.Request) passkey.RP {
	if b := s.sys().BaseURL; b != nil && strings.EqualFold(r.Host, b.Host) {
		return passkey.RPFor(b)
	}
	scheme := "http"
	if s.secureCookie(r) {
		scheme = "https"
	}
	return passkey.RPFor(&url.URL{Scheme: scheme, Host: r.Host})
}

func credentialIDs(keys []store.Passkey) []string {
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k.CredentialID)
	}
	return out
}

// passkeyGetOptions are the options of navigator.credentials.get (JSON for app.js).
func passkeyGetOptions(rp passkey.RP, challenge []byte, keys []store.Passkey) string {
	b, _ := json.Marshal(map[string]any{"challenge": passkey.Encode(challenge), "rpId": rp.ID, "allow": credentialIDs(keys)})
	return string(b)
}

// passkeyCreateOptions are the options of navigator.credentials.create.
func passkeyCreateOptions(rp passkey.RP, challenge []byte, u store.User, keys []store.Passkey) string {
	b, _ := json.Marshal(map[string]any{
		"challenge": passkey.Encode(challenge),
		"rp":        map[string]string{"id": rp.ID, "name": brand.Name},
		"user":      map[string]string{"id": passkey.Encode([]byte(strconv.FormatInt(u.ID, 10))), "name": u.Email, "displayName": u.Name},
		"algs":      passkey.Algorithms,
		"exclude":   credentialIDs(keys),
	})
	return string(b)
}

// passkeyPosted reports whether the form carries a passkey assertion.
func passkeyPosted(r *http.Request) bool { return r.PostFormValue("pk_id") != "" }

// verifyPasskeyAssertion checks a posted assertion against the user's
// passkeys and the challenge stored under key, and records its use.
func (s *Server) verifyPasskeyAssertion(r *http.Request, u store.User, key string) (bool, error) {
	challenge := s.passkeys.take(key)
	id := strings.TrimSpace(r.PostFormValue("pk_id"))
	if challenge == nil || id == "" || len(id) > 1400 {
		return false, nil
	}
	pk, err := s.st.PasskeyByCredential(r.Context(), u.ID, id)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	cose, err1 := passkey.Decode(pk.PublicKey)
	client, err2 := passkey.Decode(r.PostFormValue("pk_client"))
	authData, err3 := passkey.Decode(r.PostFormValue("pk_auth"))
	sig, err4 := passkey.Decode(r.PostFormValue("pk_sig"))
	if err := errors.Join(err1, err2, err3, err4); err != nil {
		return false, nil
	}
	count, err := passkey.VerifyAssertion(s.rpFor(r), challenge, cose, client, authData, sig)
	if err != nil {
		return false, nil
	}
	return s.st.UsePasskey(r.Context(), pk.ID, int64(count))
}

// profilePasskeyAdd registers a passkey after the current password.
func (s *Server) profilePasskeyAdd(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	u := sess.user
	if !u.HasPassword() {
		s.redirect(w, r, "/profile", "error", s.l.T("profile.managed_externally"))
		return
	}
	if u.Passkeys >= store.MaxPasskeys {
		s.redirect(w, r, "/profile#mfa", "error", s.l.T("passkey.error.limit", "max", store.MaxPasskeys))
		return
	}
	challenge := s.passkeys.take("sess:" + sess.tokenHash)
	name := strings.TrimSpace(r.PostFormValue("pk_name"))
	if name == "" || len([]rune(name)) > 100 {
		s.renderProfile(w, r, http.StatusBadRequest, s.l.T("validation.required", "field", s.l.T("passkey.field.name")), nil)
		return
	}
	ok, err := s.verifyPassword(r, u, r.PostFormValue("current_password"))
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if !ok {
		s.renderProfile(w, r, http.StatusBadRequest, s.l.T("profile.wrong_password"), nil)
		return
	}
	client, err1 := passkey.Decode(r.PostFormValue("pk_client"))
	att, err2 := passkey.Decode(r.PostFormValue("pk_attest"))
	if challenge == nil || errors.Join(err1, err2) != nil || len(client) == 0 {
		s.renderProfile(w, r, http.StatusBadRequest, s.l.T("passkey.error.failed"), nil)
		return
	}
	cred, err := passkey.VerifyRegistration(s.rpFor(r), challenge, client, att)
	if err != nil {
		s.renderProfile(w, r, http.StatusBadRequest, s.l.T("passkey.error.failed"), nil)
		return
	}
	first := !u.MFAEnabled()
	_, err = s.st.AddPasskey(r.Context(), store.Passkey{UserID: u.ID, CredentialID: passkey.Encode(cred.ID),
		PublicKey: passkey.Encode(cred.PublicKey), Algorithm: cred.Algorithm, SignCount: int64(cred.SignCount), Name: name})
	if errors.Is(err, store.ErrDuplicate) {
		s.renderProfile(w, r, http.StatusBadRequest, s.l.T("passkey.error.duplicate"), nil)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "user.passkey_added", u.Email, "name="+name)
	sess.user.Passkeys++
	if !first {
		s.redirect(w, r, "/profile#mfa", "success", s.l.T("passkey.added", "name", name))
		return
	}
	// The first second factor comes with recovery codes, shown once.
	codes, hashes := newRecoveryCodes()
	if err := s.st.ReplaceRecoveryCodes(r.Context(), u.ID, hashes); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.renderProfile(w, r, http.StatusOK, "", map[string]any{"RecoveryCodes": codes, "Notice": s.l.T("passkey.added", "name", name)})
}

// profilePasskeyRemove removes one of the user's passkeys after the current
// password and a second factor.
func (s *Server) profilePasskeyRemove(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	id, _ := strconv.ParseInt(r.PostFormValue("passkey"), 10, 64)
	keys, err := s.st.Passkeys(r.Context(), sess.user.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	var target *store.Passkey
	for i := range keys {
		if keys[i].ID == id {
			target = &keys[i]
		}
	}
	if target == nil {
		s.redirect(w, r, "/profile#mfa", "error", s.l.T("passkey.error.choose"))
		return
	}
	if s.mfaRequired() && len(keys) == 1 && !sess.user.TOTPEnabled() {
		s.redirect(w, r, "/profile#mfa", "error", s.l.T("mfa.error.required"))
		return
	}
	if !s.verifyProfileAction(w, r) {
		return
	}
	if err := s.st.DeletePasskey(r.Context(), sess.user.ID, id); err != nil && !errors.Is(err, store.ErrNotFound) {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "user.passkey_removed", sess.user.Email, "name="+target.Name)
	s.redirect(w, r, "/profile#mfa", "success", s.l.T("passkey.removed", "name", target.Name))
}
