package web_test

import (
	"context"
	"encoding/json"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"netio.patchman/internal/auth"
	"netio.patchman/internal/passkey"
	"netio.patchman/internal/passkey/passkeytest"
	"netio.patchman/internal/sso/ssotest"
	"netio.patchman/internal/store"
	"netio.patchman/internal/timeutil"
)

// doHost sends a request with another Host header (the browser's address):
// passkeys need a host name, the test server listens on 127.0.0.1.
func (e *env) doHost(c *http.Client, host, method, path string, form url.Values) (int, string, http.Header) {
	e.t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, _ := http.NewRequest(method, e.srv.URL+path, body)
	req.Host = host
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	// The client's jar keys cookies by the Host header (Go 1.26): keep them
	// under the server's address so both helpers share one session.
	jarURL := mustURL(e.srv.URL + path)
	for _, ck := range c.Jar.Cookies(jarURL) {
		req.AddCookie(ck)
	}
	resp, err := c.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	c.Jar.SetCookies(jarURL, resp.Cookies())
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), resp.Header
}

var (
	passkeyCreateRE = regexp.MustCompile(`data-passkey-create="([^"]+)"`)
	passkeyGetRE    = regexp.MustCompile(`data-passkey-get="([^"]+)"`)
)

// passkeyChallenge reads the challenge from the options rendered in a page.
func passkeyChallenge(t *testing.T, re *regexp.Regexp, body string) []byte {
	t.Helper()
	m := re.FindStringSubmatch(body)
	if m == nil {
		t.Fatal("no passkey options in the page")
	}
	var o struct {
		Challenge string `json:"challenge"`
	}
	if err := json.Unmarshal([]byte(html.UnescapeString(m[1])), &o); err != nil {
		t.Fatal(err)
	}
	ch, err := passkey.Decode(o.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	return ch
}

func TestPasskeys(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	admin := setupAdmin(t, e)
	pw := "çok-güçlü-parola-1"
	port := mustURL(e.srv.URL).Port()
	host := "localhost:" + port
	rp := passkey.RP{ID: "localhost", Origin: "http://" + host}

	// On the IP address the profile explains that passkeys need a host name.
	_, body, _ := e.do(admin, "GET", "/profile", nil)
	expect(t, "profile on ip", 200, 200, body, "HTTPS")
	if strings.Contains(body, "data-passkey-create") {
		t.Error("passkey form offered on an IP address")
	}

	status, body, hdr := e.doHost(admin, host, "GET", "/profile", nil)
	if csrfRE.FindStringSubmatch(body) == nil {
		t.Fatalf("profile on host: %d %s %.300s", status, hdr.Get("Location"), body)
	}
	token := csrfRE.FindStringSubmatch(body)[1]
	a := passkeytest.New(passkey.AlgES256)
	cd, att := a.Create(rp, passkeyChallenge(t, passkeyCreateRE, body))
	add := url.Values{"_csrf": {token}, "pk_name": {"YubiKey"}, "current_password": {pw},
		"pk_client": {passkey.Encode(cd)}, "pk_attest": {passkey.Encode(att)}}
	// Wrong password first: refused.
	bad := url.Values{}
	for k, v := range add {
		bad[k] = v
	}
	bad.Set("current_password", "yanlış-parola")
	status, body, _ = e.doHost(admin, host, "POST", "/profile/passkeys", bad)
	expect(t, "add with wrong password", status, 400, body)
	// The challenge was used: a new one is needed.
	_, body, _ = e.doHost(admin, host, "GET", "/profile", nil)
	cd, att = a.Create(rp, passkeyChallenge(t, passkeyCreateRE, body))
	add.Set("pk_client", passkey.Encode(cd))
	add.Set("pk_attest", passkey.Encode(att))
	status, body, _ = e.doHost(admin, host, "POST", "/profile/passkeys", add)
	expect(t, "add passkey", status, 200, body, "YubiKey", "yalnızca şimdi gösterilir")
	if u, _ := e.st.UserByID(ctx, 1); u.Passkeys != 1 || !u.MFAEnabled() || u.TOTPEnabled() {
		t.Fatalf("user after passkey: %+v", u)
	}
	if n, _ := e.st.RecoveryCodesLeft(ctx, 1); n != auth.RecoveryCodeCount {
		t.Errorf("recovery codes: %d", n)
	}

	// Sign-in: password, then the passkey.
	signIn := func(a *passkeytest.Authenticator) (int, string) {
		t.Helper()
		c := newClient()
		status, _, hdr := e.doHost(c, host, "POST", "/login", url.Values{"email": {"ayse@example.test"}, "password": {pw}})
		if status != http.StatusSeeOther || hdr.Get("Location") != "/login/mfa" {
			t.Fatalf("login step 1: %d %s", status, hdr.Get("Location"))
		}
		_, body, _ := e.doHost(c, host, "GET", "/login/mfa", nil)
		cd, ad, sig := a.Get(rp, passkeyChallenge(t, passkeyGetRE, body))
		status, _, hdr = e.doHost(c, host, "POST", "/login/mfa", url.Values{"pk_id": {passkey.Encode(a.CredID)},
			"pk_client": {passkey.Encode(cd)}, "pk_auth": {passkey.Encode(ad)}, "pk_sig": {passkey.Encode(sig)}})
		return status, hdr.Get("Location")
	}
	if status, loc := signIn(a); status != http.StatusSeeOther || loc != "/dashboard" {
		t.Fatalf("passkey sign-in: %d %s", status, loc)
	}
	// Another key with the same credential id, or a copy whose counter went
	// back (cloned authenticator), is refused.
	other := passkeytest.New(passkey.AlgES256)
	other.CredID = a.CredID
	if status, _ := signIn(other); status != http.StatusUnauthorized {
		t.Errorf("other key: %d", status)
	}
	a.Count = 0
	if status, _ := signIn(a); status != http.StatusUnauthorized {
		t.Errorf("counter went back: %d", status)
	}
	a.Count = 10

	// Removing the passkey needs the password and a second factor (the passkey).
	_, body, _ = e.doHost(admin, host, "GET", "/profile", nil)
	pks, _ := e.st.Passkeys(ctx, 1)
	cd, ad, sig := a.Get(rp, passkeyChallenge(t, passkeyGetRE, body))
	status, _, hdr = e.doHost(admin, host, "POST", "/profile/passkeys/remove", url.Values{"_csrf": {token}, "current_password": {pw},
		"passkey": {idStr(pks[0].ID)}, "pk_id": {passkey.Encode(a.CredID)}, "pk_client": {passkey.Encode(cd)},
		"pk_auth": {passkey.Encode(ad)}, "pk_sig": {passkey.Encode(sig)}})
	if status != http.StatusSeeOther || !strings.HasPrefix(hdr.Get("Location"), "/profile") {
		t.Fatalf("remove: %d %s", status, hdr.Get("Location"))
	}
	if u, _ := e.st.UserByID(ctx, 1); u.MFAEnabled() {
		t.Error("MFA still on after removing the only passkey")
	}
	if n, _ := e.st.RecoveryCodesLeft(ctx, 1); n != 0 {
		t.Errorf("recovery codes kept without a factor: %d", n)
	}
}

func idStr(n int64) string { return strconv.FormatInt(n, 10) }

func TestOIDCSignIn(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	admin := setupAdmin(t, e)
	token := e.csrf(admin)
	p := ssotest.NewOIDC("patchman", "client-secret")
	defer p.Close()
	web, err := e.st.CreateGroup(ctx, "Web", "")
	if err != nil {
		t.Fatal(err)
	}

	// Settings: validation, then a working provider.
	status, body, _ := e.do(admin, "POST", "/settings/auth", url.Values{"_csrf": {token}, "oidc_enabled": {"1"}, "oidc_issuer": {"http://id.example.test"}})
	expect(t, "issuer over http", status, 400, body, "HTTPS")
	status, body, _ = e.do(admin, "POST", "/settings/auth", url.Values{"_csrf": {token}, "role_map": {"ops = superuser"}})
	expect(t, "bad role map", status, 400, body, "1. satır")
	status, _, _ = e.do(admin, "POST", "/settings/auth", url.Values{"_csrf": {token}, "oidc_enabled": {"1"}, "oidc_name": {"Keycloak"},
		"oidc_issuer": {p.Issuer + "/"}, "oidc_client_id": {"patchman"}, "oidc_client_secret": {"client-secret"},
		"role_map": {"patch-admins = admin\nops = operator"}, "scope_map": {"web-team = Web"}})
	if status != http.StatusSeeOther {
		t.Fatalf("save: %d", status)
	}
	_, body, _ = e.do(admin, "GET", "/settings/auth", nil)
	expect(t, "settings page", 200, 200, body, "/login/oidc/callback", "Kayıtlı (değiştirmek için yazın)")
	if strings.Contains(body, "client-secret") {
		t.Error("client secret sent back to the browser")
	}
	_, body, _ = e.do(newClient(), "GET", "/login", nil)
	expect(t, "login page", 200, 200, body, "Keycloak ile giriş yap", `href="/login/oidc"`)

	signIn := func(claims map[string]any) (*http.Client, int, string) {
		t.Helper()
		c := newClient()
		status, _, hdr := e.do(c, "GET", "/login/oidc?next=/servers", nil)
		if status != http.StatusFound {
			t.Fatalf("start: %d", status)
		}
		cb, err := p.Authorize(hdr.Get("Location"), claims)
		if err != nil {
			t.Fatal(err)
		}
		u := mustURL(cb)
		status, _, hdr = e.do(c, "GET", u.RequestURI(), nil)
		return c, status, hdr.Get("Location")
	}

	// A new user in a mapped group is created with the mapped role and scope.
	c, status, loc := signIn(map[string]any{"sub": "u-42", "email": "mehmet@example.test", "email_verified": true, "name": "Mehmet",
		"groups": []string{"/ops", "web-team"}})
	if status != http.StatusSeeOther || loc != "/servers" {
		t.Fatalf("oidc sign-in: %d %s", status, loc)
	}
	u, err := e.st.UserByEmail(ctx, "mehmet@example.test")
	if err != nil || u.AuthSource != store.AuthOIDC || u.ExternalID != p.Issuer+"#u-42" || u.Role != store.RoleOperator ||
		!u.GroupScoped || len(u.GroupIDs) != 1 || u.GroupIDs[0] != web || u.PasswordHash != "" {
		t.Fatalf("created user: %+v %v", u, err)
	}
	_, body, _ = e.do(c, "GET", "/profile", nil)
	expect(t, "provider profile", 200, 200, body, "kimlik sağlayıcısında yönetilir")
	if strings.Contains(body, `action="/profile/password"`) {
		t.Error("password form for a provider account")
	}
	// The provider account has no password here.
	if status, _, _ = e.do(newClient(), "POST", "/login", url.Values{"email": {"mehmet@example.test"}, "password": {""}}); status == http.StatusSeeOther {
		t.Error("password sign-in for a provider account")
	}
	// Next sign-in: groups changed, role and scope follow.
	_, status, _ = signIn(map[string]any{"sub": "u-42", "email": "mehmet@example.test", "name": "Mehmet Y.", "groups": []string{"patch-admins"}})
	if u, _ = e.st.UserByID(ctx, u.ID); status != http.StatusSeeOther || u.Role != store.RoleAdmin || u.Name != "Mehmet Y." || u.Limited() {
		t.Errorf("second sign-in: %d %+v", status, u)
	}
	// No mapped group and no default role: refused.
	_, status, loc = signIn(map[string]any{"sub": "u-7", "email": "zeynep@example.test", "groups": []string{"others"}})
	if status != http.StatusSeeOther || !strings.HasPrefix(loc, "/login") {
		t.Errorf("unmapped user: %d %s", status, loc)
	}
	if _, err := e.st.UserByEmail(ctx, "zeynep@example.test"); err == nil {
		t.Error("unmapped user created")
	}
	// A local account with the same address is never taken over.
	_, status, loc = signIn(map[string]any{"sub": "evil", "email": "ayse@example.test", "groups": []string{"patch-admins"}})
	if status != http.StatusSeeOther || !strings.HasPrefix(loc, "/login") {
		t.Errorf("takeover: %d %s", status, loc)
	}
	if a, _ := e.st.UserByEmail(ctx, "ayse@example.test"); a.AuthSource != store.AuthLocal || a.ExternalID != "" {
		t.Errorf("local account changed: %+v", a)
	}
	// A prepared account is linked at its first sign-in.
	token = e.csrf(admin)
	status, _, _ = e.do(admin, "POST", "/users", url.Values{"_csrf": {token}, "name": {"Can"}, "email": {"can@example.test"}, "role": {"viewer"}, "auth_source": {"oidc"}})
	if status != http.StatusSeeOther {
		t.Fatalf("prepare: %d", status)
	}
	_, status, _ = signIn(map[string]any{"sub": "u-9", "email": "can@example.test", "groups": []string{"ops"}})
	if pre, _ := e.st.UserByEmail(ctx, "can@example.test"); status != http.StatusSeeOther || pre.ExternalID != p.Issuer+"#u-9" || pre.Role != store.RoleOperator {
		t.Errorf("prepared account: %d %+v", status, pre)
	}
	// A forged state is refused.
	c2 := newClient()
	e.do(c2, "GET", "/login/oidc", nil)
	if status, _, hdr := e.do(c2, "GET", "/login/oidc/callback?code=x&state=forged", nil); status != http.StatusSeeOther || !strings.HasPrefix(hdr.Get("Location"), "/login") {
		t.Errorf("forged state: %d", status)
	}
	// Turning the source back into a local account shows a new password.
	token = e.csrf(admin)
	status, body, _ = e.do(admin, "POST", "/users/"+idStr(u.ID)+"/source", url.Values{"_csrf": {token}, "auth_source": {"local"}})
	expect(t, "to local", status, 200, body, "Yeni parola")
	if u, _ = e.st.UserByID(ctx, u.ID); u.AuthSource != store.AuthLocal || u.ExternalID != "" || u.PasswordHash == "" {
		t.Errorf("after switching to local: %+v", u)
	}
	cc, _, _ := signIn(map[string]any{"sub": "u-9", "email": "can@example.test", "groups": []string{"ops"}})
	// Required two-step verification does not lock out provider accounts:
	// the provider handles their second factor.
	if status, _, _ = e.do(admin, "POST", "/settings", url.Values{"_csrf": {token}, "email_enabled": {"1"}, "email_min_severity": {"high"},
		"email_digest_threshold": {"5"}, "agent_offline_minutes": {"10"}, "agent_checkin_seconds": {"60"}, "agent_report_minutes": {"60"},
		"retention_days": {"90"}, "scan_enabled": {"1"}, "risk_max_days": {"365"}, "auth_require_mfa": {"1"}}); status != http.StatusSeeOther {
		t.Fatalf("settings: %d", status)
	}
	if status, _, hdr := e.do(cc, "GET", "/servers", nil); status != http.StatusOK {
		t.Errorf("provider account with required MFA: %d %s", status, hdr.Get("Location"))
	}
}

func TestLDAPSignIn(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	admin := setupAdmin(t, e)
	token := e.csrf(admin)
	dir := ssotest.NewLDAP("dc=example,dc=test", "cn=svc,dc=example,dc=test", "svc-pw", ssotest.LDAPUser{
		DN: "uid=mehmet,ou=people,dc=example,dc=test", UID: "mehmet", Mail: "mehmet@example.test", DisplayName: "Mehmet Kaya",
		Password: "dizin-parolasi", Groups: []string{"cn=patch-ops,ou=groups,dc=example,dc=test"},
	})
	defer dir.Close()

	status, body, _ := e.do(admin, "POST", "/settings/auth", url.Values{"_csrf": {token}, "ldap_enabled": {"1"}, "ldap_url": {"ldap://dc.example.test:389"},
		"ldap_base_dn": {"dc=example,dc=test"}})
	expect(t, "clear text", status, 400, body, "ldaps://")
	form := url.Values{"_csrf": {token}, "ldap_enabled": {"1"}, "ldap_url": {dir.URL}, "ldap_base_dn": {dir.BaseDN}, "ldap_bind_dn": {dir.BindDN},
		"ldap_bind_password": {"svc-pw"}, "role_map": {"patch-ops = operator"}, "default_role": {"viewer"}}
	status, body, _ = e.do(admin, "POST", "/settings/auth/ldap-test", form)
	expect(t, "ldap test", status, 200, body, "Dizine bağlanıldı")
	if status, _, _ = e.do(admin, "POST", "/settings/auth", form); status != http.StatusSeeOther {
		t.Fatalf("save: %d", status)
	}
	_, body, _ = e.do(newClient(), "GET", "/login", nil)
	expect(t, "login page", 200, 200, body, "E-posta veya kullanıcı adı", `type="text" name="email"`)

	c := newClient()
	status, _, hdr := e.do(c, "POST", "/login", url.Values{"email": {"mehmet"}, "password": {"yanlış"}})
	if status != http.StatusUnauthorized {
		t.Errorf("wrong directory password: %d %s", status, hdr.Get("Location"))
	}
	status, _, hdr = e.do(c, "POST", "/login", url.Values{"email": {"mehmet"}, "password": {"dizin-parolasi"}})
	if status != http.StatusSeeOther || hdr.Get("Location") != "/dashboard" {
		t.Fatalf("ldap sign-in: %d %s", status, hdr.Get("Location"))
	}
	u, err := e.st.UserByEmail(ctx, "mehmet@example.test")
	if err != nil || u.AuthSource != store.AuthLDAP || u.ExternalID != "uid=mehmet,ou=people,dc=example,dc=test" || u.Role != store.RoleOperator || u.Name != "Mehmet Kaya" {
		t.Fatalf("created user: %+v %v", u, err)
	}
	// Local accounts keep signing in with their own password.
	if status, _, _ = e.do(newClient(), "POST", "/login", url.Values{"email": {"ayse@example.test"}, "password": {"çok-güçlü-parola-1"}}); status != http.StatusSeeOther {
		t.Errorf("local admin: %d", status)
	}
	// A directory user turns on an authenticator with the directory password
	// and then needs it at sign-in.
	tok := e.csrf(c)
	_, body, _ = e.do(c, "POST", "/profile/mfa/setup", url.Values{"_csrf": {tok}})
	m := regexp.MustCompile(`name="secret" value="([A-Z2-7]{32})"`).FindStringSubmatch(body)
	if m == nil {
		t.Fatal("no TOTP setup for a directory user")
	}
	code, _ := auth.TOTPCode(m[1], auth.TOTPStep(timeutil.Now()))
	status, body, _ = e.do(c, "POST", "/profile/mfa/enable", url.Values{"_csrf": {tok}, "secret": {m[1]}, "code": {code}, "current_password": {"dizin-parolasi"}})
	expect(t, "enable with directory password", status, 200, body, "İki adımlı doğrulama açıldı")
	status, _, hdr = e.do(newClient(), "POST", "/login", url.Values{"email": {"mehmet@example.test"}, "password": {"dizin-parolasi"}})
	if status != http.StatusSeeOther || hdr.Get("Location") != "/login/mfa" {
		t.Errorf("directory user with MFA: %d %s", status, hdr.Get("Location"))
	}
	// The password of a directory account cannot be reset or changed here.
	status, _, hdr = e.do(admin, "POST", "/users/"+idStr(u.ID)+"/reset-password", url.Values{"_csrf": {token}})
	if status != http.StatusSeeOther {
		t.Errorf("reset password of a directory account: %d", status)
	}
	if after, _ := e.st.UserByID(ctx, u.ID); after.PasswordHash != "" {
		t.Error("password set on a directory account")
	}
}
