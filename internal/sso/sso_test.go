package sso_test

import (
	"context"
	"errors"
	"net/url"
	"slices"
	"strings"
	"testing"

	"netio.patchman/internal/settings"
	"netio.patchman/internal/sso"
	"netio.patchman/internal/sso/ssotest"
	"netio.patchman/internal/store"
)

func TestMap(t *testing.T) {
	cfg := settings.IdentityFrom(map[string]string{
		settings.KeySSORoleMap:  "# comment\nCN=Patch Admins,OU=Groups,DC=example,DC=test = admin\noperators = operator\n/team/viewers = viewer",
		settings.KeySSOScopeMap: "web-team = Web, DB\ndb-team = DB",
	})
	if len(cfg.RoleMap) != 3 || len(cfg.ScopeMap) != 2 {
		t.Fatalf("maps %+v %+v", cfg.RoleMap, cfg.ScopeMap)
	}
	m := sso.Map(cfg, []string{"cn=patch admins,ou=groups,dc=example,dc=test", "CN=web-team,OU=Groups,DC=example,DC=test"})
	if m.Role != store.RoleAdmin || !m.RoleMapped || !m.Limited || !slices.Equal(m.HostGroups, []string{"Web", "DB"}) {
		t.Errorf("admin+web: %+v", m)
	}
	m = sso.Map(cfg, []string{"Operators", "db-team", "/x/web-team"})
	if m.Role != store.RoleOperator || !slices.Equal(m.HostGroups, []string{"Web", "DB"}) {
		t.Errorf("operator: %+v", m)
	}
	// No mapped group: the default role ("" = refused); scope map in use but no limit.
	m = sso.Map(cfg, []string{"others"})
	if m.Role != "" || !m.RoleMapped || !m.ScopeMapped || m.Limited {
		t.Errorf("unmapped: %+v", m)
	}
	cfg.DefaultRole = store.RoleViewer
	if m = sso.Map(cfg, nil); m.Role != store.RoleViewer {
		t.Errorf("default: %+v", m)
	}
	if m = sso.Map(settings.Identity{}, []string{"admins"}); m.RoleMapped || m.ScopeMapped {
		t.Errorf("no maps: %+v", m)
	}
	if _, err := settings.ParseRoleMap("admins = superuser"); err == nil {
		t.Error("unknown role accepted")
	}
	if _, err := settings.ParseRoleMap("no separator"); err == nil {
		t.Error("line without = accepted")
	}
}

func TestOIDC(t *testing.T) {
	p := ssotest.NewOIDC("patchman", "s3cret:&")
	defer p.Close()
	cfg := settings.OIDC{Enabled: true, Issuer: p.Issuer, ClientID: "patchman", ClientSecret: "s3cret:&", Scopes: "email profile", GroupsClaim: "groups"}
	c := sso.NewClient()
	ctx := context.Background()
	const redirect = "https://patch.example.test/login/oidc/callback"

	signIn := func(claims map[string]any) (sso.Identity, error) {
		t.Helper()
		verifier, nonce := sso.NewVerifier(), sso.NewVerifier()
		auth, err := c.AuthURL(ctx, cfg, redirect, "state-1", nonce, verifier)
		if err != nil {
			t.Fatal(err)
		}
		cb, err := p.Authorize(auth, claims)
		if err != nil {
			t.Fatal(err)
		}
		u, _ := url.Parse(cb)
		return c.Finish(ctx, cfg, redirect, u.Query().Get("code"), verifier, nonce)
	}
	id, err := signIn(map[string]any{"sub": "u-1", "email": "ayse@example.test", "email_verified": true, "name": "Ayşe", "groups": []string{"admins"}})
	if err != nil {
		t.Fatal(err)
	}
	if id.ExternalID != p.Issuer+"#u-1" || id.Email != "ayse@example.test" || id.Name != "Ayşe" || !slices.Equal(id.Groups, []string{"admins"}) {
		t.Errorf("identity %+v", id)
	}
	// Email and groups from userinfo when the ID token has none.
	p.Userinfo = map[string]any{"sub": "u-2", "email": "mehmet@example.test", "groups": "ops"}
	if id, err = signIn(map[string]any{"sub": "u-2", "preferred_username": "mehmet"}); err != nil || id.Email != "mehmet@example.test" ||
		id.Name != "mehmet" || !slices.Equal(id.Groups, []string{"ops"}) {
		t.Errorf("userinfo: %+v %v", id, err)
	}
	// Unverified address, missing address.
	p.Userinfo = map[string]any{"sub": "u-3"}
	if _, err = signIn(map[string]any{"sub": "u-3", "email": "x@example.test", "email_verified": false}); !errors.Is(err, sso.ErrUnverify) {
		t.Errorf("unverified: %v", err)
	}
	if _, err = signIn(map[string]any{"sub": "u-3"}); !errors.Is(err, sso.ErrNoEmail) {
		t.Errorf("no email: %v", err)
	}
	// Tokens for another client, from another issuer, expired or with a
	// wrong nonce are refused.
	for name, tamper := range map[string]func(map[string]any){
		"aud":   func(c map[string]any) { c["aud"] = "other" },
		"iss":   func(c map[string]any) { c["iss"] = "https://evil.example.test" },
		"exp":   func(c map[string]any) { c["exp"] = 1000 },
		"nonce": func(c map[string]any) { c["nonce"] = "x" },
		"azp":   func(c map[string]any) { c["aud"] = []string{"patchman", "other"}; c["azp"] = "other" },
	} {
		p.Tamper = tamper
		if _, err := signIn(map[string]any{"sub": "u-1", "email": "ayse@example.test"}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	p.Tamper = nil
	// A wrong client secret fails at the token endpoint.
	bad := cfg
	bad.ClientSecret = "wrong"
	verifier, nonce := sso.NewVerifier(), sso.NewVerifier()
	auth, _ := c.AuthURL(ctx, bad, redirect, "s", nonce, verifier)
	cb, _ := p.Authorize(auth, map[string]any{"sub": "u-1", "email": "ayse@example.test"})
	u, _ := url.Parse(cb)
	if _, err := c.Finish(ctx, bad, redirect, u.Query().Get("code"), verifier, nonce); !errors.Is(err, sso.ErrProvider) {
		t.Errorf("wrong secret: %v", err)
	}
	// A wrong PKCE verifier fails too.
	verifier, nonce = sso.NewVerifier(), sso.NewVerifier()
	auth, _ = c.AuthURL(ctx, cfg, redirect, "s", nonce, verifier)
	cb, _ = p.Authorize(auth, map[string]any{"sub": "u-1", "email": "ayse@example.test"})
	u, _ = url.Parse(cb)
	if _, err := c.Finish(ctx, cfg, redirect, u.Query().Get("code"), sso.NewVerifier(), nonce); err == nil {
		t.Error("wrong verifier accepted")
	}
	if !strings.Contains(auth, "code_challenge_method=S256") || !strings.Contains(auth, "scope=openid+email+profile") {
		t.Errorf("auth url %s", auth)
	}
}

func TestLDAP(t *testing.T) {
	dir := ssotest.NewLDAP("dc=example,dc=test", "cn=svc,dc=example,dc=test", "svc-pw", ssotest.LDAPUser{
		DN: "uid=ayse,ou=people,dc=example,dc=test", UID: "ayse", Mail: "ayse@example.test", DisplayName: "Ayşe Yılmaz",
		Password: "dir-pw", Groups: []string{"cn=patch-admins,ou=groups,dc=example,dc=test"},
	}, ssotest.LDAPUser{DN: "uid=nomail,ou=people,dc=example,dc=test", UID: "nomail", Password: "pw"})
	defer dir.Close()
	cfg := settings.LDAP{Enabled: true, URL: dir.URL, BindDN: dir.BindDN, BindPassword: dir.BindPassword, BaseDN: dir.BaseDN,
		UserFilter: settings.DefaultLDAPUserFilter, GroupAttr: settings.DefaultLDAPGroupAttr}
	ctx := context.Background()

	id, err := sso.LDAPAuthenticate(ctx, cfg, "ayse", "dir-pw")
	if err != nil {
		t.Fatal(err)
	}
	if id.ExternalID != "uid=ayse,ou=people,dc=example,dc=test" || id.Email != "ayse@example.test" || id.Name != "Ayşe Yılmaz" ||
		len(id.Groups) != 1 || id.Source != store.AuthLDAP {
		t.Errorf("identity %+v", id)
	}
	if _, err := sso.LDAPAuthenticate(ctx, cfg, "ayse@example.test", "dir-pw"); err != nil {
		t.Errorf("by mail: %v", err)
	}
	for _, c := range []struct{ user, pw string }{{"ayse", "wrong"}, {"ayse", ""}, {"nobody", "dir-pw"}, {"*", "dir-pw"}, {"ayse)(uid=*", "dir-pw"}} {
		if _, err := sso.LDAPAuthenticate(ctx, cfg, c.user, c.pw); !errors.Is(err, sso.ErrInvalid) {
			t.Errorf("%q/%q: %v", c.user, c.pw, err)
		}
	}
	if _, err := sso.LDAPAuthenticate(ctx, cfg, "nomail", "pw"); !errors.Is(err, sso.ErrNoEmail) {
		t.Errorf("no mail: %v", err)
	}
	if err := sso.LDAPCheckPassword(ctx, cfg, id.ExternalID, "dir-pw"); err != nil {
		t.Errorf("check password: %v", err)
	}
	if err := sso.LDAPCheckPassword(ctx, cfg, id.ExternalID, "wrong"); !errors.Is(err, sso.ErrInvalid) {
		t.Errorf("check wrong password: %v", err)
	}
	if err := sso.LDAPTest(ctx, cfg); err != nil {
		t.Errorf("test: %v", err)
	}
	bad := cfg
	bad.BindPassword = "nope"
	if err := sso.LDAPTest(ctx, bad); !sso.IsProviderError(err) {
		t.Errorf("bad service account: %v", err)
	}
	// Clear text to another host is refused.
	far := cfg
	far.URL = "ldap://ldap.example.test:389"
	if _, err := sso.LDAPAuthenticate(ctx, far, "ayse", "dir-pw"); !errors.Is(err, settings.ErrNoTLS) {
		t.Errorf("clear text: %v", err)
	}
}
