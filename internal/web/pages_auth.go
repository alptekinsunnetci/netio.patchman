package web

import (
	"context"
	"crypto/x509"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"netio.patchman/internal/settings"
	"netio.patchman/internal/sso"
	"netio.patchman/internal/store"
)

// Sign-in settings (/settings/auth): OIDC provider, LDAP directory and the
// group mappings. Secrets are never sent back to the browser: an empty field
// keeps the stored value, a checkbox clears it.

type authForm struct {
	OIDCEnabled     bool
	OIDCName        string
	OIDCIssuer      string
	OIDCClientID    string
	OIDCScopes      string
	OIDCGroupsClaim string
	LDAPEnabled     bool
	LDAPURL         string
	LDAPStartTLS    bool
	LDAPCACert      string
	LDAPBindDN      string
	LDAPBaseDN      string
	LDAPUserFilter  string
	LDAPGroupAttr   string
	RoleMap         string
	ScopeMap        string
	DefaultRole     string
}

func authFormFrom(raw map[string]string) authForm {
	id := settings.IdentityFrom(raw)
	return authForm{
		OIDCEnabled: id.OIDC.Enabled, OIDCName: id.OIDC.Name, OIDCIssuer: id.OIDC.Issuer, OIDCClientID: id.OIDC.ClientID,
		OIDCScopes: id.OIDC.Scopes, OIDCGroupsClaim: id.OIDC.GroupsClaim,
		LDAPEnabled: id.LDAP.Enabled, LDAPURL: id.LDAP.URL, LDAPStartTLS: id.LDAP.StartTLS, LDAPCACert: id.LDAP.CACert,
		LDAPBindDN: id.LDAP.BindDN, LDAPBaseDN: id.LDAP.BaseDN, LDAPUserFilter: id.LDAP.UserFilter, LDAPGroupAttr: id.LDAP.GroupAttr,
		RoleMap: raw[settings.KeySSORoleMap], ScopeMap: raw[settings.KeySSOScopeMap], DefaultRole: id.DefaultRole,
	}
}

func (s *Server) authSettings(w http.ResponseWriter, r *http.Request) {
	raw, err := s.st.Settings(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.renderAuthSettings(w, r, http.StatusOK, "", "", authFormFrom(raw), raw)
}

func (s *Server) renderAuthSettings(w http.ResponseWriter, r *http.Request, status int, errMsg, notice string, f authForm, raw map[string]string) {
	counts, err := s.st.CountUsersBySource(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	d := s.page(r, s.l.T("sso.title"), "settings")
	d.Error = errMsg
	d.Data = map[string]any{
		"Form": f, "Notice": notice, "RedirectURI": s.oidcRedirectURI(r),
		"SecretSet":   raw[settings.KeyOIDCClientSecret] != "",
		"BindPassSet": raw[settings.KeyLDAPBindPassword] != "",
		"Counts":      counts, "Roles": []string{store.RoleViewer, store.RoleOperator},
		"Defaults": map[string]string{"Scopes": settings.DefaultOIDCScopes, "GroupsClaim": settings.DefaultOIDCGroupsClaim,
			"UserFilter": settings.DefaultLDAPUserFilter, "GroupAttr": settings.DefaultLDAPGroupAttr},
	}
	s.render(w, r, status, "authsettings", d)
}

// parseAuthForm validates the posted form and returns the values to store
// (secrets only when changed).
func (s *Server) parseAuthForm(r *http.Request) (authForm, map[string]string, []string) {
	_ = r.ParseForm()
	in := func(k string) string { return strings.TrimSpace(r.PostFormValue(k)) }
	f := authForm{
		OIDCEnabled: r.PostFormValue("oidc_enabled") == "1", OIDCName: in("oidc_name"), OIDCIssuer: in("oidc_issuer"),
		OIDCClientID: in("oidc_client_id"), OIDCScopes: in("oidc_scopes"), OIDCGroupsClaim: in("oidc_groups_claim"),
		LDAPEnabled: r.PostFormValue("ldap_enabled") == "1", LDAPURL: in("ldap_url"), LDAPStartTLS: r.PostFormValue("ldap_starttls") == "1",
		LDAPCACert: in("ldap_ca"), LDAPBindDN: in("ldap_bind_dn"), LDAPBaseDN: in("ldap_base_dn"),
		LDAPUserFilter: in("ldap_user_filter"), LDAPGroupAttr: in("ldap_group_attr"),
		RoleMap:     strings.TrimSpace(strings.ReplaceAll(r.PostFormValue("role_map"), "\r\n", "\n")),
		ScopeMap:    strings.TrimSpace(strings.ReplaceAll(r.PostFormValue("scope_map"), "\r\n", "\n")),
		DefaultRole: r.PostFormValue("default_role"),
	}
	var bad []string
	field := func(key string) string { return s.l.T(key) }
	for _, v := range []string{f.OIDCName, f.OIDCIssuer, f.OIDCClientID, f.OIDCScopes, f.OIDCGroupsClaim, f.LDAPURL, f.LDAPBindDN, f.LDAPBaseDN,
		f.LDAPUserFilter, f.LDAPGroupAttr, r.PostFormValue("oidc_client_secret"), r.PostFormValue("ldap_bind_password")} {
		if hasControl(v) || len(v) > 1000 {
			bad = append(bad, s.l.T("sso.error.text"))
			break
		}
	}
	kv := map[string]string{
		settings.KeyOIDCEnabled: strconv.FormatBool(f.OIDCEnabled), settings.KeyOIDCName: f.OIDCName, settings.KeyOIDCClientID: f.OIDCClientID,
		settings.KeyOIDCScopes: f.OIDCScopes, settings.KeyOIDCGroupsClaim: f.OIDCGroupsClaim,
		settings.KeyLDAPEnabled: strconv.FormatBool(f.LDAPEnabled), settings.KeyLDAPStartTLS: strconv.FormatBool(f.LDAPStartTLS),
		settings.KeyLDAPCACert: f.LDAPCACert, settings.KeyLDAPBindDN: f.LDAPBindDN, settings.KeyLDAPBaseDN: f.LDAPBaseDN,
		settings.KeyLDAPUserFilter: f.LDAPUserFilter, settings.KeyLDAPGroupAttr: f.LDAPGroupAttr,
		settings.KeySSORoleMap: f.RoleMap, settings.KeySSOScopeMap: f.ScopeMap,
	}
	if f.OIDCIssuer != "" {
		if iss, err := settings.ParseIssuer(f.OIDCIssuer); err != nil {
			bad = append(bad, s.l.T("sso.error.issuer"))
		} else {
			kv[settings.KeyOIDCIssuer] = iss
		}
	} else {
		kv[settings.KeyOIDCIssuer] = ""
	}
	if f.OIDCEnabled && (f.OIDCIssuer == "" || f.OIDCClientID == "") {
		bad = append(bad, s.l.T("sso.error.oidc_required"))
	}
	if f.LDAPURL != "" {
		if u, err := settings.ParseLDAPURL(f.LDAPURL); err != nil {
			bad = append(bad, s.l.T("sso.error.ldap_url"))
		} else {
			kv[settings.KeyLDAPURL] = u
			if errors.Is(settings.CheckLDAPTransport(u, f.LDAPStartTLS), settings.ErrNoTLS) {
				bad = append(bad, s.l.T("sso.error.ldap_tls"))
			}
		}
	} else {
		kv[settings.KeyLDAPURL] = ""
	}
	if f.LDAPEnabled && (f.LDAPURL == "" || f.LDAPBaseDN == "") {
		bad = append(bad, s.l.T("sso.error.ldap_required"))
	}
	if f.LDAPUserFilter != "" && (!strings.HasPrefix(f.LDAPUserFilter, "(") || !strings.Contains(f.LDAPUserFilter, "{username}")) {
		bad = append(bad, s.l.T("sso.error.ldap_filter"))
	}
	if f.LDAPCACert != "" && !x509.NewCertPool().AppendCertsFromPEM([]byte(f.LDAPCACert)) {
		bad = append(bad, s.l.T("sso.error.ldap_ca"))
	}
	var line settings.ErrMapLine
	if _, err := settings.ParseRoleMap(f.RoleMap); errors.As(err, &line) {
		bad = append(bad, s.l.T("sso.error.map_line", "field", field("sso.role_map"), "line", line.Line))
	}
	if _, err := settings.ParseScopeMap(f.ScopeMap); errors.As(err, &line) {
		bad = append(bad, s.l.T("sso.error.map_line", "field", field("sso.scope_map"), "line", line.Line))
	}
	switch f.DefaultRole {
	case "", store.RoleViewer, store.RoleOperator:
		kv[settings.KeySSODefaultRole] = f.DefaultRole
	default:
		bad = append(bad, s.l.T("validation.invalid_choice"))
	}
	if r.PostFormValue("oidc_client_secret_clear") == "1" {
		kv[settings.KeyOIDCClientSecret] = ""
	} else if v := r.PostFormValue("oidc_client_secret"); v != "" {
		kv[settings.KeyOIDCClientSecret] = v
	}
	if r.PostFormValue("ldap_bind_password_clear") == "1" {
		kv[settings.KeyLDAPBindPassword] = ""
	} else if v := r.PostFormValue("ldap_bind_password"); v != "" {
		kv[settings.KeyLDAPBindPassword] = v
	}
	return f, kv, bad
}

func (s *Server) authSettingsSave(w http.ResponseWriter, r *http.Request) {
	old, err := s.st.Settings(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	f, kv, bad := s.parseAuthForm(r)
	if len(bad) > 0 {
		s.renderAuthSettings(w, r, http.StatusBadRequest, strings.Join(bad, " "), "", f, old)
		return
	}
	var changed []string
	for _, k := range settings.IdentityKeys {
		if v, ok := kv[k]; ok && old[k] != v {
			changed = append(changed, k)
		}
	}
	if err := s.st.SaveSettings(r.Context(), kv); err != nil {
		s.serverError(w, r, err)
		return
	}
	// Only key names are audited; secrets and values are not.
	s.audit(r, "settings.auth_update", "", "changed="+strings.Join(changed, ","))
	s.redirect(w, r, "/settings/auth", "success", s.l.T("common.saved"))
}

// authLDAPTest checks the directory with the values in the form (stored
// secrets when the field is empty), without saving them.
func (s *Server) authLDAPTest(w http.ResponseWriter, r *http.Request) {
	old, err := s.st.Settings(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	f, kv, bad := s.parseAuthForm(r)
	if len(bad) > 0 {
		s.renderAuthSettings(w, r, http.StatusBadRequest, strings.Join(bad, " "), "", f, old)
		return
	}
	merged := map[string]string{}
	for k, v := range old {
		merged[k] = v
	}
	for k, v := range kv {
		merged[k] = v
	}
	cfg := settings.IdentityFrom(merged).LDAP
	if cfg.URL == "" || cfg.BaseDN == "" {
		s.renderAuthSettings(w, r, http.StatusBadRequest, s.l.T("sso.error.ldap_required"), "", f, old)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	if err := sso.LDAPTest(ctx, cfg); err != nil {
		s.audit(r, "settings.auth_ldap_test", "", "ok=false")
		s.renderAuthSettings(w, r, http.StatusOK, s.l.T("sso.ldap_test_failed", "error", truncate(err.Error(), 300)), "", f, old)
		return
	}
	s.audit(r, "settings.auth_ldap_test", "", "ok=true")
	s.renderAuthSettings(w, r, http.StatusOK, "", s.l.T("sso.ldap_test_ok"), f, old)
}
