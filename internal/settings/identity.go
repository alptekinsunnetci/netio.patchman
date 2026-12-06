package settings

import (
	"context"
	"errors"
	"net/url"
	"strconv"
	"strings"

	"netio.patchman/internal/store"
)

// Sign-in through an identity provider (OIDC) or a directory (LDAP/Active
// Directory), edited on the sign-in settings page. Secrets (client secret,
// bind password) are stored like the SMTP password and never sent back to
// the browser.
const (
	KeyOIDCEnabled      = "auth.oidc_enabled"
	KeyOIDCIssuer       = "auth.oidc_issuer"
	KeyOIDCClientID     = "auth.oidc_client_id"
	KeyOIDCClientSecret = "auth.oidc_client_secret"
	KeyOIDCScopes       = "auth.oidc_scopes"
	KeyOIDCName         = "auth.oidc_name"
	KeyOIDCGroupsClaim  = "auth.oidc_groups_claim"
	KeyLDAPEnabled      = "auth.ldap_enabled"
	KeyLDAPURL          = "auth.ldap_url"
	KeyLDAPStartTLS     = "auth.ldap_starttls"
	KeyLDAPCACert       = "auth.ldap_ca"
	KeyLDAPBindDN       = "auth.ldap_bind_dn"
	KeyLDAPBindPassword = "auth.ldap_bind_password"
	KeyLDAPBaseDN       = "auth.ldap_base_dn"
	KeyLDAPUserFilter   = "auth.ldap_user_filter"
	KeyLDAPGroupAttr    = "auth.ldap_group_attr"
	KeySSORoleMap       = "auth.sso_role_map"
	KeySSOScopeMap      = "auth.sso_scope_map"
	KeySSODefaultRole   = "auth.sso_default_role"
)

// IdentityKeys are the keys of the sign-in settings page.
var IdentityKeys = []string{
	KeyOIDCEnabled, KeyOIDCIssuer, KeyOIDCClientID, KeyOIDCClientSecret, KeyOIDCScopes, KeyOIDCName, KeyOIDCGroupsClaim,
	KeyLDAPEnabled, KeyLDAPURL, KeyLDAPStartTLS, KeyLDAPCACert, KeyLDAPBindDN, KeyLDAPBindPassword, KeyLDAPBaseDN,
	KeyLDAPUserFilter, KeyLDAPGroupAttr, KeySSORoleMap, KeySSOScopeMap, KeySSODefaultRole,
}

// Defaults of the sign-in settings.
const (
	DefaultOIDCScopes      = "openid email profile"
	DefaultOIDCGroupsClaim = "groups"
	DefaultLDAPUserFilter  = "(&(objectClass=person)(|(sAMAccountName={username})(uid={username})(mail={username})(userPrincipalName={username})))"
	DefaultLDAPGroupAttr   = "memberOf"
)

// OIDC is an OpenID Connect provider (authorization code flow with PKCE).
type OIDC struct {
	Enabled      bool
	Issuer       string
	ClientID     string
	ClientSecret string
	Scopes       string
	Name         string // shown on the sign-in button ("" = generic text)
	GroupsClaim  string
}

// Ready reports whether OIDC sign-in can be offered.
func (o OIDC) Ready() bool { return o.Enabled && o.Issuer != "" && o.ClientID != "" }

// LDAP is a directory: a service account searches the user, then the user's
// own password is checked with a bind.
type LDAP struct {
	Enabled      bool
	URL          string // ldap://host:389 or ldaps://host:636
	StartTLS     bool
	CACert       string // PEM; empty = system roots
	BindDN       string // empty = anonymous search
	BindPassword string
	BaseDN       string
	UserFilter   string // {username} is replaced by the escaped input
	GroupAttr    string
}

// Ready reports whether LDAP sign-in can be offered.
func (l LDAP) Ready() bool { return l.Enabled && l.URL != "" && l.BaseDN != "" }

// GroupRole gives the members of a directory or provider group a role.
type GroupRole struct {
	Group string
	Role  string
}

// GroupScope limits the members of a group to some host groups (by name).
type GroupScope struct {
	Group      string
	HostGroups []string
}

// Identity is the sign-in configuration.
type Identity struct {
	OIDC OIDC
	LDAP LDAP
	// RoleMap decides the role at every sign-in when it is not empty:
	// the highest role of the user's groups, else DefaultRole.
	RoleMap []GroupRole
	// ScopeMap, when not empty, decides the host-group limit of operators
	// and viewers at every sign-in: limited to the union of the matching
	// lines, unlimited when no line matches.
	ScopeMap []GroupScope
	// DefaultRole is given to users with no mapped group; "" means only
	// accounts an administrator prepared may sign in (and, with a role map,
	// users of a mapped group).
	DefaultRole string
}

// LoadIdentity reads the sign-in configuration.
func LoadIdentity(ctx context.Context, st *store.Store) (Identity, error) {
	raw, err := st.Settings(ctx)
	if err != nil {
		return Identity{}, err
	}
	return IdentityFrom(raw), nil
}

// IdentityFrom converts raw settings; invalid map lines are skipped.
func IdentityFrom(raw map[string]string) Identity {
	b := func(k string) bool { v, _ := strconv.ParseBool(raw[k]); return v }
	or := func(k, def string) string {
		if v := strings.TrimSpace(raw[k]); v != "" {
			return v
		}
		return def
	}
	id := Identity{
		OIDC: OIDC{Enabled: b(KeyOIDCEnabled), Issuer: strings.TrimSpace(raw[KeyOIDCIssuer]), ClientID: strings.TrimSpace(raw[KeyOIDCClientID]),
			ClientSecret: raw[KeyOIDCClientSecret], Scopes: or(KeyOIDCScopes, DefaultOIDCScopes), Name: strings.TrimSpace(raw[KeyOIDCName]),
			GroupsClaim: or(KeyOIDCGroupsClaim, DefaultOIDCGroupsClaim)},
		LDAP: LDAP{Enabled: b(KeyLDAPEnabled), URL: strings.TrimSpace(raw[KeyLDAPURL]), StartTLS: b(KeyLDAPStartTLS),
			CACert: strings.TrimSpace(raw[KeyLDAPCACert]), BindDN: strings.TrimSpace(raw[KeyLDAPBindDN]), BindPassword: raw[KeyLDAPBindPassword],
			BaseDN: strings.TrimSpace(raw[KeyLDAPBaseDN]), UserFilter: or(KeyLDAPUserFilter, DefaultLDAPUserFilter),
			GroupAttr: or(KeyLDAPGroupAttr, DefaultLDAPGroupAttr)},
	}
	id.RoleMap, _ = ParseRoleMap(raw[KeySSORoleMap])
	id.ScopeMap, _ = ParseScopeMap(raw[KeySSOScopeMap])
	if r := raw[KeySSODefaultRole]; r == store.RoleViewer || r == store.RoleOperator {
		id.DefaultRole = r
	}
	return id
}

// ErrMapLine reports the first invalid line (1-based) of a mapping.
type ErrMapLine struct{ Line int }

func (e ErrMapLine) Error() string { return "settings: invalid mapping line " + strconv.Itoa(e.Line) }

// mapLines yields "group = value" lines; empty lines and # comments are skipped.
func mapLines(text string, fn func(n int, group, value string) error) error {
	for n, line := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// The last "=" separates: LDAP group DNs contain "=" themselves.
		i := strings.LastIndex(line, "=")
		if i <= 0 {
			return ErrMapLine{n + 1}
		}
		group, value := strings.TrimSpace(line[:i]), strings.TrimSpace(line[i+1:])
		if group == "" || value == "" || len(group) > 500 || hasCtl(group) {
			return ErrMapLine{n + 1}
		}
		if err := fn(n+1, group, value); err != nil {
			return err
		}
	}
	return nil
}

func hasCtl(s string) bool {
	return strings.IndexFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0
}

// ParseRoleMap reads "group = admin|operator|viewer" lines.
func ParseRoleMap(text string) ([]GroupRole, error) {
	var out []GroupRole
	err := mapLines(text, func(n int, group, value string) error {
		role := strings.ToLower(value)
		if !store.ValidRole(role) {
			return ErrMapLine{n}
		}
		out = append(out, GroupRole{Group: group, Role: role})
		return nil
	})
	return out, err
}

// ParseScopeMap reads "group = host group[, host group...]" lines.
func ParseScopeMap(text string) ([]GroupScope, error) {
	var out []GroupScope
	err := mapLines(text, func(n int, group, value string) error {
		var names []string
		for _, p := range strings.Split(value, ",") {
			if p = strings.TrimSpace(p); p != "" {
				names = append(names, p)
			}
		}
		if len(names) == 0 {
			return ErrMapLine{n}
		}
		out = append(out, GroupScope{Group: group, HostGroups: names})
		return nil
	})
	return out, err
}

// ParseIssuer checks an OIDC issuer: https, or http on a loopback address
// (development and tests).
func ParseIssuer(s string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", errInvalid{}
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && loopbackHost(u.Hostname())) {
		return "", errInvalid{}
	}
	return strings.TrimRight(u.String(), "/"), nil
}

// ParseLDAPURL checks a directory address: ldap:// or ldaps:// with a host.
func ParseLDAPURL(s string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil || (u.Scheme != "ldap" && u.Scheme != "ldaps") || u.Hostname() == "" || u.User != nil || (u.Path != "" && u.Path != "/") {
		return "", errInvalid{}
	}
	return u.Scheme + "://" + u.Host, nil
}

func loopbackHost(h string) bool { return h == "localhost" || h == "127.0.0.1" || h == "::1" }

// ErrNoTLS: a directory address without TLS (ldap:// without StartTLS)
// would send passwords in clear text; only loopback addresses may.
var ErrNoTLS = errors.New("settings: LDAP needs ldaps:// or StartTLS")

// CheckLDAPTransport refuses clear-text LDAP to other hosts.
func CheckLDAPTransport(rawURL string, startTLS bool) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return errInvalid{}
	}
	if u.Scheme == "ldap" && !startTLS && !loopbackHost(u.Hostname()) {
		return ErrNoTLS
	}
	return nil
}
