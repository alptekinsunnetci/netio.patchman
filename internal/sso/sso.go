// Package sso signs users in through an OpenID Connect provider or an LDAP
// directory (Active Directory, OpenLDAP) and maps their groups to a role and
// a host-group limit. Standard library for OIDC (discovery, authorization
// code with PKCE, ID token signature via JWKS); go-ldap for LDAP.
package sso

import (
	"errors"
	"slices"
	"strings"

	"netio.patchman/internal/settings"
	"netio.patchman/internal/store"
)

// Identity is a user as the provider or directory describes them.
type Identity struct {
	Source     string // store.AuthOIDC or store.AuthLDAP
	ExternalID string // OIDC: issuer#subject; LDAP: the entry DN in lower case
	Email      string
	Name       string
	Groups     []string
}

// Errors the web layer turns into messages.
var (
	ErrInvalid  = errors.New("sso: invalid credentials")
	ErrNoEmail  = errors.New("sso: the account has no email address")
	ErrUnverify = errors.New("sso: the email address is not verified")
	ErrProvider = errors.New("sso: provider error")
)

// Mapping is the outcome of the group mappings for one user.
type Mapping struct {
	// Role is the highest mapped role, or the default role when a role map
	// exists and no line matched ("" = not allowed).
	Role string
	// RoleMapped: the role map is in use and decides the role.
	RoleMapped bool
	// ScopeMapped: the scope map is in use and decides the host-group
	// limit; Limited and HostGroups are the result.
	ScopeMapped bool
	Limited     bool
	HostGroups  []string
}

// GroupMatches reports whether a mapping entry names one of the user's
// groups: case-insensitive, as a full value (LDAP DN, provider path) or as
// the first RDN value of a DN ("cn=Admins,ou=..." matches "Admins") or the
// last path element ("/ops/admins" matches "admins").
func GroupMatches(entry string, groups []string) bool {
	entry = strings.TrimSpace(entry)
	for _, g := range groups {
		g = strings.TrimSpace(g)
		if strings.EqualFold(entry, g) || strings.EqualFold(entry, shortName(g)) {
			return true
		}
	}
	return false
}

// shortName is the first RDN value of a DN or the last element of a group path.
func shortName(g string) string {
	if i := strings.IndexAny(g, "=,/"); i > 0 && g[i] == '=' {
		rdn, _, _ := strings.Cut(g, ",")
		_, v, _ := strings.Cut(rdn, "=")
		return strings.TrimSpace(v)
	}
	if strings.Contains(g, "/") {
		parts := strings.Split(strings.Trim(g, "/"), "/")
		return parts[len(parts)-1]
	}
	return g
}

var roleRank = map[string]int{store.RoleViewer: 1, store.RoleOperator: 2, store.RoleAdmin: 3}

// Map applies the role and scope maps to a user's groups.
func Map(cfg settings.Identity, groups []string) Mapping {
	var m Mapping
	if len(cfg.RoleMap) > 0 {
		m.RoleMapped = true
		for _, e := range cfg.RoleMap {
			if GroupMatches(e.Group, groups) && roleRank[e.Role] > roleRank[m.Role] {
				m.Role = e.Role
			}
		}
		if m.Role == "" {
			m.Role = cfg.DefaultRole
		}
	}
	if len(cfg.ScopeMap) > 0 {
		m.ScopeMapped = true
		for _, e := range cfg.ScopeMap {
			if !GroupMatches(e.Group, groups) {
				continue
			}
			m.Limited = true
			for _, h := range e.HostGroups {
				if !slices.ContainsFunc(m.HostGroups, func(x string) bool { return strings.EqualFold(x, h) }) {
					m.HostGroups = append(m.HostGroups, h)
				}
			}
		}
	}
	return m
}
