package web

import (
	"context"
	"crypto/subtle"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"netio.patchman/internal/auth"
	"netio.patchman/internal/settings"
	"netio.patchman/internal/sso"
	"netio.patchman/internal/store"
)

// Sign-in through an OpenID Connect provider or an LDAP directory. The
// provider or directory checks the password; netio.patchman keeps the
// account (auth_source, external_id), maps groups to a role and host groups
// and starts its own session. Pending OIDC sign-ins live in memory (cookie
// np_oidc, 10 minutes, single use).

const (
	oidcCookie = "np_oidc"
	oidcTTL    = 10 * time.Minute
)

type oidcFlow struct {
	state, nonce, verifier, next, redirect string
	expires                                time.Time
}

type oidcFlows struct {
	mu sync.Mutex
	m  map[string]oidcFlow
}

func (f *oidcFlows) put(key string, fl oidcFlow) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.m == nil {
		f.m = map[string]oidcFlow{}
	}
	now := time.Now()
	for k, v := range f.m {
		if now.After(v.expires) {
			delete(f.m, k)
		}
	}
	f.m[key] = fl
}

func (f *oidcFlows) take(key string) (oidcFlow, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fl, ok := f.m[key]
	delete(f.m, key)
	return fl, ok && time.Now().Before(fl.expires)
}

func (s *Server) identity(ctx context.Context) settings.Identity {
	id, err := settings.LoadIdentity(ctx, s.st)
	if err != nil {
		s.logger.Warn(s.l.T("log.sso.settings_failed"), slog.String("error", err.Error()))
	}
	return id
}

// oidcRedirectURI is the callback address registered at the provider.
func (s *Server) oidcRedirectURI(r *http.Request) string {
	if base := s.baseURL(); base != "" {
		return strings.TrimRight(base, "/") + "/login/oidc/callback"
	}
	scheme := "http"
	if s.secureCookie(r) {
		scheme = "https"
	}
	return scheme + "://" + r.Host + "/login/oidc/callback"
}

func (s *Server) loginOIDC(w http.ResponseWriter, r *http.Request) {
	cfg := s.identity(r.Context()).OIDC
	if !cfg.Ready() {
		s.redirect(w, r, "/login", "error", s.l.T("sso.error.disabled"))
		return
	}
	fl := oidcFlow{state: sso.NewVerifier(), nonce: sso.NewVerifier(), verifier: sso.NewVerifier(), next: r.URL.Query().Get("next"),
		redirect: s.oidcRedirectURI(r), expires: time.Now().Add(oidcTTL)}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	target, err := s.oidc.AuthURL(ctx, cfg, fl.redirect, fl.state, fl.nonce, fl.verifier)
	if err != nil {
		s.logger.Warn(s.l.T("log.sso.provider_failed"), slog.String("source", "oidc"), slog.String("error", err.Error()))
		s.redirect(w, r, "/login", "error", s.l.T("sso.error.provider"))
		return
	}
	token := auth.RandomToken(32)
	s.oidcFlows.put(auth.HashToken(token), fl)
	// Lax: the provider sends the browser back with a top-level GET.
	http.SetCookie(w, &http.Cookie{Name: oidcCookie, Value: token, Path: "/login/oidc", MaxAge: int(oidcTTL.Seconds()),
		HttpOnly: true, Secure: s.secureCookie(r), SameSite: http.SameSiteLaxMode})
	http.Redirect(w, r, target, http.StatusFound)
}

func (s *Server) loginOIDCCallback(w http.ResponseWriter, r *http.Request) {
	ip := s.clientIP(r)
	c, err := r.Cookie(oidcCookie)
	http.SetCookie(w, &http.Cookie{Name: oidcCookie, Value: "", Path: "/login/oidc", MaxAge: -1, HttpOnly: true, Secure: s.secureCookie(r), SameSite: http.SameSiteLaxMode})
	if err != nil || c.Value == "" {
		s.redirect(w, r, "/login", "error", s.l.T("sso.error.expired"))
		return
	}
	fl, ok := s.oidcFlows.take(auth.HashToken(c.Value))
	q := r.URL.Query()
	if !ok || subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(fl.state)) != 1 {
		s.redirect(w, r, "/login", "error", s.l.T("sso.error.expired"))
		return
	}
	if e := q.Get("error"); e != "" || q.Get("code") == "" {
		// The provider's error text is not shown (it is not localized and
		// may be anything); the code goes to the log.
		s.logger.Info(s.l.T("log.sso.refused"), slog.String("error", truncate(e, 100)))
		s.redirect(w, r, "/login", "error", s.l.T("sso.error.refused"))
		return
	}
	cfg := s.identity(r.Context())
	if !cfg.OIDC.Ready() {
		s.redirect(w, r, "/login", "error", s.l.T("sso.error.disabled"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	id, err := s.oidc.Finish(ctx, cfg.OIDC, fl.redirect, q.Get("code"), fl.verifier, fl.nonce)
	if err != nil {
		s.ssoFailed(w, r, err, "oidc", ip, "")
		return
	}
	s.externalSignIn(w, r, cfg, id, fl.next)
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// ssoFailed logs a failed external sign-in and shows a message.
func (s *Server) ssoFailed(w http.ResponseWriter, r *http.Request, err error, source, ip, target string) {
	key := "sso.error.failed"
	switch {
	case errors.Is(err, sso.ErrNoEmail):
		key = "sso.error.no_email"
	case errors.Is(err, sso.ErrUnverify):
		key = "sso.error.unverified"
	case sso.IsProviderError(err):
		key = "sso.error.provider"
		s.logger.Warn(s.l.T("log.sso.provider_failed"), slog.String("source", source), slog.String("error", err.Error()))
	}
	_ = s.st.Audit(r.Context(), store.AuditEntry{Action: "auth.login_failed", Target: target, Details: "source=" + source, IP: ip})
	s.redirect(w, r, "/login", "error", s.l.T(key))
}

// externalSignIn finds, links or creates the account of a user the
// provider or directory vouched for, applies the group mappings and starts a
// session (after the second factor for directory users who set one up).
func (s *Server) externalSignIn(w http.ResponseWriter, r *http.Request, cfg settings.Identity, id sso.Identity, next string) {
	ctx := r.Context()
	ip := s.clientIP(r)
	refuse := func(key, reason string) {
		_ = s.st.Audit(ctx, store.AuditEntry{Action: "auth.login_failed", Target: id.Email, Details: "source=" + id.Source + " " + reason, IP: ip})
		s.redirect(w, r, "/login", "error", s.l.T(key))
	}
	if a, err := parseEmail(id.Email); err != nil || !strings.EqualFold(a, id.Email) {
		refuse("sso.error.no_email", "reason=email")
		return
	}
	m := sso.Map(cfg, id.Groups)
	u, err := s.st.UserByExternal(ctx, id.Source, id.ExternalID)
	created := false
	switch {
	case errors.Is(err, store.ErrNotFound):
		u, err = s.st.UserByEmail(ctx, id.Email)
		switch {
		case err == nil && u.AuthSource == id.Source && u.ExternalID == "":
			// An account the administrator prepared: link it now.
			if err := s.st.LinkExternal(ctx, u.ID, id.Source, id.ExternalID); err != nil {
				s.serverError(w, r, err)
				return
			}
			u.ExternalID = id.ExternalID
		case err == nil:
			// A local account (or one linked to another identity) with
			// the same address is never taken over.
			refuse("sso.error.conflict", "reason=conflict")
			return
		case errors.Is(err, store.ErrNotFound):
			role := m.Role
			if !m.RoleMapped {
				role = cfg.DefaultRole
			}
			if role == "" {
				refuse("sso.error.not_allowed", "reason=no_role")
				return
			}
			uid, err := s.st.CreateUser(ctx, store.User{Email: id.Email, Name: id.Name, Role: role, AuthSource: id.Source, ExternalID: id.ExternalID})
			if errors.Is(err, store.ErrDuplicate) {
				refuse("sso.error.conflict", "reason=conflict")
				return
			}
			if err != nil {
				s.serverError(w, r, err)
				return
			}
			if u, err = s.st.UserByID(ctx, uid); err != nil {
				s.serverError(w, r, err)
				return
			}
			created = true
		default:
			s.serverError(w, r, err)
			return
		}
	case err != nil:
		s.serverError(w, r, err)
		return
	}
	if u.Disabled {
		refuse("login.invalid", "reason=disabled")
		return
	}
	role := u.Role
	if m.RoleMapped {
		if m.Role == "" {
			refuse("sso.error.not_allowed", "reason=no_role")
			return
		}
		role = m.Role
	}
	if role != u.Role && u.IsAdmin() && role != store.RoleAdmin {
		if n, err := s.st.CountActiveAdmins(ctx); err != nil || n <= 1 {
			role = u.Role // never demote the last administrator
		}
	}
	var scoped *bool
	var groupIDs []int64
	if m.ScopeMapped {
		limited := m.Limited
		scoped = &limited
		ids, err := s.hostGroupIDs(ctx, m.HostGroups)
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		groupIDs = ids
	}
	email := id.Email
	if !strings.EqualFold(email, u.Email) {
		if other, err := s.st.UserByEmail(ctx, email); err == nil && other.ID != u.ID {
			email = u.Email // the new address belongs to another account
		}
	}
	if err := s.st.SyncExternal(ctx, u.ID, id.Name, email, role, scoped, groupIDs); err != nil {
		s.serverError(w, r, err)
		return
	}
	if u, err = s.st.UserByID(ctx, u.ID); err != nil {
		s.serverError(w, r, err)
		return
	}
	if created {
		_ = s.st.Audit(ctx, store.AuditEntry{Action: "user.create", Target: u.Email, UserID: u.ID, UserEmail: u.Email,
			Details: "source=" + id.Source + " role=" + u.Role, IP: ip})
	}
	// Directory users keep the dashboard's second factor; provider users
	// get theirs from the provider.
	if u.AuthSource == store.AuthLDAP && u.MFAEnabled() {
		s.beginMFA(w, r, u, next)
		return
	}
	if err := s.startSession(w, r, u); err != nil {
		s.serverError(w, r, err)
		return
	}
	_ = s.st.Audit(ctx, store.AuditEntry{Action: "auth.login", UserID: u.ID, UserEmail: u.Email, Details: "source=" + id.Source, IP: ip})
	http.Redirect(w, r, safeNext(next), http.StatusSeeOther)
}

// hostGroupIDs resolves host group names (case-insensitive); unknown names
// are skipped.
func (s *Server) hostGroupIDs(ctx context.Context, names []string) ([]int64, error) {
	groups, err := s.st.ListGroups(ctx)
	if err != nil {
		return nil, err
	}
	var out []int64
	for _, n := range names {
		for _, g := range groups {
			if strings.EqualFold(g.Name, n) {
				out = append(out, g.ID)
			}
		}
	}
	return out, nil
}

// verifyPassword checks a user's current password: the stored hash for
// local accounts, a bind for directory accounts. Provider accounts have none.
func (s *Server) verifyPassword(r *http.Request, u store.User, password string) (bool, error) {
	switch u.AuthSource {
	case store.AuthLDAP:
		cfg := s.identity(r.Context()).LDAP
		if !cfg.Ready() {
			return false, nil
		}
		ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
		defer cancel()
		err := sso.LDAPCheckPassword(ctx, cfg, u.ExternalID, password)
		if errors.Is(err, sso.ErrInvalid) {
			return false, nil
		}
		if err != nil {
			s.logger.Warn(s.l.T("log.sso.provider_failed"), slog.String("source", "ldap"), slog.String("error", err.Error()))
			return false, nil
		}
		return true, nil
	case store.AuthOIDC:
		return false, nil
	}
	return auth.VerifyPassword(u.PasswordHash, password), nil
}

// loginLDAP signs a user in with the directory password.
func (s *Server) loginLDAP(w http.ResponseWriter, r *http.Request, cfg settings.Identity, username, password, next string) error {
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	id, err := sso.LDAPAuthenticate(ctx, cfg.LDAP, username, password)
	if err != nil {
		return err
	}
	s.externalSignIn(w, r, cfg, id, next)
	return nil
}

// ssoLoginData adds the sign-in options to the login page.
func (s *Server) ssoLoginData(r *http.Request, data map[string]any) {
	cfg := s.identity(r.Context())
	if cfg.OIDC.Ready() {
		data["OIDC"] = true
		data["OIDCName"] = cfg.OIDC.Name
		next := ""
		if n, _ := data["Next"].(string); n != "" {
			next = "?next=" + url.QueryEscape(n)
		}
		data["OIDCHref"] = "/login/oidc" + next
	}
	data["LDAP"] = cfg.LDAP.Ready()
}
