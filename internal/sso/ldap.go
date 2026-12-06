package sso

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"

	"netio.patchman/internal/settings"
	"netio.patchman/internal/store"
)

// LDAP: the service account (or an anonymous bind) searches the user with
// the configured filter, then the user's password is checked by binding as
// the entry found. Passwords never travel in clear text to other hosts:
// ldaps:// or StartTLS is required except on loopback addresses.

const ldapTimeout = 10 * time.Second

func ldapConn(ctx context.Context, cfg settings.LDAP) (*ldap.Conn, error) {
	if err := settings.CheckLDAPTransport(cfg.URL, cfg.StartTLS); err != nil {
		return nil, err
	}
	u, err := url.Parse(cfg.URL)
	if err != nil {
		return nil, err
	}
	tc := &tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12}
	if cfg.CACert != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(cfg.CACert)) {
			return nil, fmt.Errorf("%w: the CA certificate is not valid PEM", ErrProvider)
		}
		tc.RootCAs = pool
	}
	d := &net.Dialer{Timeout: ldapTimeout}
	if dl, ok := ctx.Deadline(); ok {
		d.Deadline = dl
	}
	conn, err := ldap.DialURL(cfg.URL, ldap.DialWithDialer(d), ldap.DialWithTLSConfig(tc))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrProvider, err)
	}
	conn.SetTimeout(ldapTimeout)
	if u.Scheme == "ldap" && cfg.StartTLS {
		if err := conn.StartTLS(tc); err != nil {
			conn.Close()
			return nil, fmt.Errorf("%w: StartTLS: %v", ErrProvider, err)
		}
	}
	return conn, nil
}

func serviceBind(conn *ldap.Conn, cfg settings.LDAP) error {
	var err error
	if cfg.BindDN == "" {
		err = conn.UnauthenticatedBind("")
	} else {
		err = conn.Bind(cfg.BindDN, cfg.BindPassword)
	}
	if err != nil {
		return fmt.Errorf("%w: service bind: %v", ErrProvider, err)
	}
	return nil
}

// isInvalidCredentials reports a wrong password (as opposed to a server error).
func isInvalidCredentials(err error) bool {
	return ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) || ldap.IsErrorWithCode(err, ldap.LDAPResultUnwillingToPerform) ||
		ldap.IsErrorWithCode(err, ldap.LDAPResultInappropriateAuthentication)
}

// LDAPAuthenticate finds the user and checks the password.
func LDAPAuthenticate(ctx context.Context, cfg settings.LDAP, username, password string) (Identity, error) {
	username = strings.TrimSpace(username)
	// An empty password would be an unauthenticated bind, which many
	// servers accept for any DN.
	if username == "" || password == "" || len(username) > 256 {
		return Identity{}, ErrInvalid
	}
	conn, err := ldapConn(ctx, cfg)
	if err != nil {
		return Identity{}, err
	}
	defer conn.Close()
	if err := serviceBind(conn, cfg); err != nil {
		return Identity{}, err
	}
	filter := strings.ReplaceAll(cfg.UserFilter, "{username}", ldap.EscapeFilter(username))
	attrs := []string{"mail", "userPrincipalName", "displayName", "cn", cfg.GroupAttr}
	res, err := conn.Search(ldap.NewSearchRequest(cfg.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2, int(ldapTimeout/time.Second), false,
		filter, attrs, nil))
	if err != nil && !ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) {
		return Identity{}, fmt.Errorf("%w: search: %v", ErrProvider, err)
	}
	if res == nil || len(res.Entries) != 1 {
		return Identity{}, ErrInvalid // not found, or not unique
	}
	e := res.Entries[0]
	if err := conn.Bind(e.DN, password); err != nil {
		if isInvalidCredentials(err) {
			return Identity{}, ErrInvalid
		}
		return Identity{}, fmt.Errorf("%w: bind: %v", ErrProvider, err)
	}
	first := func(names ...string) string {
		for _, n := range names {
			if v := strings.TrimSpace(e.GetEqualFoldAttributeValue(n)); v != "" {
				return v
			}
		}
		return ""
	}
	id := Identity{Source: store.AuthLDAP, ExternalID: strings.ToLower(e.DN), Email: first("mail", "userPrincipalName"),
		Name: first("displayName", "cn"), Groups: e.GetEqualFoldAttributeValues(cfg.GroupAttr)}
	if id.Name == "" {
		id.Name = username
	}
	if id.Email == "" {
		return id, ErrNoEmail
	}
	return id, nil
}

// LDAPCheckPassword checks the password of a known entry (profile actions).
func LDAPCheckPassword(ctx context.Context, cfg settings.LDAP, dn, password string) error {
	if dn == "" || password == "" {
		return ErrInvalid
	}
	conn, err := ldapConn(ctx, cfg)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := conn.Bind(dn, password); err != nil {
		if isInvalidCredentials(err) {
			return ErrInvalid
		}
		return fmt.Errorf("%w: bind: %v", ErrProvider, err)
	}
	return nil
}

// LDAPTest checks the connection and the service account.
func LDAPTest(ctx context.Context, cfg settings.LDAP) error {
	conn, err := ldapConn(ctx, cfg)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := serviceBind(conn, cfg); err != nil {
		return err
	}
	_, err = conn.Search(ldap.NewSearchRequest(cfg.BaseDN, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, int(ldapTimeout/time.Second), false,
		"(objectClass=*)", []string{"dn"}, nil))
	if err != nil {
		return fmt.Errorf("%w: base DN: %v", ErrProvider, err)
	}
	return nil
}

// IsProviderError reports a server-side failure (shown to administrators in
// the log, not to the user).
func IsProviderError(err error) bool {
	return errors.Is(err, ErrProvider) || errors.Is(err, settings.ErrNoTLS)
}
