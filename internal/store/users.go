package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

// Roles.
const (
	RoleAdmin    = "admin"    // everything, including users and settings
	RoleOperator = "operator" // view + start update jobs + change finding status
	RoleViewer   = "viewer"   // read-only
)

// ValidRole reports whether r is a known role.
func ValidRole(r string) bool { return r == RoleAdmin || r == RoleOperator || r == RoleViewer }

// User is a dashboard user.
type User struct {
	ID                int64
	Email             string
	Name              string
	PasswordHash      string
	Role              string
	Disabled          bool
	CreatedAt         time.Time
	LastLoginAt       time.Time
	PasswordChangedAt time.Time
	// TOTPSecret is the base32 key of an enabled authenticator ("" = off).
	TOTPSecret    string
	TOTPEnabledAt time.Time
	// Locale is the user's interface language ("" = server default).
	Locale string
	// GroupScoped limits an operator or viewer to the hosts of GroupIDs
	// (no groups: no hosts). Administrators are never limited.
	GroupScoped bool
	GroupIDs    []int64
	// AuthSource is where the user signs in: AuthLocal (password),
	// AuthOIDC (identity provider) or AuthLDAP (directory). ExternalID is
	// the stable id there ("" until the first sign-in of a prepared account).
	AuthSource string
	ExternalID string
	// Passkeys is the number of registered passkeys (second factor).
	Passkeys int
}

// Sign-in sources.
const (
	AuthLocal = "local"
	AuthOIDC  = "oidc"
	AuthLDAP  = "ldap"
)

// ValidAuthSource reports whether s is a known sign-in source.
func ValidAuthSource(s string) bool { return s == AuthLocal || s == AuthOIDC || s == AuthLDAP }

// External reports whether the user signs in through OIDC or LDAP.
func (u User) External() bool { return u.AuthSource == AuthOIDC || u.AuthSource == AuthLDAP }

// HasPassword reports whether the user signs in with a password the
// server checks (local) or the directory checks (LDAP).
func (u User) HasPassword() bool { return u.AuthSource != AuthOIDC }

// TOTPEnabled reports whether an authenticator app is set up.
func (u User) TOTPEnabled() bool { return u.TOTPSecret != "" }

// Limited reports whether the user only sees the hosts of some groups.
func (u User) Limited() bool { _, ok := u.Scope(); return ok }

// Scope returns the user's host limit; ok is false when unrestricted.
func (u User) Scope() (groupIDs []int64, ok bool) {
	if !u.GroupScoped || u.Role == "admin" {
		return nil, false
	}
	return u.GroupIDs, true
}

// SetUserLocale stores the user's interface language.
func (s *Store) SetUserLocale(ctx context.Context, id int64, locale string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE users SET locale = ? WHERE id = ?`, locale, id)
	return err
}

// MFAEnabled reports whether the user signs in with a second factor: an
// authenticator app or a passkey.
func (u User) MFAEnabled() bool { return u.TOTPSecret != "" || u.Passkeys > 0 }

// CanOperate reports whether the user may start jobs and change findings.
func (u User) CanOperate() bool { return u.Role == RoleAdmin || u.Role == RoleOperator }

// IsAdmin reports whether the user is an administrator.
func (u User) IsAdmin() bool { return u.Role == RoleAdmin }

const userCols = `id, email, name, password_hash, role, disabled, created_at, last_login_at, password_changed_at, totp_secret, totp_enabled_at, locale, group_scoped,
	auth_source, external_id, (SELECT COUNT(*) FROM user_passkeys pk WHERE pk.user_id = users.id)`

func scanUser(row interface{ Scan(...any) error }) (User, error) {
	var u User
	var disabled, scoped int
	var created, lastLogin, changed, totpAt int64
	err := row.Scan(&u.ID, &u.Email, &u.Name, &u.PasswordHash, &u.Role, &disabled, &created, &lastLogin, &changed, &u.TOTPSecret, &totpAt, &u.Locale, &scoped,
		&u.AuthSource, &u.ExternalID, &u.Passkeys)
	if errors.Is(err, sql.ErrNoRows) {
		return u, ErrNotFound
	}
	u.Disabled, u.GroupScoped = disabled == 1, scoped == 1
	u.CreatedAt, u.LastLoginAt, u.PasswordChangedAt, u.TOTPEnabledAt = fromTS(created), fromTS(lastLogin), fromTS(changed), fromTS(totpAt)
	return u, err
}

// EnableTOTP turns on two-factor authentication with a verified secret and
// replaces the recovery codes (SHA-256 hashes). The verified step counts as
// used. Other sessions of the user are ended.
func (s *Store) EnableTOTP(ctx context.Context, id int64, secret string, usedStep int64, recoveryHashes []string, keepSessionHash string) error {
	return s.tx(ctx, func(tx *Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE users SET totp_secret = ?, totp_enabled_at = ?, totp_last_step = ? WHERE id = ?`, secret, now(), usedStep, id); err != nil {
			return err
		}
		if err := replaceRecoveryCodes(ctx, tx, id, recoveryHashes); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ? AND token_hash <> ?`, id, keepSessionHash)
		return err
	})
}

// ReplaceRecoveryCodes stores a new set of recovery code hashes.
func (s *Store) ReplaceRecoveryCodes(ctx context.Context, id int64, hashes []string) error {
	return s.tx(ctx, func(tx *Tx) error { return replaceRecoveryCodes(ctx, tx, id, hashes) })
}

func replaceRecoveryCodes(ctx context.Context, tx *Tx, id int64, hashes []string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM user_recovery_codes WHERE user_id = ?`, id); err != nil {
		return err
	}
	for _, h := range hashes {
		if _, err := tx.ExecContext(ctx, `INSERT INTO user_recovery_codes (user_id, code_hash) VALUES (?, ?) ON CONFLICT DO NOTHING`, id, h); err != nil {
			return err
		}
	}
	return nil
}

// DisableTOTP turns off the authenticator app and ends the user's sessions
// except keepSessionHash ("" ends all). The recovery codes go with the last
// second factor: they stay while passkeys remain.
func (s *Store) DisableTOTP(ctx context.Context, id int64, keepSessionHash string) error {
	return s.tx(ctx, func(tx *Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE users SET totp_secret = '', totp_enabled_at = 0, totp_last_step = 0 WHERE id = ?`, id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM user_recovery_codes WHERE user_id = ?
			AND NOT EXISTS (SELECT 1 FROM user_passkeys WHERE user_id = ?)`, id, id); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ? AND token_hash <> ?`, id, keepSessionHash)
		return err
	})
}

// ResetMFA removes every second factor of a user (authenticator app,
// passkeys, recovery codes) and ends the sessions except keepSessionHash.
func (s *Store) ResetMFA(ctx context.Context, id int64, keepSessionHash string) error {
	return s.tx(ctx, func(tx *Tx) error {
		for _, q := range []string{
			`UPDATE users SET totp_secret = '', totp_enabled_at = 0, totp_last_step = 0 WHERE id = ?`,
			`DELETE FROM user_passkeys WHERE user_id = ?`,
			`DELETE FROM user_recovery_codes WHERE user_id = ?`,
		} {
			if _, err := tx.ExecContext(ctx, q, id); err != nil {
				return err
			}
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ? AND token_hash <> ?`, id, keepSessionHash)
		return err
	})
}

// UseTOTPStep records a verified time step. It returns false when the step
// (or a later one) was already used, which rejects replayed codes.
func (s *Store) UseTOTPStep(ctx context.Context, id, step int64) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE users SET totp_last_step = ? WHERE id = ? AND totp_secret <> '' AND totp_last_step < ?`, step, id, step)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// UseRecoveryCode consumes a recovery code by its hash.
func (s *Store) UseRecoveryCode(ctx context.Context, id int64, hash string) (bool, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM user_recovery_codes WHERE user_id = ? AND code_hash = ?`, id, hash)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// RecoveryCodesLeft returns the number of unused recovery codes.
func (s *Store) RecoveryCodesLeft(ctx context.Context, id int64) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_recovery_codes WHERE user_id = ?`, id).Scan(&n)
	return n, err
}

// CountUsers returns the number of users.
func (s *Store) CountUsers(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&n)
	return n, err
}

// CountUsersBySource returns the number of users per sign-in source.
func (s *Store) CountUsersBySource(ctx context.Context) (map[string]int, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT auth_source, COUNT(*) FROM users GROUP BY auth_source`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var src string
		var n int
		if err := rows.Scan(&src, &n); err != nil {
			return nil, err
		}
		out[src] = n
	}
	return out, rows.Err()
}

// CountActiveAdmins returns the number of enabled administrators.
func (s *Store) CountActiveAdmins(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE role = 'admin' AND disabled = 0`).Scan(&n)
	return n, err
}

// CreateUser inserts a user and returns its ID. An empty AuthSource is local.
func (s *Store) CreateUser(ctx context.Context, u User) (int64, error) {
	n := now()
	src := u.AuthSource
	if src == "" {
		src = AuthLocal
	}
	changed := n
	if src != AuthLocal {
		changed = 0
	}
	id, err := insertID(ctx, s.db,
		`INSERT INTO users (email, name, password_hash, role, disabled, created_at, password_changed_at, auth_source, external_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		strings.TrimSpace(u.Email), strings.TrimSpace(u.Name), u.PasswordHash, u.Role, boolInt(u.Disabled), n, changed, src, u.ExternalID)
	return id, uniqueErr(err)
}

// UserByExternal returns the user an identity provider or directory account
// is linked to.
func (s *Store) UserByExternal(ctx context.Context, source, externalID string) (User, error) {
	if externalID == "" {
		return User{}, ErrNotFound
	}
	u, err := scanUser(s.db.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE auth_source = ? AND external_id = ?`, source, externalID))
	if err != nil {
		return u, err
	}
	u.GroupIDs, err = s.userGroupIDs(ctx, u.ID)
	return u, err
}

// LinkExternal records the external id of a prepared account at its first
// sign-in. It fails with ErrDuplicate when another account has that id.
func (s *Store) LinkExternal(ctx context.Context, id int64, source, externalID string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE users SET auth_source = ?, external_id = ?, password_hash = '' WHERE id = ?`, source, externalID, id)
	return uniqueErr(err)
}

// SetAuthSource changes where a user signs in. Switching to an external
// source removes the password and the link to a former account there; the
// user's sessions end (except keepSessionHash). Switching to local needs a
// password set afterwards.
func (s *Store) SetAuthSource(ctx context.Context, id int64, source, keepSessionHash string) error {
	return s.tx(ctx, func(tx *Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE users SET auth_source = ?, external_id = '', password_hash = CASE WHEN CAST(? AS TEXT) = 'local' THEN password_hash ELSE '' END
			WHERE id = ?`, source, source, id); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ? AND token_hash <> ?`, id, keepSessionHash)
		return err
	})
}

// SyncExternal applies what the identity provider or directory says about a
// user at sign-in: name, email and, when mapped, role and host groups
// (scoped nil leaves the group limit as it is).
func (s *Store) SyncExternal(ctx context.Context, id int64, name, email, role string, scoped *bool, groupIDs []int64) error {
	if _, err := s.db.ExecContext(ctx, `UPDATE users SET name = ?, email = ?, role = ? WHERE id = ?`, strings.TrimSpace(name), strings.TrimSpace(email), role, id); err != nil {
		return uniqueErr(err)
	}
	if scoped == nil {
		return nil
	}
	return s.SetUserGroups(ctx, id, *scoped && role != RoleAdmin, groupIDs)
}

// ErrDuplicate is returned on unique constraint violations.
var ErrDuplicate = errors.New("store: duplicate")

// UserByID returns a user.
func (s *Store) UserByID(ctx context.Context, id int64) (User, error) {
	u, err := scanUser(s.db.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE id = ?`, id))
	if err != nil {
		return u, err
	}
	u.GroupIDs, err = s.userGroupIDs(ctx, id)
	return u, err
}

func (s *Store) userGroupIDs(ctx context.Context, userID int64) ([]int64, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT group_id FROM user_groups WHERE user_id = ? ORDER BY group_id`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// SetUserGroups limits a user to the hosts of groupIDs (scoped) or lifts the
// limit. Groups that no longer exist are ignored.
func (s *Store) SetUserGroups(ctx context.Context, userID int64, scoped bool, groupIDs []int64) error {
	return s.tx(ctx, func(tx *Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE users SET group_scoped = ? WHERE id = ?`, boolInt(scoped), userID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM user_groups WHERE user_id = ?`, userID); err != nil {
			return err
		}
		if !scoped {
			return nil
		}
		for _, g := range groupIDs {
			if _, err := tx.ExecContext(ctx, `INSERT INTO user_groups (user_id, group_id) SELECT CAST(? AS BIGINT), id FROM host_groups WHERE id = ? ON CONFLICT DO NOTHING`, userID, g); err != nil {
				return err
			}
		}
		return nil
	})
}

// UserByEmail returns a user by email (case-insensitive).
func (s *Store) UserByEmail(ctx context.Context, email string) (User, error) {
	u, err := scanUser(s.db.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE lower(email) = lower(?)`, strings.TrimSpace(email)))
	if err != nil {
		return u, err
	}
	u.GroupIDs, err = s.userGroupIDs(ctx, u.ID)
	return u, err
}

// ListUsers returns all users ordered by name.
func (s *Store) ListUsers(ctx context.Context) ([]User, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+userCols+` FROM users ORDER BY lower(name), name, email`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	for i := range out {
		if out[i].GroupIDs, err = s.userGroupIDs(ctx, out[i].ID); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// ActiveAdminEmails returns emails of enabled administrators.
func (s *Store) ActiveAdminEmails(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT email FROM users WHERE role = 'admin' AND disabled = 0 ORDER BY email`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var e string
		if err := rows.Scan(&e); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// UpdateUser changes name, role and disabled state. Disabling a user also
// ends their sessions.
func (s *Store) UpdateUser(ctx context.Context, id int64, name, role string, disabled bool) error {
	return s.tx(ctx, func(tx *Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE users SET name = ?, role = ?, disabled = ? WHERE id = ?`, strings.TrimSpace(name), role, boolInt(disabled), id); err != nil {
			return err
		}
		if disabled {
			_, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ?`, id)
			return err
		}
		return nil
	})
}

// SetPassword replaces a user's password hash and ends all their sessions
// except keepSession (pass "" to end all).
func (s *Store) SetPassword(ctx context.Context, id int64, hash, keepSessionHash string) error {
	return s.tx(ctx, func(tx *Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE users SET password_hash = ?, password_changed_at = ? WHERE id = ?`, hash, now(), id); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ? AND token_hash <> ?`, id, keepSessionHash)
		return err
	})
}

// DeleteUser removes a user.
func (s *Store) DeleteUser(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM users WHERE id = ?`, id)
	return err
}

// TouchLogin records a successful login.
func (s *Store) TouchLogin(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE users SET last_login_at = ? WHERE id = ?`, now(), id)
	return err
}

// Session is a login session. The raw token is only in the cookie.
type Session struct {
	TokenHash  string
	UserID     int64
	CSRFToken  string
	CreatedAt  time.Time
	ExpiresAt  time.Time
	LastSeenAt time.Time
}

// CreateSession stores a session.
func (s *Store) CreateSession(ctx context.Context, sess Session, ip, userAgent string) error {
	n := now()
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO sessions (token_hash, user_id, csrf_token, created_at, expires_at, last_seen_at, ip, user_agent) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		sess.TokenHash, sess.UserID, sess.CSRFToken, n, ts(sess.ExpiresAt), n, ip, truncate(userAgent, 300))
	return err
}

// SessionWithUser returns a valid (unexpired) session and its enabled user.
func (s *Store) SessionWithUser(ctx context.Context, tokenHash string) (Session, User, error) {
	var sess Session
	var created, expires, seen int64
	err := s.db.QueryRowContext(ctx,
		`SELECT token_hash, user_id, csrf_token, created_at, expires_at, last_seen_at FROM sessions WHERE token_hash = ? AND expires_at > ?`,
		tokenHash, now()).Scan(&sess.TokenHash, &sess.UserID, &sess.CSRFToken, &created, &expires, &seen)
	if errors.Is(err, sql.ErrNoRows) {
		return sess, User{}, ErrNotFound
	}
	if err != nil {
		return sess, User{}, err
	}
	sess.CreatedAt, sess.ExpiresAt, sess.LastSeenAt = fromTS(created), fromTS(expires), fromTS(seen)
	u, err := s.UserByID(ctx, sess.UserID)
	if err != nil {
		return sess, u, err
	}
	if u.Disabled {
		return sess, u, ErrNotFound
	}
	return sess, u, nil
}

// TouchSession extends a session's sliding expiry.
func (s *Store) TouchSession(ctx context.Context, tokenHash string, expires time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE sessions SET last_seen_at = ?, expires_at = ? WHERE token_hash = ?`, now(), ts(expires), tokenHash)
	return err
}

// DeleteSession ends a session.
func (s *Store) DeleteSession(ctx context.Context, tokenHash string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE token_hash = ?`, tokenHash)
	return err
}

// DeleteExpiredSessions removes expired sessions.
func (s *Store) DeleteExpiredSessions(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at <= ?`, now())
	return err
}

// AuditEntry is an audit log record.
type AuditEntry struct {
	ID        int64
	At        time.Time
	UserID    int64
	UserEmail string
	Action    string // stable English identifier, e.g. "user.create"
	Target    string
	Details   string
	IP        string
}

// Audit appends an audit log record. Errors are returned but callers usually
// only log them.
func (s *Store) Audit(ctx context.Context, e AuditEntry) error {
	var uid any
	if e.UserID != 0 {
		uid = e.UserID
	}
	at := now()
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO audit_log (at, user_id, user_email, action, target, details, ip) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		at, uid, e.UserEmail, e.Action, truncate(e.Target, 500), truncate(e.Details, 2000), e.IP)
	if err == nil {
		if fn := s.auditHook.Load(); fn != nil {
			e.At, e.Target, e.Details = fromTS(at), truncate(e.Target, 500), truncate(e.Details, 2000)
			(*fn)(e)
		}
	}
	return err
}

// OnAudit registers a function called after every audit record (syslog
// forwarding). It must not block.
func (s *Store) OnAudit(fn func(AuditEntry)) { s.auditHook.Store(&fn) }

// ListAudit returns audit records, newest first.
func (s *Store) ListAudit(ctx context.Context, p Page) ([]AuditEntry, int, error) {
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_log`).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, at, COALESCE(user_id, 0), user_email, action, target, details, ip FROM audit_log ORDER BY id DESC LIMIT ? OFFSET ?`,
		p.limit(), p.Offset())
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []AuditEntry
	for rows.Next() {
		var e AuditEntry
		var at int64
		if err := rows.Scan(&e.ID, &at, &e.UserID, &e.UserEmail, &e.Action, &e.Target, &e.Details, &e.IP); err != nil {
			return nil, 0, err
		}
		e.At = fromTS(at)
		out = append(out, e)
	}
	return out, total, rows.Err()
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	// cut on a rune boundary
	for n > 0 && n < len(s) && (s[n]&0xC0) == 0x80 {
		n--
	}
	return s[:n]
}
