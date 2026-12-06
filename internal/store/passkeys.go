package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

// MaxPasskeys is the most passkeys a user may register.
const MaxPasskeys = 10

// Passkey is a registered WebAuthn credential (second sign-in factor).
type Passkey struct {
	ID           int64
	UserID       int64
	CredentialID string // base64url
	PublicKey    string // COSE key, base64url
	Algorithm    int
	SignCount    int64
	Name         string
	CreatedAt    time.Time
	LastUsedAt   time.Time
}

const passkeyCols = `id, user_id, credential_id, public_key, algorithm, sign_count, name, created_at, last_used_at`

func scanPasskey(row interface{ Scan(...any) error }) (Passkey, error) {
	var p Passkey
	var created, used int64
	err := row.Scan(&p.ID, &p.UserID, &p.CredentialID, &p.PublicKey, &p.Algorithm, &p.SignCount, &p.Name, &created, &used)
	if errors.Is(err, sql.ErrNoRows) {
		return p, ErrNotFound
	}
	p.CreatedAt, p.LastUsedAt = fromTS(created), fromTS(used)
	return p, err
}

// Passkeys lists a user's passkeys, oldest first.
func (s *Store) Passkeys(ctx context.Context, userID int64) ([]Passkey, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+passkeyCols+` FROM user_passkeys WHERE user_id = ? ORDER BY created_at, id`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Passkey
	for rows.Next() {
		p, err := scanPasskey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// PasskeyByCredential returns a user's passkey by its credential id.
func (s *Store) PasskeyByCredential(ctx context.Context, userID int64, credentialID string) (Passkey, error) {
	return scanPasskey(s.db.QueryRowContext(ctx, `SELECT `+passkeyCols+` FROM user_passkeys WHERE user_id = ? AND credential_id = ?`, userID, credentialID))
}

// AddPasskey stores a new passkey. ErrDuplicate: the credential is already
// registered.
func (s *Store) AddPasskey(ctx context.Context, p Passkey) (int64, error) {
	id, err := insertID(ctx, s.db,
		`INSERT INTO user_passkeys (user_id, credential_id, public_key, algorithm, sign_count, name, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		p.UserID, p.CredentialID, p.PublicKey, p.Algorithm, p.SignCount, strings.TrimSpace(p.Name), now())
	return id, uniqueErr(err)
}

// UsePasskey records a successful assertion: the new signature counter and
// the time. It returns false when the counter did not increase although the
// authenticator keeps one (a cloned credential), so the sign-in is refused.
// Authenticators that report 0 every time do not keep a counter.
func (s *Store) UsePasskey(ctx context.Context, id int64, signCount int64) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE user_passkeys SET sign_count = ?, last_used_at = ?
		WHERE id = ? AND ((CAST(? AS BIGINT) = 0 AND sign_count = 0) OR sign_count < ?)`, signCount, now(), id, signCount, signCount)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// DeletePasskey removes a user's passkey. The recovery codes go with the
// last second factor.
func (s *Store) DeletePasskey(ctx context.Context, userID, id int64) error {
	return s.tx(ctx, func(tx *Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM user_passkeys WHERE id = ? AND user_id = ?`, id, userID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM user_recovery_codes WHERE user_id = ?
			AND NOT EXISTS (SELECT 1 FROM user_passkeys WHERE user_id = ?)
			AND NOT EXISTS (SELECT 1 FROM users WHERE id = ? AND totp_secret <> '')`, userID, userID, userID)
		return err
	})
}
