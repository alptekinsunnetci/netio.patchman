-- Sign-in through an identity provider (OIDC) or a directory (LDAP):
-- auth_source is local, oidc or ldap; external_id the stable id there
-- (OIDC: issuer + "#" + subject, LDAP: the entry's DN in lower case).
-- External accounts have no password hash.
ALTER TABLE users ADD COLUMN auth_source TEXT NOT NULL DEFAULT 'local';
ALTER TABLE users ADD COLUMN external_id TEXT NOT NULL DEFAULT '';
CREATE UNIQUE INDEX users_external ON users(auth_source, external_id) WHERE external_id <> '';

-- Passkeys (WebAuthn) as a second sign-in factor: the credential id and the
-- COSE public key (both base64url), the COSE algorithm and the signature
-- counter the authenticator reported last.
CREATE TABLE user_passkeys (
    id            INTEGER PRIMARY KEY,
    user_id       INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    credential_id TEXT NOT NULL,
    public_key    TEXT NOT NULL,
    algorithm     INTEGER NOT NULL,
    sign_count    INTEGER NOT NULL DEFAULT 0,
    name          TEXT NOT NULL DEFAULT '',
    created_at    INTEGER NOT NULL,
    last_used_at  INTEGER NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX user_passkeys_credential ON user_passkeys(credential_id);
CREATE INDEX user_passkeys_user ON user_passkeys(user_id);
