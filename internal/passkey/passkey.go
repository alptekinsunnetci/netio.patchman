// Package passkey verifies WebAuthn registrations and assertions, so that
// passkeys can serve as a second sign-in factor. Standard library only: a
// small CBOR decoder, COSE public keys (ES256, EdDSA, RS256) and no
// attestation trust (the statement is not checked: a passkey is registered
// in a signed-in session after the password was entered again).
package passkey

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"net/url"
	"strings"
)

// COSE algorithms the server accepts, in order of preference.
const (
	AlgES256 = -7
	AlgEdDSA = -8
	AlgRS256 = -257
)

// Algorithms lists the accepted COSE algorithms for the creation options.
var Algorithms = []int{AlgES256, AlgEdDSA, AlgRS256}

// Errors returned by the verifiers; the web layer shows one message for all.
var (
	ErrClientData = errors.New("passkey: client data does not match the request")
	ErrAuthData   = errors.New("passkey: authenticator data does not match the server")
	ErrKey        = errors.New("passkey: unsupported or invalid public key")
	ErrSignature  = errors.New("passkey: signature does not verify")
)

// Flags in the authenticator data.
const (
	flagUP = 0x01 // user present
	flagAT = 0x40 // attested credential data included
	flagED = 0x80 // extension data included
)

// RP is the relying party: the server's host name (rp id) and the origin
// the browser reports (scheme://host[:port]).
type RP struct {
	ID     string
	Origin string
}

// RPFor returns the relying party of a dashboard address. Passkeys need a
// secure context: https, or http on localhost (browsers enforce it).
func RPFor(base *url.URL) RP {
	if base == nil {
		return RP{}
	}
	host := base.Hostname()
	origin := base.Scheme + "://" + strings.ToLower(host)
	if strings.Contains(host, ":") {
		origin = base.Scheme + "://[" + host + "]"
	}
	if p := base.Port(); p != "" && !(base.Scheme == "https" && p == "443") && !(base.Scheme == "http" && p == "80") {
		origin += ":" + p
	}
	return RP{ID: strings.ToLower(host), Origin: origin}
}

// Usable reports whether browsers allow passkeys for this relying party.
func (rp RP) Usable() bool {
	if rp.ID == "" || net.ParseIP(rp.ID) != nil {
		return false // IP addresses are not valid rp ids
	}
	return strings.HasPrefix(rp.Origin, "https://") || rp.ID == "localhost"
}

// NewChallenge returns 32 random bytes.
func NewChallenge() []byte {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

// Encode and Decode use unpadded base64url, as WebAuthn does.
func Encode(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// Decode accepts unpadded or padded base64url.
func Decode(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(strings.TrimSpace(s), "="))
}

// Credential is a verified new passkey.
type Credential struct {
	ID        []byte
	PublicKey []byte // COSE key as sent by the authenticator
	Algorithm int
	SignCount uint32
}

type clientData struct {
	Type        string `json:"type"`
	Challenge   string `json:"challenge"`
	Origin      string `json:"origin"`
	CrossOrigin bool   `json:"crossOrigin"`
}

func checkClientData(raw []byte, typ string, rp RP, challenge []byte) error {
	var c clientData
	if err := json.Unmarshal(raw, &c); err != nil {
		return ErrClientData
	}
	got, err := Decode(c.Challenge)
	if err != nil || c.Type != typ || c.CrossOrigin || c.Origin != rp.Origin || len(challenge) == 0 ||
		subtle.ConstantTimeCompare(got, challenge) != 1 {
		return ErrClientData
	}
	return nil
}

type authData struct {
	flags     byte
	signCount uint32
	credID    []byte
	credKey   []byte
}

func parseAuthData(b []byte, rp RP, attested bool) (authData, error) {
	var a authData
	if len(b) < 37 {
		return a, ErrAuthData
	}
	want := sha256.Sum256([]byte(rp.ID))
	if subtle.ConstantTimeCompare(b[:32], want[:]) != 1 {
		return a, ErrAuthData
	}
	a.flags = b[32]
	a.signCount = binary.BigEndian.Uint32(b[33:37])
	if a.flags&flagUP == 0 {
		return a, ErrAuthData
	}
	if !attested {
		return a, nil
	}
	rest := b[37:]
	if a.flags&flagAT == 0 || len(rest) < 18 {
		return a, ErrAuthData
	}
	n := int(binary.BigEndian.Uint16(rest[16:18]))
	rest = rest[18:]
	if n == 0 || n > 1023 || len(rest) < n {
		return a, ErrAuthData
	}
	a.credID = append([]byte(nil), rest[:n]...)
	rest = rest[n:]
	_, after, err := decodeCBOR(rest)
	if err != nil {
		return a, ErrKey
	}
	a.credKey = append([]byte(nil), rest[:len(rest)-len(after)]...)
	if len(after) > 0 && a.flags&flagED == 0 {
		return a, ErrAuthData
	}
	return a, nil
}

// VerifyRegistration checks the response of navigator.credentials.create
// and returns the new credential.
func VerifyRegistration(rp RP, challenge, clientDataJSON, attestationObject []byte) (Credential, error) {
	if err := checkClientData(clientDataJSON, "webauthn.create", rp, challenge); err != nil {
		return Credential{}, err
	}
	v, rest, err := decodeCBOR(attestationObject)
	if err != nil || len(rest) != 0 {
		return Credential{}, ErrAuthData
	}
	m, ok := v.(map[any]any)
	if !ok {
		return Credential{}, ErrAuthData
	}
	raw, ok := m["authData"].([]byte)
	if !ok {
		return Credential{}, ErrAuthData
	}
	a, err := parseAuthData(raw, rp, true)
	if err != nil {
		return Credential{}, err
	}
	_, alg, err := PublicKey(a.credKey)
	if err != nil {
		return Credential{}, err
	}
	return Credential{ID: a.credID, PublicKey: a.credKey, Algorithm: alg, SignCount: a.signCount}, nil
}

// VerifyAssertion checks the response of navigator.credentials.get against a
// stored COSE public key and returns the authenticator's signature counter.
func VerifyAssertion(rp RP, challenge, coseKey, clientDataJSON, authenticatorData, signature []byte) (uint32, error) {
	if err := checkClientData(clientDataJSON, "webauthn.get", rp, challenge); err != nil {
		return 0, err
	}
	a, err := parseAuthData(authenticatorData, rp, false)
	if err != nil {
		return 0, err
	}
	pub, alg, err := PublicKey(coseKey)
	if err != nil {
		return 0, err
	}
	cd := sha256.Sum256(clientDataJSON)
	signed := append(append([]byte(nil), authenticatorData...), cd[:]...)
	if !verify(pub, alg, signed, signature) {
		return 0, ErrSignature
	}
	return a.signCount, nil
}

func verify(pub crypto.PublicKey, alg int, msg, sig []byte) bool {
	switch alg {
	case AlgES256:
		k, ok := pub.(*ecdsa.PublicKey)
		h := sha256.Sum256(msg)
		return ok && ecdsa.VerifyASN1(k, h[:], sig)
	case AlgEdDSA:
		k, ok := pub.(ed25519.PublicKey)
		return ok && ed25519.Verify(k, msg, sig)
	case AlgRS256:
		k, ok := pub.(*rsa.PublicKey)
		h := sha256.Sum256(msg)
		return ok && rsa.VerifyPKCS1v15(k, crypto.SHA256, h[:], sig) == nil
	}
	return false
}

// PublicKey parses a COSE key (RFC 9053) of an accepted algorithm.
func PublicKey(cose []byte) (crypto.PublicKey, int, error) {
	v, rest, err := decodeCBOR(cose)
	if err != nil || len(rest) != 0 {
		return nil, 0, ErrKey
	}
	m, ok := v.(map[any]any)
	if !ok {
		return nil, 0, ErrKey
	}
	num := func(k int64) (int64, bool) { n, ok := m[k].(int64); return n, ok }
	bin := func(k int64) []byte { b, _ := m[k].([]byte); return b }
	kty, _ := num(1)
	alg, ok := num(3)
	if !ok {
		return nil, 0, ErrKey
	}
	crv, _ := num(-1)
	switch {
	case kty == 2 && alg == AlgES256 && crv == 1:
		x, y := bin(-2), bin(-3)
		if len(x) != 32 || len(y) != 32 {
			return nil, 0, ErrKey
		}
		k, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
		if err != nil {
			return nil, 0, ErrKey
		}
		return k, AlgES256, nil
	case kty == 1 && alg == AlgEdDSA && crv == 6:
		x := bin(-2)
		if len(x) != ed25519.PublicKeySize {
			return nil, 0, ErrKey
		}
		return ed25519.PublicKey(bytes.Clone(x)), AlgEdDSA, nil
	case kty == 3 && alg == AlgRS256:
		n, e := new(big.Int).SetBytes(bin(-1)), new(big.Int).SetBytes(bin(-2))
		if n.BitLen() < 2048 || n.BitLen() > 8192 || !e.IsInt64() || e.Int64() < 3 || e.Int64() > 1<<31-1 || e.Int64()%2 == 0 {
			return nil, 0, ErrKey
		}
		return &rsa.PublicKey{N: n, E: int(e.Int64())}, AlgRS256, nil
	}
	return nil, 0, ErrKey
}
