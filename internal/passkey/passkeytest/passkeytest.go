// Package passkeytest is a software authenticator for tests: it answers
// WebAuthn create and get requests like a browser with a passkey would.
package passkeytest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"math/big"
	"sort"

	"netio.patchman/internal/passkey"
)

// Authenticator holds one credential.
type Authenticator struct {
	Alg    int
	CredID []byte
	Count  uint32 // incremented before each assertion when Counting
	// Counting authenticators increase the signature counter; others
	// always report 0.
	Counting bool
	// Origin overrides the origin in the client data (tests of a wrong origin).
	Origin string
	key    crypto.Signer
}

// New returns an authenticator with a fresh key of the COSE algorithm.
func New(alg int) *Authenticator {
	a := &Authenticator{Alg: alg, CredID: make([]byte, 16), Counting: true}
	_, _ = rand.Read(a.CredID)
	var err error
	switch alg {
	case passkey.AlgES256:
		a.key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case passkey.AlgEdDSA:
		_, k, e := ed25519.GenerateKey(rand.Reader)
		a.key, err = k, e
	case passkey.AlgRS256:
		a.key, err = rsa.GenerateKey(rand.Reader, 2048)
	default:
		panic("passkeytest: unsupported algorithm")
	}
	if err != nil {
		panic(err)
	}
	return a
}

// COSE returns the public key in COSE form.
func (a *Authenticator) COSE() []byte {
	switch k := a.key.Public().(type) {
	case *ecdsa.PublicKey:
		raw, _ := k.Bytes()
		return Encode(map[any]any{int64(1): int64(2), int64(3): int64(passkey.AlgES256), int64(-1): int64(1), int64(-2): raw[1:33], int64(-3): raw[33:]})
	case ed25519.PublicKey:
		return Encode(map[any]any{int64(1): int64(1), int64(3): int64(passkey.AlgEdDSA), int64(-1): int64(6), int64(-2): []byte(k)})
	case *rsa.PublicKey:
		return Encode(map[any]any{int64(1): int64(3), int64(3): int64(passkey.AlgRS256), int64(-1): k.N.Bytes(), int64(-2): big.NewInt(int64(k.E)).Bytes()})
	}
	return nil
}

func (a *Authenticator) clientData(typ string, rp passkey.RP, challenge []byte) []byte {
	origin := rp.Origin
	if a.Origin != "" {
		origin = a.Origin
	}
	b, _ := json.Marshal(map[string]any{"type": typ, "challenge": passkey.Encode(challenge), "origin": origin, "crossOrigin": false})
	return b
}

func authData(rp passkey.RP, flags byte, count uint32) []byte {
	h := sha256.Sum256([]byte(rp.ID))
	out := append(h[:], flags)
	return binary.BigEndian.AppendUint32(out, count)
}

// Create answers navigator.credentials.create with "none" attestation.
func (a *Authenticator) Create(rp passkey.RP, challenge []byte) (clientDataJSON, attestationObject []byte) {
	ad := authData(rp, 0x01|0x04|0x40, 0)
	ad = append(ad, make([]byte, 16)...) // AAGUID
	ad = binary.BigEndian.AppendUint16(ad, uint16(len(a.CredID)))
	ad = append(ad, a.CredID...)
	ad = append(ad, a.COSE()...)
	att := Encode(map[any]any{"fmt": "none", "attStmt": map[any]any{}, "authData": ad})
	return a.clientData("webauthn.create", rp, challenge), att
}

// Get answers navigator.credentials.get.
func (a *Authenticator) Get(rp passkey.RP, challenge []byte) (clientDataJSON, authenticatorData, signature []byte) {
	if a.Counting {
		a.Count++
	}
	cd := a.clientData("webauthn.get", rp, challenge)
	ad := authData(rp, 0x01|0x04, a.Count)
	h := sha256.Sum256(cd)
	msg := append(append([]byte(nil), ad...), h[:]...)
	var sig []byte
	var err error
	switch a.Alg {
	case passkey.AlgEdDSA:
		sig, err = a.key.Sign(rand.Reader, msg, crypto.Hash(0))
	default:
		d := sha256.Sum256(msg)
		sig, err = a.key.Sign(rand.Reader, d[:], crypto.SHA256)
	}
	if err != nil {
		panic(err)
	}
	return cd, ad, sig
}

// Encode is a minimal CBOR encoder for test messages (ints, byte and text
// strings, arrays, maps with sorted keys).
func Encode(v any) []byte {
	head := func(major byte, n uint64) []byte {
		switch {
		case n < 24:
			return []byte{major<<5 | byte(n)}
		case n < 1<<8:
			return []byte{major<<5 | 24, byte(n)}
		case n < 1<<16:
			return binary.BigEndian.AppendUint16([]byte{major<<5 | 25}, uint16(n))
		case n < 1<<32:
			return binary.BigEndian.AppendUint32([]byte{major<<5 | 26}, uint32(n))
		}
		return binary.BigEndian.AppendUint64([]byte{major<<5 | 27}, n)
	}
	switch x := v.(type) {
	case int64:
		if x >= 0 {
			return head(0, uint64(x))
		}
		return head(1, uint64(-1-x))
	case int:
		return Encode(int64(x))
	case []byte:
		return append(head(2, uint64(len(x))), x...)
	case string:
		return append(head(3, uint64(len(x))), x...)
	case []any:
		out := head(4, uint64(len(x)))
		for _, e := range x {
			out = append(out, Encode(e)...)
		}
		return out
	case map[any]any:
		type kv struct{ k, v []byte }
		var items []kv
		for k, e := range x {
			items = append(items, kv{Encode(k), Encode(e)})
		}
		sort.Slice(items, func(i, j int) bool {
			if len(items[i].k) != len(items[j].k) {
				return len(items[i].k) < len(items[j].k)
			}
			return string(items[i].k) < string(items[j].k)
		})
		out := head(5, uint64(len(x)))
		for _, e := range items {
			out = append(append(out, e.k...), e.v...)
		}
		return out
	case bool:
		if x {
			return []byte{0xf5}
		}
		return []byte{0xf4}
	case nil:
		return []byte{0xf6}
	}
	panic("passkeytest: cannot encode")
}
