package sso

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"hash"
	"math/big"
	"strings"
)

// JWT (JWS compact) verification for OIDC ID tokens: asymmetric algorithms
// only (RS*, PS*, ES*); "none" and HMAC are refused, so a token can never be
// signed with something the provider published.

var errToken = errors.New("sso: invalid token")

// jwk is one key of a JWKS document.
type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

type jwks struct {
	Keys []jwk `json:"keys"`
}

func b64(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
}

// publicKey converts a JWK; keys for encryption are skipped.
func (k jwk) publicKey() (crypto.PublicKey, error) {
	if k.Use != "" && k.Use != "sig" {
		return nil, errToken
	}
	switch k.Kty {
	case "RSA":
		n, err1 := b64(k.N)
		e, err2 := b64(k.E)
		if err1 != nil || err2 != nil || len(e) == 0 || len(e) > 4 {
			return nil, errToken
		}
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
		if pub.N.BitLen() < 2048 || pub.E < 3 || pub.E%2 == 0 {
			return nil, errToken
		}
		return pub, nil
	case "EC":
		var curve elliptic.Curve
		switch k.Crv {
		case "P-256":
			curve = elliptic.P256()
		case "P-384":
			curve = elliptic.P384()
		case "P-521":
			curve = elliptic.P521()
		default:
			return nil, errToken
		}
		x, err1 := b64(k.X)
		y, err2 := b64(k.Y)
		size := (curve.Params().BitSize + 7) / 8
		if err1 != nil || err2 != nil || len(x) > size || len(y) > size {
			return nil, errToken
		}
		raw := make([]byte, 1+2*size)
		raw[0] = 4
		copy(raw[1+size-len(x):1+size], x)
		copy(raw[1+2*size-len(y):], y)
		pub, err := ecdsa.ParseUncompressedPublicKey(curve, raw)
		if err != nil {
			return nil, errToken
		}
		return pub, nil
	}
	return nil, errToken
}

type jwsAlg struct {
	hash crypto.Hash
	new  func() hash.Hash
	kind string // rsa, pss, ec
	size int    // EC: byte length of r and s
}

var jwsAlgs = map[string]jwsAlg{
	"RS256": {crypto.SHA256, sha256.New, "rsa", 0},
	"RS384": {crypto.SHA384, sha512.New384, "rsa", 0},
	"RS512": {crypto.SHA512, sha512.New, "rsa", 0},
	"PS256": {crypto.SHA256, sha256.New, "pss", 0},
	"PS384": {crypto.SHA384, sha512.New384, "pss", 0},
	"PS512": {crypto.SHA512, sha512.New, "pss", 0},
	"ES256": {crypto.SHA256, sha256.New, "ec", 32},
	"ES384": {crypto.SHA384, sha512.New384, "ec", 48},
	"ES512": {crypto.SHA512, sha512.New, "ec", 66},
}

type jwsHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Typ string `json:"typ"`
}

// parseJWS splits a compact token and decodes header and payload.
func parseJWS(token string) (h jwsHeader, payload, signed, sig []byte, err error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || len(token) > 64<<10 {
		return h, nil, nil, nil, errToken
	}
	hb, err1 := b64(parts[0])
	payload, err2 := b64(parts[1])
	sig, err3 := b64(parts[2])
	if err1 != nil || err2 != nil || err3 != nil || json.Unmarshal(hb, &h) != nil {
		return h, nil, nil, nil, errToken
	}
	return h, payload, []byte(parts[0] + "." + parts[1]), sig, nil
}

// verifyJWS checks the signature with a key of the set; keys picks the
// candidates for the header's kid.
func verifyJWS(h jwsHeader, signed, sig []byte, keys []jwk) error {
	alg, ok := jwsAlgs[h.Alg]
	if !ok {
		return errToken
	}
	hh := alg.new()
	hh.Write(signed)
	digest := hh.Sum(nil)
	for _, k := range keys {
		if h.Kid != "" && k.Kid != h.Kid || k.Alg != "" && k.Alg != h.Alg {
			continue
		}
		pub, err := k.publicKey()
		if err != nil {
			continue
		}
		switch p := pub.(type) {
		case *rsa.PublicKey:
			switch alg.kind {
			case "rsa":
				if rsa.VerifyPKCS1v15(p, alg.hash, digest, sig) == nil {
					return nil
				}
			case "pss":
				if rsa.VerifyPSS(p, alg.hash, digest, sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) == nil {
					return nil
				}
			}
		case *ecdsa.PublicKey:
			if alg.kind != "ec" || len(sig) != 2*alg.size || (p.Curve.Params().BitSize+7)/8 != alg.size {
				continue
			}
			r, s := new(big.Int).SetBytes(sig[:alg.size]), new(big.Int).SetBytes(sig[alg.size:])
			if ecdsa.Verify(p, digest, r, s) {
				return nil
			}
		}
	}
	return errToken
}

// hasKid reports whether the set has a key for kid ("" = any key).
func hasKid(keys []jwk, kid string) bool {
	for _, k := range keys {
		if kid == "" || k.Kid == kid {
			return true
		}
	}
	return false
}
