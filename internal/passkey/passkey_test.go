package passkey_test

import (
	"errors"
	"net/url"
	"testing"

	"netio.patchman/internal/passkey"
	"netio.patchman/internal/passkey/passkeytest"
)

func rp(t *testing.T, raw string) passkey.RP {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return passkey.RPFor(u)
}

func TestRPFor(t *testing.T) {
	for raw, want := range map[string]passkey.RP{
		"https://Patch.Example.test/":     {ID: "patch.example.test", Origin: "https://patch.example.test"},
		"https://patch.example.test:443":  {ID: "patch.example.test", Origin: "https://patch.example.test"},
		"https://patch.example.test:8443": {ID: "patch.example.test", Origin: "https://patch.example.test:8443"},
		"http://localhost:8080":           {ID: "localhost", Origin: "http://localhost:8080"},
	} {
		if got := rp(t, raw); got != want {
			t.Errorf("%s: %+v", raw, got)
		}
	}
	for raw, usable := range map[string]bool{
		"https://patch.example.test": true, "http://localhost:8080": true,
		"http://patch.example.test": false, "https://10.0.0.5": false, "http://127.0.0.1:8080": false,
	} {
		if got := rp(t, raw).Usable(); got != usable {
			t.Errorf("%s usable = %v", raw, got)
		}
	}
}

func TestRegisterAndAssert(t *testing.T) {
	party := rp(t, "https://patch.example.test")
	for _, alg := range passkey.Algorithms {
		a := passkeytest.New(alg)
		ch := passkey.NewChallenge()
		cd, att := a.Create(party, ch)
		cred, err := passkey.VerifyRegistration(party, ch, cd, att)
		if err != nil {
			t.Fatalf("alg %d: register: %v", alg, err)
		}
		if cred.Algorithm != alg || string(cred.ID) != string(a.CredID) {
			t.Fatalf("alg %d: credential %+v", alg, cred)
		}
		ch = passkey.NewChallenge()
		cd, ad, sig := a.Get(party, ch)
		n, err := passkey.VerifyAssertion(party, ch, cred.PublicKey, cd, ad, sig)
		if err != nil || n != 1 {
			t.Fatalf("alg %d: assert: %d %v", alg, n, err)
		}
		// A different challenge, a tampered signature or another key fail.
		if _, err := passkey.VerifyAssertion(party, passkey.NewChallenge(), cred.PublicKey, cd, ad, sig); !errors.Is(err, passkey.ErrClientData) {
			t.Errorf("alg %d: other challenge: %v", alg, err)
		}
		bad := append([]byte(nil), sig...)
		bad[len(bad)-1] ^= 1
		if _, err := passkey.VerifyAssertion(party, ch, cred.PublicKey, cd, ad, bad); err == nil {
			t.Errorf("alg %d: tampered signature accepted", alg)
		}
		other := passkeytest.New(alg)
		if _, err := passkey.VerifyAssertion(party, ch, other.COSE(), cd, ad, sig); !errors.Is(err, passkey.ErrSignature) {
			t.Errorf("alg %d: other key: %v", alg, err)
		}
	}
}

func TestRejects(t *testing.T) {
	party := rp(t, "https://patch.example.test")
	a := passkeytest.New(passkey.AlgES256)
	ch := passkey.NewChallenge()

	// Another origin (phishing site) or another rp id.
	a.Origin = "https://patch.example.test.evil.test"
	cd, att := a.Create(party, ch)
	if _, err := passkey.VerifyRegistration(party, ch, cd, att); !errors.Is(err, passkey.ErrClientData) {
		t.Errorf("origin: %v", err)
	}
	a.Origin = ""
	cd, att = a.Create(rp(t, "https://other.example.test"), ch)
	if _, err := passkey.VerifyRegistration(party, ch, cd, att); err == nil {
		t.Error("other rp accepted")
	}
	// A get response is not a registration.
	cd, _, _ = a.Get(party, ch)
	_, att = a.Create(party, ch)
	if _, err := passkey.VerifyRegistration(party, ch, cd, att); !errors.Is(err, passkey.ErrClientData) {
		t.Errorf("type: %v", err)
	}
	// Garbage and truncated input never panic.
	cdc, _ := a.Create(party, ch)
	for _, b := range [][]byte{nil, {0xff}, {0xbf}, {0x5f, 0x41}, {0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, att[:len(att)/2]} {
		if _, err := passkey.VerifyRegistration(party, ch, cdc, b); err == nil {
			t.Errorf("garbage %x accepted", b)
		}
		if _, _, err := passkey.PublicKey(b); err == nil {
			t.Errorf("garbage key %x accepted", b)
		}
	}
	// HS256-like or unknown key types are refused.
	if _, _, err := passkey.PublicKey(passkeytest.Encode(map[any]any{int64(1): int64(4), int64(3): int64(5), int64(-1): []byte("secret")})); err == nil {
		t.Error("symmetric key accepted")
	}
}
