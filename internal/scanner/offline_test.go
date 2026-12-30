package scanner

import (
	"bytes"
	"testing"
)

func TestRecordAffects(t *testing.T) {
	data := []byte(`{"id":"X-1","modified":"2026-01-01T00:00:00Z","affected":[
		{"package":{"name":"openssl","ecosystem":"Debian:12"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"3.0.17-1~deb12u1"}]}]},
		{"package":{"name":"lodash","ecosystem":"npm"},"ranges":[
			{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"4.17.12"}]},
			{"type":"SEMVER","events":[{"introduced":"4.17.13"},{"fixed":"4.17.21"}]}]},
		{"package":{"name":"left-pad","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"1.0.0"},{"last_affected":"1.2.0"}]}]},
		{"package":{"name":"Django","ecosystem":"PyPI"},"ranges":[{"type":"ECOSYSTEM","events":[{"fixed":"4.2.16"},{"introduced":"4.2"}]}],"versions":["3.2.25"]},
		{"package":{"name":"libgit","ecosystem":"GIT"},"ranges":[{"type":"GIT","events":[{"introduced":"0"}]}]},
		{"package":{"name":"zlib","ecosystem":"Alpine:v3.20"},"versions":["1.3.1-r0"]}]}`)
	rec, err := parseOfflineRecord(data)
	if err != nil {
		t.Fatal(err)
	}
	// The stored form keeps the version lists for the offline match.
	stored, err := compactJSON(rec)
	if err != nil || !bytes.Contains(stored, []byte(`"versions":["1.3.1-r0"]`)) {
		t.Fatalf("offline record lost its versions: %s %v", stored, err)
	}
	if rec, err = parseOfflineRecord(stored); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		eco, name, version string
		want               bool
	}{
		{"Debian:12", "openssl", "3.0.11-1~deb12u2", true},
		{"Debian:12", "openssl", "3.0.17-1~deb12u1", false},
		{"Debian:12", "openssl", "3.0.18-1", false},
		{"Debian:11", "openssl", "1.1.1n-0", false}, // other release
		{"npm", "lodash", "4.17.11", true},
		{"npm", "lodash", "4.17.12", false}, // between the ranges
		{"npm", "lodash", "4.17.20", true},
		{"npm", "lodash", "4.17.21", false},
		{"npm", "left-pad", "0.9.0", false},
		{"npm", "left-pad", "1.2.0", true}, // last_affected is inclusive
		{"npm", "left-pad", "1.2.1", false},
		{"PyPI", "django", "4.2.11", true}, // name normalized, events unsorted
		{"PyPI", "Django", "4.1.0", false},
		{"PyPI", "django", "3.2.25", true}, // versions list
		{"GIT", "libgit", "1.0", false},    // no version order
		{"Alpine:v3.20", "zlib", "1.3.1-r0", true},
		{"Alpine:v3.20", "zlib", "1.3.1-r1", false},
	} {
		if got := rec.Affects(c.eco, c.name, c.version); got != c.want {
			t.Errorf("Affects(%s, %s, %s) = %v, want %v", c.eco, c.name, c.version, got, c.want)
		}
	}
	// The scanner's Record never decodes version lists (issue #16: Ubuntu
	// kernel records list thousands), so its cached form has none.
	plain, err := ParseRecord(stored)
	if err != nil {
		t.Fatal(err)
	}
	if c, _ := plain.Compact(); bytes.Contains(c, []byte(`"versions"`)) || len(plain.Affected) != 6 {
		t.Errorf("record keeps versions or lost packages: %s", c)
	}
	// The fix of the range the installed version is in.
	if f := plain.FixedVersionFor("npm", "lodash", "4.17.20"); f != "4.17.21" {
		t.Errorf("fixed for 4.17.20: %s", f)
	}
	if f := plain.FixedVersionFor("npm", "lodash", "4.17.5"); f != "4.17.12" {
		t.Errorf("fixed for 4.17.5: %s", f)
	}
}
