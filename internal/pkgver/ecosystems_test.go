package pkgver

import (
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
)

type cmpCase struct {
	a, b string
	want int
}

// checkPairs checks each case in both directions.
func checkPairs(t *testing.T, name string, cmp func(a, b string) int, cases []cmpCase) {
	t.Helper()
	for _, c := range cases {
		if got := cmp(c.a, c.b); got != c.want {
			t.Errorf("%s(%q, %q) = %d, want %d", name, c.a, c.b, got, c.want)
		}
		if got := cmp(c.b, c.a); got != -c.want {
			t.Errorf("%s(%q, %q) = %d, want %d", name, c.b, c.a, got, -c.want)
		}
	}
}

// checkEqual checks that the versions of each group are equal to each other.
func checkEqual(t *testing.T, name string, cmp func(a, b string) int, groups [][]string) {
	t.Helper()
	for _, g := range groups {
		for _, a := range g {
			for _, b := range g {
				if got := cmp(a, b); got != 0 {
					t.Errorf("%s(%q, %q) = %d, want 0", name, a, b, got)
				}
			}
		}
	}
}

// checkSorted checks that every version is below every later one (both
// directions) and that sorting shuffled copies with cmp restores the order.
func checkSorted(t *testing.T, name string, cmp func(a, b string) int, sorted []string) {
	t.Helper()
	for i, a := range sorted {
		if got := cmp(a, a); got != 0 {
			t.Errorf("%s(%q, %q) = %d, want 0", name, a, a, got)
		}
		for _, b := range sorted[i+1:] {
			if got := cmp(a, b); got != -1 {
				t.Errorf("%s(%q, %q) = %d, want -1", name, a, b, got)
			}
			if got := cmp(b, a); got != 1 {
				t.Errorf("%s(%q, %q) = %d, want 1", name, b, a, got)
			}
		}
	}
	r := rand.New(rand.NewPCG(1, uint64(len(sorted))))
	for range 25 {
		s := slices.Clone(sorted)
		r.Shuffle(len(s), func(i, j int) { s[i], s[j] = s[j], s[i] })
		slices.SortFunc(s, cmp)
		if !slices.Equal(s, sorted) {
			t.Errorf("%s: sorted to %q, want %q", name, s, sorted)
			return
		}
	}
}

func TestCompareSemver(t *testing.T) {
	for _, list := range [][]string{
		// SemVer 2.0.0 spec, section 11.
		{"1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta", "1.0.0-beta.2", "1.0.0-beta.11",
			"1.0.0-rc.1", "1.0.0", "1.0.1", "1.1.0", "1.10.0", "2.0.0", "2.1.0", "2.1.1"},
		// Go modules and pseudo-versions.
		{"v0.0.0-20210101000000-abcdefabcdef", "v0.0.0-20230129092748-24d4a6f8daec", "v0.1.0", "v1.2.3",
			"v1.2.4-0.20230129092748-24d4a6f8daec", "v1.2.4", "v1.2.5-pre", "v1.2.5-pre.0.20230101000000-abcdefabcdef",
			"v1.2.5", "v2.0.0+incompatible", "v2.0.1"},
		// More than three numbers and numbers beyond int64.
		{"1", "1.0.0.1", "1.2", "1.2.3", "1.2.3.4", "1.2.10", "99999999999999999999.0.0", "100000000000000000000.0.0"},
		// npm real-world.
		{"0.0.1", "4.17.20", "4.17.21", "5.0.0-alpha.1", "5.0.0-alpha.2", "5.0.0-beta.0", "5.0.0-rc.0", "5.0.0"},
	} {
		checkSorted(t, "CompareSemver", CompareSemver, list)
	}
	checkEqual(t, "CompareSemver", CompareSemver, [][]string{
		{"1.2.3", "v1.2.3", "V1.2.3", " 1.2.3 ", "1.2.3+build.5", "1.2.3+20130313144700"},
		{"1", "1.0", "1.0.0", "1.0.0.0", "v1"},
		{"1.0.0-alpha+001", "1.0.0-alpha", "v1.0.0-alpha+exp.sha.5114f85"},
		{"v2.0.0+incompatible", "2.0.0"},
		{"1.0.0-rc.1", "1.0.0-rc.01"},
		{"1.0.0rc1", "1.0.0.rc1", "1.0.0-rc1"}, // loose forms
	})
	checkPairs(t, "CompareSemver", CompareSemver, []cmpCase{
		{"1.0.0-1", "1.0.0-alpha", -1}, // numeric identifiers sort first
		{"1.0.0-2", "1.0.0-10", -1},
		{"1.0.0-beta", "1.0.0-Beta", 1}, // ASCII order
		{"1.0.0-alpha", "1.0.0-alpha.0", -1},
		{"1.0.0-0", "1.0.0", -1},
		{"1.2.3", "1.2.3.0.0.1", -1},
		{"0.0.0-20230129092748-24d4a6f8daec", "0.0.0-20230129092749-000000000000", -1},
		{"v1.18.0", "v1.9.0", 1},
	})
}

func TestComparePub(t *testing.T) {
	checkSorted(t, "comparePub", comparePub, []string{
		"0.4.0", "0.4.0+1", "0.4.0+2", "0.4.0+9", "0.4.0+10", "0.4.1-nullsafety", "0.4.1", "1.0.0-dev.1", "1.0.0",
	})
	checkPairs(t, "comparePub", comparePub, []cmpCase{
		{"1.0.0+1", "1.0.0", 1},
		{"1.0.0+1", "1.0.1", -1},
		{"1.0.0+1", "1.0.0-beta", 1},
		{"1.0.0+a", "1.0.0+1", 1},
	})
}

func TestCompareNuGet(t *testing.T) {
	checkSorted(t, "CompareNuGet", CompareNuGet, []string{
		"1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-Beta", "1.0.0-rc.1", "1.0.0", "1.0.0.1", "1.0.1",
		"6.0.0-preview.6.21352.12", "6.0.0-preview.7.21377.19", "6.0.0-rc.1.21451.13", "6.0.0",
		"12.0.3", "13.0.1", "13.0.1.1", "13.0.2",
	})
	checkEqual(t, "CompareNuGet", CompareNuGet, [][]string{
		{"1.0", "1.0.0", "1.0.0.0", "1.0.0+metadata", "1"},
		{"1.0.0-BETA", "1.0.0-beta", "1.0.0-Beta+abc"},
		{"13.0.1", "13.0.1.0", "13.0.01"},
	})
	checkPairs(t, "CompareNuGet", CompareNuGet, []cmpCase{
		{"1.0.0-2", "1.0.0-a", -1},
		{"1.0.0-alpha.2", "1.0.0-alpha.10", -1},
		// int.TryParse fails above 2147483647: such labels compare as text.
		{"1.0.0-2147483647", "1.0.0-2147483648", -1},
		{"1.0.0-10000000000", "1.0.0-9999999999", -1},
	})
}

func TestComparePyPI(t *testing.T) {
	for _, list := range [][]string{
		{"1.0.dev1", "1.0a1.dev1", "1.0a1", "1.0a1.post1", "1.0b1", "1.0rc1", "1.0", "1.0+local",
			"1.0.post1.dev1", "1.0.post1"},
		// PEP 440 summary of permitted suffixes and relative ordering.
		{"1.dev0", "1.0.dev456", "1.0a1", "1.0a2.dev456", "1.0a12.dev456", "1.0a12", "1.0b1.dev456", "1.0b2",
			"1.0b2.post345.dev456", "1.0b2.post345", "1.0rc1.dev456", "1.0rc1", "1.0", "1.0+abc.5", "1.0+abc.7",
			"1.0+5", "1.0.post456.dev34", "1.0.post456", "1.0.15", "1.1.dev1"},
		{"0.9", "1.9.0", "2.0.0rc1", "2.0.0", "2.0.1", "2.31.0", "10.0", "2013.10", "1!0.1", "1!1.0"},
		{"1.0+1", "1.0+1.a", "1.0+1.1", "1.0+2", "1.0+10"},
	} {
		checkSorted(t, "ComparePyPI", ComparePyPI, list)
	}
	checkEqual(t, "ComparePyPI", ComparePyPI, [][]string{
		{"1.0", "1.0.0", "1.0.0.0", "v1.0", "V1.0", " 1.0 ", "0!1.0", "1.00"},
		{"1.0a1", "1.0alpha1", "1.0-a1", "1.0.alpha.1", "1.0A1", "1.0a01", "1.0_a_1"},
		{"1.0rc1", "1.0c1", "1.0pre1", "1.0preview1", "1.0-rc-1", "1.0_rc_1", "1.0RC1"},
		{"1.0b1", "1.0beta1", "1.0.b.1"},
		{"1.0.post1", "1.0-1", "1.0post1", "1.0.rev1", "1.0r1", "1.0-post-1", "1.0.POST1"},
		{"1.0.post0", "1.0.post", "1.0-r"},
		{"1.0.dev0", "1.0dev", "1.0-dev0", "1.0.DEV"},
		{"1.0rc", "1.0rc0"},
		{"1.0+ubuntu-1", "1.0+ubuntu.1", "1.0+UBUNTU_1"},
	})
	checkPairs(t, "ComparePyPI", ComparePyPI, []cmpCase{
		{"1.0.0rc1", "1.0.0", -1},
		{"1.0", "1.0.post1", -1},
		{"1.0.post1", "1.0.1", -1},
		{"2.0.0b1", "2.0.0a2", 1},
		{"1.0a1", "1.0b0", -1},
		{"1.0.dev1", "1.0a0", -1},
		{"1.0+abc", "1.0+1", -1},
		{"1.0+1.0", "1.0+1", 1},
		{"1!0.1", "2013.10", 1},
		// Not PEP 440: below every valid version, setuptools' legacy order among themselves.
		{"1.0-foo", "0.1", -1},
		{"2004e", "2004d", 1},
		{"foo-1.0", "foo-1.1", -1},
		{"1.0.0-final-1", "0.0.1", -1},
	})
}

func TestCompareMaven(t *testing.T) {
	for _, list := range [][]string{
		// ComparableVersionTest (Maven 3.9) VERSIONS_QUALIFIER and VERSIONS_NUMBER.
		{"1-alpha2snapshot", "1-alpha2", "1-alpha-123", "1-beta-2", "1-beta123", "1-m2", "1-m11", "1-rc", "1-cr2",
			"1-rc123", "1-SNAPSHOT", "1", "1-sp", "1-sp2", "1-sp123", "1-abc", "1-def", "1-pom-1", "1-1-snapshot",
			"1-1", "1-2", "1-123"},
		{"2.0", "2.0.a", "2-1", "2.0.2", "2.0.123", "2.1.0", "2.1-a", "2.1b", "2.1-c", "2.1-1", "2.1.0.1", "2.2",
			"2.123", "11.a2", "11.a11", "11.b2", "11.b11", "11.m2", "11.m11", "11", "11.a", "11b", "11c", "11m"},
		{"1-alpha2", "1-beta1", "1-rc1", "1-SNAPSHOT", "1", "1-sp", "1-foo", "1-1", "1.1"},
		// Jackson, Spring, Hibernate, Log4j.
		{"2.9.10", "2.9.10.1", "2.9.10.8", "2.10.0", "2.13.4", "2.13.4.1", "2.13.4.2", "2.14.0-rc1", "2.14.0"},
		{"5.3.19", "5.3.20.RELEASE", "5.3.21", "6.0.0-M1", "6.0.0-RC1", "6.0.0"},
		{"6.0.0.Alpha1", "6.0.0.Beta1", "6.0.0.CR1", "6.0.0.Final", "6.0.1.Final"},
		{"2.0-beta9", "2.0-rc1", "2.0", "2.14.1", "2.15.0", "2.16.0", "2.17.0"},
		// MNG-6572: numbers beyond int and long.
		{"20190126.230843", "1234567890.12345", "123456789012345.1H.5-beta", "12345678901234567890.1H.5-beta"},
	} {
		checkSorted(t, "CompareMaven", CompareMaven, list)
	}
	checkEqual(t, "CompareMaven", CompareMaven, [][]string{
		{"1", "1.0", "1.0.0", "1-0", "1.0-0", "1-ga", "1ga", "1release", "1final", "1Ga", "1GA", "1RELEASE",
			"1RELeaSE", "1Final", "1FinaL", "1FINAL", "1.ga", "1.final", "1.", "1-", "1.0.0-0.0.0"},
		{"1a", "1-a", "1.0-a", "1.0.0-a", "1.0a", "1.0.0a", "1A"},
		{"1x", "1-x", "1.0-x", "1.0.0-x", "1.0x", "1.0.0x", "1X"},
		{"1cr", "1rc", "1Cr", "1Rc", "1cR", "1rC"},
		{"1a1", "1-alpha-1"},
		{"1b2", "1-beta-2"},
		{"1m3", "1-milestone-3", "1Milestone3", "1MileStone3", "1MILESTONE3"},
		{"1B", "1b"},
		{"1M", "1m"},
		{"1.0.0-foo.0.0", "1-foo"},
		{"5.3.20.RELEASE", "5.3.20", "5.3.20.Final", "5.3.20-GA"},
		{"1-abcdefghijklmnopqrstuvwxyz", "1-ABCDEFGHIJKLMNOPQRSTUVWXYZ"},
		{"0000000000000000001", "000000000000000001", "00000000001", "0001", "1"},
		{"0000000000000000000", "00000000000", "000", "0", ""},
	})
	cases := []cmpCase{
		{"1", "2", -1}, {"1.5", "2", -1}, {"1", "2.5", -1}, {"1.0", "1.1", -1}, {"1.1", "1.2", -1},
		{"1.0.0", "1.1", -1}, {"1.0.1", "1.1", -1}, {"1.1", "1.2.0", -1},
		{"1.0-alpha-1", "1.0", -1}, {"1.0-alpha-1", "1.0-alpha-2", -1}, {"1.0-alpha-1", "1.0-beta-1", -1},
		{"1.0-beta-1", "1.0-SNAPSHOT", -1}, {"1.0-SNAPSHOT", "1.0", -1}, {"1.0-alpha-1-SNAPSHOT", "1.0-alpha-1", -1},
		{"1.0", "1.0-1", -1}, {"1.0-1", "1.0-2", -1}, {"1.0.0", "1.0-1", -1}, {"2.0-1", "2.0.1", -1},
		{"2.0.1-klm", "2.0.1-lmn", -1}, {"2.0.1", "2.0.1-xyz", -1}, {"2.0.1", "2.0.1-123", -1},
		{"2.0.1-xyz", "2.0.1-123", -1},
		// MNG-5568
		{"6.1.0rc3", "6.1.0", -1}, {"6.1.0rc3", "6.1H.5-beta", -1}, {"6.1.0", "6.1H.5-beta", -1},
		// MNG-6964
		{"1-0.alpha", "1", -1}, {"1-0.beta", "1", -1}, {"1-0.alpha", "1-0.beta", -1},
		// Unknown qualifiers sort after the release: Jackson's 2.10.0.pr1 is above 2.10.0.
		{"2.10.0.pr1", "2.10.0", 1}, {"2.10.0.pr1", "2.10.1", -1},
		{"1-sp", "1-ga", 1}, {"1-sp.1", "1-ga.1", 1}, {"1-sp-1", "1-ga-1", -1},
		{"1-a1", "1-alpha-1", 0}, {"1-foo2", "1-foo10", -1}, {"1.foo", "1-foo", 0}, {"1-foo", "1-1", -1},
		{"1-1", "1.1", -1}, {"1-snapshot", "1", -1}, {"1", "1-sp", -1},
	}
	// MNG-7644: .X1 < -X2 for any qualifier X.
	for _, x := range []string{"abc", "alpha", "a", "beta", "b", "def", "milestone", "m", "RC"} {
		cases = append(cases,
			cmpCase{"1.0.0." + x + "1", "1.0.0-" + x + "2", -1},
			cmpCase{"2-" + x, "2.0." + x, 0},
			cmpCase{"2-" + x, "2.0.0." + x, 0},
			cmpCase{"2.0." + x, "2.0.0." + x, 0})
	}
	checkPairs(t, "CompareMaven", CompareMaven, cases)
}

func TestCompareRubyGems(t *testing.T) {
	for _, list := range [][]string{
		{"0.9", "1.0.0.a", "1.0.0.a1", "1.0.0.b1", "1.0.0.pre", "1.0.0.pre1", "1.0.0.pre2", "1.0.0.pre10",
			"1.0.0.rc1", "1.0.0", "1.0.1", "1.1", "1.10", "2.0.0.beta1", "2.0.0"},
		// Rails, Nokogiri.
		{"6.1.7.10", "7.0.4", "7.0.4.1", "7.0.4.3", "7.1.0.beta1", "7.1.0.rc1", "7.1.0.rc2", "7.1.0", "7.1.3.4"},
		{"1.13.9", "1.13.10", "1.14.0.rc1", "1.14.0", "1.15.6", "1.16.0"},
	} {
		checkSorted(t, "CompareRubyGems", CompareRubyGems, list)
	}
	checkEqual(t, "CompareRubyGems", CompareRubyGems, [][]string{
		{"1", "1.0", "1.0.0", " 1.0 ", "01.0"},
		{"1.0.0.pre1", "1.0.0.pre.1", "1.pre1", "1.0pre1", "1.0.0pre1"},
		{"1.0.0-rc1", "1.0.0.pre.rc1"},
		{"1.a.0", "1.a", "1.0.a"},
		{"0", "", "0.0"},
	})
	checkPairs(t, "CompareRubyGems", CompareRubyGems, []cmpCase{
		{"1.0.0-rc1", "1.0.0.rc1", -1}, // "-" reads as ".pre.", and "pre" < "rc"
		{"1.0.0.RC1", "1.0.0.rc1", -1}, // byte order
		{"1.0.a", "1.0", -1},
		{"1.0.a10", "1.0.a9", 1},
		{"2.a", "1.0", 1},
		{"1.0.0.1", "1.0.0.a", 1},
		{"1.2.3.4", "1.2.3", 1},
		{"99999999999999999999999", "99999999999999999999998", 1},
	})
}

func TestComparePackagist(t *testing.T) {
	checkSorted(t, "ComparePackagist", ComparePackagist, []string{
		"dev-feature", "dev-master", "0.1", "1.0.0-dev", "1.0.0-alpha1", "1.0.0-alpha2", "1.0.0-beta",
		"1.0.0-beta1", "1.0.0-beta.2", "1.0.0-RC1", "1.0.0-rc2", "1.0.0", "1.0.0-patch1", "1.0.0-pl2", "1.0.1",
		"1.0.1.1", "v2.4.1", "2.4.10", "10.0.0",
	})
	checkEqual(t, "ComparePackagist", ComparePackagist, [][]string{
		{"1.0.0", "v1.0.0", "V1.0.0", "1.0", "1", "1.0.0.0", "1.0.0+build", "1.0.0-stable", " 1.0.0 "},
		{"1.0.0-RC1", "1.0.0-rc1", "1.0.0RC1", "1.0.0-rc.1", "1.0.0.RC1", "v1.0.0-RC1"},
		{"1.0.0-beta2", "1.0.0beta.2", "1.0.0-b2", "1.0.0-BETA-2"},
		{"1.0.0-alpha3", "1.0.0-a3", "1.0.0alpha3"},
		{"1.0.0-patch1", "1.0.0-p1", "1.0.0-pl1"},
		{"dev-master", "DEV-master"},
	})
	checkPairs(t, "ComparePackagist", ComparePackagist, []cmpCase{
		{"dev-master", "0.0.1", -1},
		{"dev-master", "1.0.0-dev", -1},
		{"dev-a", "dev-b", -1},
		{"master", "dev-master", 0},
		{"1.0.0-alpha1-dev", "1.0.0-alpha1", -1},
		{"1.0.0-alpha1-dev", "1.0.0-alpha0", 1},
		{"1.0.0-dev", "1.0.0-alpha", -1},
		{"5.4.10", "5.4.9", 1},
		{"20100102", "20100101", 1},
	})
}

func TestCompareEcosystem(t *testing.T) {
	for _, c := range []struct {
		eco, a, b string
		want      int
	}{
		// dpkg: a revision is newer than none.
		{"Debian", "1.0-1", "1.0", 1},
		{"Debian:12", "1.22.1-9", "1.22.1-9+deb12u3", -1},
		{"Ubuntu:22.04:LTS", "2.39-0ubuntu8.9", "2.39-0ubuntu8.12", -1},
		{"Ubuntu:Pro:18.04:LTS", "1.0~rc1", "1.0", -1},
		{"Raspberry Pi OS:12", "1.0-1", "1.0", 1},
		// apk: "_rc" is a pre-release.
		{"Alpine:v3.19", "1.2.3_rc1-r0", "1.2.3-r0", -1},
		{"Wolfi", "1.2.3_rc1", "1.2.3", -1},
		{"Chainguard", "3.0.8-r1", "3.0.8-r0", 1},
		// rpm: a missing release matches any release.
		{"Red Hat:enterprise_linux:9::baseos", "1.0-1", "1.0", 0},
		{"Red Hat:enterprise_linux:9::appstream", "1:3.0.7-24.el9", "3.0.7-25.el9", 1},
		{"AlmaLinux:9", "1.0-1", "1.0", 0},
		{"Rocky Linux:8", "1.20.1-14.el8", "1.20.1-14.el8_2.1", -1},
		{"SUSE:SUSE Linux Enterprise Server 15 SP5", "1.0-1", "1.0", 0},
		{"openSUSE:Leap 15.5", "1.2.3_rc1", "1.2.3", 1},
		{"Mageia:9", "1.0-1", "1.0", 0},
		{"openEuler:22.03-LTS-SP1", "1.0-1", "1.0", 0},
		{"TuxCare:CentOS:7", "1.0-1", "1.0", 0},
		{"Photon OS:3.0", "1.0-1", "1.0", 0},
		{"Azure Linux:3", "1.0-1", "1.0", 0},
		// SemVer: "-1" is a pre-release, build metadata ignored.
		{"npm", "1.0.0-1", "1.0.0", -1},
		{"Go", "v0.0.0-20230129092748-24d4a6f8daec", "v0.1.0", -1},
		{"crates.io", "1.0.0+build", "1.0.0", 0},
		{"Hex", "1.0.0-rc.1", "1.0.0", -1},
		{"SwiftURL", "5.0.0-beta.1", "5.0.0", -1},
		{"Pub", "1.0.0+1", "1.0.0", 1},
		// PEP 440: "-1" is a post release.
		{"PyPI", "1.0.0-1", "1.0.0", 1},
		{"Maven", "1-1", "1", 1},
		{"Maven", "5.3.20.RELEASE", "5.3.20", 0},
		{"RubyGems", "1.0.0-1", "1.0.0", -1},
		{"Packagist", "1.0.0-patch1", "1.0.0", 1},
		{"NuGet", "1.0.0-BETA", "1.0.0-beta", 0},
		{"npm", "1.0.0-BETA", "1.0.0-beta", -1},
	} {
		got, ok := CompareEcosystem(c.eco, c.a, c.b)
		if !ok || got != c.want {
			t.Errorf("CompareEcosystem(%q, %q, %q) = %d, %v, want %d, true", c.eco, c.a, c.b, got, ok, c.want)
		}
		if got, _ := CompareEcosystem(c.eco, c.b, c.a); got != -c.want {
			t.Errorf("CompareEcosystem(%q, %q, %q) = %d, want %d", c.eco, c.b, c.a, got, -c.want)
		}
	}
	for _, eco := range []string{"", ":", "Linux", "Android", "GIT", "OSS-Fuzz", "Hackage", "CRAN", "Bitnami",
		"GitHub Actions", "debian", "DEBIAN:12", "pypi", "Go2", "Red", "Alpine Linux"} {
		if got, ok := CompareEcosystem(eco, "1.0", "2.0"); ok || got != 0 {
			t.Errorf("CompareEcosystem(%q) = %d, %v, want 0, false", eco, got, ok)
		}
	}
}

// TestCompareMalformed runs every comparator over odd input: no panic,
// reflexive, antisymmetric and transitive.
func TestCompareMalformed(t *testing.T) {
	pool := []string{
		"", " ", "v", "V", "-", "+", ".", "..", "!", "_", "~", "*", "0", "00", "0.0", "1", "1.", ".1", "1..2",
		"1.-", "-1", "+1", "1+", "1-", "1!", "!1", "1!2!3", "a", "a.b.c", "1.0.0-", "1.0.0+", "1.0.0-+",
		"dev-", "dev-1", "master", "1.0.0-rc.1+build.1", "1.x", "1.*", "..1..", "-.-", "v.v", "1_2", "1__2",
		"1.0.0--", "\x00", "ü1", "1.0-α", "1.2.3.4.5.6.7.8", strings.Repeat("9", 60), "0." + strings.Repeat("0", 40) + "1",
		"1.0a", "1.0.post", "1.0+", "1.0+local..x", "1.0.dev.dev", "rc", "1rc1rc1", "1-a-1-b", "1--1", "1.0.0-0",
		"1.0-SNAPSHOT", "latest", "1.0.0-alpha", "1.0.0", "2.0", "1.0.0.0", "1-sp", "1-ga.1", "1-ga-1", "1.0.1",
		"1-1", "1.sp", "1-a.b", "1.0.0-beta.2", "1.0.0.RC1", "1-x.y.1", "1.0-0.1", "1.0.0-patch1", "9.9.9-dev",
	}
	for _, c := range []struct {
		name string
		cmp  func(a, b string) int
	}{
		{"CompareSemver", CompareSemver},
		{"comparePub", comparePub},
		{"CompareNuGet", CompareNuGet},
		{"ComparePyPI", ComparePyPI},
		{"CompareMaven", CompareMaven},
		{"CompareRubyGems", CompareRubyGems},
		{"ComparePackagist", ComparePackagist},
	} {
		n := len(pool)
		m := make([][]int, n)
		for i, a := range pool {
			m[i] = make([]int, n)
			for j, b := range pool {
				m[i][j] = c.cmp(a, b)
				if m[i][j] < -1 || m[i][j] > 1 {
					t.Errorf("%s(%q, %q) = %d, want -1, 0 or 1", c.name, a, b, m[i][j])
				}
			}
		}
		for i := range n {
			if m[i][i] != 0 {
				t.Errorf("%s(%q, %q) = %d, want 0", c.name, pool[i], pool[i], m[i][i])
			}
			for j := range n {
				if m[i][j] != -m[j][i] {
					t.Errorf("%s: not antisymmetric for %q, %q: %d, %d", c.name, pool[i], pool[j], m[i][j], m[j][i])
				}
			}
		}
		failed := 0
		for i := range n {
			for j := range n {
				if m[i][j] > 0 {
					continue
				}
				for k := range n {
					if m[j][k] <= 0 && m[i][k] > 0 && failed < 5 {
						failed++
						t.Errorf("%s: not transitive: %q <= %q <= %q but %q > %q",
							c.name, pool[i], pool[j], pool[k], pool[i], pool[k])
					}
				}
			}
		}
	}
	for _, eco := range []string{"Debian", "Alpine", "Red Hat", "npm", "PyPI", "Maven", "RubyGems", "Packagist", "NuGet", "Pub"} {
		for _, a := range pool {
			for _, b := range pool {
				CompareEcosystem(eco, a, b)
			}
		}
	}
}
