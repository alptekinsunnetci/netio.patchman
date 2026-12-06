package pkgver

import (
	"regexp"
	"slices"
	"strings"
)

// Version comparisons for the OSV ecosystems, used to evaluate OSV ranges
// locally. Every comparator returns -1, 0 or 1 and accepts any string:
// malformed input never panics and gets a deterministic best-effort order.

// ecosystemCompare maps OSV ecosystem base names (before the first ':') to
// the rules that order their versions.
var ecosystemCompare = map[string]func(a, b string) int{
	"Debian":          CompareDeb,
	"Ubuntu":          CompareDeb,
	"Raspberry Pi OS": CompareDeb,
	"Alpine":          CompareAPK,
	"Wolfi":           CompareAPK,
	"Chainguard":      CompareAPK,
	"AlmaLinux":       CompareRPM,
	"Rocky Linux":     CompareRPM,
	"Red Hat":         CompareRPM,
	"SUSE":            CompareRPM,
	"openSUSE":        CompareRPM,
	"Mageia":          CompareRPM,
	"openEuler":       CompareRPM,
	"TuxCare":         CompareRPM,
	"Photon OS":       CompareRPM,
	"Azure Linux":     CompareRPM,
	"npm":             CompareSemver,
	"Go":              CompareSemver,
	"crates.io":       CompareSemver,
	"Hex":             CompareSemver,
	"SwiftURL":        CompareSemver,
	"Pub":             comparePub,
	"PyPI":            ComparePyPI,
	"Maven":           CompareMaven,
	"RubyGems":        CompareRubyGems,
	"Packagist":       ComparePackagist,
	"NuGet":           CompareNuGet,
}

// CompareEcosystem compares a and b under the rules of an OSV ecosystem
// name; only the part before the first ':' matters ("Debian:12",
// "Red Hat:enterprise_linux:9::baseos", "Ubuntu:22.04:LTS", "Alpine:v3.19").
// ok is false for an unknown ecosystem.
func CompareEcosystem(ecosystem, a, b string) (cmp int, ok bool) {
	base, _, _ := strings.Cut(ecosystem, ":")
	f, ok := ecosystemCompare[strings.TrimSpace(base)]
	if !ok {
		return 0, false
	}
	return f(a, b), true
}

// compareNums compares dotted numeric components; missing ones count as 0
// ("1.0" == "1.0.0").
func compareNums(a, b []string) int {
	for i := 0; i < max(len(a), len(b)); i++ {
		var x, y string
		if i < len(a) {
			x = a[i]
		}
		if i < len(b) {
			y = b[i]
		}
		if c := compareNum(x, y); c != 0 {
			return c
		}
	}
	return 0
}

// compareIdents compares identifier lists one by one; when all shared
// identifiers are equal the shorter list is lower.
func compareIdents(a, b []string, ident func(x, y string) int) int {
	for i := 0; i < min(len(a), len(b)); i++ {
		if c := ident(a[i], b[i]); c != 0 {
			return c
		}
	}
	return sign(len(a) - len(b))
}

// compareBool orders false before true.
func compareBool(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return 1
	}
	return -1
}

// ---------- SemVer (npm, Go, crates.io, Hex, Pub, NuGet) ----------

// semver is a leniently parsed SemVer 2.0.0 version.
type semver struct {
	nums  []string // release numbers, any count; missing ones are 0
	pre   []string // pre-release identifiers, nil for a release
	build []string // build metadata identifiers, nil without
}

// parseSemver reads "v1.2.3-rc.1+build", "1.2", "1.2.3.4" and loose forms
// such as "1.0.0rc1" or "1.0.0.rc1", where the text after the numbers
// becomes the pre-release.
func parseSemver(v string) semver {
	v = strings.TrimSpace(v)
	if v != "" && (v[0] == 'v' || v[0] == 'V') {
		v = v[1:]
	}
	var out semver
	v, build, _ := strings.Cut(v, "+")
	if build != "" {
		out.build = strings.Split(build, ".")
	}
	core, pre, _ := strings.Cut(v, "-")
	for i := 0; i < len(core); i++ {
		if core[i] != '.' && !isDigit(core[i]) {
			if pre != "" {
				pre = core[i:] + "-" + pre
			} else {
				pre = core[i:]
			}
			core = core[:i]
			break
		}
	}
	if core = strings.TrimRight(core, "."); core != "" {
		out.nums = strings.Split(core, ".")
	}
	if pre != "" {
		out.pre = strings.Split(pre, ".")
	}
	return out
}

// compareSemver orders the release numbers, then the pre-release (a
// pre-release is lower than its release); build metadata is not compared.
func compareSemver(a, b semver, ident func(x, y string) int) int {
	if c := compareNums(a.nums, b.nums); c != 0 {
		return c
	}
	switch {
	case a.pre == nil && b.pre == nil:
		return 0
	case a.pre == nil:
		return 1
	case b.pre == nil:
		return -1
	}
	return compareIdents(a.pre, b.pre, ident)
}

// semverIdent orders pre-release identifiers: numeric ones numerically and
// below alphanumeric ones, alphanumeric ones in ASCII order.
func semverIdent(a, b string) int {
	an, bn := isDigits(a), isDigits(b)
	switch {
	case an && bn:
		return compareNum(a, b)
	case an:
		return -1
	case bn:
		return 1
	}
	return strings.Compare(a, b)
}

// CompareSemver compares SemVer 2.0.0 versions (npm, Go, crates.io, Hex and
// OSV "SEMVER" ranges), leniently: an optional leading "v", missing minor
// and patch count as 0, more than three numbers are compared too, numbers
// of any length. Build metadata after '+' is ignored.
func CompareSemver(a, b string) int {
	return compareSemver(parseSemver(a), parseSemver(b), semverIdent)
}

// comparePub orders Dart pub versions (pub_semver): SemVer, except that
// build metadata counts, a version without one sorts first
// (1.0.0 < 1.0.0+1 < 1.0.0+2, common on pub.dev for hotfix releases).
func comparePub(a, b string) int {
	va, vb := parseSemver(a), parseSemver(b)
	if c := compareSemver(va, vb, semverIdent); c != 0 {
		return c
	}
	switch {
	case va.build == nil && vb.build == nil:
		return 0
	case va.build == nil:
		return -1
	case vb.build == nil:
		return 1
	}
	return compareIdents(va.build, vb.build, semverIdent)
}

// nugetNumeric reports whether NuGet reads a release label as a number: it
// uses int.TryParse, so numbers above 2147483647 compare as text.
func nugetNumeric(s string) bool {
	return isDigits(s) && compareNum(s, "2147483647") <= 0
}

// nugetIdent orders NuGet release labels: numbers below text, text
// case-insensitively (ordinal, upper-cased like OrdinalIgnoreCase).
func nugetIdent(a, b string) int {
	an, bn := nugetNumeric(a), nugetNumeric(b)
	switch {
	case an && bn:
		return compareNum(a, b)
	case an:
		return -1
	case bn:
		return 1
	}
	return strings.Compare(strings.ToUpper(a), strings.ToUpper(b))
}

// CompareNuGet compares NuGet versions: up to four numbers ("1.0" ==
// "1.0.0.0"), release labels as in SemVer but case-insensitive, metadata
// after '+' ignored.
func CompareNuGet(a, b string) int {
	return compareSemver(parseSemver(a), parseSemver(b), nugetIdent)
}

// ---------- PEP 440 (PyPI) ----------

// pep440 is the version pattern of the packaging library, matched against
// the lower-cased, trimmed version.
var pep440 = regexp.MustCompile(`^v?(?:([0-9]+)!)?([0-9]+(?:\.[0-9]+)*)` +
	`(?:[-_.]?(alpha|a|beta|b|preview|pre|c|rc)[-_.]?([0-9]+)?)?` +
	`(?:-([0-9]+)|[-_.]?(post|rev|r)[-_.]?([0-9]+)?)?` +
	`(?:[-_.]?(dev)[-_.]?([0-9]+)?)?` +
	`(?:\+([a-z0-9]+(?:[-_.][a-z0-9]+)*))?$`)

// Pre-release ranks: a dev release without pre or post release sorts before
// all pre-releases, a version without pre-release after them.
const (
	pepDevOnly = iota
	pepAlpha
	pepBeta
	pepRC
	pepFinal
)

type pep440Version struct {
	epoch   string
	release []string
	pre     int
	preN    string
	post    bool
	postN   string
	dev     bool
	devN    string
	local   []string // nil without a local version
}

func parsePEP440(v string) (pep440Version, bool) {
	m := pep440.FindStringSubmatch(strings.ToLower(strings.TrimSpace(v)))
	if m == nil {
		return pep440Version{}, false
	}
	out := pep440Version{epoch: m[1], release: strings.Split(m[2], "."), preN: m[4]}
	switch m[3] {
	case "":
		out.pre = pepFinal
	case "a", "alpha":
		out.pre = pepAlpha
	case "b", "beta":
		out.pre = pepBeta
	default: // c, rc, pre, preview
		out.pre = pepRC
	}
	switch {
	case m[5] != "": // implicit post release "1.0-1"
		out.post, out.postN = true, m[5]
	case m[6] != "":
		out.post, out.postN = true, m[7]
	}
	out.dev, out.devN = m[8] != "", m[9]
	if out.pre == pepFinal && !out.post && out.dev {
		out.pre = pepDevOnly
	}
	if m[10] != "" {
		out.local = strings.FieldsFunc(m[10], func(r rune) bool { return r == '.' || r == '-' || r == '_' })
	}
	return out, true
}

// pep440LocalIdent orders local version segments: numbers numerically and
// above text, text lexically.
func pep440LocalIdent(a, b string) int {
	an, bn := isDigits(a), isDigits(b)
	switch {
	case an && bn:
		return compareNum(a, b)
	case an:
		return 1
	case bn:
		return -1
	}
	return strings.Compare(a, b)
}

func comparePEP440(a, b pep440Version) int {
	if c := compareNum(a.epoch, b.epoch); c != 0 {
		return c
	}
	// Trailing zeros are insignificant: 1.0 == 1.0.0.
	if c := compareNums(a.release, b.release); c != 0 {
		return c
	}
	if c := sign(a.pre - b.pre); c != 0 {
		return c
	}
	if c := compareNum(a.preN, b.preN); c != 0 {
		return c
	}
	if c := compareBool(a.post, b.post); c != 0 {
		return c
	}
	if c := compareNum(a.postN, b.postN); c != 0 {
		return c
	}
	if c := compareBool(b.dev, a.dev); c != 0 { // no dev release sorts last
		return c
	}
	if c := compareNum(a.devN, b.devN); c != 0 {
		return c
	}
	if c := compareBool(a.local != nil, b.local != nil); c != 0 {
		return c
	}
	return compareIdents(a.local, b.local, pep440LocalIdent)
}

// legacyPart splits non-PEP 440 versions like setuptools' LegacyVersion.
var legacyPart = regexp.MustCompile(`\d+|[a-z]+|\.|-`)

// pypiLegacyKey is the sort key of setuptools' LegacyVersion for strings
// that are not PEP 440 versions: numbers as digit strings, words with a "*"
// prefix, "*final" appended.
func pypiLegacyKey(v string) []string {
	v = strings.ToLower(strings.TrimSpace(v))
	var raw []string
	last := 0
	for _, loc := range legacyPart.FindAllStringIndex(v, -1) {
		raw = append(raw, v[last:loc[0]], v[loc[0]:loc[1]])
		last = loc[1]
	}
	raw = append(raw, v[last:])
	var parts []string
	add := func(p string) {
		if p[0] == '*' {
			// Drop "-" before a pre-release tag and trailing zeros.
			if p < "*final" {
				for len(parts) > 0 && parts[len(parts)-1] == "*final-" {
					parts = parts[:len(parts)-1]
				}
			}
			for len(parts) > 0 && isDigits(parts[len(parts)-1]) && strings.TrimLeft(parts[len(parts)-1], "0") == "" {
				parts = parts[:len(parts)-1]
			}
		}
		parts = append(parts, p)
	}
	for _, p := range raw {
		switch p {
		case "pre", "preview", "rc":
			p = "c"
		case "-":
			p = "final-"
		case "dev":
			p = "@"
		case "", ".":
			continue
		}
		if isDigit(p[0]) {
			add(p)
		} else {
			add("*" + p)
		}
	}
	add("*final")
	return parts
}

// compareLegacy compares LegacyVersion keys: words before numbers.
func compareLegacy(a, b []string) int {
	return compareIdents(a, b, func(x, y string) int {
		xw, yw := x[0] == '*', y[0] == '*'
		switch {
		case xw && yw:
			return strings.Compare(x, y)
		case xw:
			return -1
		case yw:
			return 1
		}
		return compareNum(x, y)
	})
}

// ComparePyPI compares PEP 440 versions: epoch, release (trailing zeros
// insignificant), pre-release (a/alpha, b/beta, rc/c/pre/preview), post
// release, dev release and local version, case-insensitive. Strings that are
// not PEP 440 versions sort before all valid ones and among themselves like
// setuptools' LegacyVersion.
func ComparePyPI(a, b string) int {
	va, okA := parsePEP440(a)
	vb, okB := parsePEP440(b)
	switch {
	case okA && okB:
		return comparePEP440(va, vb)
	case okA:
		return 1
	case okB:
		return -1
	}
	return compareLegacy(pypiLegacyKey(a), pypiLegacyKey(b))
}

// ---------- Maven ----------

type mavenKind int8

const (
	mavenNumber mavenKind = iota
	mavenString
	mavenList
)

// mavenItem is an item of Maven's ComparableVersion: a number, a qualifier
// or a sub-list (opened by '-' and by digit/letter transitions).
type mavenItem struct {
	kind  mavenKind
	text  string // number without leading zeros, or qualifier after aliasing
	items []*mavenItem
}

// mavenQualifiers are the known qualifiers in order; "" is the release.
// Unknown qualifiers sort after them, lexically.
var mavenQualifiers = []string{"alpha", "beta", "milestone", "rc", "snapshot", "", "sp"}

var mavenAliases = map[string]string{"ga": "", "final": "", "release": "", "cr": "rc"}

func newMavenString(s string, followedByDigit bool) *mavenItem {
	if followedByDigit && len(s) == 1 {
		switch s {
		case "a":
			s = "alpha"
		case "b":
			s = "beta"
		case "m":
			s = "milestone"
		}
	}
	if alias, ok := mavenAliases[s]; ok {
		s = alias
	}
	return &mavenItem{kind: mavenString, text: s}
}

func newMavenItem(digits bool, s string) *mavenItem {
	if digits {
		return &mavenItem{kind: mavenNumber, text: strings.TrimLeft(s, "0")}
	}
	return newMavenString(s, false)
}

func compareMavenQualifier(a, b string) int {
	ia, ib := slices.Index(mavenQualifiers, a), slices.Index(mavenQualifiers, b)
	switch {
	case ia >= 0 && ib >= 0:
		return sign(ia - ib)
	case ia >= 0:
		return -1
	case ib >= 0:
		return 1
	}
	return strings.Compare(a, b)
}

// isNull reports the items trimmed at the end of a list: 0, the release
// qualifier and empty lists.
func (it *mavenItem) isNull() bool {
	if it.kind == mavenList {
		return len(it.items) == 0
	}
	return it.text == ""
}

// normalize removes trailing null items, also those before trailing lists.
func (it *mavenItem) normalize() {
	for i := len(it.items) - 1; i >= 0; i-- {
		if it.items[i].isNull() {
			it.items = slices.Delete(it.items, i, i+1)
		} else if it.items[i].kind != mavenList {
			break
		}
	}
}

// compare follows ComparableVersion's Item.compareTo; o is nil past the end
// of the other list.
func (it *mavenItem) compare(o *mavenItem) int {
	switch it.kind {
	case mavenNumber:
		switch {
		case o == nil:
			return compareBool(it.text != "", false)
		case o.kind == mavenNumber:
			return compareNum(it.text, o.text)
		}
		return 1 // 1.1 > 1-sp, 1.1 > 1-1
	case mavenString:
		switch {
		case o == nil:
			return compareMavenQualifier(it.text, "") // 1-rc < 1 < 1-sp
		case o.kind == mavenString:
			return compareMavenQualifier(it.text, o.text)
		}
		return -1 // 1.any < 1.1, 1.any < 1-1
	}
	if o == nil {
		for _, x := range it.items {
			if c := x.compare(nil); c != 0 {
				return c
			}
		}
		return 0
	}
	switch o.kind {
	case mavenNumber:
		return -1 // 1-1 < 1.0.x
	case mavenString:
		return 1 // 1-1 > 1-sp
	}
	for i := 0; i < max(len(it.items), len(o.items)); i++ {
		var c int
		switch {
		case i >= len(it.items):
			c = -o.items[i].compare(nil)
		case i >= len(o.items):
			c = it.items[i].compare(nil)
		default:
			c = it.items[i].compare(o.items[i])
		}
		if c != 0 {
			return c
		}
	}
	return 0
}

// parseMaven builds the item tree like ComparableVersion.parseVersion
// (Maven 3.9), including "treat .X as -X" for qualifiers (MNG-7644).
func parseMaven(v string) *mavenItem {
	v = strings.ToLower(strings.TrimSpace(v))
	root := &mavenItem{kind: mavenList}
	list := root
	stack := []*mavenItem{root}
	push := func() {
		l := &mavenItem{kind: mavenList}
		list.items = append(list.items, l)
		list, stack = l, append(stack, l)
	}
	digits := false
	start := 0
	for i := 0; i < len(v); i++ {
		switch c := v[i]; {
		case c == '.' || c == '-':
			if i == start {
				list.items = append(list.items, &mavenItem{kind: mavenNumber})
			} else {
				list.items = append(list.items, newMavenItem(digits, v[start:i]))
			}
			start = i + 1
			if c == '-' {
				push()
			}
		case isDigit(c):
			if !digits && i > start {
				if len(list.items) > 0 {
					push()
				}
				list.items = append(list.items, newMavenString(v[start:i], true))
				start = i
				push()
			}
			digits = true
		default:
			if digits && i > start {
				list.items = append(list.items, newMavenItem(true, v[start:i]))
				start = i
				push()
			}
			digits = false
		}
	}
	if len(v) > start {
		if !digits && len(list.items) > 0 {
			push()
		}
		list.items = append(list.items, newMavenItem(digits, v[start:]))
	}
	for i := len(stack) - 1; i >= 0; i-- {
		stack[i].normalize()
	}
	return root
}

// CompareMaven compares Maven versions with the semantics of Maven's
// ComparableVersion: items split on '.', '-' and digit/letter transitions,
// trailing null items (0, "", final, ga, release) trimmed, qualifiers
// alpha < beta < milestone < rc = cr < snapshot < release < sp < others
// (lexically), case-insensitive.
func CompareMaven(a, b string) int {
	return sign(parseMaven(a).compare(parseMaven(b)))
}

// ---------- RubyGems ----------

// rubySegments returns Gem::Version#canonical_segments as strings: digit
// and letter runs, with trailing zeros dropped from the numeric part and
// from the part after the first letters. '-' reads as ".pre.".
func rubySegments(v string) []string {
	v = strings.ReplaceAll(strings.TrimSpace(v), "-", ".pre.")
	var segs []string
	for i := 0; i < len(v); {
		j := i
		switch {
		case isDigit(v[i]):
			for j < len(v) && isDigit(v[j]) {
				j++
			}
		case isAlpha(v[i]):
			for j < len(v) && isAlpha(v[j]) {
				j++
			}
		default:
			i++
			continue
		}
		segs = append(segs, v[i:j])
		i = j
	}
	first := len(segs)
	for k, s := range segs {
		if !isDigit(s[0]) {
			first = k
			break
		}
	}
	return slices.Concat(trimZeroSegments(segs[:first]), trimZeroSegments(segs[first:]))
}

func trimZeroSegments(s []string) []string {
	for len(s) > 0 && isDigits(s[len(s)-1]) && strings.TrimLeft(s[len(s)-1], "0") == "" {
		s = s[:len(s)-1]
	}
	return s
}

// CompareRubyGems compares versions like Gem::Version#<=>: segments
// compared in order (missing ones are 0), numbers numerically and above
// letters (so a version with letters is a prerelease), letters lexically.
func CompareRubyGems(a, b string) int {
	sa, sb := rubySegments(a), rubySegments(b)
	for i := 0; i < max(len(sa), len(sb)); i++ {
		x, y := "0", "0"
		if i < len(sa) {
			x = sa[i]
		}
		if i < len(sb) {
			y = sb[i]
		}
		xn, yn := isDigit(x[0]), isDigit(y[0])
		var c int
		switch {
		case xn && yn:
			c = compareNum(x, y)
		case xn:
			return 1
		case yn:
			return -1
		default:
			c = strings.Compare(x, y)
		}
		if c != 0 {
			return c
		}
	}
	return 0
}

// ---------- Packagist (Composer) ----------

// composerNumber is the rank of a number among Composer's stability words
// (PHP version_compare special forms); unknown words rank -1.
const composerNumber = 4

var composerRanks = map[string]int{
	"dev": 0, "alpha": 1, "a": 1, "beta": 2, "b": 2, "rc": 3, "patch": 5, "pl": 5, "p": 5,
}

type composerToken struct {
	rank int
	text string // digits of a number, or the word
}

type composerVersion struct {
	branch   string // name of a dev-<branch> version
	isBranch bool
	nums     []string
	tail     []composerToken // stability words and their numbers
}

func parseComposer(v string) composerVersion {
	v = strings.TrimSpace(v)
	if len(v) >= 4 && strings.EqualFold(v[:4], "dev-") {
		return composerVersion{isBranch: true, branch: v[4:]}
	}
	switch v {
	case "master", "trunk", "default":
		return composerVersion{isBranch: true, branch: v}
	}
	v, _, _ = strings.Cut(v, "+")
	v = strings.TrimPrefix(strings.ToLower(v), "v")
	var out composerVersion
	i := 0
	for i < len(v) && isDigit(v[i]) {
		j := i
		for j < len(v) && isDigit(v[j]) {
			j++
		}
		out.nums = append(out.nums, v[i:j])
		i = j
		if i+1 >= len(v) || v[i] != '.' || !isDigit(v[i+1]) {
			break
		}
		i++
	}
	for i < len(v) {
		j := i + 1
		switch {
		case isDigit(v[i]):
			for j < len(v) && isDigit(v[j]) {
				j++
			}
			out.tail = append(out.tail, composerToken{rank: composerNumber, text: v[i:j]})
		case isAlpha(v[i]):
			for j < len(v) && isAlpha(v[j]) {
				j++
			}
			if word := v[i:j]; word != "stable" { // 1.0.0-stable == 1.0.0
				rank, ok := composerRanks[word]
				if !ok {
					rank = -1
				}
				out.tail = append(out.tail, composerToken{rank: rank, text: word})
			}
		}
		i = j
	}
	return out
}

func compareComposerToken(a, b composerToken) int {
	if a.rank != b.rank {
		return sign(a.rank - b.rank)
	}
	switch a.rank {
	case composerNumber:
		return compareNum(a.text, b.text)
	case -1:
		return strings.Compare(a.text, b.text)
	}
	return 0
}

// composerEnd compares a remaining token with the end of the other
// version: the end ranks like a number but below every number, so
// 1.0-beta < 1.0 < 1.0-patch1 and 1.0-beta < 1.0-beta1.
func composerEnd(t composerToken) int {
	if t.rank == composerNumber {
		return 1
	}
	return sign(t.rank - composerNumber)
}

// ComparePackagist compares Composer versions: an optional leading "v",
// dev-<branch> versions below every numbered version (equal only to
// themselves), numbers (missing ones are 0), then the stability
// dev < alpha (a) < beta (b) < RC < stable < patch (pl, p) with optional
// numbers, case-insensitive. Build metadata after '+' is ignored.
func ComparePackagist(a, b string) int {
	va, vb := parseComposer(a), parseComposer(b)
	switch {
	case va.isBranch && vb.isBranch:
		return strings.Compare(va.branch, vb.branch)
	case va.isBranch:
		return -1
	case vb.isBranch:
		return 1
	}
	if c := compareNums(va.nums, vb.nums); c != 0 {
		return c
	}
	for i := 0; i < max(len(va.tail), len(vb.tail)); i++ {
		switch {
		case i >= len(va.tail):
			return -composerEnd(vb.tail[i])
		case i >= len(vb.tail):
			return composerEnd(va.tail[i])
		}
		if c := compareComposerToken(va.tail[i], vb.tail[i]); c != 0 {
			return c
		}
	}
	return 0
}
