package appdeps

import (
	"encoding/json"
	"io"
	"strconv"
	"strings"

	"netio.patchman/internal/protocol"
)

// npmVersion reports whether v is a registry version (semver starts with a
// digit), not a git, file, link or URL reference.
func npmVersion(v string) bool {
	return v != "" && v[0] >= '0' && v[0] <= '9' && !strings.ContainsAny(v, ":/#@ ")
}

// npmName reports whether s looks like an npm package name ("name" or
// "@scope/name").
func npmName(s string) bool {
	if s == "" || strings.ContainsAny(s, " :") {
		return false
	}
	if s[0] == '@' {
		scope, name, ok := strings.Cut(s[1:], "/")
		return ok && scope != "" && name != "" && !strings.Contains(name, "/")
	}
	return !strings.Contains(s, "/")
}

// splitNameAt splits "name@rest" or "@scope/name@rest" at the '@' after the
// name.
func splitNameAt(s string) (name, rest string) {
	start := 0
	if strings.HasPrefix(s, "@") {
		start = 1
	}
	i := strings.IndexByte(s[start:], '@')
	if i < 0 {
		return s, ""
	}
	return s[:start+i], s[start+i+1:]
}

type npmEntry struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Link    bool   `json:"link"`
	Dev     bool   `json:"dev"`
}

type npmV1Dep struct {
	Version      string               `json:"version"`
	Dev          bool                 `json:"dev"`
	Dependencies map[string]*npmV1Dep `json:"dependencies"`
}

// ParsePackageLock reads package-lock.json or npm-shrinkwrap.json: the
// "packages" map of lockfileVersion 2 and 3 (root, links and dev
// dependencies skipped), else the recursive "dependencies" of version 1.
func ParsePackageLock(r io.Reader) ([]protocol.AppPackage, error) {
	dec := json.NewDecoder(textReader(r))
	fromPackages, fromDeps := pkgSet{}, pkgSet{}
	hasPackages := false
	err := eachKey(dec, func(key string) error {
		switch key {
		case "packages":
			hasPackages = true
			return eachKey(dec, func(k string) error {
				var e npmEntry
				if ok, err := decodeLenient(dec, &e); !ok {
					return err
				}
				addNpmPackage(fromPackages, k, e)
				return nil
			})
		case "dependencies":
			if hasPackages {
				return skipValue(dec)
			}
			return eachKey(dec, func(k string) error {
				var d npmV1Dep
				if ok, err := decodeLenient(dec, &d); !ok {
					return err
				}
				addNpmV1(fromDeps, k, &d, 0)
				return nil
			})
		}
		return skipValue(dec)
	})
	if err != nil {
		return nil, err
	}
	if hasPackages {
		return fromPackages.list(), nil
	}
	return fromDeps.list(), nil
}

func addNpmPackage(set pkgSet, key string, e npmEntry) {
	if e.Link || e.Dev {
		return
	}
	// "" is the root project, keys without node_modules/ are workspace folders.
	i := strings.LastIndex(key, "node_modules/")
	if i < 0 {
		return
	}
	name := key[i+len("node_modules/"):]
	if e.Name != "" {
		name = e.Name // npm alias: the folder is the alias, name the real package
	}
	if npmName(name) && npmVersion(e.Version) {
		set.add(name, e.Version)
	}
}

func addNpmV1(set pkgSet, name string, d *npmV1Dep, depth int) {
	if d == nil || depth > 100 {
		return
	}
	if !d.Dev {
		n, v := name, d.Version
		if rest, ok := strings.CutPrefix(v, "npm:"); ok {
			n, v = splitNameAt(rest) // alias: "npm:real-name@1.2.3"
		}
		if npmName(n) && npmVersion(v) {
			set.add(n, v)
		}
	}
	for k, c := range d.Dependencies {
		addNpmV1(set, k, c, depth+1)
	}
}

// ParseYarnLock reads yarn.lock, classic (v1: `"a@^1", a@~1.2:` then
// `  version "1.2.3"`) and berry (`"a@npm:^1.0.0":` then `  version: 1.2.3`
// and a resolution). Berry entries count only when resolved from npm, which
// leaves out workspaces, patches, links and git sources.
func ParseYarnLock(r io.Reader) ([]protocol.AppPackage, error) {
	sc := lineScanner(r)
	set := pkgSet{}
	var header, version, resolution string
	inEntry := false
	flush := func() {
		if inEntry {
			addYarnEntry(set, header, version, resolution)
		}
		header, version, resolution, inEntry = "", "", "", false
	}
	for sc.Scan() {
		line := sc.Text()
		t := strings.TrimSpace(line)
		if t == "" || t[0] == '#' {
			continue
		}
		if line[0] != ' ' && line[0] != '\t' {
			flush()
			if h, ok := strings.CutSuffix(t, ":"); ok {
				header, inEntry = h, true
			}
			continue
		}
		if !inEntry || indentOf(line) != 2 {
			continue
		}
		i := strings.IndexAny(t, " :")
		if i < 0 {
			continue
		}
		val := unquote(strings.TrimSpace(strings.TrimPrefix(t[i:], ":")))
		switch t[:i] {
		case "version":
			version = val
		case "resolution":
			resolution = val
		}
	}
	flush()
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return set.list(), nil
}

func addYarnEntry(set pkgSet, header, version, resolution string) {
	if header == "__metadata" || !npmVersion(version) {
		return
	}
	if resolution != "" { // berry
		i := strings.Index(resolution, "@npm:")
		if i <= 0 {
			return
		}
		if name := resolution[:i]; npmName(name) {
			set.add(name, version)
		}
		return
	}
	for _, spec := range strings.Split(header, ",") {
		name, rng := splitNameAt(unquote(strings.TrimSpace(spec)))
		if rest, ok := strings.CutPrefix(rng, "npm:"); ok {
			name, _ = splitNameAt(rest) // alias
		} else if strings.ContainsAny(rng, ":/") {
			continue // git, file, link or URL
		}
		if npmName(name) {
			set.add(name, version)
		}
	}
}

// ParsePnpmLock reads the packages section of pnpm-lock.yaml: keys
// /name/1.2.3 (lockfile v5), /name@1.2.3 (v6) and name@1.2.3 (v9), with peer
// suffixes removed. Entries marked "dev: true" (v5, v6) are skipped.
func ParsePnpmLock(r io.Reader) ([]protocol.AppPackage, error) {
	sc := lineScanner(r)
	set := pkgSet{}
	major := 0
	inPackages := false
	var name, version string
	dev := false
	flush := func() {
		if name != "" && !dev {
			set.add(name, version)
		}
		name, version, dev = "", "", false
	}
	for sc.Scan() {
		line := sc.Text()
		t := strings.TrimSpace(line)
		if t == "" || t[0] == '#' {
			continue
		}
		if line[0] != ' ' {
			flush()
			key, val, _ := strings.Cut(t, ":")
			if key == "lockfileVersion" {
				major = pnpmMajor(val)
			}
			inPackages = key == "packages"
			continue
		}
		if !inPackages {
			continue
		}
		switch indentOf(line) {
		case 2:
			flush()
			name, version = pnpmKey(yamlKey(t), major)
		case 4:
			if t == "dev: true" {
				dev = true
			}
		}
	}
	flush()
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return set.list(), nil
}

// yamlKey returns the key of a "key:" or "key: value" line, unquoted.
func yamlKey(t string) string {
	if t[0] == '\'' || t[0] == '"' {
		if j := strings.IndexByte(t[1:], t[0]); j >= 0 {
			return t[1 : j+1]
		}
		return ""
	}
	if k, ok := strings.CutSuffix(t, ":"); ok {
		return k
	}
	if k, _, ok := strings.Cut(t, ": "); ok {
		return k
	}
	return ""
}

func pnpmMajor(v string) int {
	v = unquote(strings.TrimSpace(v))
	v, _, _ = strings.Cut(v, ".")
	n, _ := strconv.Atoi(v)
	return n
}

func pnpmKey(key string, major int) (string, string) {
	if key == "" {
		return "", ""
	}
	if major >= 1 && major < 6 {
		return pnpmV5Key(key)
	}
	name, version := pnpmV6Key(key)
	if name == "" && major == 0 {
		return pnpmV5Key(key)
	}
	return name, version
}

// cutPeer removes a peer dependency suffix: "(react@18.2.0)" or "_react@17.0.2".
func cutPeer(v string) string {
	if i := strings.IndexAny(v, "(_"); i >= 0 {
		return v[:i]
	}
	return v
}

func pnpmV6Key(key string) (string, string) {
	name, version := splitNameAt(strings.TrimPrefix(key, "/"))
	version = cutPeer(version)
	if !npmName(name) || !npmVersion(version) {
		return "", ""
	}
	return name, version
}

func pnpmV5Key(key string) (string, string) {
	rest, ok := strings.CutPrefix(key, "/")
	if !ok {
		return "", "" // git or tarball source
	}
	parts := strings.Split(rest, "/")
	n := 1
	if strings.HasPrefix(parts[0], "@") {
		n = 2
	}
	if len(parts) != n+1 {
		return "", ""
	}
	name, version := strings.Join(parts[:n], "/"), cutPeer(parts[n])
	if !npmName(name) || !npmVersion(version) {
		return "", ""
	}
	return name, version
}
