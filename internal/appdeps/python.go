package appdeps

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"netio.patchman/internal/protocol"
)

// ParsePoetryLock reads the [[package]] tables of poetry.lock. Packages of
// the old "dev" category and those from git, a directory, a file or a URL
// (not from a package index) are skipped.
func ParsePoetryLock(r io.Reader) ([]protocol.AppPackage, error) {
	tables, err := tomlArrayTables(r, "package")
	if err != nil {
		return nil, err
	}
	set := pkgSet{}
	for _, t := range tables {
		if t["category"] == "dev" {
			continue
		}
		switch t["source.type"] {
		case "git", "directory", "file", "url":
			continue
		}
		set.add(t["name"], t["version"])
	}
	return set.list(), nil
}

// ParsePipfileLock reads the "default" section of Pipfile.lock (not
// "develop"); entries without an exact "==" version (git, path) are skipped.
func ParsePipfileLock(r io.Reader) ([]protocol.AppPackage, error) {
	dec := json.NewDecoder(textReader(r))
	set := pkgSet{}
	err := eachKey(dec, func(key string) error {
		if key != "default" {
			return skipValue(dec)
		}
		return eachKey(dec, func(name string) error {
			var e struct {
				Version string `json:"version"`
			}
			if ok, err := decodeLenient(dec, &e); !ok {
				return err
			}
			v := strings.TrimSpace(e.Version)
			if strings.HasPrefix(v, "==") && !strings.Contains(v, "*") {
				set.add(name, strings.TrimLeft(v, "="))
			}
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	return set.list(), nil
}

// reqPinRE matches an exact pin: name[extras] == version (or ===), then
// optionally whitespace and options such as --hash.
var reqPinRE = regexp.MustCompile(`^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(?:\[[^\]]*\])?\s*===?\s*([A-Za-z0-9][A-Za-z0-9._+!-]*)(?:\s.*)?$`)

// ParseRequirements reads a pip requirements file and keeps only exact pins
// (name==1.2.3, name===1.2.3); comments, options (-r, -e, --hash ...), URLs,
// paths, environment markers, ranges and wildcards are ignored.
func ParseRequirements(r io.Reader) ([]protocol.AppPackage, error) {
	sc := lineScanner(r)
	set := pkgSet{}
	var joined strings.Builder
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		if cont, ok := strings.CutSuffix(line, `\`); ok {
			joined.WriteString(cont)
			joined.WriteByte(' ')
			continue
		}
		joined.WriteString(line)
		addRequirement(set, joined.String())
		joined.Reset()
	}
	if joined.Len() > 0 {
		addRequirement(set, joined.String())
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return set.list(), nil
}

func addRequirement(set pkgSet, line string) {
	// A comment starts with # at the line start or after whitespace.
	for i := 0; i < len(line); i++ {
		if line[i] == '#' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t') {
			line = line[:i]
			break
		}
	}
	line, _, _ = strings.Cut(line, ";") // environment marker
	line = strings.TrimSpace(line)
	if line == "" || line[0] == '-' || strings.Contains(line, "://") || strings.Contains(line, "@") {
		return
	}
	if m := reqPinRE.FindStringSubmatch(line); m != nil {
		set.add(m[1], m[2])
	}
}

// ParsePythonMetadata reads the Name and Version headers of a METADATA or
// PKG-INFO file.
func ParsePythonMetadata(r io.Reader) (name, version string, err error) {
	sc := lineScanner(r)
	for sc.Scan() {
		line := sc.Text()
		if strings.TrimSpace(line) == "" {
			break // end of the headers
		}
		if line[0] == ' ' || line[0] == '\t' {
			continue // folded header
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "name":
			if name == "" {
				name = strings.TrimSpace(v)
			}
		case "version":
			if version == "" {
				version = strings.TrimSpace(v)
			}
		}
		if name != "" && version != "" {
			break
		}
	}
	return name, version, sc.Err()
}

// ParseSitePackages reads a site-packages or dist-packages directory: the
// METADATA of each *.dist-info directory and the PKG-INFO of each *.egg-info
// file or directory, falling back to the name-version in the entry name.
func ParseSitePackages(dir string) ([]protocol.AppPackage, error) {
	pkgs, _, err := readSitePackages(dir)
	return pkgs, err
}

// readSitePackages is ParseSitePackages that also returns the number of
// directory entries read.
func readSitePackages(dir string) ([]protocol.AppPackage, int, error) {
	entries, err := os.ReadDir(dir)
	if err != nil && len(entries) == 0 {
		return nil, 0, err
	}
	set := pkgSet{}
	for _, e := range entries {
		name := e.Name()
		lower := strings.ToLower(name)
		var meta, base string
		switch {
		case strings.HasSuffix(lower, ".dist-info") && e.IsDir():
			meta, base = filepath.Join(dir, name, "METADATA"), name[:len(name)-len(".dist-info")]
		case strings.HasSuffix(lower, ".egg-info") && e.IsDir():
			meta, base = filepath.Join(dir, name, "PKG-INFO"), name[:len(name)-len(".egg-info")]
		case strings.HasSuffix(lower, ".egg-info") && e.Type().IsRegular():
			meta, base = filepath.Join(dir, name), name[:len(name)-len(".egg-info")]
		default:
			continue
		}
		n, v := readMetadataFile(meta)
		if n == "" || v == "" {
			fn, fv := splitDistName(base)
			if n == "" {
				n = fn
			}
			if v == "" {
				v = fv
			}
		}
		set.add(n, v)
	}
	return set.list(), len(entries), nil
}

func readMetadataFile(path string) (string, string) {
	f, err := openRegular(path)
	if err != nil {
		return "", ""
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return "", ""
	}
	n, v, _ := ParsePythonMetadata(io.LimitReader(f, maxLineLength))
	return n, v
}

// splitDistName splits "name-1.2.3" (dist-info) or "name-1.2.3-py3.9"
// (egg-info); distribution names there have "-" replaced by "_".
func splitDistName(base string) (string, string) {
	parts := strings.SplitN(base, "-", 3)
	if len(parts) < 2 {
		return "", ""
	}
	return parts[0], parts[1]
}

// distroPython reports whether a path belongs to the distribution's Python
// under /usr/lib/python* or /usr/lib64/python* (its packages are scanned as
// OS packages).
func distroPython(path string) bool {
	p := filepath.ToSlash(path)
	return strings.HasPrefix(p, "/usr/lib/python") || strings.HasPrefix(p, "/usr/lib64/python")
}
