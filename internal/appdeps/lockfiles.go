package appdeps

import (
	"encoding/json"
	"io"
	"regexp"
	"strings"

	"netio.patchman/internal/protocol"
)

// gemSpecRE matches a spec line indented by exactly four spaces:
// "    name (1.2.3)" or "    name (1.2.3-x86_64-linux)".
var gemSpecRE = regexp.MustCompile(`^    ([^ ()]+) \(([^ ()]+)\)$`)

// ParseGemfileLock reads the specs of the GEM and GIT sections of
// Gemfile.lock (PATH sections are local code). A platform suffix
// ("1.13.10-x86_64-linux") is removed.
func ParseGemfileLock(r io.Reader) ([]protocol.AppPackage, error) {
	sc := lineScanner(r)
	set := pkgSet{}
	section, specs := "", false
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), " \t")
		if line == "" {
			continue
		}
		if line[0] != ' ' {
			section, specs = line, false
			continue
		}
		if indentOf(line) == 2 {
			specs = strings.TrimSpace(line) == "specs:"
			continue
		}
		if !specs || (section != "GEM" && section != "GIT") {
			continue
		}
		if m := gemSpecRE.FindStringSubmatch(line); m != nil {
			v, _, _ := strings.Cut(m[2], "-")
			set.add(m[1], v)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return set.list(), nil
}

// ParseCargoLock reads the [[package]] tables of Cargo.lock that come from a
// registry; path and workspace packages have no source and are skipped.
func ParseCargoLock(r io.Reader) ([]protocol.AppPackage, error) {
	tables, err := tomlArrayTables(r, "package")
	if err != nil {
		return nil, err
	}
	set := pkgSet{}
	for _, t := range tables {
		if strings.HasPrefix(t["source"], "registry+") {
			set.add(t["name"], t["version"])
		}
	}
	return set.list(), nil
}

// ParseNuGetLock reads packages.lock.json: dependencies per target framework,
// the resolved version of every package; project references are skipped.
func ParseNuGetLock(r io.Reader) ([]protocol.AppPackage, error) {
	dec := json.NewDecoder(textReader(r))
	set := pkgSet{}
	err := eachKey(dec, func(key string) error {
		if key != "dependencies" {
			return skipValue(dec)
		}
		return eachKey(dec, func(string) error { // target framework
			return eachKey(dec, func(name string) error {
				var e struct {
					Type     string `json:"type"`
					Resolved string `json:"resolved"`
				}
				if ok, err := decodeLenient(dec, &e); !ok {
					return err
				}
				if !strings.EqualFold(e.Type, "Project") {
					set.add(name, e.Resolved)
				}
				return nil
			})
		})
	})
	if err != nil {
		return nil, err
	}
	return set.list(), nil
}

// ParseDepsJSON reads the "libraries" of a .NET *.deps.json file; only
// entries of type "package" (from NuGet) count, not the project, runtime
// packs or reference assemblies.
func ParseDepsJSON(r io.Reader) ([]protocol.AppPackage, error) {
	dec := json.NewDecoder(textReader(r))
	set := pkgSet{}
	err := eachKey(dec, func(key string) error {
		if key != "libraries" {
			return skipValue(dec)
		}
		return eachKey(dec, func(lib string) error {
			var e struct {
				Type string `json:"type"`
			}
			if ok, err := decodeLenient(dec, &e); !ok {
				return err
			}
			i := strings.LastIndexByte(lib, '/')
			if e.Type == "package" && i > 0 {
				set.add(lib[:i], lib[i+1:])
			}
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	return set.list(), nil
}
