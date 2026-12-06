// Package appdeps finds the application dependencies installed on a server:
// lock files, installed package metadata, Go binaries and Java archives. The
// agent reports them as protocol.AppManifest values and the server matches
// them against OSV.dev. Nothing here prints or logs; problems are returned as
// short English strings.
package appdeps

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"netio.patchman/internal/protocol"
)

// Manifest kinds (protocol.AppManifest.Kind).
const (
	KindComposerLock      = "composer.lock"
	KindComposerInstalled = "composer-installed"
	KindPackageLock       = "package-lock.json"
	KindYarnLock          = "yarn.lock"
	KindPnpmLock          = "pnpm-lock.yaml"
	KindPoetryLock        = "poetry.lock"
	KindPipfileLock       = "Pipfile.lock"
	KindRequirements      = "requirements.txt"
	KindSitePackages      = "python-site-packages"
	KindGemfileLock       = "Gemfile.lock"
	KindCargoLock         = "Cargo.lock"
	KindNuGetLock         = "packages.lock.json"
	KindDepsJSON          = "deps.json"
	KindGoBinary          = "go-binary"
	KindJavaArchive       = "java-archive"
)

var ecosystems = map[string]string{
	KindComposerLock:      protocol.EcoPackagist,
	KindComposerInstalled: protocol.EcoPackagist,
	KindPackageLock:       protocol.EcoNpm,
	KindYarnLock:          protocol.EcoNpm,
	KindPnpmLock:          protocol.EcoNpm,
	KindPoetryLock:        protocol.EcoPyPI,
	KindPipfileLock:       protocol.EcoPyPI,
	KindRequirements:      protocol.EcoPyPI,
	KindSitePackages:      protocol.EcoPyPI,
	KindGemfileLock:       protocol.EcoRubyGems,
	KindCargoLock:         protocol.EcoCrates,
	KindNuGetLock:         protocol.EcoNuGet,
	KindDepsJSON:          protocol.EcoNuGet,
	KindGoBinary:          protocol.EcoGo,
	KindJavaArchive:       protocol.EcoMaven,
}

// Ecosystem returns the OSV ecosystem of a manifest kind, "" for an unknown
// kind.
func Ecosystem(kind string) string { return ecosystems[kind] }

// Limits.
const (
	defaultMaxDepth   = 12
	defaultMaxEntries = 1_000_000
	maxProblems       = 20
	maxProblemLength  = 300
	maxTextSize       = 64 << 20  // lock files and JSON metadata
	maxGoBinarySize   = 256 << 20 // Go executables
	maxArchiveSize    = 512 << 20 // jar, war, ear
	maxNestedSize     = 64 << 20  // an archive inside an archive, read into memory
	maxSetSize        = 50_000    // distinct packages kept per manifest while parsing
	maxLineLength     = 4 << 20
)

// Options limits a scan. Zero values mean the defaults in brackets.
type Options struct {
	Roots        []string // absolute directories to walk [DefaultRoots()]
	MaxDepth     int      // directory depth below a root [12]
	MaxEntries   int      // directory entries visited in total [1_000_000]
	MaxManifests int      // [protocol.MaxAppManifests]
}

// DefaultRoots returns the default directories for runtime.GOOS:
// Linux and other unix: /var/www, /srv, /opt, /home, /usr/local/bin,
// /usr/local/lib, /usr/local/share; Windows: C:\inetpub, C:\ProgramData.
func DefaultRoots() []string {
	if runtime.GOOS == "windows" {
		return []string{`C:\inetpub`, `C:\ProgramData`}
	}
	return []string{"/var/www", "/srv", "/opt", "/home", "/usr/local/bin", "/usr/local/lib", "/usr/local/share"}
}

// ParseRoots splits a PATCHMAN_APP_PATHS value: entries separated by
// os.PathListSeparator, newline or comma, trimmed; only absolute paths are
// kept, cleaned and without duplicates.
func ParseRoots(s string) []string {
	var out []string
	seen := map[string]bool{}
	fields := strings.FieldsFunc(s, func(r rune) bool { return r == os.PathListSeparator || r == '\n' || r == ',' })
	for _, f := range fields {
		f = strings.TrimSpace(f)
		if f == "" || !filepath.IsAbs(f) {
			continue
		}
		f = filepath.Clean(f)
		if !seen[f] {
			seen[f] = true
			out = append(out, f)
		}
	}
	return out
}

// KindOf returns the manifest kind of a file from its name (and, for
// Composer's installed.json, its parent directory), "" when the name matches
// no format. Go binaries and Python site-packages directories are not
// recognized by name.
func KindOf(path string) string {
	name := strings.ToLower(filepath.Base(path))
	switch name {
	case "composer.lock":
		return KindComposerLock
	case "installed.json":
		if strings.EqualFold(filepath.Base(filepath.Dir(path)), "composer") {
			return KindComposerInstalled
		}
		return ""
	case "package-lock.json", "npm-shrinkwrap.json":
		return KindPackageLock
	case "yarn.lock":
		return KindYarnLock
	case "pnpm-lock.yaml":
		return KindPnpmLock
	case "poetry.lock":
		return KindPoetryLock
	case "pipfile.lock":
		return KindPipfileLock
	case "gemfile.lock", "gems.locked":
		return KindGemfileLock
	case "cargo.lock":
		return KindCargoLock
	case "packages.lock.json":
		return KindNuGetLock
	}
	switch {
	case strings.HasPrefix(name, "requirements") && strings.HasSuffix(name, ".txt"):
		return KindRequirements
	case len(name) > len(".deps.json") && strings.HasSuffix(name, ".deps.json"):
		return KindDepsJSON
	}
	switch filepath.Ext(name) {
	case ".jar", ".war", ".ear":
		return KindJavaArchive
	}
	return ""
}

// Parse reads the packages of one manifest file of the given kind. Every
// kind but KindSitePackages (a directory, see ParseSitePackages) is a file.
func Parse(kind string, r io.ReaderAt, size int64) ([]protocol.AppPackage, error) {
	return parse(context.Background(), kind, r, size)
}

func parse(ctx context.Context, kind string, r io.ReaderAt, size int64) ([]protocol.AppPackage, error) {
	text := io.NewSectionReader(r, 0, size)
	switch kind {
	case KindComposerLock:
		return ParseComposerLock(text)
	case KindComposerInstalled:
		return ParseComposerInstalled(text)
	case KindPackageLock:
		return ParsePackageLock(text)
	case KindYarnLock:
		return ParseYarnLock(text)
	case KindPnpmLock:
		return ParsePnpmLock(text)
	case KindPoetryLock:
		return ParsePoetryLock(text)
	case KindPipfileLock:
		return ParsePipfileLock(text)
	case KindRequirements:
		return ParseRequirements(text)
	case KindGemfileLock:
		return ParseGemfileLock(text)
	case KindCargoLock:
		return ParseCargoLock(text)
	case KindNuGetLock:
		return ParseNuGetLock(text)
	case KindDepsJSON:
		return ParseDepsJSON(text)
	case KindGoBinary:
		return ParseGoBinary(r)
	case KindJavaArchive:
		return parseJavaArchive(ctx, r, size)
	}
	return nil, fmt.Errorf("unknown manifest kind %q", kind)
}

// pkgSet collects distinct packages of one manifest.
type pkgSet map[protocol.AppPackage]struct{}

func (s pkgSet) add(name, version string) {
	name, version = strings.TrimSpace(name), strings.TrimSpace(version)
	if name == "" || version == "" || len(s) >= maxSetSize {
		return
	}
	s[protocol.AppPackage{Name: name, Version: version}] = struct{}{}
}

// list returns the packages sorted by name, then version.
func (s pkgSet) list() []protocol.AppPackage {
	out := make([]protocol.AppPackage, 0, len(s))
	for p := range s {
		out = append(out, p)
	}
	slices.SortFunc(out, func(a, b protocol.AppPackage) int {
		if c := strings.Compare(a.Name, b.Name); c != 0 {
			return c
		}
		return strings.Compare(a.Version, b.Version)
	})
	return out
}

// trimV removes a leading "v" from a version that continues with a digit.
func trimV(v string) string {
	if len(v) > 1 && (v[0] == 'v' || v[0] == 'V') && v[1] >= '0' && v[1] <= '9' {
		return v[1:]
	}
	return v
}

// unquote removes one pair of matching surrounding quotes.
func unquote(s string) string {
	if len(s) >= 2 && (s[0] == '"' || s[0] == '\'') && s[len(s)-1] == s[0] {
		return s[1 : len(s)-1]
	}
	return s
}

// indentOf counts the leading spaces of a line.
func indentOf(line string) int {
	return len(line) - len(strings.TrimLeft(line, " "))
}

// textReader buffers r and drops a UTF-8 byte order mark.
func textReader(r io.Reader) *bufio.Reader {
	br := bufio.NewReaderSize(r, 64<<10)
	if b, err := br.Peek(3); err == nil && bytes.Equal(b, []byte{0xEF, 0xBB, 0xBF}) {
		_, _ = br.Discard(3)
	}
	return br
}

// lineScanner reads lines of a text manifest (CRLF tolerated).
func lineScanner(r io.Reader) *bufio.Scanner {
	sc := bufio.NewScanner(textReader(r))
	sc.Buffer(make([]byte, 0, 64<<10), maxLineLength)
	return sc
}
