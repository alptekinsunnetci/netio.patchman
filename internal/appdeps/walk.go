package appdeps

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"unicode/utf8"

	"netio.patchman/internal/protocol"
)

// skipDirNames are directories never descended into (lower case): version
// control, package caches, dependency trees without lock data, trash.
var skipDirNames = map[string]bool{
	".git": true, ".hg": true, ".svn": true, "node_modules": true, "bower_components": true, "__pycache__": true,
	".cache": true, ".npm": true, ".yarn": true, ".pnpm-store": true, ".cargo": true, ".rustup": true, ".m2": true,
	".gradle": true, ".ivy2": true, ".nuget": true, ".trash": true, "lost+found": true,
}

// textExtensions are file extensions that are never executables; files with
// them are not looked at as Go binaries (saves an lstat per file on unix).
var textExtensions = map[string]bool{
	".php": true, ".phtml": true, ".inc": true, ".js": true, ".mjs": true, ".cjs": true, ".ts": true, ".tsx": true,
	".jsx": true, ".vue": true, ".css": true, ".scss": true, ".less": true, ".sass": true, ".map": true, ".html": true,
	".htm": true, ".xml": true, ".json": true, ".yml": true, ".yaml": true, ".toml": true, ".ini": true, ".conf": true,
	".cfg": true, ".md": true, ".rst": true, ".txt": true, ".csv": true, ".log": true, ".sql": true, ".png": true,
	".jpg": true, ".jpeg": true, ".gif": true, ".svg": true, ".ico": true, ".webp": true, ".bmp": true, ".woff": true,
	".woff2": true, ".ttf": true, ".otf": true, ".eot": true, ".py": true, ".pyc": true, ".pyo": true, ".rb": true,
	".pl": true, ".pm": true, ".sh": true, ".bash": true, ".java": true, ".class": true, ".jar": true, ".war": true,
	".ear": true, ".go": true, ".c": true, ".h": true, ".cpp": true, ".hpp": true, ".rs": true, ".po": true,
	".mo": true, ".pot": true, ".lock": true, ".gz": true, ".tgz": true, ".bz2": true, ".xz": true, ".zst": true,
	".zip": true, ".tar": true, ".7z": true, ".rar": true, ".pdf": true, ".doc": true, ".docx": true, ".xls": true,
	".xlsx": true, ".mp3": true, ".mp4": true, ".wav": true, ".avi": true, ".mov": true, ".twig": true, ".tpl": true,
	".phar": true, ".swp": true, ".bak": true, ".pem": true, ".crt": true, ".key": true,
}

// Scan walks the roots and returns the manifests found, sorted by Path, and
// non-fatal problems (at most 20 short English strings, e.g. a root that
// cannot be read, an entry or manifest limit reached, a deadline). It stops
// when ctx ends and returns what it has.
func Scan(ctx context.Context, o Options) ([]protocol.AppManifest, []string) {
	if len(o.Roots) == 0 {
		o.Roots = DefaultRoots()
	}
	if o.MaxDepth <= 0 {
		o.MaxDepth = defaultMaxDepth
	}
	if o.MaxEntries <= 0 {
		o.MaxEntries = defaultMaxEntries
	}
	if o.MaxManifests <= 0 {
		o.MaxManifests = protocol.MaxAppManifests
	}
	w := &walker{ctx: ctx, o: o, seen: map[string]bool{}, roots: map[string]bool{}}
	for _, root := range o.Roots {
		if w.stopped || w.ctxDone() {
			break
		}
		w.walkRoot(root)
	}
	slices.SortFunc(w.out, func(a, b protocol.AppManifest) int { return strings.Compare(a.Path, b.Path) })
	return w.out, w.problems
}

type walker struct {
	ctx      context.Context
	o        Options
	entries  int
	problems []string
	stopped  bool
	out      []protocol.AppManifest
	seen     map[string]bool // manifest paths
	roots    map[string]bool // roots walked

	root     string // current root
	rootDev  uint64
	checkDev bool
}

// problem records a non-fatal problem; one slot stays free for the reason
// the scan stopped.
func (w *walker) problem(msg string) {
	if len(w.problems) < maxProblems-1 {
		w.problems = append(w.problems, shorten(msg))
	}
}

// stop ends the scan with a reason.
func (w *walker) stop(msg string) {
	if !w.stopped {
		w.stopped = true
		w.problems = append(w.problems, shorten(msg))
	}
}

func (w *walker) ctxDone() bool {
	if err := w.ctx.Err(); err != nil {
		w.stop("stopped: " + err.Error())
		return true
	}
	return false
}

func shorten(s string) string {
	if len(s) <= maxProblemLength {
		return s
	}
	s = s[:maxProblemLength]
	for !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s + "..."
}

// errText is the cause of a path error without the operation, e.g.
// "permission denied".
func errText(err error) string {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err.Error()
	}
	return err.Error()
}

func (w *walker) walkRoot(root string) {
	if !filepath.IsAbs(root) {
		w.problem("root is not an absolute path: " + root)
		return
	}
	root = filepath.Clean(root)
	fi, err := os.Lstat(root)
	if err == nil && fi.Mode()&fs.ModeSymlink != 0 {
		// A configured root may be a link (e.g. /home -> /var/home); inside
		// the tree no link is followed.
		var resolved string
		if resolved, err = filepath.EvalSymlinks(root); err == nil {
			root = resolved
			fi, err = os.Lstat(root)
		}
	}
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			w.problem(fmt.Sprintf("cannot read %s: %s", root, errText(err)))
		}
		return
	}
	if w.roots[root] {
		return
	}
	w.roots[root] = true
	w.root = root
	w.rootDev, w.checkDev = deviceOf(fi)
	_ = filepath.WalkDir(root, w.visit)
}

func (w *walker) visit(path string, d fs.DirEntry, err error) error {
	if w.stopped {
		return filepath.SkipAll
	}
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			w.problem(fmt.Sprintf("cannot read %s: %s", path, errText(err)))
		}
		return nil
	}
	w.entries++
	if w.entries > w.o.MaxEntries {
		w.stop(fmt.Sprintf("entry limit reached (%d)", w.o.MaxEntries))
		return filepath.SkipAll
	}
	if w.entries%1000 == 0 && w.ctxDone() {
		return filepath.SkipAll
	}
	if d.IsDir() {
		return w.dir(path, d)
	}
	if d.Type().IsRegular() { // never symbolic links, devices, pipes or sockets
		w.file(path, d)
	}
	if w.stopped {
		return filepath.SkipAll
	}
	return nil
}

func (w *walker) dir(path string, d fs.DirEntry) error {
	if path != w.root {
		if skipDir(d.Name(), path) || depthBelow(w.root, path) > w.o.MaxDepth {
			return filepath.SkipDir
		}
		if w.checkDev {
			// Stay on the root's file system: network mounts can hang.
			if info, err := d.Info(); err == nil {
				if dev, ok := deviceOf(info); ok && dev != w.rootDev {
					return filepath.SkipDir
				}
			}
		}
	}
	switch strings.ToLower(d.Name()) {
	case "site-packages", "dist-packages":
		if !distroPython(path) {
			pkgs, n, err := readSitePackages(path)
			w.entries += n
			if err != nil {
				w.problem(fmt.Sprintf("cannot read %s: %s", path, errText(err)))
			} else {
				w.add(path, KindSitePackages, pkgs)
			}
			if w.entries > w.o.MaxEntries {
				w.stop(fmt.Sprintf("entry limit reached (%d)", w.o.MaxEntries))
			}
		}
		return filepath.SkipDir
	case "vendor":
		// A Composer vendor directory: installed.json is what is installed;
		// lock files of the packages inside describe their development.
		installed := filepath.Join(path, "composer", "installed.json")
		if isRegular(installed) {
			w.parseFile(installed, KindComposerInstalled)
			return filepath.SkipDir
		}
	}
	return nil
}

func (w *walker) file(path string, d fs.DirEntry) {
	if kind := KindOf(path); kind != "" {
		if kind == KindComposerLock && isRegular(filepath.Join(filepath.Dir(path), "vendor", "composer", "installed.json")) {
			return // the installed packages are reported instead
		}
		w.parseFile(path, kind)
		return
	}
	name := d.Name()
	ext := strings.ToLower(filepath.Ext(name))
	if runtime.GOOS == "windows" {
		if ext != ".exe" {
			return
		}
	} else if textExtensions[ext] {
		return
	}
	info, err := d.Info()
	if err != nil || info.Size() < 64 || info.Size() > maxGoBinarySize {
		return
	}
	if runtime.GOOS != "windows" && info.Mode()&0o111 == 0 {
		return
	}
	w.parseFile(path, KindGoBinary)
}

// parseFile opens a regular file (never through a symbolic link on unix),
// parses it and adds the manifest.
func (w *walker) parseFile(path, kind string) {
	f, err := openRegular(path)
	if err != nil {
		if errors.Is(err, fs.ErrPermission) {
			w.problem(fmt.Sprintf("cannot read %s: %s", path, errText(err)))
		}
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > sizeLimit(kind) {
		return
	}
	if kind == KindGoBinary && !executableMagic(f) {
		return
	}
	pkgs, err := parse(w.ctx, kind, f, info.Size())
	if w.ctxDone() {
		return
	}
	if err != nil {
		// Most executables are not Go programs and archives may hold no
		// Maven data: only lock file errors are worth a problem.
		if kind != KindGoBinary && kind != KindJavaArchive {
			w.problem(fmt.Sprintf("cannot parse %s: %v", path, err))
		}
		return
	}
	w.add(path, kind, pkgs)
}

// add keeps a manifest with at least one valid package.
func (w *walker) add(path, kind string, pkgs []protocol.AppPackage) {
	if len(pkgs) == 0 || w.seen[path] {
		return
	}
	m := protocol.CleanApps([]protocol.AppManifest{{Path: path, Ecosystem: Ecosystem(kind), Kind: kind, Packages: pkgs}})
	if len(m) == 0 || len(m[0].Packages) == 0 {
		return
	}
	if len(w.out) >= w.o.MaxManifests {
		w.stop(fmt.Sprintf("manifest limit reached (%d)", w.o.MaxManifests))
		return
	}
	w.seen[path] = true
	w.out = append(w.out, m[0])
}

func sizeLimit(kind string) int64 {
	switch kind {
	case KindGoBinary:
		return maxGoBinarySize
	case KindJavaArchive:
		return maxArchiveSize
	}
	return maxTextSize
}

func skipDir(name, path string) bool {
	lower := strings.ToLower(name)
	if skipDirNames[lower] || strings.HasPrefix(lower, ".trash-") {
		return true
	}
	p := filepath.ToSlash(path)
	return strings.HasSuffix(p, "/pkg/mod") || strings.HasSuffix(p, "/.local/share/Trash") || virtualDir(path) || distroPython(path)
}

// depthBelow returns how many directory levels path is below root.
func depthBelow(root, path string) int {
	sep := string(filepath.Separator)
	rel := strings.TrimPrefix(strings.TrimPrefix(path, root), sep)
	if rel == "" {
		return 0
	}
	return strings.Count(rel, sep) + 1
}

// isRegular reports whether path is a regular file, not following a final
// symbolic link.
func isRegular(path string) bool {
	fi, err := os.Lstat(path)
	return err == nil && fi.Mode().IsRegular()
}
