package appdeps

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"netio.patchman/internal/protocol"
)

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func copyTestdata(t *testing.T, name, dst string) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	write(t, dst, string(b))
}

func zipBytes(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		method := zip.Deflate
		if strings.HasSuffix(n, ".jar") {
			method = zip.Store // as Spring Boot stores nested jars
		}
		w, err := zw.CreateHeader(&zip.FileHeader{Name: n, Method: method})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(files[n]); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// buildJar returns a Spring Boot style jar: its own pom.properties, a
// shaded dependency, a nested jar with pom.properties and a nested jar
// without any.
func buildJar(t *testing.T) []byte {
	inner := zipBytes(t, map[string][]byte{
		"META-INF/MANIFEST.MF": []byte("Manifest-Version: 1.0\n"),
		"META-INF/maven/org.slf4j/slf4j-api/pom.properties": []byte(
			"#Created by Apache Maven 3.9.4\r\nartifactId=slf4j-api\r\ngroupId=org.slf4j\r\nversion=2.0.9\r\n"),
		"org/slf4j/Logger.class": []byte("cafebabe"),
	})
	noPom := zipBytes(t, map[string][]byte{"com/example/util/Util.class": []byte("cafebabe")})
	return zipBytes(t, map[string][]byte{
		"META-INF/MANIFEST.MF":                           []byte("Manifest-Version: 1.0\nMain-Class: org.springframework.boot.loader.JarLauncher\n"),
		"META-INF/maven/com.example/shop/pom.properties": []byte("version=1.4.0\ngroupId=com.example\nartifactId=shop\n"),
		"META-INF/maven/com.fasterxml.jackson.core/jackson-databind/pom.properties": []byte(
			"! shaded\ngroupId: com.fasterxml.jackson.core\nartifactId: jackson-databind\nversion: 2.15.2\n"),
		"META-INF/maven/com.example/shop/pom.xml": []byte("<project/>"),
		"BOOT-INF/lib/slf4j-api-2.0.9.jar":        inner,
		"BOOT-INF/lib/util-1.0.jar":               noPom,
		"BOOT-INF/classes/application.yml":        []byte("server:\n  port: 8080\n"),
	})
}

type found struct{ path, kind, eco string }

func TestScanTree(t *testing.T) {
	root := t.TempDir()
	p := func(rel string) string { return filepath.Join(root, filepath.FromSlash(rel)) }

	// PHP: composer.lock and installed.json in the same project: only installed.json.
	copyTestdata(t, "composer.lock", p("www/shop/composer.lock"))
	copyTestdata(t, "installed-v2.json", p("www/shop/vendor/composer/installed.json"))
	copyTestdata(t, "package-lock-v3.json", p("www/shop/vendor/twbs/bootstrap/package-lock.json")) // inside vendor: not reported
	// PHP: composer.lock alone.
	copyTestdata(t, "composer.lock", p("www/blog/composer.lock"))
	// npm, with a skipped node_modules and .git.
	copyTestdata(t, "package-lock-v2.json", p("www/shop/package-lock.json"))
	copyTestdata(t, "package-lock-v1.json", p("www/shop/node_modules/express/package-lock.json"))
	copyTestdata(t, "yarn-v1.lock", p("www/.git/yarn.lock"))
	write(t, p("www/empty/package-lock.json"), `{"lockfileVersion":3,"packages":{"":{"name":"empty"}}}`)
	write(t, p("www/broken/yarn.lock"), "") // empty: no packages, no problem
	write(t, p("www/broken/packages.lock.json"), "{\"dependencies\": [")
	write(t, p("www/broken/Pipfile.lock"), "{not json")
	// Python: requirements and a virtualenv.
	copyTestdata(t, "requirements.txt", p("srv/api/requirements-prod.txt"))
	write(t, p("srv/api/.venv/lib/python3.11/site-packages/flask-3.0.0.dist-info/METADATA"), "Name: Flask\nVersion: 3.0.0\n")
	write(t, p("srv/api/.venv/lib/python3.11/site-packages/flask/app.py"), "")
	write(t, p("srv/api/.venv/lib/python3.11/site-packages/flask/requirements.txt"), "nested==1.0\n") // not descended
	// Ruby, Rust, .NET.
	copyTestdata(t, "Gemfile.lock", p("srv/rails/Gemfile.lock"))
	copyTestdata(t, "Cargo.lock", p("srv/rust/Cargo.lock"))
	copyTestdata(t, "packages.lock.json", p("srv/dotnet/packages.lock.json"))
	copyTestdata(t, "app.deps.json", p("srv/dotnet/bin/Release/MyApp.deps.json"))
	// Go module cache and Python cache: skipped.
	copyTestdata(t, "Cargo.lock", p("home/u/go/pkg/mod/example.test/x@v1.0.0/Cargo.lock"))
	copyTestdata(t, "poetry.lock", p("home/u/.cache/pypoetry/poetry.lock"))
	// Java.
	jar := buildJar(t)
	write(t, p("opt/app/app.jar"), string(jar))
	write(t, p("opt/app/broken.war"), "not a zip")
	// Go: the running test binary.
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	bin, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	goBin := "opt/bin/tool"
	if runtime.GOOS == "windows" {
		goBin += ".exe"
	}
	if err := os.MkdirAll(filepath.Dir(p(goBin)), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p(goBin), bin, 0o755); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		// The same binary without an execute bit is not looked at.
		if err := os.WriteFile(p("opt/bin/tool.copy"), bin, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(t, p("opt/bin/script"), "#!/bin/sh\necho hello world, this is a long enough shell script to pass the size check\n")
	_ = os.Chmod(p("opt/bin/script"), 0o755)

	// Symbolic links are never followed, to directories or to files.
	outside := t.TempDir()
	copyTestdata(t, "yarn-v1.lock", filepath.Join(outside, "yarn.lock"))
	copyTestdata(t, "Gemfile.lock", filepath.Join(outside, "Gemfile.lock"))
	symlinks := os.Symlink(outside, p("www/linked")) == nil
	if symlinks {
		if err := os.MkdirAll(p("www/filelink"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(outside, "Gemfile.lock"), p("www/filelink/Gemfile.lock")); err != nil {
			t.Fatal(err)
		}
	} else {
		t.Log("symbolic links cannot be created here; that part is not tested")
	}

	got, problems := Scan(context.Background(), Options{Roots: []string{root, filepath.Join(root, "does-not-exist")}})

	want := []found{
		{"opt/app/app.jar", KindJavaArchive, protocol.EcoMaven},
		{goBin, KindGoBinary, protocol.EcoGo},
		{"srv/api/.venv/lib/python3.11/site-packages", KindSitePackages, protocol.EcoPyPI},
		{"srv/api/requirements-prod.txt", KindRequirements, protocol.EcoPyPI},
		{"srv/dotnet/bin/Release/MyApp.deps.json", KindDepsJSON, protocol.EcoNuGet},
		{"srv/dotnet/packages.lock.json", KindNuGetLock, protocol.EcoNuGet},
		{"srv/rails/Gemfile.lock", KindGemfileLock, protocol.EcoRubyGems},
		{"srv/rust/Cargo.lock", KindCargoLock, protocol.EcoCrates},
		{"www/blog/composer.lock", KindComposerLock, protocol.EcoPackagist},
		{"www/shop/package-lock.json", KindPackageLock, protocol.EcoNpm},
		{"www/shop/vendor/composer/installed.json", KindComposerInstalled, protocol.EcoPackagist},
	}
	for i := range want {
		want[i].path = p(want[i].path)
	}
	slices.SortFunc(want, func(a, b found) int { return strings.Compare(a.path, b.path) })
	var gotFound []found
	byPath := map[string]protocol.AppManifest{}
	for _, m := range got {
		gotFound = append(gotFound, found{m.Path, m.Kind, m.Ecosystem})
		byPath[m.Path] = m
	}
	if !slices.Equal(gotFound, want) {
		t.Errorf("manifests:\n got  %v\n want %v", gotFound, want)
	}
	if !slices.IsSortedFunc(got, func(a, b protocol.AppManifest) int { return strings.Compare(a.Path, b.Path) }) {
		t.Error("manifests not sorted by path")
	}

	// Two broken lock files: one problem each; nothing about the broken
	// archive, the empty yarn.lock or the shell script.
	if len(problems) != 2 || !strings.Contains(problems[0]+problems[1], "Pipfile.lock") || !strings.Contains(problems[0]+problems[1], "packages.lock.json") {
		t.Errorf("problems: %q", problems)
	}

	check := func(rel string, want ...string) {
		t.Helper()
		m, ok := byPath[p(rel)]
		if !ok {
			return
		}
		names := flat(m.Packages)
		for _, w := range want {
			if !slices.Contains(names, w) {
				t.Errorf("%s: no %q in %q", rel, w, names)
			}
		}
	}
	check("www/shop/vendor/composer/installed.json", "symfony/http-foundation 6.3.7")
	check("srv/api/.venv/lib/python3.11/site-packages", "Flask 3.0.0")
	check("opt/app/app.jar", "org.slf4j:slf4j-api 2.0.9", "com.example:shop 1.4.0")
	stdlib, _ := goToolchainVersion(runtime.Version())
	check(goBin, "stdlib "+stdlib)
	if m := byPath[p("srv/api/.venv/lib/python3.11/site-packages")]; len(m.Packages) != 1 {
		t.Errorf("site-packages: %v", m.Packages)
	}
}

func TestScanLimits(t *testing.T) {
	root := t.TempDir()
	for i := range 30 {
		write(t, filepath.Join(root, fmt.Sprintf("p%02d", i), "yarn.lock"), fmt.Sprintf("a@^1.0.%d:\n  version \"1.0.%d\"\n", i, i))
	}
	write(t, filepath.Join(root, "a", "b", "c", "d", "yarn.lock"), "deep@^1:\n  version \"1.0.0\"\n")

	t.Run("entries", func(t *testing.T) {
		got, problems := Scan(context.Background(), Options{Roots: []string{root}, MaxEntries: 10})
		if len(problems) != 1 || problems[0] != "entry limit reached (10)" {
			t.Errorf("problems: %q", problems)
		}
		if len(got) == 0 || len(got) > 5 {
			t.Errorf("%d manifests", len(got))
		}
	})
	t.Run("manifests", func(t *testing.T) {
		got, problems := Scan(context.Background(), Options{Roots: []string{root}, MaxManifests: 3})
		if len(got) != 3 || len(problems) != 1 || problems[0] != "manifest limit reached (3)" {
			t.Errorf("%d manifests, problems %q", len(got), problems)
		}
	})
	t.Run("depth", func(t *testing.T) {
		got, problems := Scan(context.Background(), Options{Roots: []string{root}, MaxDepth: 2})
		if len(got) != 30 || len(problems) != 0 {
			t.Errorf("%d manifests, problems %q", len(got), problems)
		}
		got, _ = Scan(context.Background(), Options{Roots: []string{root}, MaxDepth: 4})
		if len(got) != 31 {
			t.Errorf("%d manifests with depth 4", len(got))
		}
	})
	t.Run("context", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		got, problems := Scan(ctx, Options{Roots: []string{root}})
		if len(got) != 0 || len(problems) != 1 || problems[0] != "stopped: context canceled" {
			t.Errorf("%d manifests, problems %q", len(got), problems)
		}
	})
	t.Run("relative root", func(t *testing.T) {
		got, problems := Scan(context.Background(), Options{Roots: []string{"relative/dir"}})
		if len(got) != 0 || len(problems) != 1 || !strings.Contains(problems[0], "not an absolute path") {
			t.Errorf("%d manifests, problems %q", len(got), problems)
		}
	})
	t.Run("same root twice", func(t *testing.T) {
		got, _ := Scan(context.Background(), Options{Roots: []string{root, root + string(filepath.Separator)}})
		if len(got) != 31 {
			t.Errorf("%d manifests", len(got))
		}
	})
}

func TestScanRootIsSitePackages(t *testing.T) {
	root := filepath.Join(t.TempDir(), "dist-packages")
	write(t, filepath.Join(root, "six-1.16.0.dist-info", "METADATA"), "Name: six\nVersion: 1.16.0\n")
	got, problems := Scan(context.Background(), Options{Roots: []string{root}})
	if len(got) != 1 || got[0].Path != root || got[0].Kind != KindSitePackages || len(problems) != 0 {
		t.Errorf("got %+v, problems %q", got, problems)
	}
}

func TestDistroPython(t *testing.T) {
	for path, want := range map[string]bool{
		"/usr/lib/python3/dist-packages":              true,
		"/usr/lib64/python3.9/site-packages":          true,
		"/usr/local/lib/python3.11/dist-packages":     false,
		"/home/u/.local/lib/python3.11/site-packages": false,
	} {
		if got := distroPython(path); got != want {
			t.Errorf("distroPython(%q) = %v", path, got)
		}
	}
}

func TestSkipDir(t *testing.T) {
	for path, want := range map[string]bool{
		"/srv/app/node_modules":             true,
		"/srv/app/.git":                     true,
		"/home/u/go/pkg/mod":                true,
		"/home/u/.local/share/Trash":        true,
		"/media/disk/.Trash-1000":           true,
		"/srv/app/vendor":                   false,
		"/srv/app/pkg":                      false,
		"/home/u/.local/lib":                false,
		"/srv/app/bower_components":         true,
		"/srv/app/src/__pycache__":          true,
		"/opt/lost+found":                   true,
		"/srv/app/public/build/.cache":      true,
		"/srv/app/public/build/caches":      false,
		"/srv/app/public/build/.yarnrc":     false,
		"/srv/app/public/build/.yarn":       true,
		"/srv/app/public/build/.nuget":      true,
		"/srv/app/public/build/.gradle":     true,
		"/srv/app/public/build/.m2":         true,
		"/srv/app/public/build/.rustup":     true,
		"/srv/app/public/build/.ivy2":       true,
		"/srv/app/public/build/.npm":        true,
		"/srv/app/public/build/.pnpm-store": true,
		"/usr/lib/python3.11":               true,
		"/usr/lib64/python3.9":              true,
		"/usr/local/lib/python3.11":         false,
		"/usr/lib/node":                     false,
	} {
		path = filepath.FromSlash(path)
		if got := skipDir(filepath.Base(path), path); got != want {
			t.Errorf("skipDir(%q) = %v", path, got)
		}
	}
	if runtime.GOOS != "windows" && (!skipDir("proc", "/proc") || skipDir("proc", "/srv/proc")) {
		t.Error("virtual trees")
	}
}

func TestParseRoots(t *testing.T) {
	abs := func(s string) string {
		if runtime.GOOS == "windows" {
			return `C:\` + filepath.FromSlash(s)
		}
		return "/" + s
	}
	sep := string(os.PathListSeparator)
	in := " " + abs("srv/www") + sep + abs("opt/app/") + "\n" + abs("srv/www") + " ,relative/path," + abs("data/../data/x") + sep + sep + "\r\n"
	want := []string{abs("srv/www"), abs("opt/app"), abs("data/x")}
	if got := ParseRoots(in); !slices.Equal(got, want) {
		t.Errorf("ParseRoots(%q) = %q, want %q", in, got, want)
	}
	if got := ParseRoots(""); len(got) != 0 {
		t.Errorf("ParseRoots(\"\") = %q", got)
	}
}

func TestDefaultRoots(t *testing.T) {
	roots := DefaultRoots()
	if runtime.GOOS == "windows" {
		if !slices.Equal(roots, []string{`C:\inetpub`, `C:\ProgramData`}) {
			t.Errorf("roots %q", roots)
		}
		return
	}
	if len(roots) != 7 || roots[0] != "/var/www" {
		t.Errorf("roots %q", roots)
	}
	for _, r := range roots {
		if !filepath.IsAbs(r) {
			t.Errorf("relative root %q", r)
		}
	}
}
