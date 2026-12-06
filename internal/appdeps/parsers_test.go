package appdeps

import (
	"io"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"testing"

	"netio.patchman/internal/protocol"
)

// pkgs lists expected packages as "name version".
func pkgs(pairs ...string) []string { return pairs }

func flat(ps []protocol.AppPackage) []string {
	out := make([]string, 0, len(ps))
	for _, p := range ps {
		out = append(out, p.Name+" "+p.Version)
	}
	return out
}

func TestParsersTestdata(t *testing.T) {
	tests := []struct {
		file  string
		parse func(io.Reader) ([]protocol.AppPackage, error)
		want  []string
	}{
		{"package-lock-v1.json", ParsePackageLock, pkgs(
			"accepts 1.3.8", "debug 2.6.9", "debug 4.3.4", "express 4.17.1", "ms 2.0.0", "ms 2.1.2", "string-width 4.2.3")},
		{"package-lock-v2.json", ParsePackageLock, pkgs(
			"@babel/runtime 7.23.2", "axios 1.6.0", "form-data 4.0.0", "fsevents 2.3.3", "lodash 4.17.21",
			"regenerator-runtime 0.14.0", "string-width 4.2.3")},
		{"package-lock-v3.json", ParsePackageLock, pkgs(
			"@aws-sdk/client-s3 3.450.0", "@smithy/types 2.12.0", "@smithy/types 2.5.0", "express 4.18.2")},
		{"yarn-v1.lock", ParseYarnLock, pkgs(
			"@babel/code-frame 7.12.13", "@types/node 20.8.10", "lodash 4.17.21", "string-width 4.2.3")},
		{"yarn-berry.lock", ParseYarnLock, pkgs(
			"@babel/code-frame 7.22.13", "lodash 4.17.21", "resolve 1.22.8", "string-width 4.2.3")},
		{"pnpm-v5.yaml", ParsePnpmLock, pkgs(
			"@babel/runtime 7.23.2", "react 17.0.2", "react-dom 17.0.2", "string_decoder 1.3.0")},
		{"pnpm-v6.yaml", ParsePnpmLock, pkgs("@babel/core 7.23.2", "react 18.2.0", "react-dom 18.2.0")},
		{"pnpm-v9.yaml", ParsePnpmLock, pkgs("@babel/core 7.24.0", "react 18.3.1", "react-dom 18.3.1")},
		{"composer.lock", ParseComposerLock, pkgs(
			"guzzlehttp/guzzle 7.8.0", "monolog/monolog 2.9.1", "symfony/polyfill-ctype 1.28.0")},
		{"installed-v1.json", ParseComposerInstalled, pkgs("laravel/framework 5.8.38", "nesbot/carbon 1.39.1")},
		{"installed-v2.json", ParseComposerInstalled, pkgs(
			"doctrine/inflector 2.0.8", "phpunit/phpunit 10.4.2", "symfony/http-foundation 6.3.7")},
		{"poetry.lock", ParsePoetryLock, pkgs("Django 4.2.6", "certifi 2023.7.22", "requests 2.31.0")},
		{"Pipfile.lock", ParsePipfileLock, pkgs("flask 3.0.0", "jinja2 3.1.2")},
		{"requirements.txt", ParseRequirements, pkgs(
			"Django 4.2.6", "PyYAML 6.0.1", "cryptography 41.0.5", "gunicorn 21.2.0", "requests 2.31.0",
			"urllib3 1.26.18", "whitenoise 6.6.0")},
		{"Gemfile.lock", ParseGemfileLock, pkgs(
			"actionpack 7.0.8", "activesupport 7.0.8", "bcrypt 3.1.19", "devise 4.9.3", "nokogiri 1.15.4", "rack 2.2.8",
			"sqlite3 1.6.8")},
		{"Cargo.lock", ParseCargoLock, pkgs("addr2line 0.21.0", "openssl 0.10.57", "serde 1.0.190")},
		{"packages.lock.json", ParseNuGetLock, pkgs(
			"Newtonsoft.Json 13.0.1", "System.Text.Encodings.Web 4.7.2", "runtime.linux-x64.Microsoft.NETCore.DotNetAppHost 6.0.0")},
		{"app.deps.json", ParseDepsJSON, pkgs("Microsoft.Data.SqlClient 5.1.1", "Serilog 3.0.1")},
	}
	for _, tt := range tests {
		t.Run(tt.file, func(t *testing.T) {
			f, err := os.Open(filepath.Join("testdata", tt.file))
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			got, err := tt.parse(f)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if !slices.Equal(flat(got), tt.want) {
				t.Errorf("got  %q\nwant %q", flat(got), tt.want)
			}
			// What the parsers return passes the protocol validation unchanged.
			kind := KindOf(tt.file)
			if strings.HasPrefix(tt.file, "installed-") {
				kind = KindComposerInstalled
			}
			if strings.HasPrefix(tt.file, "pnpm-") {
				kind = KindPnpmLock
			}
			if strings.HasPrefix(tt.file, "yarn-") {
				kind = KindYarnLock
			}
			if strings.HasPrefix(tt.file, "package-lock-") {
				kind = KindPackageLock
			}
			m := protocol.CleanApps([]protocol.AppManifest{{Path: "/x/" + tt.file, Ecosystem: Ecosystem(kind), Kind: kind, Packages: got}})
			if len(m) != 1 || len(m[0].Packages) != len(got) {
				t.Errorf("CleanApps dropped packages or the manifest (kind %q): %+v", kind, m)
			}
		})
	}
}

func TestParsersInline(t *testing.T) {
	tests := []struct {
		name  string
		parse func(io.Reader) ([]protocol.AppPackage, error)
		in    string
		want  []string
	}{
		{"lock v1 nested dev and alias", ParsePackageLock, `{"lockfileVersion":1,"dependencies":{
			"a":{"version":"1.0.0","dependencies":{"b":{"version":"2.0.0","dev":true},"c":{"version":"3.0.0"}}},
			"x":{"version":"npm:@scope/real@4.0.0"}}}`, pkgs("@scope/real 4.0.0", "a 1.0.0", "c 3.0.0")},
		{"lock empty packages", ParsePackageLock, `{"lockfileVersion":3,"packages":{"":{"name":"p","version":"1.0.0"}}}`, nil},
		{"lock null packages", ParsePackageLock, `{"lockfileVersion":3,"packages":null}`, nil},
		{"lock BOM and CRLF", ParsePackageLock, bom + "{\r\n\"packages\": {\r\n\"node_modules/a\": {\"version\": \"1.0.0\"}\r\n}\r\n}\r\n", pkgs("a 1.0.0")},
		{"yarn v1 CRLF unquoted", ParseYarnLock, "# yarn lockfile v1\r\n\r\nleft-pad@^1.3.0:\r\n  version \"1.3.0\"\r\n", pkgs("left-pad 1.3.0")},
		{"yarn berry scoped alias", ParseYarnLock, "__metadata:\n  version: 8\n\n\"alias@npm:@scope/pkg@^2\":\n  version: 2.1.0\n  resolution: \"@scope/pkg@npm:2.1.0\"\n",
			pkgs("@scope/pkg 2.1.0")},
		{"yarn v1 github shorthand", ParseYarnLock, "pkg@user/repo#v1:\n  version \"1.0.0\"\n", nil},
		{"pnpm unknown version v6 keys", ParsePnpmLock, "packages:\n\n  /a@1.0.0:\n    resolution: {}\n  /@s/b@2.0.0(c@1.0.0)(d@2.0.0):\n    resolution: {}\n",
			pkgs("@s/b 2.0.0", "a 1.0.0")},
		{"pnpm unknown version v5 keys", ParsePnpmLock, "packages:\n  /a/1.0.0:\n    dev: false\n  /@s/b/2.0.0_c@1.0.0:\n    dev: false\n",
			pkgs("@s/b 2.0.0", "a 1.0.0")},
		{"pnpm v5 name starting with digit", ParsePnpmLock, "lockfileVersion: 5.3\npackages:\n  /7zip-bin/5.1.1:\n    dev: false\n", pkgs("7zip-bin 5.1.1")},
		{"composer installed object without packages", ParseComposerInstalled, `{"dev":false}`, nil},
		{"composer lock dev-only", ParseComposerLock, `{"packages":[],"packages-dev":[{"name":"a/b","version":"1.0.0"}]}`, nil},
		{"poetry sub-array and inline", ParsePoetryLock, "[[package]]\nname = \"a\"\nversion = \"1.0\"\nextras = { x = [\n\"y\",\n] }\n\n[[package.files]]\nfile = \"a.whl\"\n\n[[package]]\nname=\"b\"\nversion=\"2.0\"\n",
			pkgs("a 1.0", "b 2.0")},
		{"poetry git source", ParsePoetryLock, "[[package]]\nname = \"a\"\nversion = \"1.0\"\n\n[package.source]\ntype = \"git\"\nurl = \"https://example.test/a.git\"\n", nil},
		{"pipfile wildcard", ParsePipfileLock, `{"default":{"a":{"version":"*"},"b":{"version":"===1.0"}}}`, pkgs("b 1.0")},
		{"requirements edge cases", ParseRequirements, strings.Join([]string{
			"a==1.0",
			"b == 2.0 --hash=sha256:abc",
			"c[x]==3.0;python_version<'3.9'",
			"d==4.0 # comment",
			"e==5.0#egg=not-a-comment",
			"#f==6.0",
			"  # g==7.0",
			"h==8.0, !=8.1",
			"i!=9.0",
			"j==1.0.post1",
			"k==2!1.0",
			"l==1.0+local.1",
			"m==",
			"--requirement other.txt",
			"n==1.0 \\",
			"  --hash=sha256:def",
			"git+https://example.test/o.git@v1#egg=o",
		}, "\n"), pkgs("a 1.0", "b 2.0", "c 3.0", "d 4.0", "j 1.0.post1", "k 2!1.0", "l 1.0+local.1", "n 1.0")},
		{"gemfile only gem section", ParseGemfileLock, "PATH\n  remote: .\n  specs:\n    app (1.0.0)\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n    rake (13.1.0)\n      dep (>= 1)\n\nDEPENDENCIES\n  rake\n",
			pkgs("rake 13.1.0")},
		{"cargo multi-line string", ParseCargoLock, "[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n[[package]]\nname = \"b\"\nversion = \"2.0.0\"\n", pkgs("a 1.0.0")},
		{"nuget project only", ParseNuGetLock, `{"version":1,"dependencies":{"net8.0":{"P":{"type":"Project"}}}}`, nil},
		{"deps.json no libraries", ParseDepsJSON, `{"targets":{}}`, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tt.parse(strings.NewReader(tt.in))
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if !slices.Equal(flat(got), tt.want) && !(len(got) == 0 && len(tt.want) == 0) {
				t.Errorf("got  %q\nwant %q", flat(got), tt.want)
			}
		})
	}
}

func TestParsersRejectMalformed(t *testing.T) {
	for name, parse := range map[string]func(io.Reader) ([]protocol.AppPackage, error){
		"package-lock": ParsePackageLock, "composer.lock": ParseComposerLock, "installed.json": ParseComposerInstalled,
		"Pipfile.lock": ParsePipfileLock, "packages.lock.json": ParseNuGetLock, "deps.json": ParseDepsJSON,
	} {
		for _, in := range []string{"", "[1,2", `{"packages": [`, `"text"`, `{"a":}`, `{"packages": {"x": {"version": "1.0"}`} {
			if _, err := parse(strings.NewReader(in)); err == nil {
				t.Errorf("%s(%q): no error", name, in)
			}
		}
	}
}

func TestParsePythonMetadata(t *testing.T) {
	f, err := os.Open(filepath.Join("testdata", "METADATA"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	name, version, err := ParsePythonMetadata(f)
	if err != nil || name != "charset-normalizer" || version != "3.3.2" {
		t.Errorf("got %q %q %v", name, version, err)
	}
	name, version, _ = ParsePythonMetadata(strings.NewReader("Metadata-Version: 1.0\r\nname: Foo\r\nSummary: x\r\n  folded\r\nVERSION: 0.1\r\n"))
	if name != "Foo" || version != "0.1" {
		t.Errorf("got %q %q", name, version)
	}
}

func TestParseSitePackages(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "requests-2.31.0.dist-info", "METADATA"), "Metadata-Version: 2.1\nName: requests\nVersion: 2.31.0\n\nbody\n")
	write(t, filepath.Join(dir, "typing_extensions-4.8.0.dist-info", "RECORD"), "") // no METADATA: name from the directory
	write(t, filepath.Join(dir, "setuptools-68.0.0-py3.11.egg-info", "PKG-INFO"), "Name: setuptools\nVersion: 68.0.0\n")
	write(t, filepath.Join(dir, "six-1.16.0-py3.11.egg-info"), "Metadata-Version: 1.1\nName: six\nVersion: 1.16.0\n")
	write(t, filepath.Join(dir, "requests", "__init__.py"), "")
	write(t, filepath.Join(dir, "distutils-precedence.pth"), "")
	got, err := ParseSitePackages(dir)
	if err != nil {
		t.Fatal(err)
	}
	want := pkgs("requests 2.31.0", "setuptools 68.0.0", "six 1.16.0", "typing_extensions 4.8.0")
	if !slices.Equal(flat(got), want) {
		t.Errorf("got  %q\nwant %q", flat(got), want)
	}
}

func TestGoToolchainVersion(t *testing.T) {
	for in, want := range map[string]string{
		"go1.22.1":                "1.22.1",
		"go1.20":                  "1.20.0",
		"go1.21rc2":               "1.21.0-rc.2",
		"go1.19beta1":             "1.19.0-beta.1",
		"go1.22.1 X:boringcrypto": "1.22.1",
		"go1.18.3-X:nocoverage":   "1.18.3",
		"devel go1.23-abc123 Mon": "",
		"":                        "",
	} {
		got, ok := goToolchainVersion(in)
		if got != want || ok != (want != "") {
			t.Errorf("goToolchainVersion(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
}

func TestParseGoBinary(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Skip(err)
	}
	f, err := os.Open(exe)
	if err != nil {
		t.Skip(err)
	}
	defer f.Close()
	if !executableMagic(f) {
		t.Fatal("test binary has no executable magic")
	}
	got, err := ParseGoBinary(f)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := goToolchainVersion(runtime.Version())
	if !slices.Contains(got, protocol.AppPackage{Name: "stdlib", Version: want}) {
		t.Errorf("no stdlib %s in %v", want, got)
	}
	if _, err := ParseGoBinary(strings.NewReader("#!/bin/sh\necho not go\n")); err == nil {
		t.Error("shell script parsed as Go binary")
	}
}

func TestParseJavaArchive(t *testing.T) {
	jar := buildJar(t)
	got, err := ParseJavaArchive(strings.NewReader(string(jar)), int64(len(jar)))
	if err != nil {
		t.Fatal(err)
	}
	want := pkgs("com.example:shop 1.4.0", "com.fasterxml.jackson.core:jackson-databind 2.15.2", "org.slf4j:slf4j-api 2.0.9")
	if !slices.Equal(flat(got), want) {
		t.Errorf("got  %q\nwant %q", flat(got), want)
	}
	if _, err := ParseJavaArchive(strings.NewReader("not a zip"), 9); err == nil {
		t.Error("no error for a file that is not an archive")
	}
}

func TestKindOf(t *testing.T) {
	for path, want := range map[string]string{
		"/srv/app/composer.lock":                      KindComposerLock,
		"/srv/app/vendor/composer/installed.json":     KindComposerInstalled,
		"/srv/app/installed.json":                     "",
		"/srv/app/package-lock.json":                  KindPackageLock,
		"/srv/app/npm-shrinkwrap.json":                KindPackageLock,
		"/srv/app/yarn.lock":                          KindYarnLock,
		"/srv/app/pnpm-lock.yaml":                     KindPnpmLock,
		"/srv/app/poetry.lock":                        KindPoetryLock,
		"/srv/app/Pipfile.lock":                       KindPipfileLock,
		"/srv/app/requirements.txt":                   KindRequirements,
		"/srv/app/requirements-prod.txt":              KindRequirements,
		"/srv/app/requirements.in":                    "",
		"/srv/app/Gemfile.lock":                       KindGemfileLock,
		"/srv/app/Cargo.lock":                         KindCargoLock,
		"/srv/app/packages.lock.json":                 KindNuGetLock,
		"/srv/app/bin/MyApp.deps.json":                KindDepsJSON,
		"/srv/app/.deps.json":                         "",
		"/opt/tomcat/webapps/app.war":                 KindJavaArchive,
		"/opt/app/lib/x.JAR":                          KindJavaArchive,
		"/opt/app/package.json":                       "",
		"/usr/local/bin/caddy":                        "",
		filepath.Join("C:", "inetpub", "a.deps.json"): KindDepsJSON,
	} {
		if got := KindOf(path); got != want {
			t.Errorf("KindOf(%q) = %q, want %q", path, got, want)
		}
		if want != "" && Ecosystem(want) == "" {
			t.Errorf("no ecosystem for %q", want)
		}
	}
}

// bom is the UTF-8 byte order mark some Windows tools write.
const bom = "\xef\xbb\xbf"

func TestGoPackages(t *testing.T) {
	bi := &debug.BuildInfo{
		GoVersion: "go1.22.1",
		Main:      debug.Module{Path: "example.test/tool", Version: "v1.4.2"},
		Deps: []*debug.Module{
			{Path: "golang.org/x/net", Version: "v0.17.0"},
			{Path: "github.com/old/lib", Version: "v1.0.0", Replace: &debug.Module{Path: "github.com/fork/lib", Version: "v1.0.1-0.20231010120000-abcdef123456"}},
			{Path: "github.com/local/lib", Version: "v0.0.0", Replace: &debug.Module{Path: "../lib"}},
			{Path: "gopkg.in/yaml.v3", Version: "v3.0.1"},
			{Path: "github.com/x/y", Version: "v2.0.0+incompatible"},
			nil,
		},
	}
	want := pkgs("example.test/tool 1.4.2", "github.com/fork/lib 1.0.1-0.20231010120000-abcdef123456",
		"github.com/x/y 2.0.0+incompatible", "golang.org/x/net 0.17.0", "gopkg.in/yaml.v3 3.0.1", "stdlib 1.22.1")
	if got := flat(goPackages(bi)); !slices.Equal(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	bi = &debug.BuildInfo{GoVersion: "devel go1.24-1234abcd", Main: debug.Module{Path: "example.test/tool", Version: "(devel)"}}
	if got := goPackages(bi); len(got) != 0 {
		t.Errorf("devel build: %v", got)
	}
}

// Parse dispatches by kind to the same parsers.
func TestParseDispatch(t *testing.T) {
	for file, kind := range map[string]string{
		"package-lock-v3.json": KindPackageLock, "yarn-berry.lock": KindYarnLock, "pnpm-v9.yaml": KindPnpmLock,
		"composer.lock": KindComposerLock, "installed-v2.json": KindComposerInstalled, "poetry.lock": KindPoetryLock,
		"Pipfile.lock": KindPipfileLock, "requirements.txt": KindRequirements, "Gemfile.lock": KindGemfileLock,
		"Cargo.lock": KindCargoLock, "packages.lock.json": KindNuGetLock, "app.deps.json": KindDepsJSON,
	} {
		b, err := os.ReadFile(filepath.Join("testdata", file))
		if err != nil {
			t.Fatal(err)
		}
		got, err := Parse(kind, strings.NewReader(string(b)), int64(len(b)))
		if err != nil || len(got) == 0 {
			t.Errorf("Parse(%s, %s) = %v, %v", kind, file, got, err)
		}
	}
	jar := buildJar(t)
	if got, err := Parse(KindJavaArchive, strings.NewReader(string(jar)), int64(len(jar))); err != nil || len(got) != 3 {
		t.Errorf("Parse(java-archive) = %v, %v", got, err)
	}
	if _, err := Parse(KindSitePackages, strings.NewReader(""), 0); err == nil {
		t.Error("site-packages is a directory, not a file")
	}
}
