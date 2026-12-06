package appdeps

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"debug/buildinfo"
	"errors"
	"io"
	"regexp"
	"runtime/debug"
	"strings"

	"netio.patchman/internal/protocol"
)

// ParseGoBinary reads the build information of a Go executable: its
// dependencies (replacements when set; local replacements without a version
// skipped), the main module unless it is "(devel)", and the toolchain as
// package "stdlib". Module versions lose their leading "v", as in OSV's Go
// data.
func ParseGoBinary(r io.ReaderAt) ([]protocol.AppPackage, error) {
	bi, err := buildinfo.Read(r)
	if err != nil {
		return nil, err
	}
	return goPackages(bi), nil
}

func goPackages(bi *debug.BuildInfo) []protocol.AppPackage {
	set := pkgSet{}
	if v, ok := goToolchainVersion(bi.GoVersion); ok {
		set.add("stdlib", v)
	}
	if bi.Main.Path != "" && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		set.add(bi.Main.Path, trimV(bi.Main.Version))
	}
	for _, d := range bi.Deps {
		if d == nil {
			continue
		}
		if d.Replace != nil {
			d = d.Replace
		}
		if d.Path != "" && d.Version != "" && d.Version != "(devel)" {
			set.add(d.Path, trimV(d.Version))
		}
	}
	return set.list()
}

var goTagRE = regexp.MustCompile(`^go(\d+)\.(\d+)(?:\.(\d+))?(?:(beta|rc)(\d+))?$`)

// goToolchainVersion turns a toolchain version ("go1.22.1", "go1.21rc2",
// "go1.20 X:boringcrypto") into the semantic version OSV uses for the Go
// standard library ("1.22.1", "1.21.0-rc.2", "1.20.0"). Development
// toolchains are not versions.
func goToolchainVersion(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, ' '); i >= 0 {
		s = s[:i]
	}
	if i := strings.Index(s, "-X:"); i >= 0 {
		s = s[:i]
	}
	m := goTagRE.FindStringSubmatch(s)
	if m == nil {
		return "", false
	}
	patch := m[3]
	if patch == "" {
		patch = "0"
	}
	v := m[1] + "." + m[2] + "." + patch
	if m[4] != "" {
		v += "-" + m[4] + "." + m[5]
	}
	return v, true
}

// executableMagic reports whether the file starts like an ELF, PE or Mach-O
// executable.
func executableMagic(r io.ReaderAt) bool {
	var b [4]byte
	if n, _ := r.ReadAt(b[:], 0); n < 4 {
		return false
	}
	switch string(b[:]) {
	case "\x7fELF", "\xfe\xed\xfa\xce", "\xce\xfa\xed\xfe", "\xfe\xed\xfa\xcf", "\xcf\xfa\xed\xfe":
		return true
	}
	return b[0] == 'M' && b[1] == 'Z'
}

// ParseJavaArchive reads a jar, war or ear: every
// META-INF/maven/<group>/<artifact>/pom.properties (as "group:artifact") of
// the archive and of the archives inside it, one level deep. Archives
// without pom.properties contribute nothing.
func ParseJavaArchive(r io.ReaderAt, size int64) ([]protocol.AppPackage, error) {
	return parseJavaArchive(context.Background(), r, size)
}

func parseJavaArchive(ctx context.Context, r io.ReaderAt, size int64) ([]protocol.AppPackage, error) {
	zr, err := openZip(r, size)
	if err != nil {
		return nil, err
	}
	set := pkgSet{}
	readPoms(zr, set)
	for _, f := range zr.File {
		lower := strings.ToLower(f.Name)
		if !strings.HasSuffix(lower, ".jar") && !strings.HasSuffix(lower, ".war") {
			continue
		}
		if f.Mode().IsDir() || f.UncompressedSize64 == 0 || f.UncompressedSize64 > maxNestedSize {
			continue
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		data, err := readZipFile(f)
		if err != nil {
			continue
		}
		if nested, err := openZip(bytes.NewReader(data), int64(len(data))); err == nil {
			readPoms(nested, set)
		}
	}
	return set.list(), nil
}

// openZip opens an archive; non-local entry names do not matter here since
// nothing is extracted.
func openZip(r io.ReaderAt, size int64) (*zip.Reader, error) {
	zr, err := zip.NewReader(r, size)
	if errors.Is(err, zip.ErrInsecurePath) && zr != nil {
		err = nil
	}
	return zr, err
}

func readZipFile(f *zip.File) ([]byte, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	data := make([]byte, f.UncompressedSize64)
	if _, err := io.ReadFull(rc, data); err != nil {
		return nil, err
	}
	return data, nil
}

// isPomProperties matches META-INF/maven/<group>/<artifact>/pom.properties.
func isPomProperties(name string) bool {
	p := strings.Split(name, "/")
	return len(p) == 5 && p[0] == "META-INF" && p[1] == "maven" && p[2] != "" && p[3] != "" && p[4] == "pom.properties"
}

func readPoms(zr *zip.Reader, set pkgSet) {
	for _, f := range zr.File {
		if !isPomProperties(f.Name) || f.UncompressedSize64 > 1<<20 {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			continue
		}
		g, a, v := parsePomProperties(io.LimitReader(rc, 1<<20))
		rc.Close()
		if g != "" && a != "" && v != "" {
			set.add(g+":"+a, v)
		}
	}
}

// parsePomProperties reads groupId, artifactId and version from a Java
// properties file ("key=value" or "key: value", # and ! comments).
func parsePomProperties(r io.Reader) (group, artifact, version string) {
	sc := bufio.NewScanner(textReader(r))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' || line[0] == '!' {
			continue
		}
		i := strings.IndexAny(line, "=:")
		if i < 0 {
			continue
		}
		val := strings.TrimSpace(line[i+1:])
		switch strings.TrimSpace(line[:i]) {
		case "groupId":
			group = val
		case "artifactId":
			artifact = val
		case "version":
			version = val
		}
	}
	return group, artifact, version
}
