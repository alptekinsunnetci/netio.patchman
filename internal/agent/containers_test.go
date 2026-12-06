package agent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const dpkgStatus = `Package: libssl3
Status: install ok installed
Priority: optional
Architecture: amd64
Source: openssl
Version: 3.0.15-1~deb12u1
Description: Secure Sockets Layer toolkit
 multi-line description
 with: a colon

Package: old-removed
Status: deinstall ok config-files
Architecture: amd64
Version: 1.0

Package: bash
Status: install ok installed
Architecture: amd64
Source: bash (5.2.15-2)
Version: 5.2.15-2+b7
`

func TestParseDpkgStatus(t *testing.T) {
	pkgs := parseDpkgStatus(strings.NewReader(dpkgStatus))
	if len(pkgs) != 2 {
		t.Fatalf("packages: %+v", pkgs)
	}
	if p := pkgs[0]; p.Name != "libssl3" || p.Version != "3.0.15-1~deb12u1" || p.SourceName != "openssl" || p.SourceVersion != p.Version || p.Arch != "amd64" {
		t.Errorf("libssl3: %+v", p)
	}
	if p := pkgs[1]; p.SourceName != "bash" || p.SourceVersion != "5.2.15-2" || p.Version != "5.2.15-2+b7" {
		t.Errorf("bash: %+v", p)
	}
}

func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestReadContainerImage(t *testing.T) {
	ctx := context.Background()
	// Debian image.
	dir := writeTree(t, map[string]string{
		"etc/os-release":      "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nID=debian\nVERSION_ID=\"12\"\nVERSION=\"12 (bookworm)\"\n",
		"var/lib/dpkg/status": dpkgStatus,
	})
	im := readImageAt(ctx, dir)
	if im.Error != "" || im.OSID != "debian" || im.OSVersionID != "12" || im.PackageManager != "dpkg" || len(im.Packages) != 2 {
		t.Errorf("debian image: %+v", im)
	}

	// Alpine image.
	dir = writeTree(t, map[string]string{
		"etc/os-release":       "ID=alpine\nVERSION_ID=3.20.3\nPRETTY_NAME=\"Alpine Linux v3.20\"\n",
		"lib/apk/db/installed": "P:musl\nV:1.2.5-r0\nA:x86_64\no:musl\n\nP:busybox\nV:1.36.1-r29\nA:x86_64\no:busybox\n\n",
	})
	im = readImageAt(ctx, dir)
	if im.OSID != "alpine" || im.PackageManager != "apk" || len(im.Packages) != 2 || im.Packages[0].Name != "musl" {
		t.Errorf("alpine image: %+v", im)
	}

	// Distroless: status.d only.
	dir = writeTree(t, map[string]string{
		"etc/os-release":                     "ID=debian\nVERSION_ID=12\n",
		"var/lib/dpkg/status.d/base":         "Package: base-files\nVersion: 12.4+deb12u7\nArchitecture: amd64\n",
		"var/lib/dpkg/status.d/base.md5sums": "x",
		"var/lib/dpkg/status.d/tzdata":       "Package: tzdata\nVersion: 2024a-0+deb12u1\nArchitecture: all\n",
	})
	im = readImageAt(ctx, dir)
	if im.PackageManager != "dpkg" || len(im.Packages) != 2 || im.Packages[0].Name != "base-files" {
		t.Errorf("distroless image: %+v", im)
	}

	// Nothing to read.
	im = readImageAt(ctx, (writeTree(t, map[string]string{"etc/os-release": "ID=scratch\n"})))
	if im.Error != "no package database" {
		t.Errorf("empty image: %+v", im)
	}
}

func TestContainerRootSymlinkEscape(t *testing.T) {
	outside := writeTree(t, map[string]string{"secret": "Package: host-secret\nVersion: 1\n"})
	dir := writeTree(t, map[string]string{"etc/os-release": "ID=debian\nVERSION_ID=12\n"})
	if err := os.MkdirAll(filepath.Join(dir, "var/lib/dpkg"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "secret"), filepath.Join(dir, "var/lib/dpkg/status")); err != nil {
		t.Skip("symlinks not available:", err)
	}
	im := readImageAt(context.Background(), dir)
	for _, p := range im.Packages {
		if p.Name == "host-secret" {
			t.Fatal("read a host file through a container symlink")
		}
	}
}
