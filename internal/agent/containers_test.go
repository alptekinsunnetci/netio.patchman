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

func TestParseCRIInspect(t *testing.T) {
	// crictl prints one object per container; CRI-O reports a repo digest.
	out := `{
  "status": {
    "id": "4f1c2a9be0d3c9f6e2b7a1d0c8e5f4a3b2c1d0e9f8a7b6c5d4e3f2a1b0c9d8e7",
    "metadata": {"attempt": 0, "name": "web"},
    "state": "CONTAINER_RUNNING",
    "image": {"image": "docker.io/library/nginx:1.27"},
    "imageRef": "sha256:605c77e624ddb75e6110f997c58876baa13f8754486b461117934b24a9dc3a85",
    "labels": {"io.kubernetes.pod.namespace": "shop", "io.kubernetes.pod.name": "web-7d9f"}
  },
  "info": {"pid": 4242}
}
{
  "status": {
    "id": "9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b",
    "metadata": {"name": "sidecar"},
    "state": "CONTAINER_RUNNING",
    "image": {"image": "quay.io/example/sidecar:2"},
    "imageRef": "quay.io/example/sidecar@sha256:1111111111111111111111111111111111111111111111111111111111111111"
  },
  "info": {"pid": 5151}
}
{"status": {"id": "dead", "state": "CONTAINER_EXITED"}, "info": {}}
`
	list, err := parseCRIInspect([]byte(out), "cri-o")
	if err != nil || len(list) != 2 {
		t.Fatalf("parse: %d %v", len(list), err)
	}
	if c := list[0]; c.Name != "shop/web-7d9f/web" || c.Image != "sha256:605c77e624ddb75e6110f997c58876baa13f8754486b461117934b24a9dc3a85" ||
		c.Config.Image != "docker.io/library/nginx:1.27" || c.State.Pid != 4242 || c.runtime != "cri-o" {
		t.Errorf("first: %+v", c)
	}
	if c := list[1]; c.Name != "sidecar" || c.Image != "sha256:1111111111111111111111111111111111111111111111111111111111111111" {
		t.Errorf("second: %+v", c)
	}
	if got := criImageID("nginx:latest"); got != "" {
		t.Errorf("criImageID without digest = %q", got)
	}
	// An array works too.
	if list, err := parseCRIInspect([]byte(`[{"status":{"id":"ab12","state":"CONTAINER_RUNNING","imageRef":"sha256:ab12"},"info":{"pid":1}}]`), "containerd"); err != nil || len(list) != 1 {
		t.Errorf("array: %d %v", len(list), err)
	}
}
