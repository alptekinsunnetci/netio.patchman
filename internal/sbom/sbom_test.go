package sbom

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"netio.patchman/internal/protocol"
)

func TestPURL(t *testing.T) {
	deb := Host{OSID: "debian", OSVersionID: "12", PackageManager: "apt"}
	rpm := Host{OSID: "almalinux", OSVersionID: "9.4", PackageManager: "dnf"}
	apk := Host{OSID: "alpine", OSVersionID: "3.20.3", PackageManager: "apk"}
	win := Host{OSID: "windows", PackageManager: "windows-update"}
	cases := []struct {
		h    Host
		p    protocol.Package
		want string
	}{
		{deb, protocol.Package{Name: "libssl3", Version: "3.0.11-1~deb12u2", Arch: "amd64", SourceName: "openssl"},
			"pkg:deb/debian/libssl3@3.0.11-1~deb12u2?arch=amd64&distro=debian-12&upstream=openssl"},
		{deb, protocol.Package{Name: "g++-12", Version: "12.2.0-14", Arch: "amd64", SourceName: "g++-12"},
			"pkg:deb/debian/g%2B%2B-12@12.2.0-14?arch=amd64&distro=debian-12"},
		{rpm, protocol.Package{Name: "openssl", Version: "1:3.0.7-24.el9", Arch: "x86_64"},
			"pkg:rpm/almalinux/openssl@3.0.7-24.el9?arch=x86_64&distro=almalinux-9.4&epoch=1"},
		{rpm, protocol.Package{Name: "bash", Version: "5.1.8-9.el9", Arch: "x86_64"},
			"pkg:rpm/almalinux/bash@5.1.8-9.el9?arch=x86_64&distro=almalinux-9.4"},
		{apk, protocol.Package{Name: "musl", Version: "1.2.5-r0", Arch: "x86_64", SourceName: "musl"},
			"pkg:apk/alpine/musl@1.2.5-r0?arch=x86_64&distro=alpine-3.20.3"},
		{win, protocol.Package{Name: "7-Zip 24.08 (x64)", Version: "24.08"}, ""},
	}
	for _, c := range cases {
		if got := PURL(c.h, c.p); got != c.want {
			t.Errorf("PURL(%s) = %q, want %q", c.p.Name, got, c.want)
		}
	}
}

func input() Input {
	score := 7.5
	return Input{
		Host: Host{ID: 1, Hostname: "web-01", OSID: "debian", OSVersionID: "12", OSName: "Debian GNU/Linux 12 (bookworm)", Kernel: "6.1.0-25-amd64",
			Arch: "amd64", PackageManager: "apt"},
		Packages: []protocol.Package{
			{Name: "libssl3", Version: "3.0.11-1~deb12u2", Arch: "amd64", SourceName: "openssl", SourceVersion: "3.0.11-1~deb12u2"},
			{Name: "openssl", Version: "3.0.11-1~deb12u2", Arch: "amd64", SourceName: "openssl", SourceVersion: "3.0.11-1~deb12u2"},
			{Name: "bash", Version: "5.2.15-2+b7", Arch: "amd64", SourceName: "bash", SourceVersion: "5.2.15-2"},
		},
		Findings: []Finding{
			{CVEID: "CVE-2024-0727", Title: "PKCS12 NULL dereference", Severity: "medium", Score: &score, Package: "openssl", Installed: "3.0.11-1~deb12u2",
				Fixed: "3.0.13-1~deb12u1", Status: "accepted_risk", Note: "not reachable"},
			{CVEID: "CVE-2026-9999", Severity: "unknown", Package: "zlib", Status: "open", KEV: true},
		},
		Tool: "netio.patchman", ToolVersion: "1.2.0", Namespace: "https://patchman.example.test/", Created: time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC),
	}
}

func TestCycloneDX(t *testing.T) {
	out, err := Write(CycloneDX, input())
	if err != nil {
		t.Fatal(err)
	}
	var bom struct {
		BOMFormat, SpecVersion, SerialNumber string
		Metadata                             struct {
			Timestamp string
			Component struct{ Type, Name, Version string }
		}
		Components []struct {
			Type, Name, Version, PURL string
			BOMRef                    string `json:"bom-ref"`
		}
		Vulnerabilities []struct {
			ID      string
			Ratings []struct {
				Score    *float64
				Severity string
			}
			Affects  []struct{ Ref string }
			Analysis struct {
				State    string
				Response []string
				Detail   string
			}
		}
	}
	if err := json.Unmarshal(out, &bom); err != nil {
		t.Fatal(err)
	}
	if bom.BOMFormat != "CycloneDX" || bom.SpecVersion != "1.6" || !strings.HasPrefix(bom.SerialNumber, "urn:uuid:") || len(bom.SerialNumber) != 45 {
		t.Errorf("header: %s %s %s", bom.BOMFormat, bom.SpecVersion, bom.SerialNumber)
	}
	if bom.Metadata.Timestamp != "2026-12-06T10:00:00Z" || bom.Metadata.Component.Type != "operating-system" || bom.Metadata.Component.Name != "debian" {
		t.Errorf("metadata: %+v", bom.Metadata)
	}
	if len(bom.Components) != 3 || bom.Components[2].Name != "bash" || bom.Components[2].Version != "5.2.15-2+b7" ||
		bom.Components[2].PURL != "pkg:deb/debian/bash@5.2.15-2%2Bb7?arch=amd64&distro=debian-12" {
		t.Errorf("components: %+v", bom.Components)
	}
	if len(bom.Vulnerabilities) != 2 {
		t.Fatalf("vulnerabilities: %+v", bom.Vulnerabilities)
	}
	v := bom.Vulnerabilities[0]
	// The source package finding affects both binary packages built from it.
	if len(v.Affects) != 2 || v.Affects[0].Ref != "pkg-1" || v.Affects[1].Ref != "pkg-2" {
		t.Errorf("affects: %+v", v.Affects)
	}
	if v.Analysis.State != "exploitable" || len(v.Analysis.Response) != 1 || v.Analysis.Response[0] != "will_not_fix" || v.Analysis.Detail != "not reachable" {
		t.Errorf("analysis: %+v", v.Analysis)
	}
	if *v.Ratings[0].Score != 7.5 || v.Ratings[0].Severity != "medium" {
		t.Errorf("ratings: %+v", v.Ratings)
	}
	if w := bom.Vulnerabilities[1]; w.Affects[0].Ref != "host" || w.Analysis.State != "in_triage" {
		t.Errorf("unmatched finding: %+v", w)
	}
}

func TestSPDX(t *testing.T) {
	out, err := Write(SPDX, input())
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		SPDXVersion, DataLicense, SPDXID, Name, DocumentNamespace string
		CreationInfo                                              struct{ Creators []string }
		Packages                                                  []struct {
			SPDXID, Name, VersionInfo, DownloadLocation string
			FilesAnalyzed                               bool
			ExternalRefs                                []struct{ ReferenceType, ReferenceLocator string }
		}
		Relationships []struct{ SpdxElementID, RelationshipType, RelatedSpdxElement string }
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.SPDXVersion != "SPDX-2.3" || doc.DataLicense != "CC0-1.0" || doc.SPDXID != "SPDXRef-DOCUMENT" ||
		!strings.HasPrefix(doc.DocumentNamespace, "https://patchman.example.test/spdx/web-01-") || doc.CreationInfo.Creators[0] != "Tool: netio.patchman-1.2.0" {
		t.Errorf("header: %+v", doc)
	}
	if len(doc.Packages) != 4 || doc.Packages[0].SPDXID != "SPDXRef-OperatingSystem" || doc.Packages[1].DownloadLocation != "NOASSERTION" ||
		doc.Packages[1].ExternalRefs[0].ReferenceType != "purl" {
		t.Errorf("packages: %+v", doc.Packages)
	}
	if len(doc.Relationships) != 4 || doc.Relationships[0].RelationshipType != "DESCRIBES" || doc.Relationships[3].RelationshipType != "CONTAINS" {
		t.Errorf("relationships: %+v", doc.Relationships)
	}
	if strings.Contains(string(out), "CVE-") {
		t.Error("SPDX carries vulnerabilities")
	}
}

func TestFileName(t *testing.T) {
	for in, want := range map[string]string{"web-01.example.test": "web-01.example.test.cdx.json", "veritabanı 02": "veritaban__02.cdx.json", "..": "host.cdx.json"} {
		if got := FileName(in, CycloneDX); got != want {
			t.Errorf("FileName(%q) = %q, want %q", in, got, want)
		}
	}
}
