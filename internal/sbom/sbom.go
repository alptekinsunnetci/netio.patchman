// Package sbom writes a host's package inventory as a software bill of
// materials: CycloneDX 1.6 JSON (with the host's vulnerabilities and their
// triage state) or SPDX 2.3 JSON. Package names and versions are written
// verbatim; package URLs (purl) follow the package-url specification for
// deb, rpm and apk. Windows programs have no purl type and are listed
// without one.
package sbom

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	"netio.patchman/internal/protocol"
)

// Formats.
const (
	CycloneDX = "cyclonedx"
	SPDX      = "spdx"
)

// ValidFormat reports whether f is a supported format.
func ValidFormat(f string) bool { return f == CycloneDX || f == SPDX }

// Extension returns the file name suffix for a format.
func Extension(f string) string {
	if f == SPDX {
		return ".spdx.json"
	}
	return ".cdx.json"
}

// ContentType returns the media type for a format.
func ContentType(f string) string {
	if f == SPDX {
		return "application/spdx+json"
	}
	return "application/vnd.cyclonedx+json; version=1.6"
}

// Host describes the machine the inventory belongs to.
type Host struct {
	ID             int64
	Hostname       string
	OSID           string // os-release ID ("debian", "almalinux", "windows")
	OSVersionID    string // os-release VERSION_ID ("12", "9.4")
	OSName         string
	Kernel         string
	Arch           string
	PackageManager string // apt, dnf, yum, zypper, apk, windows-update
}

// Finding is a vulnerability detected on the host.
type Finding struct {
	CVEID     string
	Title     string
	Severity  string // critical, high, medium, low, none, unknown
	Score     *float64
	Package   string // queried package (source package on Debian/Ubuntu/Alpine)
	Installed string
	Fixed     string
	Status    string // open, in_progress, accepted_risk, false_positive
	Note      string
	KEV       bool
}

// Input is everything a document is built from.
type Input struct {
	Host     Host
	Packages []protocol.Package
	Findings []Finding
	// Tool and ToolVersion name the generator ("netio.patchman", "1.2.0").
	Tool, ToolVersion string
	// Namespace is the base URI of SPDX document namespaces (the server URL).
	Namespace string
	Created   time.Time
}

// Write builds the document in the given format.
func Write(format string, in Input) ([]byte, error) {
	switch format {
	case CycloneDX:
		return cycloneDX(in)
	case SPDX:
		return spdx(in)
	}
	return nil, fmt.Errorf("sbom: unknown format %q", format)
}

// purlType maps the package manager to a purl type and namespace.
func purlType(h Host) (typ, namespace string) {
	osID := strings.ToLower(h.OSID)
	switch h.PackageManager {
	case "apt":
		return "deb", osID
	case "dnf", "yum", "zypper":
		return "rpm", osID
	case "apk":
		return "apk", osID
	}
	return "", ""
}

// PURL returns the package URL of a package, or "" when the platform has
// no purl type (Windows programs).
func PURL(h Host, p protocol.Package) string {
	typ, ns := purlType(h)
	if typ == "" || p.Name == "" || ns == "" {
		return ""
	}
	ver := p.Version
	q := map[string]string{}
	if typ == "rpm" {
		// rpm versions carry the epoch as a prefix; purl wants it as a qualifier.
		if e, rest, ok := strings.Cut(ver, ":"); ok && e != "" && strings.Trim(e, "0123456789") == "" {
			if e != "0" {
				q["epoch"] = e
			}
			ver = rest
		}
	}
	if p.Arch != "" {
		q["arch"] = p.Arch
	}
	if h.OSVersionID != "" {
		q["distro"] = ns + "-" + h.OSVersionID
	}
	if p.SourceName != "" && p.SourceName != p.Name {
		q["upstream"] = p.SourceName
	}
	var b strings.Builder
	b.WriteString("pkg:" + typ + "/" + escape(ns) + "/" + escape(p.Name))
	if ver != "" {
		b.WriteString("@" + escape(ver))
	}
	if len(q) > 0 {
		keys := make([]string, 0, len(q))
		for k := range q {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for i, k := range keys {
			if i == 0 {
				b.WriteByte('?')
			} else {
				b.WriteByte('&')
			}
			b.WriteString(k + "=" + escape(q[k]))
		}
	}
	return b.String()
}

// escape percent-encodes everything but unreserved characters.
func escape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_' || c == '~' {
			b.WriteByte(c)
			continue
		}
		fmt.Fprintf(&b, "%%%02X", c)
	}
	return b.String()
}

func newUUID() string {
	var u [16]byte
	_, _ = rand.Read(u[:])
	u[6] = u[6]&0x0f | 0x40
	u[8] = u[8]&0x3f | 0x80
	h := hex.EncodeToString(u[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// --- CycloneDX 1.6 ---

type cdxProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type cdxComponent struct {
	Type        string        `json:"type"`
	BOMRef      string        `json:"bom-ref,omitempty"`
	Name        string        `json:"name"`
	Version     string        `json:"version,omitempty"`
	Description string        `json:"description,omitempty"`
	PURL        string        `json:"purl,omitempty"`
	Properties  []cdxProperty `json:"properties,omitempty"`
}

type cdxRating struct {
	Score    *float64 `json:"score,omitempty"`
	Severity string   `json:"severity"`
}

type cdxVuln struct {
	BOMRef      string        `json:"bom-ref"`
	ID          string        `json:"id"`
	Source      *cdxSource    `json:"source,omitempty"`
	Ratings     []cdxRating   `json:"ratings,omitempty"`
	Description string        `json:"description,omitempty"`
	Analysis    *cdxAnalysis  `json:"analysis,omitempty"`
	Affects     []cdxAffect   `json:"affects"`
	Properties  []cdxProperty `json:"properties,omitempty"`
}

type cdxSource struct {
	Name string `json:"name"`
	URL  string `json:"url,omitempty"`
}

type cdxAnalysis struct {
	State    string   `json:"state"`
	Response []string `json:"response,omitempty"`
	Detail   string   `json:"detail,omitempty"`
}

type cdxAffect struct {
	Ref string `json:"ref"`
}

type cdxBOM struct {
	BOMFormat    string `json:"bomFormat"`
	SpecVersion  string `json:"specVersion"`
	SerialNumber string `json:"serialNumber"`
	Version      int    `json:"version"`
	Metadata     struct {
		Timestamp string `json:"timestamp"`
		Tools     struct {
			Components []cdxComponent `json:"components"`
		} `json:"tools"`
		Component  cdxComponent  `json:"component"`
		Properties []cdxProperty `json:"properties,omitempty"`
	} `json:"metadata"`
	Components      []cdxComponent `json:"components"`
	Dependencies    []cdxDep       `json:"dependencies,omitempty"`
	Vulnerabilities []cdxVuln      `json:"vulnerabilities,omitempty"`
}

type cdxDep struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn"`
}

func cdxSeverity(s string) string {
	switch s {
	case "critical", "high", "medium", "low", "none":
		return s
	}
	return "unknown"
}

func cycloneDX(in Input) ([]byte, error) {
	var bom cdxBOM
	bom.BOMFormat, bom.SpecVersion, bom.Version = "CycloneDX", "1.6", 1
	bom.SerialNumber = "urn:uuid:" + newUUID()
	bom.Metadata.Timestamp = in.Created.UTC().Format(time.RFC3339)
	bom.Metadata.Tools.Components = []cdxComponent{{Type: "application", Name: in.Tool, Version: in.ToolVersion}}
	h := in.Host
	const hostRef = "host"
	bom.Metadata.Component = cdxComponent{Type: "operating-system", BOMRef: hostRef, Name: h.OSID, Version: h.OSVersionID, Description: h.OSName}
	for _, p := range []cdxProperty{{"netio.patchman:hostname", h.Hostname}, {"netio.patchman:kernel", h.Kernel},
		{"netio.patchman:arch", h.Arch}, {"netio.patchman:package_manager", h.PackageManager}} {
		if p.Value != "" {
			bom.Metadata.Properties = append(bom.Metadata.Properties, p)
		}
	}
	bom.Components = make([]cdxComponent, 0, len(in.Packages))
	byName := map[string][]string{}
	refs := make([]string, 0, len(in.Packages))
	for i, p := range in.Packages {
		ref := fmt.Sprintf("pkg-%d", i+1)
		c := cdxComponent{Type: "library", BOMRef: ref, Name: p.Name, Version: p.Version, PURL: PURL(h, p)}
		if h.OSID == "windows" {
			c.Type = "application"
		}
		if p.Arch != "" {
			c.Properties = append(c.Properties, cdxProperty{"netio.patchman:arch", p.Arch})
		}
		if p.SourceName != "" {
			c.Properties = append(c.Properties, cdxProperty{"netio.patchman:source_name", p.SourceName})
		}
		if p.SourceVersion != "" && p.SourceVersion != p.Version {
			c.Properties = append(c.Properties, cdxProperty{"netio.patchman:source_version", p.SourceVersion})
		}
		bom.Components = append(bom.Components, c)
		refs = append(refs, ref)
		byName[p.Name] = append(byName[p.Name], ref)
		if p.SourceName != "" && p.SourceName != p.Name {
			byName[p.SourceName] = append(byName[p.SourceName], ref)
		}
	}
	bom.Dependencies = []cdxDep{{Ref: hostRef, DependsOn: refs}}
	for i, f := range in.Findings {
		v := cdxVuln{BOMRef: fmt.Sprintf("vuln-%d", i+1), ID: f.CVEID, Description: f.Title,
			Ratings: []cdxRating{{Score: f.Score, Severity: cdxSeverity(f.Severity)}}}
		if strings.HasPrefix(f.CVEID, "CVE-") {
			if h.OSID == "windows" {
				v.Source = &cdxSource{Name: "MSRC", URL: "https://msrc.microsoft.com/update-guide/vulnerability/" + url.PathEscape(f.CVEID)}
			} else {
				v.Source = &cdxSource{Name: "OSV", URL: "https://osv.dev/vulnerability/" + url.PathEscape(f.CVEID)}
			}
		}
		seen := map[string]bool{}
		for _, ref := range byName[f.Package] {
			if !seen[ref] {
				seen[ref] = true
				v.Affects = append(v.Affects, cdxAffect{Ref: ref})
			}
		}
		if len(v.Affects) == 0 {
			v.Affects = []cdxAffect{{Ref: hostRef}}
		}
		switch f.Status {
		case "in_progress":
			v.Analysis = &cdxAnalysis{State: "exploitable", Response: []string{"update"}, Detail: f.Note}
		case "accepted_risk":
			v.Analysis = &cdxAnalysis{State: "exploitable", Response: []string{"will_not_fix"}, Detail: f.Note}
		case "false_positive":
			v.Analysis = &cdxAnalysis{State: "false_positive", Detail: f.Note}
		default:
			v.Analysis = &cdxAnalysis{State: "in_triage"}
		}
		for _, p := range []cdxProperty{{"netio.patchman:package", f.Package}, {"netio.patchman:installed_version", f.Installed},
			{"netio.patchman:fixed_version", f.Fixed}, {"netio.patchman:status", f.Status}} {
			if p.Value != "" {
				v.Properties = append(v.Properties, p)
			}
		}
		if f.KEV {
			v.Properties = append(v.Properties, cdxProperty{"netio.patchman:known_exploited", "true"})
		}
		bom.Vulnerabilities = append(bom.Vulnerabilities, v)
	}
	return json.MarshalIndent(bom, "", "  ")
}

// --- SPDX 2.3 ---

type spdxRef struct {
	Category string `json:"referenceCategory"`
	Type     string `json:"referenceType"`
	Locator  string `json:"referenceLocator"`
}

type spdxPackage struct {
	SPDXID           string    `json:"SPDXID"`
	Name             string    `json:"name"`
	VersionInfo      string    `json:"versionInfo,omitempty"`
	Supplier         string    `json:"supplier"`
	DownloadLocation string    `json:"downloadLocation"`
	FilesAnalyzed    bool      `json:"filesAnalyzed"`
	LicenseConcluded string    `json:"licenseConcluded"`
	LicenseDeclared  string    `json:"licenseDeclared"`
	CopyrightText    string    `json:"copyrightText"`
	SourceInfo       string    `json:"sourceInfo,omitempty"`
	Purpose          string    `json:"primaryPackagePurpose,omitempty"`
	ExternalRefs     []spdxRef `json:"externalRefs,omitempty"`
}

type spdxRelationship struct {
	Element string `json:"spdxElementId"`
	Type    string `json:"relationshipType"`
	Related string `json:"relatedSpdxElement"`
}

type spdxDoc struct {
	SPDXVersion       string `json:"spdxVersion"`
	DataLicense       string `json:"dataLicense"`
	SPDXID            string `json:"SPDXID"`
	Name              string `json:"name"`
	DocumentNamespace string `json:"documentNamespace"`
	CreationInfo      struct {
		Created  string   `json:"created"`
		Creators []string `json:"creators"`
	} `json:"creationInfo"`
	Packages      []spdxPackage      `json:"packages"`
	Relationships []spdxRelationship `json:"relationships"`
}

func noAssert(p *spdxPackage) {
	p.Supplier, p.DownloadLocation, p.LicenseConcluded, p.LicenseDeclared, p.CopyrightText =
		"NOASSERTION", "NOASSERTION", "NOASSERTION", "NOASSERTION", "NOASSERTION"
}

func spdx(in Input) ([]byte, error) {
	var doc spdxDoc
	h := in.Host
	doc.SPDXVersion, doc.DataLicense, doc.SPDXID = "SPDX-2.3", "CC0-1.0", "SPDXRef-DOCUMENT"
	doc.Name = h.Hostname
	ns := strings.TrimRight(in.Namespace, "/")
	if ns == "" {
		ns = "https://netio-patchman.invalid"
	}
	doc.DocumentNamespace = ns + "/spdx/" + escape(h.Hostname) + "-" + newUUID()
	doc.CreationInfo.Created = in.Created.UTC().Format(time.RFC3339)
	doc.CreationInfo.Creators = []string{"Tool: " + in.Tool + "-" + in.ToolVersion}
	const osRef = "SPDXRef-OperatingSystem"
	osPkg := spdxPackage{SPDXID: osRef, Name: h.OSID, VersionInfo: h.OSVersionID, Purpose: "OPERATING-SYSTEM"}
	if osPkg.Name == "" {
		osPkg.Name = h.Hostname
	}
	noAssert(&osPkg)
	doc.Packages = append(make([]spdxPackage, 0, len(in.Packages)+1), osPkg)
	doc.Relationships = []spdxRelationship{{Element: "SPDXRef-DOCUMENT", Type: "DESCRIBES", Related: osRef}}
	for i, p := range in.Packages {
		id := fmt.Sprintf("SPDXRef-Package-%d", i+1)
		sp := spdxPackage{SPDXID: id, Name: p.Name, VersionInfo: p.Version, Purpose: "LIBRARY"}
		if h.OSID == "windows" {
			sp.Purpose = "APPLICATION"
		}
		noAssert(&sp)
		if p.SourceName != "" && (p.SourceName != p.Name || p.SourceVersion != p.Version) {
			src := p.SourceName
			if p.SourceVersion != "" {
				src += " " + p.SourceVersion
			}
			sp.SourceInfo = "built from source package " + src
		}
		if purl := PURL(h, p); purl != "" {
			sp.ExternalRefs = []spdxRef{{Category: "PACKAGE-MANAGER", Type: "purl", Locator: purl}}
		}
		doc.Packages = append(doc.Packages, sp)
		doc.Relationships = append(doc.Relationships, spdxRelationship{Element: osRef, Type: "CONTAINS", Related: id})
	}
	return json.MarshalIndent(doc, "", "  ")
}

// FileName returns a safe file name for a host's document.
func FileName(hostname, format string) string {
	var b strings.Builder
	for _, r := range hostname {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	name := strings.Trim(b.String(), ".")
	if name == "" {
		name = "host"
	}
	return name + Extension(format)
}
