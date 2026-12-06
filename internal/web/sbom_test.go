package web_test

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
)

func TestSBOMExport(t *testing.T) {
	e, admin, hostID := fleetEnv(t)
	id := strconv.FormatInt(hostID, 10)

	status, body, hdr := e.do(admin, "GET", "/servers/"+id+"/sbom?format=cyclonedx", nil)
	if status != 200 || !strings.HasPrefix(hdr.Get("Content-Type"), "application/vnd.cyclonedx+json") ||
		!strings.Contains(hdr.Get("Content-Disposition"), `filename="db-01.cdx.json"`) {
		t.Fatalf("cyclonedx: %d %v", status, hdr)
	}
	var bom struct {
		BOMFormat       string
		Components      []struct{ Name, Version, PURL string }
		Vulnerabilities []struct {
			ID       string
			Analysis struct{ State string }
		}
	}
	if err := json.Unmarshal([]byte(body), &bom); err != nil {
		t.Fatal(err)
	}
	if bom.BOMFormat != "CycloneDX" || len(bom.Components) != 1 || bom.Components[0].PURL != "pkg:deb/debian/openssl@3.0.11-1~deb12u2?arch=amd64&distro=debian-12" {
		t.Errorf("components: %+v", bom.Components)
	}
	if len(bom.Vulnerabilities) == 0 || bom.Vulnerabilities[0].Analysis.State != "in_triage" {
		t.Errorf("vulnerabilities: %+v", bom.Vulnerabilities)
	}

	status, body, hdr = e.do(admin, "GET", "/servers/"+id+"/sbom?format=spdx", nil)
	if status != 200 || hdr.Get("Content-Type") != "application/spdx+json" || !strings.Contains(body, `"spdxVersion": "SPDX-2.3"`) {
		t.Fatalf("spdx: %d %s", status, hdr.Get("Content-Type"))
	}
	if status, _, _ = e.do(admin, "GET", "/servers/"+id+"/sbom?format=xml", nil); status != 404 {
		t.Errorf("unknown format: %d", status)
	}

	status, body, hdr = e.do(admin, "GET", "/servers/sbom.zip?format=spdx&q=db", nil)
	if status != 200 || hdr.Get("Content-Type") != "application/zip" {
		t.Fatalf("zip: %d %s", status, hdr.Get("Content-Type"))
	}
	zr, err := zip.NewReader(bytes.NewReader([]byte(body)), int64(len(body)))
	if err != nil || len(zr.File) != 1 || zr.File[0].Name != "db-01.spdx.json" {
		t.Fatalf("zip content: %v %v", zr, err)
	}
	_, body, _ = e.do(admin, "GET", "/servers/"+id+"?tab=packages", nil)
	expect(t, "packages tab", 200, 200, body, "/servers/"+id+"/sbom?format=cyclonedx")

	key := e.createAPIKey(admin, "sbom", false)
	status, body = e.apiDo(key, "GET", "/api/v1/hosts/"+id+"/sbom?format=spdx", "")
	if status != 200 || !strings.Contains(body, `"SPDXRef-DOCUMENT"`) {
		t.Errorf("api: %d", status)
	}
	if status, _ = e.apiDo(key, "GET", "/api/v1/hosts/"+id+"/sbom?format=x", ""); status != 400 {
		t.Errorf("api bad format: %d", status)
	}
}
