package web_test

import (
	"archive/zip"
	"context"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"netio.patchman/internal/protocol"
	"netio.patchman/internal/timeutil"
)

// writeArchive writes an OSV ecosystem archive with the given records.
func writeArchive(t *testing.T, path string, records map[string]string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for id, rec := range records {
		w, err := zw.Create(id + ".json")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(rec)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestOfflineMode(t *testing.T) {
	e, admin, _ := fleetEnv(t)
	ctx := context.Background()
	token := e.csrf(admin)

	// zlib is only in the offline archive: api.osv.dev (the fake) knows nothing about it.
	debian := filepath.Join(e.offlineDir, "osv", "Debian", "all.zip")
	writeArchive(t, debian, map[string]string{
		"DEBIAN-CVE-2026-0200": `{"id":"DEBIAN-CVE-2026-0200","modified":"2026-11-20T00:00:00Z","upstream":["CVE-2026-0200"],"summary":"zlib inflate overflow",
			"affected":[{"package":{"name":"zlib","ecosystem":"Debian:12"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1:1.2.13.dfsg-1+deb12u1"}]}]}]}`,
		"DEBIAN-CVE-2026-0201": `{"id":"DEBIAN-CVE-2026-0201","modified":"2026-11-20T00:00:00Z","upstream":["CVE-2026-0201"],
			"affected":[{"package":{"name":"zlib","ecosystem":"Debian:12"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1:1.2.12-1"}]}]}]}`,
	})
	writeArchive(t, filepath.Join(e.offlineDir, "osv", "npm.zip"), map[string]string{
		"GHSA-offl-ine0-0001": `{"id":"GHSA-offl-ine0-0001","modified":"2026-11-20T00:00:00Z","aliases":["CVE-2026-0202"],"summary":"Prototype pollution in minimist",
			"affected":[{"package":{"name":"minimist","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.2.6"}]}]}]}`,
	})
	due := time.Now().UTC().AddDate(0, 0, 30).Format("2006-01-02")
	if err := os.WriteFile(filepath.Join(e.offlineDir, "known_exploited_vulnerabilities.json"),
		[]byte(`{"vulnerabilities":[{"cveID":"CVE-2026-0200","dateAdded":"2026-11-21","dueDate":"`+due+`","knownRansomwareCampaignUse":"Unknown"}]}`), 0o644); err != nil {
		t.Fatal(err)
	}

	// Offline mode is switched on on the system page.
	form := url.Values{"_csrf": {token}, "base_url": {e.srv.URL}, "timezone": {"Europe/Istanbul"}, "log_level": {"info"}, "smtp_port": {"587"},
		"osv_url": {e.sys.Get().OSVURL}, "kev_enabled": {"1"}, "kev_url": {e.sys.Get().KEVSourceURL}, "offline_form": {"1"}, "offline": {"1"}}
	if status, body, _ := e.do(admin, "POST", "/settings/system", form); status != http.StatusSeeOther {
		t.Fatalf("system save: %d %s", status, body)
	}
	if !e.sys.Get().Offline {
		t.Fatal("offline mode not stored")
	}

	info := protocol.HostInfo{Hostname: "airgap-01", MachineID: "og1", OSID: "debian", OSVersionID: "12", OSName: "Debian GNU/Linux 12 (bookworm)",
		Arch: "amd64", PackageManager: "apt", AgentVersion: "1.3.0", Capabilities: []string{protocol.CapApps}}
	client, id := e.agentFor(info)
	rep := protocol.Report{Host: info, CollectedAt: timeutil.Now(),
		Packages: []protocol.Package{{Name: "zlib1g", Version: "1:1.2.13.dfsg-1", Arch: "amd64", SourceName: "zlib", SourceVersion: "1:1.2.13.dfsg-1"}},
		Apps: []protocol.AppManifest{{Path: "/srv/app/package-lock.json", Ecosystem: protocol.EcoNpm, Kind: "package-lock.json",
			Packages: []protocol.AppPackage{{Name: "minimist", Version: "1.2.5"}}}}, AppsScannedAt: timeutil.Now()}
	if err := client.Report(ctx, rep); err != nil {
		t.Fatal(err)
	}
	if changed, err := e.scan.ImportOffline(ctx); err != nil || !changed {
		t.Fatalf("import: %v %v", changed, err)
	}
	if changed, err := e.scan.ImportOffline(ctx); err != nil || changed {
		t.Fatalf("second import: %v %v", changed, err)
	}
	if err := e.scan.ScanHost(ctx, id); err != nil {
		t.Fatal(err)
	}
	var cves []string
	rows, err := e.st.DB().QueryContext(ctx, `SELECT cve_id || ' ' || fixed_version FROM findings WHERE host_id = ? ORDER BY cve_id`, id)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var c string
		_ = rows.Scan(&c)
		cves = append(cves, c)
	}
	rows.Close()
	// CVE-2026-0201 was fixed before the installed version.
	if len(cves) != 1 || cves[0] != "CVE-2026-0200 1:1.2.13.dfsg-1+deb12u1" {
		t.Fatalf("host findings: %v", cves)
	}
	if f, err := e.st.AppFindings(ctx, id, ""); err != nil || len(f) != 1 || f[0].CVEID != "CVE-2026-0202" || f[0].FixedVersion != "1.2.6" {
		t.Fatalf("app findings: %+v %v", f, err)
	}
	if n, _ := e.st.KEVCount(ctx); n != 1 {
		t.Errorf("KEV entries from the offline file: %d", n)
	}

	status, body, _ := e.do(admin, "GET", "/settings/system", nil)
	expect(t, "system page", status, 200, body, `name="offline" value="1" checked`, "Çevrimdışı açık verisi", "Debian/all.zip", "npm.zip",
		"3 kayıt", "offline-download -out ./offline -ecosystems &#34;Debian,npm&#34;")
	status, _, _ = e.do(admin, "POST", "/settings/system/offline/import", url.Values{"_csrf": {token}})
	if status != http.StatusSeeOther {
		t.Errorf("import now: %d", status)
	}

	// A removed archive takes its findings with it at the next scan.
	if err := os.Remove(debian); err != nil {
		t.Fatal(err)
	}
	if changed, err := e.scan.ImportOffline(ctx); err != nil || !changed {
		t.Fatalf("import after removal: %v %v", changed, err)
	}
	if err := e.scan.ScanHost(ctx, id); err != nil {
		t.Fatal(err)
	}
	var left int
	if err := e.st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM findings WHERE host_id = ? AND status IN ('open', 'in_progress')`, id).Scan(&left); err != nil || left != 0 {
		t.Errorf("findings after the archive was removed: %d %v", left, err)
	}
}
