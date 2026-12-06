package web_test

import (
	"context"
	"encoding/json"
	"strconv"
	"testing"
	"time"

	"netio.patchman/internal/protocol"
	"netio.patchman/internal/timeutil"
)

func TestAppScanning(t *testing.T) {
	e, admin, _ := fleetEnv(t)
	ctx := context.Background()
	info := protocol.HostInfo{Hostname: "app-01", MachineID: "ap1", OSID: "debian", OSVersionID: "12", OSName: "Debian GNU/Linux 12 (bookworm)",
		Arch: "amd64", PackageManager: "apt", AgentVersion: "1.3.0", Capabilities: []string{protocol.CapApps}}
	client, id := e.agentFor(info)
	hostURL := "/servers/" + strconv.FormatInt(id, 10)

	// Before the agent finished a search the tab is shown but empty.
	if err := client.Report(ctx, protocol.Report{Host: info, CollectedAt: timeutil.Now()}); err != nil {
		t.Fatal(err)
	}
	status, body, _ := e.do(admin, "GET", hostURL+"?tab=apps", nil)
	expect(t, "empty tab", status, 200, body, "Uygulamalar", "Uygulama bağımlılık dosyası bildirilmedi.")

	lock := "/var/www/shop/package-lock.json"
	reqs := "/srv/api/requirements.txt"
	rep := protocol.Report{Host: info, CollectedAt: timeutil.Now(), AppsScannedAt: timeutil.Now().Add(-time.Minute), Apps: []protocol.AppManifest{
		{Path: lock, Ecosystem: protocol.EcoNpm, Kind: "package-lock.json", Packages: []protocol.AppPackage{{Name: "lodash", Version: "4.17.20"}, {Name: "@babel/core", Version: "7.24.0"}}},
		{Path: reqs, Ecosystem: protocol.EcoPyPI, Kind: "requirements.txt", Packages: []protocol.AppPackage{{Name: "Django", Version: "4.2.11"}}},
		{Path: "relative/Gemfile.lock", Ecosystem: protocol.EcoRubyGems, Kind: "Gemfile.lock"}, // not absolute: dropped
		{Path: "/opt/x/pom.xml", Ecosystem: "Hackage", Kind: "pom.xml"},                        // unknown: dropped
	}}
	if err := client.Report(ctx, rep); err != nil {
		t.Fatal(err)
	}
	if err := e.scan.ScanHost(ctx, id); err != nil {
		t.Fatal(err)
	}
	files, err := e.st.HostApps(ctx, id)
	if err != nil || len(files) != 2 {
		t.Fatalf("files: %+v %v", files, err)
	}
	findings, err := e.st.AppFindings(ctx, id, "")
	if err != nil || len(findings) != 2 {
		t.Fatalf("findings: %+v %v", findings, err)
	}
	byPkg := map[string]string{}
	for _, f := range findings {
		byPkg[f.PackageName] = f.CVEID + " " + f.FixedVersion + " " + f.Path
	}
	// lodash 4.17.20 is in the second range: the fix of that line applies.
	if byPkg["lodash"] != "CVE-2026-0101 4.17.21 "+lock || byPkg["django"] != "CVE-2026-0102 4.2.16 "+reqs {
		t.Errorf("findings: %v", byPkg)
	}
	var hostFindings int
	if err := e.st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM findings WHERE host_id = ?`, id).Scan(&hostFindings); err != nil || hostFindings != 0 {
		t.Errorf("host findings = %d %v", hostFindings, err)
	}

	status, body, _ = e.do(admin, "GET", hostURL+"?tab=apps", nil)
	expect(t, "apps tab", status, 200, body, `?tab=apps">Uygulamalar <span class="tab__count">2</span>`, "CVE-2026-0101", "Command Injection in lodash",
		`<td class="mono break">`+lock+`</td>`, "requirements.txt (sabit sürümler)", "4.17.21", "Bulunan dosyalar (2)")

	key := e.createAPIKey(admin, "apps", false)
	status, body = e.apiDo(key, "GET", "/api/v1/hosts/"+strconv.FormatInt(id, 10)+"/applications", "")
	var res struct {
		SearchedAt *time.Time `json:"searched_at"`
		Files      []struct {
			Path     string
			Findings []struct {
				CVEID        string `json:"cve_id"`
				FixedVersion string `json:"fixed_version"`
			}
		}
	}
	if status != 200 || json.Unmarshal([]byte(body), &res) != nil || len(res.Files) != 2 || res.SearchedAt == nil {
		t.Fatalf("api: %d %s", status, body)
	}

	// A report without a finished search keeps the files; the next search
	// without the requirements file removes it and its finding.
	if err := client.Report(ctx, protocol.Report{Host: info, CollectedAt: timeutil.Now()}); err != nil {
		t.Fatal(err)
	}
	if files, _ := e.st.HostApps(ctx, id); len(files) != 2 {
		t.Errorf("report without a search changed the files: %d", len(files))
	}
	rep.Apps, rep.AppsScannedAt = rep.Apps[:1], timeutil.Now()
	if err := client.Report(ctx, rep); err != nil {
		t.Fatal(err)
	}
	if files, _ := e.st.HostApps(ctx, id); len(files) != 1 || files[0].Path != lock {
		t.Errorf("after the second search: %+v", files)
	}
	if f, _ := e.st.AppFindings(ctx, id, ""); len(f) != 1 {
		t.Errorf("findings after the second search: %+v", f)
	}

	// Agents without the capability do not touch the stored files.
	info.Capabilities = nil
	rep.Host, rep.Apps = info, nil
	if err := client.Report(ctx, rep); err != nil {
		t.Fatal(err)
	}
	if files, _ := e.st.HostApps(ctx, id); len(files) != 1 {
		t.Errorf("report without the capability: %d", len(files))
	}
}
