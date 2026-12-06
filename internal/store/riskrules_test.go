package store

import (
	"context"
	"fmt"
	"testing"
	"time"

	"netio.patchman/internal/protocol"
	"netio.patchman/internal/timeutil"
	"netio.patchman/internal/vuln"
)

func TestRiskRules(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	uid, err := s.CreateUser(ctx, User{Email: "r@example.test", Name: "r", PasswordHash: "h", Role: RoleOperator})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateEnrollmentToken(ctx, "t", "tok", "p", 0, time.Time{}, 0); err != nil {
		t.Fatal(err)
	}
	var hosts []int64
	for i, name := range []string{"web-01", "db-01"} {
		info := protocol.HostInfo{Hostname: name, MachineID: fmt.Sprint("m", i), OSID: "debian"}
		id, _, err := s.RegisterHost(ctx, "tok", info, "Debian:12", fmt.Sprint("secret", i))
		if err != nil {
			t.Fatal(err)
		}
		hosts = append(hosts, id)
	}
	for cve, sev := range map[string]vuln.Severity{"CVE-2026-0001": vuln.SeverityLow, "CVE-2026-0002": vuln.SeverityHigh,
		"CVE-2026-0003": vuln.SeverityCritical, "CVE-2026-0004": vuln.SeverityUnknown} {
		if err := s.UpsertVulnerability(ctx, vuln.Vulnerability{CVEID: cve, Title: "t", Severity: sev, Source: "osv"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.ReplaceKEV(ctx, []KEVEntry{{CVEID: "CVE-2026-0003", DateAdded: "2026-01-01"}}); err != nil {
		t.Fatal(err)
	}
	detected := []DetectedFinding{
		{CVEID: "CVE-2026-0001", PackageName: "linux", InstalledVersion: "1"},
		{CVEID: "CVE-2026-0002", PackageName: "linux", InstalledVersion: "1"},
		{CVEID: "CVE-2026-0003", PackageName: "linux", InstalledVersion: "1"},
		{CVEID: "CVE-2026-0004", PackageName: "linux", InstalledVersion: "1"},
		{CVEID: "CVE-2026-0002", PackageName: "openssl", InstalledVersion: "1"},
	}
	for _, h := range hosts {
		if _, err := s.ApplyFindings(ctx, h, detected); err != nil {
			t.Fatal(err)
		}
	}
	type state struct {
		status string
		rule   int64
		exp    int64
	}
	findings := func() map[string]state {
		t.Helper()
		rows, err := s.db.QueryContext(ctx, `SELECT host_id, cve_id, package_name, status, COALESCE(risk_rule_id, 0), status_expires_at FROM findings`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		out := map[string]state{}
		for rows.Next() {
			var host int64
			var cve, pkg string
			var st state
			if err := rows.Scan(&host, &cve, &pkg, &st.status, &st.rule, &st.exp); err != nil {
				t.Fatal(err)
			}
			out[fmt.Sprintf("%d/%s/%s", host, cve, pkg)] = st
		}
		return out
	}
	key := func(host int64, cve, pkg string) string { return fmt.Sprintf("%d/%s/%s", host, cve, pkg) }

	// A manual decision is never overridden by a rule.
	var manual int64
	if err := s.db.QueryRowContext(ctx, `SELECT id FROM findings WHERE host_id = ? AND cve_id = 'CVE-2026-0001'`, hosts[1]).Scan(&manual); err != nil {
		t.Fatal(err)
	}
	if err := s.SetFindingStatus(ctx, []int64{manual}, StatusFalsePositive, "manual", uid); err != nil {
		t.Fatal(err)
	}

	// Rule 1: kernel findings up to high on the web group, accepted for 30 days.
	gid, err := s.CreateGroup(ctx, "Web", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddHostsToGroup(ctx, gid, []int64{hosts[0]}); err != nil {
		t.Fatal(err)
	}
	exp := timeutil.Now().Add(30 * 24 * time.Hour).Truncate(time.Second)
	r1, err := s.CreateRiskRule(ctx, RiskRule{Name: "kernel", PackagePattern: "LINUX*", GroupID: gid, MaxSeverity: "high",
		Status: StatusAcceptedRisk, Note: "live patched", ExpiresAt: exp, Enabled: true}, uid)
	if err != nil {
		t.Fatal(err)
	}
	n, err := s.ApplyRiskRules(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("rule 1 changed %d findings, want 2 (low+high kernel on web-01)", n)
	}
	f := findings()
	for _, cve := range []string{"CVE-2026-0001", "CVE-2026-0002"} {
		if st := f[key(hosts[0], cve, "linux")]; st.status != StatusAcceptedRisk || st.rule != r1 || st.exp != exp.Unix() {
			t.Errorf("%s on web-01 = %+v", cve, st)
		}
	}
	for k, want := range map[string]string{
		key(hosts[0], "CVE-2026-0003", "linux"):   "open", // critical and KEV
		key(hosts[0], "CVE-2026-0004", "linux"):   "open", // unknown severity is not covered by a limit
		key(hosts[0], "CVE-2026-0002", "openssl"): "open", // other package
		key(hosts[1], "CVE-2026-0002", "linux"):   "open", // not in the group
		key(hosts[1], "CVE-2026-0001", "linux"):   StatusFalsePositive,
	} {
		if f[k].status != want {
			t.Errorf("%s = %q, want %q", k, f[k].status, want)
		}
	}
	if f[key(hosts[1], "CVE-2026-0001", "linux")].rule != 0 {
		t.Error("manual decision taken over by a rule")
	}

	// Rule 2: one CVE on every host, false positive, KEV excluded unless asked.
	r2, err := s.CreateRiskRule(ctx, RiskRule{Name: "cve", CVEPattern: "cve-2026-000?", Status: StatusFalsePositive, Note: "n/a", Enabled: true}, uid)
	if err != nil {
		t.Fatal(err)
	}
	if n, err = s.ApplyRiskRules(ctx, hosts[1]); err != nil || n != 3 {
		t.Fatalf("rule 2 on db-01: %d, %v (want 3: 0002 twice, 0004)", n, err)
	}
	f = findings()
	if st := f[key(hosts[1], "CVE-2026-0003", "linux")]; st.status != "open" {
		t.Errorf("KEV finding changed without include_kev: %+v", st)
	}
	if st := f[key(hosts[1], "CVE-2026-0004", "linux")]; st.status != StatusFalsePositive || st.rule != r2 || st.exp != 0 {
		t.Errorf("rule 2 finding = %+v", st)
	}
	if st := f[key(hosts[0], "CVE-2026-0004", "linux")]; st.status != "open" {
		t.Errorf("host filter ignored: %+v", st)
	}

	rule, err := s.RiskRuleByID(ctx, r1)
	if err != nil {
		t.Fatal(err)
	}
	if rule.Findings != 2 || rule.AppliedCount != 2 || rule.GroupName != "Web" || !rule.Active(timeutil.Now()) {
		t.Errorf("rule 1 = %+v", rule)
	}

	// New findings from a scan are taken by an active rule in the same step.
	if _, err := s.ApplyFindings(ctx, hosts[0], append(detected, DetectedFinding{CVEID: "CVE-2026-0002", PackageName: "linux-signed", InstalledVersion: "1"})); err != nil {
		t.Fatal(err)
	}
	if st := findings()[key(hosts[0], "CVE-2026-0002", "linux-signed")]; st.status != StatusAcceptedRisk || st.rule != r1 {
		t.Errorf("new finding not taken by rule 1: %+v", st)
	}

	// A paused rule keeps what it holds but takes nothing new.
	if err := s.SetRiskRuleEnabled(ctx, r2, false); err != nil {
		t.Fatal(err)
	}
	if n, err = s.ApplyRiskRules(ctx, 0); err != nil || n != 0 {
		t.Fatalf("paused rule applied: %d, %v", n, err)
	}

	// A manual change releases the finding from its rule.
	var held int64
	if err := s.db.QueryRowContext(ctx, `SELECT id FROM findings WHERE host_id = ? AND cve_id = 'CVE-2026-0002' AND package_name = 'linux'`, hosts[0]).Scan(&held); err != nil {
		t.Fatal(err)
	}
	if err := s.SetFindingStatus(ctx, []int64{held}, "open", "", uid); err != nil {
		t.Fatal(err)
	}
	if st := findings()[key(hosts[0], "CVE-2026-0002", "linux")]; st.rule != 0 {
		t.Errorf("manual change kept the rule: %+v", st)
	}

	// Deleting a rule reopens what it holds.
	reopened, err := s.DeleteRiskRule(ctx, r1)
	if err != nil {
		t.Fatal(err)
	}
	if reopened != 2 {
		t.Errorf("reopened %d, want 2", reopened)
	}
	f = findings()
	for k, st := range f {
		if st.rule == r1 {
			t.Errorf("%s still points to the deleted rule", k)
		}
	}
	if st := f[key(hosts[0], "CVE-2026-0001", "linux")]; st.status != "open" || st.exp != 0 {
		t.Errorf("not reopened: %+v", st)
	}
	if _, err := s.DeleteRiskRule(ctx, r1); err != ErrNotFound {
		t.Errorf("second delete: %v", err)
	}
}

func TestGlobLike(t *testing.T) {
	for in, want := range map[string]string{"linux-image-*": "linux-image-%", "CVE-2024-?": "cve-2024-_", "a_b%c": `a\_b\%c`} {
		if got := globLike(in); got != want {
			t.Errorf("globLike(%q) = %q, want %q", in, got, want)
		}
	}
}
