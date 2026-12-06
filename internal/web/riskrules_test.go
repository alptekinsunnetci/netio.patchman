package web_test

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"netio.patchman/internal/store"
)

func TestRiskRulesPage(t *testing.T) {
	e, admin, hostID := fleetEnv(t)
	ctx := context.Background()
	token := e.csrf(admin)
	open := func() int {
		t.Helper()
		var n int
		if err := e.st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM findings WHERE host_id = ? AND status = 'open'`, hostID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := open()
	if before == 0 {
		t.Fatal("fleet has no open findings")
	}

	status, body, _ := e.do(admin, "GET", "/risk-rules", nil)
	expect(t, "risk rules page", status, 200, body, "Risk kabul kuralları", "Henüz risk kabul kuralı yok.")

	form := url.Values{"_csrf": {token}, "name": {"Her şey"}, "cve_pattern": {"*"}, "status": {"accepted_risk"}, "risk_days": {"90"}, "note": {"x"}}
	status, body, _ = e.do(admin, "POST", "/risk-rules", form)
	expect(t, "too broad", status, 400, body, "daha dar bir CVE veya paket deseni")
	form.Set("cve_pattern", "")
	form.Set("package_pattern", "open%ssl")
	status, body, _ = e.do(admin, "POST", "/risk-rules", form)
	expect(t, "bad pattern", status, 400, body)

	form.Set("name", "OpenSSL istisnası")
	form.Set("package_pattern", "OPENSSL*")
	form.Set("include_kev", "1")
	form.Set("note", "Ağdan erişilmiyor")
	status, _, hdr := e.do(admin, "POST", "/risk-rules", form)
	if status != http.StatusSeeOther || hdr.Get("Location") != "/risk-rules" {
		t.Fatalf("create rule: %d %s", status, hdr.Get("Location"))
	}
	if n := open(); n != 0 {
		t.Errorf("open findings after rule = %d, want 0", n)
	}
	rules, err := e.st.ListRiskRules(ctx)
	if err != nil || len(rules) != 1 || rules[0].Findings != before || rules[0].ExpiresAt.IsZero() {
		t.Fatalf("rules: %+v %v", rules, err)
	}
	status, body, _ = e.do(admin, "GET", "/risk-rules", nil)
	expect(t, "rule listed", status, 200, body, "OpenSSL istisnası", "OPENSSL*", "Ağdan erişilmiyor")
	if es, _, _ := e.st.ListAudit(ctx, store.Page{Number: 1, Size: 20}); !hasAction(es, "riskrule.create") {
		t.Error("rule creation not audited")
	}

	id := strconv.FormatInt(rules[0].ID, 10)
	if status, _, _ = e.do(admin, "POST", "/risk-rules/"+id+"/toggle", url.Values{"_csrf": {token}}); status != http.StatusSeeOther {
		t.Fatalf("pause: %d", status)
	}
	if r, _ := e.st.RiskRuleByID(ctx, rules[0].ID); r.Enabled || r.Findings != before {
		t.Errorf("paused rule: %+v", r)
	}
	if status, _, _ = e.do(admin, "POST", "/risk-rules/"+id+"/delete", url.Values{"_csrf": {token}}); status != http.StatusSeeOther {
		t.Fatalf("delete: %d", status)
	}
	if n := open(); n != before {
		t.Errorf("open findings after delete = %d, want %d", n, before)
	}
}

func TestScheduleApproval(t *testing.T) {
	e, admin, _ := fleetEnv(t)
	ctx := context.Background()
	token := e.csrf(admin)
	status, _, hdr := e.do(admin, "POST", "/schedules", url.Values{"_csrf": {token}, "name": {"Onaylı gece"}, "enabled": {"1"}, "job_type": {"upgrade_security"},
		"days": {"0", "1", "2", "3", "4", "5", "6"}, "time": {"03:00"}, "window_minutes": {"60"}, "target": {"all"}, "require_approval": {"1"}})
	if status != http.StatusSeeOther {
		t.Fatalf("schedule create: %d", status)
	}
	path := hdr.Get("Location")
	schedID, _ := strconv.ParseInt(strings.TrimPrefix(path, "/schedules/"), 10, 64)
	sc, err := e.st.ScheduleByID(ctx, schedID)
	if err != nil || !sc.RequireApproval || sc.Approved() {
		t.Fatalf("schedule: %+v %v", sc, err)
	}
	status, body, _ := e.do(admin, "GET", path, nil)
	expect(t, "schedule page", status, 200, body, "henüz onaylanmadı", `action="`+path+`/approve"`, `name="require_approval" value="1" checked`)
	status, body, _ = e.do(admin, "GET", "/schedules", nil)
	expect(t, "schedules list", status, 200, body, "Onay gerekir")

	// A window other than the next one is refused.
	status, _, hdr = e.do(admin, "POST", path+"/approve", url.Values{"_csrf": {token}, "window": {strconv.FormatInt(sc.NextRunAt.Unix()-86400, 10)}})
	if status != http.StatusSeeOther {
		t.Fatalf("approve other window: %d", status)
	}
	if sc, _ = e.st.ScheduleByID(ctx, schedID); sc.Approved() {
		t.Fatal("other window approved the next one")
	}
	status, _, _ = e.do(admin, "POST", path+"/approve", url.Values{"_csrf": {token}, "window": {strconv.FormatInt(sc.NextRunAt.Unix(), 10)}})
	if status != http.StatusSeeOther {
		t.Fatalf("approve: %d", status)
	}
	if sc, _ = e.st.ScheduleByID(ctx, schedID); !sc.Approved() || sc.ApprovedBy != "Alptekin Sünnetci" {
		t.Fatalf("not approved: %+v", sc)
	}
	status, body, _ = e.do(admin, "GET", path, nil)
	expect(t, "approved page", status, 200, body, "penceresi onaylandı (Alptekin Sünnetci")
	if es, _, _ := e.st.ListAudit(ctx, store.Page{Number: 1, Size: 20}); !hasAction(es, "schedule.approve") {
		t.Error("approval not audited")
	}
}

func hasAction(entries []store.AuditEntry, action string) bool {
	for _, a := range entries {
		if a.Action == action {
			return true
		}
	}
	return false
}
