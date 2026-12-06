package web_test

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"netio.patchman/internal/protocol"
	"netio.patchman/internal/settings"
	"netio.patchman/internal/summary"
)

func TestManagementSummary(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	admin := setupAdmin(t, e)
	token := e.csrf(admin)
	e.agentFor(protocol.HostInfo{Hostname: "web-01", MachineID: "sum1", OSID: "debian", OSVersionID: "12", Arch: "amd64", PackageManager: "apt", AgentVersion: "1.3.0"})
	// Snapshots from the day before each period: the report compares with them.
	loc := e.sys.Get().Location
	for _, kind := range []string{summary.Weekly, summary.Monthly} {
		from, _ := summary.Period(kind, time.Now(), loc)
		if err := e.st.TakeSnapshot(ctx, from.Add(-30*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}

	form := url.Values{"_csrf": {token}, "email_enabled": {"1"}, "email_min_severity": {"high"}, "email_digest_threshold": {"5"},
		"agent_offline_minutes": {"10"}, "agent_checkin_seconds": {"60"}, "agent_report_minutes": {"60"}, "retention_days": {"90"},
		"scan_enabled": {"1"}, "email_summary": {"monthly"}}
	if status, body, _ := e.do(admin, "POST", "/settings", form); status != http.StatusSeeOther {
		t.Fatalf("settings: %d %s", status, body)
	}
	if cfg, _ := settings.Load(ctx, e.st); cfg.EmailSummary != summary.Monthly {
		t.Fatalf("summary setting: %q", cfg.EmailSummary)
	}
	form.Set("email_summary", "yearly")
	e.do(admin, "POST", "/settings", form)
	if cfg, _ := settings.Load(ctx, e.st); cfg.EmailSummary != summary.Monthly {
		t.Fatalf("invalid choice stored: %q", cfg.EmailSummary)
	}
	_, body, _ := e.do(admin, "GET", "/settings", nil)
	expect(t, "settings page", 200, 200, body, `name="email_summary"`, `<option value="monthly" selected>Aylık</option>`, `action="/settings/summary/send"`)

	// Send now: one email with the PDF attached.
	before := len(e.sender.msgs)
	status, _, hdr := e.do(admin, "POST", "/settings/summary/send", url.Values{"_csrf": {token}, "kind": {"weekly"}})
	if status != http.StatusSeeOther || !strings.HasPrefix(hdr.Get("Location"), "/settings") {
		t.Fatalf("send: %d %v", status, hdr)
	}
	e.sender.mu.Lock()
	msgs := append(e.sender.msgs[:0:0], e.sender.msgs...)
	e.sender.mu.Unlock()
	if len(msgs) != before+1 {
		t.Fatalf("messages: %d -> %d", before, len(msgs))
	}
	m := msgs[len(msgs)-1]
	if !strings.HasPrefix(m.Subject, "Haftalık yönetim özeti: ") || !strings.Contains(m.Text, "Ortalama güvenlik puanı") ||
		!strings.Contains(m.Text, "Risk durumu") || !strings.Contains(m.Text, "dönem başı") {
		t.Errorf("summary email: %s\n%s", m.Subject, m.Text)
	}
	if len(m.Attachments) != 1 || m.Attachments[0].Type != "application/pdf" || !strings.HasPrefix(m.Attachments[0].Name, "netio-patchman-ozet-") ||
		!strings.HasPrefix(string(m.Attachments[0].Data), "%PDF-") {
		t.Fatalf("attachment: %+v", m.Attachments)
	}
	raw, err := m.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	if s := string(raw); !strings.Contains(s, "Content-Type: multipart/mixed; boundary=") || !strings.Contains(s, `attachment; filename=netio-patchman-ozet-`) ||
		!strings.Contains(s, "multipart/alternative; boundary=") {
		t.Errorf("mime: %.600s", s)
	}

	// PDF download.
	status, body, hdr = e.do(admin, "GET", "/settings/summary.pdf?kind=monthly", nil)
	if status != 200 || hdr.Get("Content-Type") != "application/pdf" || !strings.HasPrefix(body, "%PDF-") ||
		!strings.HasPrefix(hdr.Get("Content-Disposition"), "attachment; filename=netio-patchman-ozet-") {
		t.Fatalf("pdf: %d %v", status, hdr)
	}

	// Scheduled: once per period, a period that ended long ago is skipped.
	if err := e.st.SaveSettings(ctx, map[string]string{settings.KeyEmailSummary: summary.Weekly}); err != nil {
		t.Fatal(err)
	}
	_, end := summary.Period(summary.Weekly, time.Now(), loc)
	count := func() int {
		e.sender.mu.Lock()
		defer e.sender.mu.Unlock()
		return len(e.sender.msgs)
	}
	n := count()
	e.notifier.Summary(ctx, end.Add(-time.Minute))
	e.notifier.Summary(ctx, end.Add(time.Hour))
	e.notifier.Summary(ctx, end.Add(2*time.Hour))
	if got := count(); got != n+1 {
		t.Fatalf("scheduled summaries: %d", got-n)
	}
	e.notifier.Summary(ctx, end.Add(10*24*time.Hour))
	if got := count(); got != n+1 {
		t.Fatalf("stale period sent: %d", got-n)
	}
	e.notifier.Summary(ctx, end.Add(14*24*time.Hour+time.Hour))
	if got := count(); got != n+2 {
		t.Fatalf("next period: %d", got-n)
	}
}
