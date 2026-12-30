package store

import (
	"context"
	"slices"
	"testing"
	"time"
)

func TestScanBackoff(t *testing.T) {
	for n, want := range map[int]time.Duration{
		0: 0, 1: 0, 2: 10 * time.Minute, 3: 20 * time.Minute, 4: 40 * time.Minute,
		6: 160 * time.Minute, 7: 320 * time.Minute, 8: 6 * time.Hour, 50: 6 * time.Hour,
	} {
		if got := ScanBackoff(n); got != want {
			t.Errorf("ScanBackoff(%d) = %v, want %v", n, got, want)
		}
	}
}

// A host whose scan fails or is interrupted must not stay at the head of
// the queue (issue #16: the server was killed while scanning one host and
// scanned that host first again after every restart).
func TestScanAttempts(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	a, b, c := registerHost(t, s, "a"), registerHost(t, s, "b"), registerHost(t, s, "c")
	// a was scanned longest ago, so it comes first.
	for i, id := range []int64{a, b, c} {
		if _, err := s.db.ExecContext(ctx, `UPDATE hosts SET needs_scan = 1, last_report_at = 1, last_scan_at = ? WHERE id = ?`, 100+i, id); err != nil {
			t.Fatal(err)
		}
	}
	queue := func() []int64 {
		t.Helper()
		ids, err := s.HostsNeedingScan(ctx, 10)
		if err != nil {
			t.Fatal(err)
		}
		return ids
	}
	if got := queue(); !slices.Equal(got, []int64{a, b, c}) {
		t.Fatalf("queue = %v", got)
	}

	// The server stops while it scans a.
	if err := s.BeginScan(ctx, a); err != nil {
		t.Fatal(err)
	}
	list, err := s.InterruptedScans(ctx)
	if err != nil || len(list) != 1 || list[0].HostID != a || list[0].Hostname != "h-a" || list[0].Failures != 1 {
		t.Fatalf("interrupted = %+v, %v", list, err)
	}
	if again, _ := s.InterruptedScans(ctx); len(again) != 0 {
		t.Fatalf("counted twice: %+v", again)
	}
	// First failure: no wait, but behind the other hosts.
	if got := queue(); !slices.Equal(got, []int64{b, c, a}) {
		t.Fatalf("queue after first failure = %v", got)
	}

	// Second failure: a waits.
	_ = s.BeginScan(ctx, a)
	f, err := s.ScanFailed(ctx, a)
	if err != nil || f.Failures != 2 || time.Until(f.RetryAt) < 9*time.Minute {
		t.Fatalf("ScanFailed = %+v, %v", f, err)
	}
	if got := queue(); !slices.Equal(got, []int64{b, c}) {
		t.Fatalf("queue while a waits = %v", got)
	}
	h, err := s.HostByID(ctx, a)
	if err != nil || h.ScanFailures != 2 || !h.ScanWaiting() {
		t.Fatalf("host = %d failures, waiting %v, %v", h.ScanFailures, h.ScanWaiting(), err)
	}
	var started int64
	_ = s.db.QueryRowContext(ctx, `SELECT scan_started_at FROM hosts WHERE id = ?`, a).Scan(&started)
	if started != 0 {
		t.Fatal("ScanFailed kept the scan mark")
	}

	// The rescan button does not wait for the retry time; a stays behind
	// the hosts without failures.
	if err := s.MarkForScan(ctx, a); err != nil {
		t.Fatal(err)
	}
	if got := queue(); !slices.Equal(got, []int64{b, c, a}) {
		t.Fatalf("queue after rescan = %v", got)
	}

	// A shutdown clears the mark without a failure.
	_ = s.BeginScan(ctx, b)
	if err := s.EndScan(ctx, b); err != nil {
		t.Fatal(err)
	}
	if list, _ := s.InterruptedScans(ctx); len(list) != 0 {
		t.Fatalf("EndScan left a mark: %+v", list)
	}

	// A successful scan resets everything.
	_ = s.BeginScan(ctx, a)
	if err := s.MarkScanned(ctx, a); err != nil {
		t.Fatal(err)
	}
	h, _ = s.HostByID(ctx, a)
	if h.ScanFailures != 0 || !h.ScanRetryAt.IsZero() {
		t.Fatalf("after success: %d failures, retry %v", h.ScanFailures, h.ScanRetryAt)
	}
	if list, _ := s.InterruptedScans(ctx); len(list) != 0 {
		t.Fatalf("MarkScanned left a mark: %+v", list)
	}
}
