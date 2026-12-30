package scanner

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"netio.patchman/internal/i18n"
	"netio.patchman/internal/protocol"
	"netio.patchman/internal/store"
)

// kernelRecord is an Ubuntu kernel record in the shape that caused issue
// #16: every linux-* package with a long "versions" list.
func kernelRecord(i int) []byte {
	var aff []string
	for p := range 5 {
		var vers []string
		for v := range 30 {
			vers = append(vers, fmt.Sprintf(`"6.8.0-%d.%d"`, v, v))
		}
		aff = append(aff, fmt.Sprintf(`{"package":{"name":"linux-flavor-%d","ecosystem":"Ubuntu:24.04:LTS"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"6.8.0-99.99"}]}],"versions":[%s]}`,
			p, strings.Join(vers, ",")))
	}
	aff = append(aff, `{"package":{"name":"linux","ecosystem":"Ubuntu:24.04:LTS"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"6.8.0-99.99"}]}],"versions":["6.8.0-31.31"]}`)
	return fmt.Appendf(nil, `{"id":"UBUNTU-CVE-2026-%d","modified":"2026-12-01T00:00:00Z","upstream":["CVE-2026-%d"],"summary":"kernel issue %d","severity":[{"type":"Ubuntu","score":"medium"}],"affected":[%s]}`,
		10000+i, 10000+i, i, strings.Join(aff, ","))
}

// A host with more records than one batch gets every finding, and records
// cached by 1.3.0 with their version lists are stored again without them.
func TestMatchBatchesAndSlimsCache(t *testing.T) {
	n := 2*recordBatch + 17
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/querybatch":
			var req struct {
				Queries []json.RawMessage `json:"queries"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			var vulns []string
			for i := range n {
				vulns = append(vulns, fmt.Sprintf(`{"id":"UBUNTU-CVE-2026-%d","modified":"2026-12-01T00:00:00Z"}`, 10000+i))
			}
			res := make([]string, len(req.Queries))
			for i := range res {
				res[i] = `{"vulns":[` + strings.Join(vulns, ",") + `]}`
			}
			_, _ = io.WriteString(w, `{"results":[`+strings.Join(res, ",")+`]}`)
		case strings.HasPrefix(r.URL.Path, "/v1/vulns/UBUNTU-CVE-2026-"):
			i, _ := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/v1/vulns/UBUNTU-CVE-2026-"))
			_, _ = w.Write(kernelRecord(i - 10000))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	ctx := context.Background()
	st, err := store.Open(ctx, t.TempDir()+"/t.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// Half of the records are in the cache as 1.3.0 stored them, fetched an
	// hour ago.
	cached := map[string]bool{}
	for i := 0; i < n; i += 2 {
		id := fmt.Sprintf("UBUNTU-CVE-2026-%d", 10000+i)
		if err := st.SaveOSVRecord(ctx, id, "2026-12-01T00:00:00Z", kernelRecord(i)); err != nil {
			t.Fatal(err)
		}
		cached[id] = true
	}
	hourAgo := time.Now().Add(-time.Hour).Unix()
	if _, err := st.DB().ExecContext(ctx, `UPDATE osv_records SET fetched_at = ?`, hourAgo); err != nil {
		t.Fatal(err)
	}

	s := New(Options{Store: st, OSV: NewOSVClient(srv.URL), L: i18n.MustLoad().Localizer(i18n.DefaultLocale),
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	target := Target{Ecosystems: []string{"Ubuntu:24.04:LTS"}, UseSource: true}
	pkgs := []protocol.Package{{Name: "linux-image-6.8.0-31-generic", Version: "6.8.0-31.31", SourceName: "linux", SourceVersion: "6.8.0-31.31"}}
	det, _, _, err := s.match(ctx, target, pkgs, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(det) != n {
		t.Fatalf("%d findings, want %d", len(det), n)
	}
	for i := range n {
		cve := fmt.Sprintf("CVE-2026-%d", 10000+i)
		d, ok := det[[2]string{cve, "linux"}]
		if !ok || d.FixedVersion != "6.8.0-99.99" || d.InstalledVersion != "6.8.0-31.31" || d.RecordID != fmt.Sprintf("UBUNTU-CVE-2026-%d", 10000+i) {
			t.Fatalf("%s: %+v (found %v)", cve, d, ok)
		}
		if v, err := st.Vulnerability(ctx, cve); err != nil || v.Title != fmt.Sprintf("kernel issue %d", i) {
			t.Fatalf("%s: vulnerability %+v, %v", cve, v, err)
		}
	}

	for i := range n {
		id := fmt.Sprintf("UBUNTU-CVE-2026-%d", 10000+i)
		_, data, fetched, err := st.OSVRecord(ctx, id)
		if err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		if bytes.Contains(data, []byte(`"versions"`)) {
			t.Fatalf("%s still cached with its version lists", id)
		}
		if cached[id] && fetched.Unix() != hourAgo {
			t.Errorf("%s: fetch time changed to %v", id, fetched)
		}
	}
}

// A host whose scan keeps failing goes behind the other hosts and then
// waits; a scan interrupted by a stop of the server counts as a failure
// (issue #16).
func TestFailingHostDoesNotBlockQueue(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.URL.Path != "/v1/querybatch" || bytes.Contains(body, []byte("broken")) {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		var req struct {
			Queries []json.RawMessage `json:"queries"`
		}
		_ = json.Unmarshal(body, &req)
		_, _ = io.WriteString(w, `{"results":[`+strings.Repeat(`{},`, len(req.Queries)-1)+`{}]}`)
	}))
	defer srv.Close()
	ctx := context.Background()
	st, err := store.Open(ctx, t.TempDir()+"/t.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	s := New(Options{Store: st, OSV: NewOSVClient(srv.URL), L: i18n.MustLoad().Localizer(i18n.DefaultLocale),
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})

	if _, err := st.CreateEnrollmentToken(ctx, "t", "tok", "p", 0, time.Time{}, 0); err != nil {
		t.Fatal(err)
	}
	ids := map[string]int64{}
	for _, name := range []string{"bad", "good1", "good2"} {
		info := protocol.HostInfo{Hostname: name, MachineID: name, OSID: "debian", OSVersionID: "12"}
		id, _, err := st.RegisterHost(ctx, "tok", info, "Debian:12", "secret-"+name)
		if err != nil {
			t.Fatal(err)
		}
		pkg := "bash"
		if name == "bad" {
			pkg = "broken"
		}
		rep := protocol.Report{Host: info, Packages: []protocol.Package{{Name: pkg, Version: "1.0-1", SourceName: pkg, SourceVersion: "1.0-1"}}}
		if err := st.SaveReport(ctx, id, rep, "Debian:12"); err != nil {
			t.Fatal(err)
		}
		ids[name] = id
	}
	host := func(name string) store.Host {
		t.Helper()
		h, err := st.HostByID(ctx, ids[name])
		if err != nil {
			t.Fatal(err)
		}
		return h
	}

	// bad comes first and fails: the cycle stops there.
	if err := s.cycle(ctx); err == nil {
		t.Fatal("first cycle: no error")
	}
	if h := host("bad"); h.ScanFailures != 1 || h.ScanWaiting() {
		t.Fatalf("bad after the first failure: %d failures, waiting %v", h.ScanFailures, h.ScanWaiting())
	}
	// Next cycle: the others first, then bad fails again and waits.
	if err := s.cycle(ctx); err == nil {
		t.Fatal("second cycle: no error")
	}
	for _, name := range []string{"good1", "good2"} {
		if h := host(name); h.LastScanAt.IsZero() || h.ScanFailures != 0 {
			t.Fatalf("%s not scanned: %+v", name, h.LastScanAt)
		}
	}
	if h := host("bad"); h.ScanFailures != 2 || !h.ScanWaiting() || !h.LastScanAt.IsZero() {
		t.Fatalf("bad after the second failure: %d failures, waiting %v", h.ScanFailures, h.ScanWaiting())
	}
	if err := s.cycle(ctx); err != nil {
		t.Fatalf("cycle while bad waits: %v", err)
	}

	// The server was stopped while it scanned good1.
	if err := st.BeginScan(ctx, ids["good1"]); err != nil {
		t.Fatal(err)
	}
	s.recoverInterrupted(ctx)
	if h := host("good1"); h.ScanFailures != 1 {
		t.Fatalf("interrupted scan not counted: %d", h.ScanFailures)
	}
	list, _, err := st.ListNotifications(ctx, false, store.Page{Number: 1, Size: 10})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, n := range list {
		if n.Kind == "scan_interrupted" && n.Params["hostname"] == "good1" && n.Params["failures"] == "1" {
			found = true
		}
	}
	if !found {
		t.Fatalf("no scan_interrupted notification: %+v", list)
	}
}
