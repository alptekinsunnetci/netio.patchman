package compliance

import (
	"testing"
	"time"

	"netio.patchman/internal/settings"
	"netio.patchman/internal/store"
)

// TestAgentCoverageClients: Windows 10/11 host-days are measured against
// compliance.client_coverage_min, all others against compliance.coverage_min.
func TestAgentCoverageClients(t *testing.T) {
	day := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	state := func(platform string, reached bool) store.HostState {
		seen := day.Add(-time.Hour)
		if reached {
			seen = day.Add(3 * time.Hour)
		}
		return store.HostState{Day: day, Platform: platform, LastSeenAt: seen}
	}
	many := func(n int, platform string, reached bool) []store.HostState {
		out := make([]store.HostState, n)
		for i := range out {
			out[i] = state(platform, reached)
		}
		return out
	}
	cfg := settings.Defaults()
	metric := func(r CheckResult, key string) (float64, bool) {
		for _, m := range r.Metrics {
			if m.Key == key {
				return m.Value, true
			}
		}
		return 0, false
	}
	gapKeys := func(r CheckResult) []string {
		var out []string
		for _, g := range r.Gaps {
			out = append(out, g.Key)
		}
		return out
	}

	// Servers only: one threshold, as before.
	var states []store.HostState
	states = append(states, many(19, store.PlatformLinux, true)...)
	states = append(states, many(1, store.PlatformWindowsServer, false)...)
	r := (&env{cfg: cfg, states: states}).run("agent.coverage")
	if r.Outcome != OutcomeSufficient {
		t.Fatalf("servers at 95%%: %s %v", r.Outcome, gapKeys(r))
	}
	if _, ok := metric(r, "coverage_clients"); ok {
		t.Error("client metric without clients")
	}

	// Clients reached on 3 of 4 days pass the client threshold (70%) although
	// the whole fleet is below 95%.
	states = append(many(20, store.PlatformLinux, true), many(3, store.PlatformWindows11, true)...)
	states = append(states, many(1, store.PlatformWindows10, false)...)
	r = (&env{cfg: cfg, states: states}).run("agent.coverage")
	if r.Outcome != OutcomeSufficient {
		t.Fatalf("clients at 75%%: %s %v", r.Outcome, gapKeys(r))
	}
	if v, _ := metric(r, "coverage_clients"); v != 75 {
		t.Errorf("client coverage %v", v)
	}
	if v, _ := metric(r, "coverage_servers"); v != 100 {
		t.Errorf("server coverage %v", v)
	}
	if v, _ := metric(r, "client_host_days"); v != 4 {
		t.Errorf("client host-days %v", v)
	}

	// Below the client threshold: its own gap; the servers stay fine.
	cfg.ComplianceClientCoverageMin = 80
	r = (&env{cfg: cfg, states: states}).run("agent.coverage")
	if g := gapKeys(r); r.Outcome != OutcomePartial || len(g) != 1 || g[0] != "compliance.gap.client_coverage_low" {
		t.Fatalf("clients below 80%%: %s %v", r.Outcome, g)
	}

	// Servers below their threshold next to clients.
	states = append(many(9, store.PlatformLinux, true), many(1, store.PlatformLinux, false)...)
	states = append(states, many(2, store.PlatformWindows11, true)...)
	r = (&env{cfg: cfg, states: states}).run("agent.coverage")
	if g := gapKeys(r); r.Outcome != OutcomePartial || len(g) != 1 || g[0] != "compliance.gap.coverage_low" {
		t.Fatalf("servers at 90%%: %s %v", r.Outcome, g)
	}
}
