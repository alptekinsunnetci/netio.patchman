package agent

import (
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"netio.patchman/internal/appdeps"
	"netio.patchman/internal/protocol"
	"netio.patchman/internal/timeutil"
)

// Application dependency scanning (CapApps): a background walk of the
// application directories (PATCHMAN_APP_PATHS, read only) finds lock files,
// installed package metadata, Go binaries and Java archives. Walks run every
// appsInterval; every report carries the result of the last finished walk,
// which is kept in the state directory so a restart does not walk again.

// appsInterval is the time between two walks.
const appsInterval = 6 * time.Hour

// appsFile keeps the last walk's result in the state directory.
const appsFile = "apps.json"

// appState is the result of the last walk.
type appState struct {
	mu   sync.Mutex
	apps []protocol.AppManifest
	at   time.Time // when the last walk finished (zero: none yet)
	next time.Time
	busy atomic.Bool
	// fresh is set when a walk finished that no report carried yet.
	fresh atomic.Bool
}

type appsSaved struct {
	ScannedAt time.Time              `json:"scanned_at"`
	Apps      []protocol.AppManifest `json:"apps"`
}

// loadApps reads the stored result of an earlier walk.
func (r *Runner) loadApps() {
	b, err := os.ReadFile(filepath.Join(r.cfg.StateDir, appsFile))
	if err != nil {
		return
	}
	var s appsSaved
	if json.Unmarshal(b, &s) != nil || s.ScannedAt.IsZero() || s.ScannedAt.After(time.Now().Add(time.Hour)) {
		return
	}
	r.apps.mu.Lock()
	r.apps.apps, r.apps.at = protocol.CleanApps(s.Apps), s.ScannedAt
	r.apps.next = s.ScannedAt.Add(appsInterval)
	r.apps.mu.Unlock()
}

// scanApps starts a walk in the background when one is due.
func (r *Runner) scanApps(ctx context.Context) {
	if !r.cfg.Apps {
		return
	}
	r.apps.mu.Lock()
	due := !time.Now().Before(r.apps.next)
	r.apps.mu.Unlock()
	if !due || !r.apps.busy.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer r.apps.busy.Store(false)
		start := time.Now()
		roots := r.cfg.AppPaths
		if len(roots) == 0 {
			roots = appdeps.DefaultRoots()
		}
		apps, warnings := appdeps.Scan(ctx, appdeps.Options{Roots: roots})
		if ctx.Err() != nil {
			return
		}
		apps = protocol.CleanApps(apps)
		at := timeutil.Now()
		r.apps.mu.Lock()
		r.apps.apps, r.apps.at, r.apps.next = apps, at, time.Now().Add(appsInterval)
		r.apps.mu.Unlock()
		r.apps.fresh.Store(true)
		for i, w := range warnings {
			if i == 5 {
				break
			}
			r.logger.Warn(r.l.T("log.agent.apps_warning"), slog.String("error", w))
		}
		pkgs := 0
		for _, m := range apps {
			pkgs += len(m.Packages)
		}
		r.logger.Info(r.l.T("log.agent.apps_done"), slog.Int("files", len(apps)), slog.Int("packages", pkgs),
			slog.Duration("duration", time.Since(start).Round(time.Millisecond)))
		if b, err := json.Marshal(appsSaved{ScannedAt: at, Apps: apps}); err == nil {
			if err := os.WriteFile(filepath.Join(r.cfg.StateDir, appsFile), b, 0o600); err != nil {
				r.logger.Warn(r.l.T("log.agent.apps_warning"), slog.String("error", err.Error()))
			}
		}
	}()
}

// appsReport returns the last walk's result for a report (zero time: no
// walk finished yet, the server keeps what it has).
func (r *Runner) appsReport() ([]protocol.AppManifest, time.Time) {
	if !r.cfg.Apps {
		return nil, time.Time{}
	}
	r.apps.mu.Lock()
	defer r.apps.mu.Unlock()
	r.apps.fresh.Store(false)
	return r.apps.apps, r.apps.at
}
