package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"sort"
	"time"

	"netio.patchman/internal/protocol"
	"netio.patchman/internal/vuln"
)

// Application dependencies: lock files, manifests and binaries reported by
// agents with the apps capability, and the vulnerabilities found in their
// packages. Like container findings, app findings have no status workflow
// and are not part of scores, SLAs or compliance.

// AppManifest is one application dependency file of a host.
type AppManifest struct {
	HostID       int64
	Path         string
	Ecosystem    string
	Kind         string
	PackageCount int
	FirstSeenAt  time.Time
	UpdatedAt    time.Time
	ScannedAt    time.Time
	Vulns        SeverityCounts
	KEV          int
}

// Total is the number of findings in the manifest.
func (m AppManifest) Total() int { return m.Vulns.Total() }

// AppFinding is a vulnerability in an application dependency.
type AppFinding struct {
	Path             string
	Ecosystem        string
	CVEID            string
	Title            string
	Severity         vuln.Severity
	CVSSScore        *float64
	KnownExploited   bool
	PackageName      string
	InstalledVersion string
	FixedVersion     string
	FirstDetectedAt  time.Time
}

// AppScan is a manifest to match.
type AppScan struct {
	Path      string
	Ecosystem string
	Packages  []protocol.AppPackage
}

// SaveApps replaces a host's application manifests with a report's; files
// no longer reported lose their findings.
func (s *Store) SaveApps(ctx context.Context, hostID int64, apps []protocol.AppManifest, scannedAt time.Time) error {
	n := now()
	at := scannedAt.Unix()
	if scannedAt.IsZero() || at > n {
		at = n
	}
	return s.tx(ctx, func(tx *Tx) error {
		var locked int64
		if err := tx.QueryRowContext(ctx, `SELECT id FROM hosts WHERE id = ? FOR UPDATE`, hostID).Scan(&locked); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		keep := map[string]bool{}
		for _, m := range apps {
			keep[m.Path] = true
			pkgs := m.Packages
			if pkgs == nil {
				pkgs = []protocol.AppPackage{}
			}
			b, err := json.Marshal(pkgs)
			if err != nil {
				return err
			}
			// A changed file is scanned again (scanned_at 0).
			if _, err := tx.ExecContext(ctx, `INSERT INTO host_app_manifests (host_id, path, ecosystem, kind, packages, package_count, first_seen_at, updated_at)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (host_id, path) DO UPDATE SET ecosystem = excluded.ecosystem, kind = excluded.kind,
				packages = excluded.packages, package_count = excluded.package_count, updated_at = excluded.updated_at`,
				hostID, m.Path, m.Ecosystem, m.Kind, string(b), len(pkgs), n, n); err != nil {
				return err
			}
		}
		for _, q := range []struct{ sel, del string }{
			{`SELECT path FROM host_app_manifests WHERE host_id = ?`, `DELETE FROM host_app_manifests WHERE host_id = ? AND path = ?`},
			{`SELECT DISTINCT path FROM app_findings WHERE host_id = ?`, `DELETE FROM app_findings WHERE host_id = ? AND path = ?`},
		} {
			rows, err := tx.QueryContext(ctx, q.sel, hostID)
			if err != nil {
				return err
			}
			var gone []string
			for rows.Next() {
				var p string
				if err := rows.Scan(&p); err != nil {
					rows.Close()
					return err
				}
				if !keep[p] {
					gone = append(gone, p)
				}
			}
			if err := rows.Err(); err != nil {
				rows.Close()
				return err
			}
			rows.Close()
			for _, p := range gone {
				if _, err := tx.ExecContext(ctx, q.del, hostID, p); err != nil {
					return err
				}
			}
		}
		_, err := tx.ExecContext(ctx, `UPDATE hosts SET apps_scanned_at = ? WHERE id = ?`, at, hostID)
		return err
	})
}

// AppsScannedAt returns when the host's agent last searched for applications
// (zero if never).
func (s *Store) AppsScannedAt(ctx context.Context, hostID int64) (time.Time, error) {
	var at int64
	err := s.db.QueryRowContext(ctx, `SELECT apps_scanned_at FROM hosts WHERE id = ?`, hostID).Scan(&at)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, ErrNotFound
	}
	return fromTS(at), err
}

// AppsForScan returns a host's manifests with their packages.
func (s *Store) AppsForScan(ctx context.Context, hostID int64) ([]AppScan, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT path, ecosystem, packages FROM host_app_manifests WHERE host_id = ? ORDER BY path`, hostID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AppScan
	for rows.Next() {
		var a AppScan
		var pkgs string
		if err := rows.Scan(&a.Path, &a.Ecosystem, &pkgs); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(pkgs), &a.Packages); err != nil {
			a.Packages = nil
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// SaveAppFindings replaces a manifest's findings with a fresh scan; first
// detection times of findings still present are kept.
func (s *Store) SaveAppFindings(ctx context.Context, hostID int64, path string, detected []DetectedFinding) error {
	n := now()
	return s.tx(ctx, func(tx *Tx) error {
		first := map[[2]string]int64{}
		rows, err := tx.QueryContext(ctx, `SELECT cve_id, package_name, first_detected_at FROM app_findings WHERE host_id = ? AND path = ?`, hostID, path)
		if err != nil {
			return err
		}
		for rows.Next() {
			var cve, pkg string
			var at int64
			if err := rows.Scan(&cve, &pkg, &at); err != nil {
				rows.Close()
				return err
			}
			first[[2]string{cve, pkg}] = at
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		if _, err := tx.ExecContext(ctx, `DELETE FROM app_findings WHERE host_id = ? AND path = ?`, hostID, path); err != nil {
			return err
		}
		list := make([][]any, 0, len(detected))
		seen := map[[2]string]bool{}
		for _, d := range detected {
			k := [2]string{d.CVEID, d.PackageName}
			if seen[k] {
				continue
			}
			seen[k] = true
			at, ok := first[k]
			if !ok {
				at = n
			}
			list = append(list, []any{hostID, path, d.CVEID, d.PackageName, d.InstalledVersion, d.FixedVersion, at})
		}
		if err := insertRows(ctx, tx, `INSERT INTO app_findings (host_id, path, cve_id, package_name, installed_version, fixed_version, first_detected_at)`, "", 7, list); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE host_app_manifests SET scanned_at = ? WHERE host_id = ? AND path = ?`, n, hostID, path)
		return err
	})
}

// HostApps returns a host's manifests with their finding counts, the most
// severe first.
func (s *Store) HostApps(ctx context.Context, hostID int64) ([]AppManifest, error) {
	where, args := andScope(ctx, ` WHERE m.host_id = ?`, []any{hostID}, "m.host_id")
	rows, err := s.db.QueryContext(ctx, `SELECT m.path, m.ecosystem, m.kind, m.package_count, m.first_seen_at, m.updated_at, m.scanned_at,
		COUNT(CASE WHEN v.severity = 'critical' THEN 1 END), COUNT(CASE WHEN v.severity = 'high' THEN 1 END),
		COUNT(CASE WHEN v.severity = 'medium' THEN 1 END), COUNT(CASE WHEN v.severity = 'low' THEN 1 END),
		COUNT(CASE WHEN f.cve_id IS NOT NULL AND (v.severity IS NULL OR v.severity NOT IN ('critical','high','medium','low')) THEN 1 END),
		COUNT(k.cve_id)
		FROM host_app_manifests m
		LEFT JOIN app_findings f ON f.host_id = m.host_id AND f.path = m.path
		LEFT JOIN vulnerabilities v ON v.cve_id = f.cve_id
		LEFT JOIN kev k ON k.cve_id = f.cve_id`+where+`
		GROUP BY m.path, m.ecosystem, m.kind, m.package_count, m.first_seen_at, m.updated_at, m.scanned_at`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AppManifest
	for rows.Next() {
		m := AppManifest{HostID: hostID}
		var first, updated, scanned int64
		if err := rows.Scan(&m.Path, &m.Ecosystem, &m.Kind, &m.PackageCount, &first, &updated, &scanned,
			&m.Vulns.Critical, &m.Vulns.High, &m.Vulns.Medium, &m.Vulns.Low, &m.Vulns.Other, &m.KEV); err != nil {
			return nil, err
		}
		m.FirstSeenAt, m.UpdatedAt, m.ScannedAt = fromTS(first), fromTS(updated), fromTS(scanned)
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	sort.SliceStable(out, func(a, b int) bool {
		x, y := out[a].Vulns, out[b].Vulns
		if x.Critical != y.Critical {
			return x.Critical > y.Critical
		}
		if x.High != y.High {
			return x.High > y.High
		}
		if out[a].Total() != out[b].Total() {
			return out[a].Total() > out[b].Total()
		}
		return out[a].Path < out[b].Path
	})
	return out, nil
}

// AppFindings returns the findings of a host's applications (one file when
// path is set), most severe first.
func (s *Store) AppFindings(ctx context.Context, hostID int64, path string) ([]AppFinding, error) {
	where, args := andScope(ctx, ` WHERE f.host_id = ?`, []any{hostID}, "f.host_id")
	if path != "" {
		where += ` AND f.path = ?`
		args = append(args, path)
	}
	rows, err := s.db.QueryContext(ctx, `SELECT f.path, COALESCE(m.ecosystem, ''), f.cve_id, COALESCE(v.title, ''), COALESCE(v.severity, 'unknown'), v.cvss_score,
		CASE WHEN k.cve_id IS NULL THEN 0 ELSE 1 END, f.package_name, f.installed_version, f.fixed_version, f.first_detected_at
		FROM app_findings f LEFT JOIN host_app_manifests m ON m.host_id = f.host_id AND m.path = f.path
		LEFT JOIN vulnerabilities v ON v.cve_id = f.cve_id LEFT JOIN kev k ON k.cve_id = f.cve_id`+where+`
		ORDER BY CASE COALESCE(v.severity, 'unknown') WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END,
		v.cvss_score DESC NULLS LAST, f.cve_id, f.path, f.package_name`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AppFinding
	for rows.Next() {
		var f AppFinding
		var sev string
		var kev int
		var score sql.NullFloat64
		var first int64
		if err := rows.Scan(&f.Path, &f.Ecosystem, &f.CVEID, &f.Title, &sev, &score, &kev, &f.PackageName, &f.InstalledVersion, &f.FixedVersion, &first); err != nil {
			return nil, err
		}
		f.Severity, f.KnownExploited, f.FirstDetectedAt = vuln.Severity(sev), kev == 1, fromTS(first)
		if score.Valid {
			v := score.Float64
			f.CVSSScore = &v
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// CountHostApps returns the number of a host's application files and their
// findings.
func (s *Store) CountHostApps(ctx context.Context, hostID int64) (files, findings int, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM host_app_manifests WHERE host_id = ?), (SELECT COUNT(*) FROM app_findings WHERE host_id = ?)`,
		hostID, hostID).Scan(&files, &findings)
	return files, findings, err
}
