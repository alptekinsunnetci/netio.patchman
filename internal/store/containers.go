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

// Containers: running Docker/Podman containers reported by agents with the
// containers capability, their images (os-release and packages) and the
// vulnerabilities found in the images' packages. Container findings have no
// status workflow and are not part of scores, SLAs or compliance.

// Container is a running container of a host.
type Container struct {
	HostID      int64
	ID          string
	Name        string
	Image       string
	ImageID     string
	Runtime     string
	FirstSeenAt time.Time
	LastSeenAt  time.Time
}

// ShortID is the 12-character container id the runtimes show.
func (c Container) ShortID() string {
	if len(c.ID) > 12 {
		return c.ID[:12]
	}
	return c.ID
}

// ContainerImage is an image of the host's running containers.
type ContainerImage struct {
	HostID         int64
	ID             string
	OSID           string
	OSVersionID    string
	OSVersion      string
	OSName         string
	Upstream       string
	PackageManager string
	PackageCount   int
	Error          string
	// Ecosystem is the OSV ecosystem the image was matched with ("" when its
	// operating system is not supported or it was not scanned yet).
	Ecosystem   string
	FirstSeenAt time.Time
	UpdatedAt   time.Time
	ScannedAt   time.Time
	Containers  []Container
	Vulns       SeverityCounts
	KEV         int
}

// ShortID is the image id without the digest prefix, 12 characters.
func (im ContainerImage) ShortID() string {
	id := im.ID
	if len(id) > 7 && id[:7] == "sha256:" {
		id = id[7:]
	}
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

// Total is the number of findings in the image.
func (im ContainerImage) Total() int { return im.Vulns.Total() }

// ContainerFinding is a vulnerability in an image's package.
type ContainerFinding struct {
	ImageID          string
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

// ContainerScan is an image to match: its operating system and packages.
type ContainerScan struct {
	ID       string
	Info     protocol.HostInfo
	Packages []protocol.Package
}

// SaveContainers replaces a host's running containers and their images
// with a report's. Images no longer used lose their findings.
func (s *Store) SaveContainers(ctx context.Context, hostID int64, cs []protocol.Container, imgs []protocol.ContainerImage) error {
	n := now()
	return s.tx(ctx, func(tx *Tx) error {
		var locked int64
		if err := tx.QueryRowContext(ctx, `SELECT id FROM hosts WHERE id = ? FOR UPDATE`, hostID).Scan(&locked); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		keepC := map[string]bool{}
		for _, c := range cs {
			keepC[c.ID] = true
			if _, err := tx.ExecContext(ctx, `INSERT INTO host_containers (host_id, container_id, name, image, image_id, runtime, first_seen_at, last_seen_at)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (host_id, container_id) DO UPDATE SET name = excluded.name, image = excluded.image,
				image_id = excluded.image_id, runtime = excluded.runtime, last_seen_at = excluded.last_seen_at`,
				hostID, c.ID, c.Name, c.Image, c.ImageID, c.Runtime, n, n); err != nil {
				return err
			}
		}
		keepI := map[string]bool{}
		for _, im := range imgs {
			keepI[im.ID] = true
			pkgs := im.Packages
			if pkgs == nil {
				pkgs = []protocol.Package{}
			}
			b, err := json.Marshal(pkgs)
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO host_container_images (host_id, image_id, os_id, os_version_id, os_version, os_name, upstream,
				package_manager, packages, package_count, error, first_seen_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
				ON CONFLICT (host_id, image_id) DO UPDATE SET os_id = excluded.os_id, os_version_id = excluded.os_version_id, os_version = excluded.os_version,
				os_name = excluded.os_name, upstream = excluded.upstream, package_manager = excluded.package_manager, packages = excluded.packages,
				package_count = excluded.package_count, error = excluded.error, updated_at = excluded.updated_at`,
				hostID, im.ID, im.OSID, im.OSVersionID, im.OSVersion, im.OSName, im.Upstream, im.PackageManager, string(b), len(pkgs), im.Error, n, n); err != nil {
				return err
			}
		}
		// Remove what the report no longer has.
		for _, q := range []struct {
			sel, del string
			keep     map[string]bool
		}{
			{`SELECT container_id FROM host_containers WHERE host_id = ?`, `DELETE FROM host_containers WHERE host_id = ? AND container_id = ?`, keepC},
			{`SELECT image_id FROM host_container_images WHERE host_id = ?`, `DELETE FROM host_container_images WHERE host_id = ? AND image_id = ?`, keepI},
			{`SELECT DISTINCT image_id FROM container_findings WHERE host_id = ?`, `DELETE FROM container_findings WHERE host_id = ? AND image_id = ?`, keepI},
		} {
			rows, err := tx.QueryContext(ctx, q.sel, hostID)
			if err != nil {
				return err
			}
			var gone []string
			for rows.Next() {
				var id string
				if err := rows.Scan(&id); err != nil {
					rows.Close()
					return err
				}
				if !q.keep[id] {
					gone = append(gone, id)
				}
			}
			if err := rows.Err(); err != nil {
				rows.Close()
				return err
			}
			rows.Close()
			for _, id := range gone {
				if _, err := tx.ExecContext(ctx, q.del, hostID, id); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

// CountHostContainers returns the number of a host's running containers.
func (s *Store) CountHostContainers(ctx context.Context, hostID int64) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM host_containers WHERE host_id = ?`, hostID).Scan(&n)
	return n, err
}

// ContainerImagesForScan returns a host's images with their packages.
func (s *Store) ContainerImagesForScan(ctx context.Context, hostID int64) ([]ContainerScan, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT image_id, os_id, os_version_id, os_version, os_name, upstream, packages
		FROM host_container_images WHERE host_id = ? ORDER BY image_id`, hostID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ContainerScan
	for rows.Next() {
		var c ContainerScan
		var pkgs string
		if err := rows.Scan(&c.ID, &c.Info.OSID, &c.Info.OSVersionID, &c.Info.OSVersion, &c.Info.OSName, &c.Info.Upstream, &pkgs); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(pkgs), &c.Packages); err != nil {
			c.Packages = nil
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// SaveContainerFindings replaces an image's findings with a fresh scan;
// first detection times of findings still present are kept.
func (s *Store) SaveContainerFindings(ctx context.Context, hostID int64, imageID, ecosystem string, detected []DetectedFinding) error {
	n := now()
	return s.tx(ctx, func(tx *Tx) error {
		first := map[[2]string]int64{}
		rows, err := tx.QueryContext(ctx, `SELECT cve_id, package_name, first_detected_at FROM container_findings WHERE host_id = ? AND image_id = ?`, hostID, imageID)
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
		if _, err := tx.ExecContext(ctx, `DELETE FROM container_findings WHERE host_id = ? AND image_id = ?`, hostID, imageID); err != nil {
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
			list = append(list, []any{hostID, imageID, d.CVEID, d.PackageName, d.InstalledVersion, d.FixedVersion, at})
		}
		if err := insertRows(ctx, tx, `INSERT INTO container_findings (host_id, image_id, cve_id, package_name, installed_version, fixed_version, first_detected_at)`, "", 7, list); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE host_container_images SET ecosystem = ?, scanned_at = ? WHERE host_id = ? AND image_id = ?`, ecosystem, n, hostID, imageID)
		return err
	})
}

// HostContainers returns a host's images with their running containers and
// finding counts, images with the most severe findings first.
func (s *Store) HostContainers(ctx context.Context, hostID int64) ([]ContainerImage, error) {
	where, args := andScope(ctx, ` WHERE i.host_id = ?`, []any{hostID}, "i.host_id")
	rows, err := s.db.QueryContext(ctx, `SELECT i.image_id, i.os_id, i.os_version_id, i.os_version, i.os_name, i.upstream, i.package_manager, i.package_count,
		i.error, i.ecosystem, i.first_seen_at, i.updated_at, i.scanned_at,
		COUNT(CASE WHEN v.severity = 'critical' THEN 1 END), COUNT(CASE WHEN v.severity = 'high' THEN 1 END),
		COUNT(CASE WHEN v.severity = 'medium' THEN 1 END), COUNT(CASE WHEN v.severity = 'low' THEN 1 END),
		COUNT(CASE WHEN f.cve_id IS NOT NULL AND (v.severity IS NULL OR v.severity NOT IN ('critical','high','medium','low')) THEN 1 END),
		COUNT(k.cve_id)
		FROM host_container_images i
		LEFT JOIN container_findings f ON f.host_id = i.host_id AND f.image_id = i.image_id
		LEFT JOIN vulnerabilities v ON v.cve_id = f.cve_id
		LEFT JOIN kev k ON k.cve_id = f.cve_id`+where+`
		GROUP BY i.image_id, i.os_id, i.os_version_id, i.os_version, i.os_name, i.upstream, i.package_manager, i.package_count,
		i.error, i.ecosystem, i.first_seen_at, i.updated_at, i.scanned_at`, args...)
	if err != nil {
		return nil, err
	}
	var out []ContainerImage
	idx := map[string]int{}
	for rows.Next() {
		im := ContainerImage{HostID: hostID}
		var first, updated, scanned int64
		if err := rows.Scan(&im.ID, &im.OSID, &im.OSVersionID, &im.OSVersion, &im.OSName, &im.Upstream, &im.PackageManager, &im.PackageCount,
			&im.Error, &im.Ecosystem, &first, &updated, &scanned,
			&im.Vulns.Critical, &im.Vulns.High, &im.Vulns.Medium, &im.Vulns.Low, &im.Vulns.Other, &im.KEV); err != nil {
			rows.Close()
			return nil, err
		}
		im.FirstSeenAt, im.UpdatedAt, im.ScannedAt = fromTS(first), fromTS(updated), fromTS(scanned)
		idx[im.ID] = len(out)
		out = append(out, im)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	if len(out) == 0 {
		return nil, nil
	}
	crows, err := s.db.QueryContext(ctx, `SELECT container_id, name, image, image_id, runtime, first_seen_at, last_seen_at
		FROM host_containers WHERE host_id = ? ORDER BY name, container_id`, hostID)
	if err != nil {
		return nil, err
	}
	defer crows.Close()
	for crows.Next() {
		c := Container{HostID: hostID}
		var first, last int64
		if err := crows.Scan(&c.ID, &c.Name, &c.Image, &c.ImageID, &c.Runtime, &first, &last); err != nil {
			return nil, err
		}
		c.FirstSeenAt, c.LastSeenAt = fromTS(first), fromTS(last)
		if i, ok := idx[c.ImageID]; ok {
			out[i].Containers = append(out[i].Containers, c)
		}
	}
	if err := crows.Err(); err != nil {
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
		return out[a].ID < out[b].ID
	})
	return out, nil
}

// ContainerFindings returns the findings of a host's images (one image when
// imageID is set), most severe first.
func (s *Store) ContainerFindings(ctx context.Context, hostID int64, imageID string) ([]ContainerFinding, error) {
	where, args := andScope(ctx, ` WHERE f.host_id = ?`, []any{hostID}, "f.host_id")
	if imageID != "" {
		where += ` AND f.image_id = ?`
		args = append(args, imageID)
	}
	rows, err := s.db.QueryContext(ctx, `SELECT f.image_id, f.cve_id, COALESCE(v.title, ''), COALESCE(v.severity, 'unknown'), v.cvss_score,
		CASE WHEN k.cve_id IS NULL THEN 0 ELSE 1 END, f.package_name, f.installed_version, f.fixed_version, f.first_detected_at
		FROM container_findings f LEFT JOIN vulnerabilities v ON v.cve_id = f.cve_id LEFT JOIN kev k ON k.cve_id = f.cve_id`+where+`
		ORDER BY CASE COALESCE(v.severity, 'unknown') WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END,
		v.cvss_score DESC NULLS LAST, f.cve_id, f.package_name`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ContainerFinding
	for rows.Next() {
		var f ContainerFinding
		var sev string
		var kev int
		var score sql.NullFloat64
		var first int64
		if err := rows.Scan(&f.ImageID, &f.CVEID, &f.Title, &sev, &score, &kev, &f.PackageName, &f.InstalledVersion, &f.FixedVersion, &first); err != nil {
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
