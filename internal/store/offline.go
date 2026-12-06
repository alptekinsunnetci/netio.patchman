package store

import (
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

// Offline vulnerability data (air-gapped installs): OSV records imported
// from ecosystem archives and the packages they name. The scanner matches
// against them instead of api.osv.dev when offline mode is on.

// OfflineSource is an imported archive.
type OfflineSource struct {
	Name       string // path below the offline OSV directory
	Size       int64
	ModifiedAt time.Time // file modification time
	Records    int
	ImportedAt time.Time
}

// OfflineRecord is one record of an archive with the packages it names
// ([ecosystem, name] pairs, names normalized by the caller).
type OfflineRecord struct {
	ID       string
	Modified string
	Data     []byte // compact JSON
	Packages [][2]string
}

// OfflineSources lists the imported archives by name.
func (s *Store) OfflineSources(ctx context.Context) ([]OfflineSource, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT name, size, modified_at, records, imported_at FROM osv_offline_sources ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []OfflineSource
	for rows.Next() {
		var o OfflineSource
		var mod, imp int64
		if err := rows.Scan(&o.Name, &o.Size, &mod, &o.Records, &imp); err != nil {
			return nil, err
		}
		o.ModifiedAt, o.ImportedAt = fromTS(mod), fromTS(imp)
		out = append(out, o)
	}
	return out, rows.Err()
}

// ClearOfflineSource removes an archive's records, index entries and its
// import row (before it is imported again, or when it was removed).
func (s *Store) ClearOfflineSource(ctx context.Context, name string) error {
	return s.tx(ctx, func(tx *Tx) error {
		for _, q := range []string{
			`DELETE FROM osv_offline_index WHERE source = ?`,
			`DELETE FROM osv_offline_records WHERE source = ?`,
			`DELETE FROM osv_offline_sources WHERE name = ?`,
		} {
			if _, err := tx.ExecContext(ctx, q, name); err != nil {
				return err
			}
		}
		return nil
	})
}

// AddOfflineRecords stores a batch of an archive's records. A record that
// another archive brought too is taken over by this one.
func (s *Store) AddOfflineRecords(ctx context.Context, source string, recs []OfflineRecord) error {
	rows := make([][]any, 0, len(recs))
	var index [][]any
	for _, r := range recs {
		var buf bytes.Buffer
		zw, _ := gzip.NewWriterLevel(&buf, gzip.BestSpeed)
		if _, err := zw.Write(r.Data); err != nil {
			return err
		}
		if err := zw.Close(); err != nil {
			return err
		}
		rows = append(rows, []any{r.ID, r.Modified, source, buf.Bytes()})
		seen := map[[2]string]bool{}
		for _, p := range r.Packages {
			if p[0] == "" || p[1] == "" || seen[p] {
				continue
			}
			seen[p] = true
			index = append(index, []any{p[0], p[1], r.ID, source})
		}
	}
	return s.tx(ctx, func(tx *Tx) error {
		if err := insertRows(ctx, tx, `INSERT INTO osv_offline_records (id, modified, source, data)`,
			` ON CONFLICT (id) DO UPDATE SET modified = excluded.modified, source = excluded.source, data = excluded.data`, 4, rows); err != nil {
			return err
		}
		return insertRows(ctx, tx, `INSERT INTO osv_offline_index (ecosystem, name, vuln_id, source)`,
			` ON CONFLICT (ecosystem, name, vuln_id, source) DO NOTHING`, 4, index)
	})
}

// SaveOfflineSource records a finished import.
func (s *Store) SaveOfflineSource(ctx context.Context, o OfflineSource) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO osv_offline_sources (name, size, modified_at, records, imported_at) VALUES (?, ?, ?, ?, ?)
		ON CONFLICT (name) DO UPDATE SET size = excluded.size, modified_at = excluded.modified_at, records = excluded.records, imported_at = excluded.imported_at`,
		o.Name, o.Size, o.ModifiedAt.Unix(), o.Records, now())
	return err
}

// OfflineLookup returns the ids of the records that name each package of
// one ecosystem (names as indexed).
func (s *Store) OfflineLookup(ctx context.Context, ecosystem string, names []string) (map[string][]string, error) {
	out := map[string][]string{}
	for len(names) > 0 {
		n := min(len(names), 500)
		chunk := names[:n]
		names = names[n:]
		args := make([]any, 0, n+1)
		args = append(args, ecosystem)
		for _, nm := range chunk {
			args = append(args, nm)
		}
		rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT name, vuln_id FROM osv_offline_index WHERE ecosystem = ? AND name IN (?`+
			strings.Repeat(", ?", n-1)+`)`, args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var name, id string
			if err := rows.Scan(&name, &id); err != nil {
				rows.Close()
				return nil, err
			}
			out[name] = append(out[name], id)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, err
		}
		rows.Close()
	}
	return out, nil
}

// OfflineRecord returns an imported record's modified stamp and JSON.
func (s *Store) OfflineRecord(ctx context.Context, id string) (modified string, data []byte, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT modified, data FROM osv_offline_records WHERE id = ?`, id).Scan(&modified, &data)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", nil, ErrNotFound
		}
		return "", nil, err
	}
	data, err = gunzip(data)
	return modified, data, err
}

// OfflineCounts returns the number of imported records and index entries.
func (s *Store) OfflineCounts(ctx context.Context) (records, packages int, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM osv_offline_records), (SELECT COUNT(*) FROM osv_offline_index)`).Scan(&records, &packages)
	return records, packages, err
}

// ClearOSVQueries drops every cached package query, so the next scan
// matches against changed vulnerability data.
func (s *Store) ClearOSVQueries(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM osv_queries`)
	return err
}

// EcosystemsInUse lists the OSV ecosystems the scanner queried and those
// of the application files, for preparing an offline download.
func (s *Store) EcosystemsInUse(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT ecosystem FROM osv_queries UNION SELECT DISTINCT ecosystem FROM host_app_manifests ORDER BY 1`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var e string
		if err := rows.Scan(&e); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
