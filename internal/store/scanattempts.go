package store

import (
	"context"
	"time"
)

// Scan attempts (issue #16). A scan that fails, or that never finished
// because the server stopped during it (killed for lack of memory, for
// example), counts as a failure of that host. The host then goes behind the
// hosts without failures and, from the second failure in a row, waits
// before its next attempt, so one host can neither block the scan queue nor
// keep crashing the server right after every restart.

// Scan backoff: the first failure only moves a host to the end of the
// queue, then the wait starts at scanBackoffBase and doubles up to
// scanBackoffMax.
const (
	scanBackoffBase = 10 * time.Minute
	scanBackoffMax  = 6 * time.Hour
)

// ScanBackoff returns how long a host waits after its n-th failed scan in a row.
func ScanBackoff(failures int) time.Duration {
	if failures <= 1 {
		return 0
	}
	d := scanBackoffBase
	for i := 2; i < failures && d < scanBackoffMax; i++ {
		d *= 2
	}
	return min(d, scanBackoffMax)
}

// ScanAttempt is a host's failed scan as recorded by ScanFailed and
// InterruptedScans.
type ScanAttempt struct {
	HostID   int64
	Hostname string
	// Failures counts the failed scans in a row, this one included.
	Failures int
	// RetryAt is the earliest next attempt (the time of the failure when the
	// host only moves to the end of the queue).
	RetryAt time.Time
}

// BeginScan records that a scan of host id starts. A mark still set when
// the scanner starts again means that the server stopped during the scan
// (InterruptedScans).
func (s *Store) BeginScan(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE hosts SET scan_started_at = ? WHERE id = ?`, now(), id)
	return err
}

// EndScan clears the mark of BeginScan without counting a failure, for a
// scan stopped by a shutdown of the server.
func (s *Store) EndScan(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE hosts SET scan_started_at = 0 WHERE id = ?`, id)
	return err
}

// ScanFailed counts a failed scan of host id and sets the time of its next
// attempt (ScanBackoff). The host keeps needs_scan.
func (s *Store) ScanFailed(ctx context.Context, id int64) (ScanAttempt, error) {
	var a ScanAttempt
	err := s.tx(ctx, func(tx *Tx) error {
		var err error
		a, err = scanFailedTx(ctx, tx, id)
		return err
	})
	return a, err
}

func scanFailedTx(ctx context.Context, tx *Tx, id int64) (ScanAttempt, error) {
	a := ScanAttempt{HostID: id}
	if err := tx.QueryRowContext(ctx, `SELECT hostname, scan_failures FROM hosts WHERE id = ? FOR UPDATE`, id).
		Scan(&a.Hostname, &a.Failures); err != nil {
		return a, err
	}
	a.Failures++
	n := now()
	retry := n + int64(ScanBackoff(a.Failures)/time.Second)
	a.RetryAt = fromTS(retry)
	_, err := tx.ExecContext(ctx, `UPDATE hosts SET scan_started_at = 0, scan_failures = ?, scan_retry_at = ? WHERE id = ?`,
		a.Failures, retry, id)
	return a, err
}

// InterruptedScans counts every scan that BeginScan marked and that never
// ended as a failure, and returns those hosts. The scanner calls it once
// at start, before it scans.
func (s *Store) InterruptedScans(ctx context.Context) ([]ScanAttempt, error) {
	var out []ScanAttempt
	err := s.tx(ctx, func(tx *Tx) error {
		out = nil
		rows, err := tx.QueryContext(ctx, `SELECT id FROM hosts WHERE scan_started_at > 0 ORDER BY id FOR UPDATE`)
		if err != nil {
			return err
		}
		var ids []int64
		for rows.Next() {
			var id int64
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			ids = append(ids, id)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, id := range ids {
			a, err := scanFailedTx(ctx, tx, id)
			if err != nil {
				return err
			}
			out = append(out, a)
		}
		return nil
	})
	return out, err
}
