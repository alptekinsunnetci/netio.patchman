-- Scan attempts (issue #16): a scan that fails, or that never finished because
-- the server stopped during it (scan_started_at left behind), counts as a
-- failure; the host then waits before its next attempt so it cannot block
-- the queue or keep crashing the server. A successful scan resets them.
ALTER TABLE hosts ADD COLUMN scan_started_at INTEGER NOT NULL DEFAULT 0;
ALTER TABLE hosts ADD COLUMN scan_failures INTEGER NOT NULL DEFAULT 0;
ALTER TABLE hosts ADD COLUMN scan_retry_at INTEGER NOT NULL DEFAULT 0;
