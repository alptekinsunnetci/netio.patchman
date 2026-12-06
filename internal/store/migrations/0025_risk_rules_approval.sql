-- Risk-acceptance rules: accept (or mark as false positive) every open
-- finding that matches a CVE and/or package pattern (globs), optionally
-- limited to a host group, a highest severity and non-KEV findings. A
-- finding remembers the rule that set its status (risk_rule_id).
CREATE TABLE risk_rules (
    id              INTEGER PRIMARY KEY,
    name            TEXT NOT NULL,
    cve_pattern     TEXT NOT NULL DEFAULT '',
    package_pattern TEXT NOT NULL DEFAULT '',
    group_id        INTEGER REFERENCES host_groups(id) ON DELETE CASCADE,
    max_severity    TEXT NOT NULL DEFAULT '',
    include_kev     INTEGER NOT NULL DEFAULT 0,
    status          TEXT NOT NULL DEFAULT 'accepted_risk',
    note            TEXT NOT NULL,
    expires_at      INTEGER NOT NULL DEFAULT 0,
    enabled         INTEGER NOT NULL DEFAULT 1,
    created_by      INTEGER REFERENCES users(id) ON DELETE SET NULL,
    created_at      INTEGER NOT NULL,
    applied_count   INTEGER NOT NULL DEFAULT 0,
    last_applied_at INTEGER NOT NULL DEFAULT 0
);
ALTER TABLE findings ADD COLUMN risk_rule_id INTEGER;
CREATE INDEX findings_risk_rule ON findings(risk_rule_id) WHERE risk_rule_id IS NOT NULL;

-- Scheduled updates that need an approval: the window waiting for one
-- (pending_window, its start time) and the window approved (in advance or
-- while waiting) with who approved it.
ALTER TABLE schedules ADD COLUMN require_approval INTEGER NOT NULL DEFAULT 0;
ALTER TABLE schedules ADD COLUMN pending_window INTEGER NOT NULL DEFAULT 0;
ALTER TABLE schedules ADD COLUMN approved_window INTEGER NOT NULL DEFAULT 0;
ALTER TABLE schedules ADD COLUMN approved_by INTEGER REFERENCES users(id) ON DELETE SET NULL;
ALTER TABLE schedules ADD COLUMN approved_at INTEGER NOT NULL DEFAULT 0;
