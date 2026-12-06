-- Application dependencies (agent capability "apps"): lock files, manifests
-- and binaries found in application directories (npm, PyPI, Composer, Maven,
-- Go, RubyGems, crates.io, NuGet) with their packages (JSON), and the
-- vulnerabilities OSV knows for them. Like container findings they are kept
-- apart from host findings: no status, score, SLA or compliance.
CREATE TABLE host_app_manifests (
    host_id       BIGINT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE DEFERRABLE,
    path          TEXT NOT NULL,
    ecosystem     TEXT NOT NULL,
    kind          TEXT NOT NULL,
    packages      TEXT NOT NULL DEFAULT '[]',
    package_count BIGINT NOT NULL DEFAULT 0,
    first_seen_at BIGINT NOT NULL,
    updated_at    BIGINT NOT NULL,
    scanned_at    BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (host_id, path)
);

CREATE TABLE app_findings (
    host_id           BIGINT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE DEFERRABLE,
    path              TEXT NOT NULL,
    cve_id            TEXT NOT NULL,
    package_name      TEXT NOT NULL,
    installed_version TEXT NOT NULL,
    fixed_version     TEXT NOT NULL DEFAULT '',
    first_detected_at BIGINT NOT NULL,
    PRIMARY KEY (host_id, path, cve_id, package_name)
);
CREATE INDEX app_findings_cve ON app_findings(cve_id);

-- When the agent last searched for applications (0 = never).
ALTER TABLE hosts ADD COLUMN apps_scanned_at BIGINT NOT NULL DEFAULT 0;
