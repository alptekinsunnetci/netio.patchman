-- Containers (agent capability "containers"): running Docker/Podman
-- containers per host, their images with the packages inside (JSON) and the
-- vulnerabilities found in those packages. Container findings are kept apart
-- from host findings: they are not part of scores, SLAs or compliance.
CREATE TABLE host_container_images (
    host_id         BIGINT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE DEFERRABLE,
    image_id        TEXT NOT NULL,
    os_id           TEXT NOT NULL DEFAULT '',
    os_version_id   TEXT NOT NULL DEFAULT '',
    os_version      TEXT NOT NULL DEFAULT '',
    os_name         TEXT NOT NULL DEFAULT '',
    upstream        TEXT NOT NULL DEFAULT '',
    package_manager TEXT NOT NULL DEFAULT '',
    packages        TEXT NOT NULL DEFAULT '[]',
    package_count   BIGINT NOT NULL DEFAULT 0,
    error           TEXT NOT NULL DEFAULT '',
    ecosystem       TEXT NOT NULL DEFAULT '',
    first_seen_at   BIGINT NOT NULL,
    updated_at      BIGINT NOT NULL,
    scanned_at      BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (host_id, image_id)
);

CREATE TABLE host_containers (
    host_id       BIGINT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE DEFERRABLE,
    container_id  TEXT NOT NULL,
    name          TEXT NOT NULL,
    image         TEXT NOT NULL DEFAULT '',
    image_id      TEXT NOT NULL,
    runtime       TEXT NOT NULL,
    first_seen_at BIGINT NOT NULL,
    last_seen_at  BIGINT NOT NULL,
    PRIMARY KEY (host_id, container_id)
);

CREATE TABLE container_findings (
    host_id           BIGINT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE DEFERRABLE,
    image_id          TEXT NOT NULL,
    cve_id            TEXT NOT NULL,
    package_name      TEXT NOT NULL,
    installed_version TEXT NOT NULL,
    fixed_version     TEXT NOT NULL DEFAULT '',
    first_detected_at BIGINT NOT NULL,
    PRIMARY KEY (host_id, image_id, cve_id, package_name)
);
CREATE INDEX container_findings_cve ON container_findings(cve_id);
