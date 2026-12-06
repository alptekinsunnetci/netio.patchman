-- Offline vulnerability data (air-gapped installs, PATCHMAN_OFFLINE): OSV
-- records imported from the ecosystem archives in <data>/offline/osv, the
-- packages they name, and the imported archives. Kept apart from the
-- download cache (osv_records), which is pruned.
CREATE TABLE osv_offline_records (
    id       TEXT PRIMARY KEY,
    modified TEXT NOT NULL,
    source   TEXT NOT NULL,
    data     BLOB NOT NULL
);
CREATE INDEX osv_offline_records_source ON osv_offline_records(source);

CREATE TABLE osv_offline_index (
    ecosystem TEXT NOT NULL,
    name      TEXT NOT NULL,
    vuln_id   TEXT NOT NULL,
    source    TEXT NOT NULL,
    PRIMARY KEY (ecosystem, name, vuln_id, source)
);
CREATE INDEX osv_offline_index_source ON osv_offline_index(source);

CREATE TABLE osv_offline_sources (
    name        TEXT PRIMARY KEY,
    size        INTEGER NOT NULL,
    modified_at INTEGER NOT NULL,
    records     INTEGER NOT NULL,
    imported_at INTEGER NOT NULL
);
