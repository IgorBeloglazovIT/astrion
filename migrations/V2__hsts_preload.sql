CREATE TABLE hsts_preload (
    domain TEXT PRIMARY KEY NOT NULL,
    include_subdomains INTEGER NOT NULL DEFAULT 0 CHECK (include_subdomains IN (0, 1)),
    updated_at INTEGER NOT NULL
);

CREATE INDEX idx_hsts_preload_updated ON hsts_preload(updated_at);

INSERT INTO schema_meta(version, applied_at, description)
VALUES (2, strftime('%s','now'), 'hsts preload list');
