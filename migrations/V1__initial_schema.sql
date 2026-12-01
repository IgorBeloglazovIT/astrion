CREATE TABLE schema_meta (
    version INTEGER PRIMARY KEY,
    applied_at INTEGER NOT NULL,
    description TEXT NOT NULL
);
INSERT INTO schema_meta(version, applied_at, description)
VALUES (1, CAST(strftime('%s', 'now') AS INTEGER), 'Initial MSP Audit schema');

CREATE TABLE clients (
    id TEXT PRIMARY KEY NOT NULL,
    name TEXT NOT NULL CHECK (length(trim(name)) > 0),
    contact TEXT,
    email TEXT,
    phone TEXT,
    notes TEXT,
    color TEXT NOT NULL DEFAULT '#16B8C8'
        CHECK (length(color) = 7 AND substr(color, 1, 1) = '#'),
    archived INTEGER NOT NULL DEFAULT 0 CHECK (archived IN (0, 1)),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE INDEX idx_clients_archived_name ON clients(archived, name COLLATE NOCASE);

CREATE TABLE operators (
    id TEXT PRIMARY KEY NOT NULL,
    display_name TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('msp_owner', 'msp_engineer', 'observer', 'smb_admin')),
    created_at INTEGER NOT NULL
);

CREATE TABLE client_assignments (
    client_id TEXT NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
    operator_id TEXT NOT NULL REFERENCES operators(id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK (role IN ('msp_owner', 'msp_engineer', 'observer', 'smb_admin')),
    created_at INTEGER NOT NULL,
    PRIMARY KEY (client_id, operator_id)
);

CREATE TABLE client_branding (
    client_id TEXT PRIMARY KEY NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
    logo_path TEXT,
    color TEXT NOT NULL DEFAULT '#16B8C8'
        CHECK (length(color) = 7 AND substr(color, 1, 1) = '#'),
    report_signature TEXT,
    report_contacts_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE projects (
    id TEXT PRIMARY KEY NOT NULL,
    client_id TEXT NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
    name TEXT NOT NULL CHECK (length(trim(name)) > 0),
    kind TEXT NOT NULL CHECK (kind IN ('external', 'internal', 'cloud', 'mixed')),
    archived INTEGER NOT NULL DEFAULT 0 CHECK (archived IN (0, 1)),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    UNIQUE (client_id, id),
    UNIQUE (client_id, name COLLATE NOCASE)
);
CREATE INDEX idx_projects_client_archived ON projects(client_id, archived, name);

CREATE TABLE scopes (
    id TEXT PRIMARY KEY NOT NULL,
    client_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (
        kind IN ('domain', 'ip', 'cidr', 'asn', 'url', 'windows_host', 'cloud_account')
    ),
    canonical_value TEXT NOT NULL CHECK (length(trim(canonical_value)) > 0),
    display_name TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    UNIQUE (client_id, id),
    UNIQUE (client_id, project_id, kind, canonical_value),
    FOREIGN KEY (client_id, project_id) REFERENCES projects(client_id, id) ON DELETE CASCADE
);
CREATE INDEX idx_scopes_project ON scopes(client_id, project_id, kind);

CREATE TABLE scope_authorizations (
    id TEXT PRIMARY KEY NOT NULL,
    client_id TEXT NOT NULL,
    scope_id TEXT NOT NULL,
    reference TEXT NOT NULL CHECK (length(trim(reference)) > 0),
    note TEXT NOT NULL DEFAULT '',
    granted_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL CHECK (expires_at > granted_at),
    acknowledged INTEGER NOT NULL CHECK (acknowledged IN (0, 1)),
    created_at INTEGER NOT NULL,
    UNIQUE (client_id, id),
    FOREIGN KEY (client_id, scope_id) REFERENCES scopes(client_id, id) ON DELETE CASCADE
);
CREATE INDEX idx_scope_authorizations_expiry
    ON scope_authorizations(client_id, scope_id, expires_at DESC);

CREATE TABLE assets (
    id TEXT PRIMARY KEY NOT NULL,
    client_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    parent_asset_id TEXT,
    kind TEXT NOT NULL CHECK (kind IN ('domain', 'ip', 'url', 'windows_host', 'cloud_resource')),
    canonical_value TEXT NOT NULL,
    display_name TEXT NOT NULL,
    criticality INTEGER NOT NULL DEFAULT 3 CHECK (criticality BETWEEN 1 AND 5),
    owner TEXT,
    tags_json TEXT NOT NULL DEFAULT '[]',
    exposure TEXT NOT NULL DEFAULT 'internet'
        CHECK (exposure IN ('internet', 'dmz', 'internal', 'local')),
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    UNIQUE (client_id, id),
    UNIQUE (client_id, project_id, kind, canonical_value),
    FOREIGN KEY (client_id, project_id) REFERENCES projects(client_id, id) ON DELETE CASCADE,
    FOREIGN KEY (client_id, parent_asset_id) REFERENCES assets(client_id, id) ON DELETE CASCADE
);
CREATE INDEX idx_assets_client_project ON assets(client_id, project_id, kind, canonical_value);

CREATE TABLE services (
    id TEXT PRIMARY KEY NOT NULL,
    client_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    protocol TEXT NOT NULL CHECK (protocol IN ('tcp', 'udp', 'http', 'https', 'other')),
    port INTEGER CHECK (port BETWEEN 1 AND 65535),
    service_name TEXT,
    banner TEXT,
    state TEXT NOT NULL DEFAULT 'observed'
        CHECK (state IN ('observed', 'open', 'closed', 'unknown')),
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    UNIQUE (client_id, id),
    UNIQUE (client_id, asset_id, protocol, port),
    FOREIGN KEY (client_id, project_id) REFERENCES projects(client_id, id) ON DELETE CASCADE,
    FOREIGN KEY (client_id, asset_id) REFERENCES assets(client_id, id) ON DELETE CASCADE
);
CREATE INDEX idx_services_asset ON services(client_id, asset_id, port);

CREATE TABLE technologies (
    id TEXT PRIMARY KEY NOT NULL,
    client_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    service_id TEXT,
    vendor TEXT,
    product TEXT NOT NULL,
    version TEXT,
    confidence REAL NOT NULL CHECK (confidence BETWEEN 0.0 AND 1.0),
    source TEXT NOT NULL,
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    UNIQUE (client_id, id),
    FOREIGN KEY (client_id, project_id) REFERENCES projects(client_id, id) ON DELETE CASCADE,
    FOREIGN KEY (client_id, asset_id) REFERENCES assets(client_id, id) ON DELETE CASCADE,
    FOREIGN KEY (client_id, service_id) REFERENCES services(client_id, id) ON DELETE CASCADE
);
CREATE INDEX idx_technologies_product ON technologies(client_id, product, version);

CREATE TABLE certificates (
    id TEXT PRIMARY KEY NOT NULL,
    client_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    service_id TEXT,
    fingerprint_sha256 TEXT NOT NULL,
    subject TEXT,
    issuer TEXT,
    serial_number TEXT,
    not_before INTEGER,
    not_after INTEGER,
    sans_json TEXT NOT NULL DEFAULT '[]',
    self_signed INTEGER CHECK (self_signed IN (0, 1)),
    chain_valid INTEGER CHECK (chain_valid IN (0, 1)),
    tls_version TEXT,
    cipher_suite TEXT,
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    UNIQUE (client_id, id),
    UNIQUE (client_id, asset_id, fingerprint_sha256),
    FOREIGN KEY (client_id, project_id) REFERENCES projects(client_id, id) ON DELETE CASCADE,
    FOREIGN KEY (client_id, asset_id) REFERENCES assets(client_id, id) ON DELETE CASCADE,
    FOREIGN KEY (client_id, service_id) REFERENCES services(client_id, id) ON DELETE CASCADE
);

CREATE TABLE http_observations (
    id TEXT PRIMARY KEY NOT NULL,
    client_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    service_id TEXT,
    url TEXT NOT NULL,
    status_code INTEGER,
    headers_json TEXT NOT NULL DEFAULT '{}',
    page_title TEXT,
    redirect_chain_json TEXT NOT NULL DEFAULT '[]',
    body_sha256 TEXT,
    observed_at INTEGER NOT NULL,
    UNIQUE (client_id, id),
    FOREIGN KEY (client_id, project_id) REFERENCES projects(client_id, id) ON DELETE CASCADE,
    FOREIGN KEY (client_id, asset_id) REFERENCES assets(client_id, id) ON DELETE CASCADE,
    FOREIGN KEY (client_id, service_id) REFERENCES services(client_id, id) ON DELETE CASCADE
);
CREATE INDEX idx_http_observations_asset ON http_observations(client_id, asset_id, observed_at);

CREATE TABLE scan_profiles (
    id TEXT PRIMARY KEY NOT NULL,
    client_id TEXT NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
    project_id TEXT,
    name TEXT NOT NULL,
    profile_type TEXT NOT NULL CHECK (profile_type IN ('quick', 'full', 'custom')),
    config_json TEXT NOT NULL DEFAULT '{}',
    schedule_json TEXT,
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    UNIQUE (client_id, id),
    FOREIGN KEY (client_id, project_id) REFERENCES projects(client_id, id) ON DELETE CASCADE
);

CREATE TABLE scans (
    id TEXT PRIMARY KEY NOT NULL,
    client_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    profile_id TEXT,
    status TEXT NOT NULL CHECK (
        status IN ('queued', 'running', 'completed', 'partial', 'cancelled', 'failed')
    ),
    started_at INTEGER,
    ended_at INTEGER,
    progress REAL NOT NULL DEFAULT 0.0 CHECK (progress BETWEEN 0.0 AND 1.0),
    stats_json TEXT NOT NULL DEFAULT '{}',
    error_code TEXT,
    log_path TEXT,
    created_at INTEGER NOT NULL,
    UNIQUE (client_id, id),
    FOREIGN KEY (client_id, project_id) REFERENCES projects(client_id, id) ON DELETE CASCADE,
    FOREIGN KEY (client_id, profile_id) REFERENCES scan_profiles(client_id, id) ON DELETE CASCADE
);
CREATE INDEX idx_scans_project_started ON scans(client_id, project_id, started_at DESC);

CREATE TABLE scan_tasks (
    id TEXT PRIMARY KEY NOT NULL,
    client_id TEXT NOT NULL,
    scan_id TEXT NOT NULL,
    scope_id TEXT,
    task_type TEXT NOT NULL,
    target TEXT NOT NULL,
    status TEXT NOT NULL CHECK (
        status IN ('queued', 'running', 'completed', 'partial', 'cancelled', 'failed')
    ),
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    progress REAL NOT NULL DEFAULT 0.0 CHECK (progress BETWEEN 0.0 AND 1.0),
    error_code TEXT,
    error_message TEXT,
    started_at INTEGER,
    ended_at INTEGER,
    UNIQUE (client_id, id),
    FOREIGN KEY (client_id, scan_id) REFERENCES scans(client_id, id) ON DELETE CASCADE,
    FOREIGN KEY (client_id, scope_id) REFERENCES scopes(client_id, id) ON DELETE CASCADE
);
CREATE INDEX idx_scan_tasks_status ON scan_tasks(client_id, scan_id, status);

CREATE TABLE findings (
    id TEXT PRIMARY KEY NOT NULL,
    client_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    service_id TEXT,
    check_id TEXT NOT NULL,
    dedup_key TEXT NOT NULL,
    discriminator TEXT NOT NULL DEFAULT '',
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    remediation TEXT NOT NULL,
    base_severity REAL NOT NULL CHECK (base_severity BETWEEN 0.0 AND 10.0),
    risk_score REAL NOT NULL CHECK (risk_score BETWEEN 0.0 AND 10.0),
    confidence REAL NOT NULL CHECK (confidence BETWEEN 0.0 AND 1.0),
    severity_band TEXT NOT NULL CHECK (
        severity_band IN ('critical', 'high', 'medium', 'low', 'info')
    ),
    status TEXT NOT NULL DEFAULT 'open'
        CHECK (status IN ('open', 'in_progress', 'fixed', 'risk_accepted', 'false_positive')),
    evidence_json TEXT NOT NULL DEFAULT '{}',
    cve_ids_json TEXT NOT NULL DEFAULT '[]',
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    due_at INTEGER,
    last_scan_id TEXT,
    consecutive_clean_scans INTEGER NOT NULL DEFAULT 0 CHECK (consecutive_clean_scans >= 0),
    UNIQUE (client_id, id),
    UNIQUE (client_id, dedup_key),
    FOREIGN KEY (client_id, project_id) REFERENCES projects(client_id, id) ON DELETE CASCADE,
    FOREIGN KEY (client_id, asset_id) REFERENCES assets(client_id, id) ON DELETE CASCADE,
    FOREIGN KEY (client_id, service_id) REFERENCES services(client_id, id) ON DELETE CASCADE,
    FOREIGN KEY (client_id, last_scan_id) REFERENCES scans(client_id, id) ON DELETE CASCADE
);
CREATE INDEX idx_findings_filters
    ON findings(client_id, project_id, status, severity_band, check_id, last_seen);

CREATE TABLE finding_events (
    id TEXT PRIMARY KEY NOT NULL,
    client_id TEXT NOT NULL,
    finding_id TEXT NOT NULL,
    actor TEXT NOT NULL,
    event_type TEXT NOT NULL,
    old_status TEXT,
    new_status TEXT,
    comment TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    UNIQUE (client_id, id),
    FOREIGN KEY (client_id, finding_id) REFERENCES findings(client_id, id) ON DELETE CASCADE
);
CREATE INDEX idx_finding_events_finding ON finding_events(client_id, finding_id, created_at);

CREATE TABLE snapshots (
    id TEXT PRIMARY KEY NOT NULL,
    client_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    scan_id TEXT NOT NULL,
    hygiene_score REAL CHECK (hygiene_score BETWEEN 0.0 AND 100.0),
    created_at INTEGER NOT NULL,
    UNIQUE (client_id, id),
    UNIQUE (client_id, scan_id),
    FOREIGN KEY (client_id, project_id) REFERENCES projects(client_id, id) ON DELETE CASCADE,
    FOREIGN KEY (client_id, scan_id) REFERENCES scans(client_id, id) ON DELETE CASCADE
);

CREATE TABLE snapshot_items (
    id TEXT PRIMARY KEY NOT NULL,
    client_id TEXT NOT NULL,
    snapshot_id TEXT NOT NULL,
    object_type TEXT NOT NULL CHECK (object_type IN ('asset', 'service', 'finding')),
    object_key TEXT NOT NULL,
    state_hash TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    UNIQUE (client_id, snapshot_id, object_type, object_key),
    FOREIGN KEY (client_id, snapshot_id) REFERENCES snapshots(client_id, id) ON DELETE CASCADE
);
CREATE INDEX idx_snapshot_items_key
    ON snapshot_items(client_id, object_type, object_key, snapshot_id);

CREATE TABLE cves (
    id TEXT PRIMARY KEY NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    cvss_v3 REAL CHECK (cvss_v3 BETWEEN 0.0 AND 10.0),
    cvss_v3_vector TEXT,
    cvss_v4 REAL CHECK (cvss_v4 BETWEEN 0.0 AND 10.0),
    cvss_v4_vector TEXT,
    epss REAL CHECK (epss BETWEEN 0.0 AND 1.0),
    epss_percentile REAL CHECK (epss_percentile BETWEEN 0.0 AND 1.0),
    in_kev INTEGER NOT NULL DEFAULT 0 CHECK (in_kev IN (0, 1)),
    kev_date_added TEXT,
    published_at TEXT,
    modified_at TEXT,
    references_json TEXT NOT NULL DEFAULT '[]',
    source TEXT NOT NULL DEFAULT 'nvd',
    updated_at INTEGER NOT NULL
);

CREATE TABLE cve_cpe (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cve_id TEXT NOT NULL REFERENCES cves(id) ON DELETE CASCADE,
    cpe_uri TEXT NOT NULL,
    vulnerable INTEGER NOT NULL DEFAULT 1 CHECK (vulnerable IN (0, 1)),
    version_start_including TEXT,
    version_start_excluding TEXT,
    version_end_including TEXT,
    version_end_excluding TEXT,
    UNIQUE (cve_id, cpe_uri, version_start_including, version_start_excluding,
            version_end_including, version_end_excluding)
);
CREATE INDEX idx_cve_cpe_uri ON cve_cpe(cpe_uri);

CREATE TABLE cve_aliases (
    alias TEXT PRIMARY KEY NOT NULL,
    cve_id TEXT NOT NULL REFERENCES cves(id) ON DELETE CASCADE,
    source TEXT NOT NULL
);
CREATE INDEX idx_cve_aliases_cve ON cve_aliases(cve_id);

CREATE TABLE bdu (
    bdu_id TEXT PRIMARY KEY NOT NULL,
    cve_id TEXT REFERENCES cves(id) ON DELETE SET NULL,
    title TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    source_url TEXT,
    updated_at INTEGER NOT NULL
);

CREATE TABLE cve_matches (
    id TEXT PRIMARY KEY NOT NULL,
    client_id TEXT NOT NULL,
    technology_id TEXT NOT NULL,
    cve_id TEXT NOT NULL REFERENCES cves(id) ON DELETE CASCADE,
    confidence REAL NOT NULL CHECK (confidence BETWEEN 0.0 AND 1.0),
    match_source TEXT NOT NULL,
    manual_override TEXT CHECK (manual_override IN ('confirmed', 'rejected') OR manual_override IS NULL),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    UNIQUE (client_id, technology_id, cve_id),
    FOREIGN KEY (client_id, technology_id) REFERENCES technologies(client_id, id) ON DELETE CASCADE
);

CREATE TABLE feed_state (
    feed_id TEXT PRIMARY KEY NOT NULL,
    last_attempt_at INTEGER,
    last_success_at INTEGER,
    etag TEXT,
    status TEXT NOT NULL DEFAULT 'never'
        CHECK (status IN ('never', 'ok', 'partial', 'error')),
    record_count INTEGER NOT NULL DEFAULT 0 CHECK (record_count >= 0),
    last_error_code TEXT
);

CREATE TABLE report_templates (
    id TEXT PRIMARY KEY NOT NULL,
    client_id TEXT REFERENCES clients(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    template_path TEXT NOT NULL,
    is_default INTEGER NOT NULL DEFAULT 0 CHECK (is_default IN (0, 1)),
    created_at INTEGER NOT NULL
);

CREATE TABLE reports (
    id TEXT PRIMARY KEY NOT NULL,
    client_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    snapshot_id TEXT,
    template_id TEXT,
    format TEXT NOT NULL CHECK (format IN ('pdf', 'docx', 'json')),
    file_path TEXT NOT NULL,
    generated_at INTEGER NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('ready', 'failed')),
    error_code TEXT,
    FOREIGN KEY (client_id, project_id) REFERENCES projects(client_id, id) ON DELETE CASCADE,
    FOREIGN KEY (client_id, snapshot_id) REFERENCES snapshots(client_id, id) ON DELETE CASCADE,
    FOREIGN KEY (template_id) REFERENCES report_templates(id) ON DELETE SET NULL
);
CREATE INDEX idx_reports_client_project ON reports(client_id, project_id, generated_at DESC);

CREATE TABLE audit_log (
    id TEXT PRIMARY KEY NOT NULL,
    client_id TEXT,
    client_name_snapshot TEXT,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    details_json TEXT NOT NULL DEFAULT '{}',
    created_at INTEGER NOT NULL
);
CREATE INDEX idx_audit_log_client_time ON audit_log(client_id, created_at DESC);

CREATE TRIGGER audit_log_no_update
BEFORE UPDATE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only');
END;

CREATE TRIGGER audit_log_no_delete
BEFORE DELETE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only');
END;

CREATE TABLE settings (
    id TEXT PRIMARY KEY NOT NULL,
    client_id TEXT REFERENCES clients(id) ON DELETE CASCADE,
    setting_key TEXT NOT NULL,
    value_json TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE UNIQUE INDEX idx_settings_global_key
    ON settings(setting_key) WHERE client_id IS NULL;
CREATE UNIQUE INDEX idx_settings_client_key
    ON settings(client_id, setting_key) WHERE client_id IS NOT NULL;

CREATE TABLE notification_channels (
    id TEXT PRIMARY KEY NOT NULL,
    client_id TEXT REFERENCES clients(id) ON DELETE CASCADE,
    channel_type TEXT NOT NULL CHECK (channel_type IN ('local', 'smtp', 'telegram', 'webhook')),
    name TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
    config_json TEXT NOT NULL DEFAULT '{}',
    credential_ref TEXT,
    rules_json TEXT NOT NULL DEFAULT '{}',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
