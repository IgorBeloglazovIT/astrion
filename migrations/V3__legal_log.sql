ALTER TABLE scope_authorizations
    ADD COLUMN verification_token TEXT NOT NULL DEFAULT '';

CREATE TABLE legal_log (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    payload TEXT NOT NULL DEFAULT '',
    response_hash TEXT NOT NULL DEFAULT '',
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL
);

CREATE INDEX idx_legal_log_ts ON legal_log(ts);

CREATE TRIGGER legal_log_no_update
BEFORE UPDATE ON legal_log
BEGIN
    SELECT RAISE(ABORT, 'legal_log is append-only');
END;

CREATE TRIGGER legal_log_no_delete
BEFORE DELETE ON legal_log
BEGIN
    SELECT RAISE(ABORT, 'legal_log is append-only');
END;

INSERT INTO schema_meta(version, applied_at, description)
VALUES (3, CAST(strftime('%s', 'now') AS INTEGER), 'dead mans switch token and legal log');
