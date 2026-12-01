# ADR 0008: Patched SQLCipher and PDF dependencies

- Status: Accepted
- Date: 2026-11-22

## Context

Dependency audits identified:

- `RUSTSEC-2026-0459` in the SQLite code bundled by `libsqlite3-sys` 0.31.0.
  The SQLCipher build from `libsqlite3-sys` 0.39.x still used an older
  `sqlcipher-src` with SQLite 3.53.4, so merely following the advisory's generic
  `>=0.39.0` recommendation was insufficient for this feature set.
- `RUSTSEC-2026-0187` in `lopdf` 0.35.0, pulled by `printpdf` 0.8.2.

The fixed `libsqlite3-sys` 0.40.0 uses `sqlcipher-src` 420.0.0 with SQLite
3.54.1. `rusqlite` 0.43.0 uses that sys crate and requires Rust 1.89.0.
`refinery` does not yet support that `rusqlite` version; retaining the old
Refinery adapter would keep a second, vulnerable SQLite sys crate in the graph.

## Decision

- Upgrade to `rusqlite` 0.43.0 with bundled SQLCipher and vendored OpenSSL.
- Pin Rust 1.89.0 for local and CI builds.
- Replace the Refinery adapter with a small embedded, forward-only migration
  runner. Each migration runs in a SQLite transaction and must update both
  `schema_meta` and `PRAGMA user_version`. Existing-schema backups remain
  mandatory before applying a newer migration.
- Upgrade PDF generation to `printpdf` 0.12.14, which uses patched `lopdf`
  0.47.0.

## Consequences

- The database format remains SQLCipher; existing database files must be
  validated by the regression tests after the SQLite/SQLCipher upgrade.
- New migrations must be added as embedded SQL, use the next contiguous version,
  update `schema_meta`, and include tests for a fresh and previous-version DB.
- The project accepts the permissive third-party licenses in `deny.toml`;
  attribution and license notices are documented in `NOTICE`.
