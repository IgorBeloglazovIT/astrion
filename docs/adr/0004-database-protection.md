# ADR 0004: Encrypted SQLite and DPAPI

- Status: Accepted
- Date: 2026-11-22

## Context

The TЗ requires one local SQLite database, SQLCipher encryption, and a key
protected by Windows DPAPI.

## Decision

Use rusqlite with a bundled SQLCipher build. Generate a 256-bit database key
using the operating system RNG, protect the key for the current Windows user
with DPAPI, and keep only the DPAPI blob in `key.bin`. The database connection
must set the SQLCipher key before the first query and fail closed if
`PRAGMA cipher_version` is unavailable.

Tests may use an in-memory SQLCipher database with a test-only random key.

## Consequences

- Moving the DB and key blob to another Windows account will not decrypt them.
- Recovery requires a user-created encrypted backup; key recovery is not
  possible if the Windows profile is lost.
- Release builds must verify the SQLCipher feature is actually enabled.
