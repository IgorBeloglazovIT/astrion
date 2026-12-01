# ADR 0006: ZIP backup format and safe restore

- Status: Accepted
- Date: 2026-11-22

## Context

The product requires ZIP backups and restoration into a new directory. ZIP
archives are untrusted input and may contain traversal paths, symlinks, duplicate
entries, or declared sizes that exceed practical limits. The selected archive
reader also needs to be on a currently patched release.

## Decision

- Use the patched `zip` 9.0.5 release. Its MSRV is Rust 1.88; the workspace
  toolchain is pinned to Rust 1.89.0 to build the patched SQLCipher stack.
- Backup contains the SQLCipher DB, current-user DPAPI blob, config, templates,
  logos, and a small manifest. Secrets are not copied.
- Restore accepts only the manifest, DB, key blob, config, and paths under
  `templates/` or `logos/`.
- Reject absolute paths, `..`, backslashes, drive prefixes, reserved Windows
  names, symlinks, duplicate file names, and archives over 2 GiB.
- Restore to a temporary sibling directory, open with SQLCipher, run
  `PRAGMA integrity_check`, then rename into a destination that did not exist.
- Never overwrite the currently configured database.

## Consequences

- A backup's DPAPI key blob can be opened only by the Windows identity that
  created it. Cross-user or cross-machine migration requires a future explicit
  key re-protection workflow.
- Rust 1.89.0 is required by the current `rusqlite` dependency.
