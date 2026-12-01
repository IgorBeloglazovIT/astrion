# ADR 0001: Workspace and local-first application

- Status: Accepted
- Date: 2026-11-22

## Context

Astrion is a Windows desktop product with UI, domain logic, local OS checks,
and optional CLI tooling. It must work without a service or cloud account.

## Decision

Use a Rust Cargo workspace with separate app, UI, core, Windows, and CLI crates.
The app is a single-user process. The core owns persistence and domain rules;
the UI calls core commands and never performs network operations directly.

## Consequences

- Crate boundaries can be tested independently.
- Local data remains available offline.
- Long-running work must be moved out of the UI frame.
- No server-side multi-user role enforcement is claimed in v1.0.
