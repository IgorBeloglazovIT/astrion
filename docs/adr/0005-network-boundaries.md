# ADR 0005: Network activity is explicit and bounded

- Status: Accepted
- Date: 2026-11-22

## Context

The product describes external discovery and TCP connect checks. Those features
can be misused if they accept arbitrary or unbounded targets.

## Decision

The initial implementation contains no network scanner. Any later collector
must be called only through a scope gate, require current authorization, enforce
request/response/time limits, use an honest User-Agent, honor cancellation, and
write an audit event. No credentials are sent to targets. No exploitation,
brute-force, SYN scan, OS fingerprinting, raw sockets, ASN expansion, or
cloud-account scanning is allowed.

## Consequences

- Scope/authorization and local reporting can be implemented and tested without
  network access.
- Active collectors require a separate review and test plan before activation.
