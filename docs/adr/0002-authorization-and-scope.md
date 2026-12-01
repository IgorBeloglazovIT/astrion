# ADR 0002: Explicit authorization and bounded scope

- Status: Accepted
- Date: 2026-11-22

## Context

The specification requires a reference, note, date, and expiry for authorization,
but does not define an external authority capable of validating those documents.
It also lists ASN and cloud-account target types without defining safe bounds or
corresponding collectors.

## Decision

The operator records the reference and explicitly attests that they have
permission. A scan gate requires that attestation and a non-expired authorization.
This is an application workflow, not legal verification.

ASN and cloud-account records are inventory-only in v1.0. They cannot be converted
to scan jobs. CIDR scan policies must be bounded and reviewed before any network
collector is enabled.

## Consequences

- Expired or unacknowledged scope cannot pass the scan gate.
- Authorization changes are written to the append-only audit log.
- No claim is made that the app independently proves ownership.
