# ADR 0003: Risk scoring inputs

- Status: Accepted
- Date: 2026-11-22

## Context

The risk formula is defined in the TЗ, but the mapping from continuous
`confidence: f32` to low/medium/high is not.

## Decision

Represent confidence internally as `Low`, `Medium`, or `High` and map to
0.6/0.8/1.0. The `CheckResult.confidence` field remains a normalized 0.0–1.0
number for evidence and UI. A single documented adapter maps it to a factor:
`<0.67 => Low`, `<0.90 => Medium`, otherwise `High`.

The hygiene-score aggregation is deliberately not guessed in this initial
implementation; it requires a product rule before dashboards rank clients.

## Consequences

- Risk results are deterministic and unit-testable.
- The adapter thresholds can be changed without changing stored raw confidence.
- The product must not present an undefined hygiene score as authoritative.
