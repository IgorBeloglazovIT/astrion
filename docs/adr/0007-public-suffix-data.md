# ADR 0007: Public Suffix List dependency deferred

- Status: Deferred pending legal review
- Date: 2026-11-22

## Context

The TЗ asks domain normalization to validate the Public Suffix List. The
maintained `psl` Rust crate embeds Mozilla Public Suffix List data; the data
license is MPL-2.0, while the product's dependency policy allows MPL only after
legal review.

## Decision

Do not bundle the PSL dataset until the product owner approves its license and
attribution. Current validation performs trim, IDNA/punycode conversion, DNS-label
syntax checks, and rejects IP literals, but does not claim a registrable-domain
check.

## Consequences

- Some public suffixes may pass syntax validation.
- Add the PSL crate and its precise data attribution after legal approval, or
  supply an approved alternative dataset.
