---
name: kms-crypto-review
description: Review KMS cryptographic integration, provider/FIPS routing, derivation, envelopes, nonces, and secret memory lifetime.
---

# Review cryptographic integration

## Context

Read relevant `crates/kms-core` modules and features, `crates/kms-policy/src/pqc_preset.rs`, affected key/seal/store/SDK/TLS callers, `tests/kat/PROVENANCE.md`, and `crates/kms-core/tests/kat_vectors.rs`.

## Workflow

1. Confirm established provider, algorithm/suite ID, operation, and compiled/runtime feature profile (default vs FIPS vs TPM2); match core IDs and policy presets to actual call sites.
2. Trace key hierarchy, KDF labels, randomness, and nonce uniqueness from creation through use and release. Trace secret copies through serialization, responses, and errors — prefer direct bounded zeroizing writers over ordinary heap `Vec` staging.
3. Verify versions, encodings, domain separation, canonical AAD/context, and explicit rejection of malformed or obsolete formats.
4. Run applicable locked tests, including `cargo test -p kms-core --test kat_vectors --locked` (and `--no-default-features --features fips` when FIPS-affected). Distinguish component-only KATs from integrated provider/suite interoperability vectors.

## Deliverable

Report verified provider/profile coverage, secret-lifetime or encoding gaps, missing interoperability fixtures, and exact commands/results. Separate functional testing from formal certification claims.
