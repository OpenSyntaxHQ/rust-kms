---
name: kms-crypto-review
description: Review defensive integration of established cryptography in Rust KMS. Use for provider or algorithm routing, key generation and derivation, envelope or secret encoding, nonce ownership, or FIPS profile changes.
---

# Review cryptographic integration

## Context

Read the relevant `crates/kms-core` modules and feature declarations, `crates/kms-policy/src/pqc_preset.rs`, and affected key, seal, store, SDK or TLS callers. Consult `tests/kat/PROVENANCE.md` and `crates/kms-core/tests/kat_vectors.rs` for exactly what the fixtures exercise.

## Workflow

1. Identify the established provider, exact algorithm or suite revision, operation and supported feature profiles. Match core IDs and policy decisions to the actual call sites.
2. Trace key derivation labels, ownership, randomness and nonce responsibility from creation through use and release. Follow secret copies through serialization, responses and error paths.
3. Compare accepted and emitted versions, encodings and authenticated fields. Check domain separation, canonical context and rejection of malformed or unsupported inputs through the existing public API.
4. Run applicable locked core and caller tests, including `cargo test -p kms-core --test kat_vectors --locked` when vector-covered behavior changes. Use pinned independent vectors for conformance claims and identify which stages round trips exercise. Confirm provider selection for affected FIPS and non-FIPS builds via `kms-verification`.

## Failure handling and deliverable

Scope the review to secure implementation and standards conformance. If provider behavior or legacy compatibility cannot be established, record the missing evidence and withhold the compatibility claim. Report provider and profile, key and format impact, executed checks and gaps with source references.
