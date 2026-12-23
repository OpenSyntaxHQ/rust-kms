---
name: kms-verification
description: Select, execute and report Rust KMS validation for a specific change. Use for focused crate tests, dependent callers, Cargo features, MSRV, platform matrices, operational checks, or harness-only verification.
---

# Verify a KMS change

## Context

Use the diff, workspace and fuzz manifests, affected test modules, and current `.github/workflows/ci.yml`, `msrv-and-feature-matrix.yml` and relevant integration or security jobs.

## Workflow

1. Map each changed contract to an observable check and the correct layer. Include the caller that exercises the changed boundary and an applicable failure case. Verify harness-only changes with structural and CLI checks.
2. For Rust changes, start with `cargo test -p <crate> --locked` and `cargo fmt --all -- --check` as applicable. Expand to `cargo check --workspace --locked`, `cargo clippy --workspace --all-targets --locked -- -D warnings` and `cargo test --workspace --locked` when the impact warrants it.
3. Use current CI to select exact native dependencies, MSRV, target and features. Distinguish Cargo defaults from named CI profiles and check configured FIPS, non-FIPS and TPM feature sets explicitly where relevant. For affected fuzz code, use the separate manifest, for example `cargo check --manifest-path fuzz/Cargo.toml --all-targets --locked`.
4. Check side effects before running tools. Inspect exit codes and whether the intended tests ran, including filters, ignored tests, missing tool prerequisites and skipped CI jobs.

## Failure handling and deliverable

Separate test regressions from missing prerequisites. Resolve recoverable validation failures within scope and rerun the affected check. Report exact commands, targets, features, outcomes and gaps, and confirm that verification preserved existing Git changes.
