---
name: kms-verification
description: Select, run, and report Rust KMS validation across unit, caller, feature/MSRV, platform, fuzz, and CI checks.
---

# Verify a KMS change

## Context

Check the diff, workspace and `fuzz/` manifests, affected tests, `.github/workflows/{ci,msrv-and-feature-matrix,integration-and-drills,security-audit}.yml`, and `.github/tests/`.

## Workflow

1. Map each changed contract to observable tests at the right layer, covering real callers, boundary sizes (encrypt/decrypt/re-encrypt/paging), pre-dispatch vs unknown-outcome classification, and failure/reopen paths.
2. Start focused (`cargo test -p <crate> --locked`, `cargo fmt --all -- --check`); expand to `cargo check --workspace --locked`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, and `cargo test --workspace --locked` as warranted.
3. Match CI profiles (default, `fips`, `tpm2`, combined `fips,tpm2`), exact MSRV, and fuzz manifest (`cargo check --manifest-path fuzz/Cargo.toml --all-targets --locked`). **Isolate `target/` directories** (`--target-dir` or serial runs) when running multiple profiles to avoid shared CLI test-binary collisions. Include `python3 -B -m unittest discover -s .github/tests` and `bash -n scripts/*.sh` when CI or scripts change.
4. Inspect exit codes, counts, filters, ignored tests, missing tools, and skipped jobs. Record concise redacted outputs in `engineering/evidence/` when worth keeping.

## Deliverable

Separate regressions from missing prerequisites. Report exact commands, targets, features, exit codes, observed results, `VERIFIED`/`INCOMPLETE`/`BLOCKED`/`NOT RUN` labels, and confirm existing Git changes were preserved.
