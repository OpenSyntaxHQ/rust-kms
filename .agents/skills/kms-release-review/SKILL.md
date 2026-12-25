---
name: kms-release-review
description: Review dependency/lockfile changes, CI gates, FIPS builds, SBOMs, license notices, staging digests, and release handoff.
---

# Review release evidence

## Context

Read both Cargo lockfiles and `deny.toml` files, manifests, `.github/workflows/`, `scripts/pqc-audit-gates.sh`, `deploy/`, and `NOTICE`.

## Workflow

1. Trace changed dependencies by target, feature, source, and license with locked resolution; verify `cargo-deny`, `cargo-audit`, and positive FIPS/PQC tree gates (avoid `SIGPIPE` in shell checks).
2. Trace path filters, classifier tests, action SHA pinning, job permissions, concurrency, artifact trust, and required-gate failure/skip behavior (including `zizmor`/`actionlint`/`shellcheck`).
3. Verify SBOM generation uses valid pinned `cargo-cyclonedx` flags (`--describe binaries --target ... --target-in-filename --features ...`) per actual release binary/profile.
4. Verify staging enforces exact membership (no missing, extra, duplicate, or hidden files), digests every staged regular file (binaries, Windows FIPS DLLs, deployment assets), bundles `NOTICE` plus full applicable dependency license texts, and re-digests PE files after Authenticode signing.
5. Run applicable locked policy/provider checks and clean disposable dry runs with synthetic inputs; keep signing keys and publishing credentials outside CI and agent work.

## Deliverable

Report blockers, target/profile/artifact/SBOM mapping, exact checks/results, and missing hosted, certification, or offline-signing evidence.
