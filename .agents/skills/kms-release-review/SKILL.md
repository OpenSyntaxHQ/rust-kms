---
name: kms-release-review
description: Review release and supply-chain evidence for dependency or lockfile changes, CI gates, FIPS builds, packaging, SBOMs, or deployment readiness.
---

# Review release evidence

## Context

Read both Cargo lockfiles and deny configurations, relevant manifests, `.github/workflows/`, `scripts/pqc-audit-gates.sh`, release staging and deployment inputs, and `NOTICE`.

## Workflow

1. Trace changed dependencies by target, feature, source and license. Use locked resolution to establish the active provider and native dependency graph. Review the corresponding advisory, source and license checks.
2. Trace changed-file detection through test jobs and the final gate. Verify feature and platform coverage, action pinning, token permissions, artifact trust and the behavior of failed or skipped prerequisites.
3. Map staged executables, Windows companion DLLs and deployment assets to the built profiles, checksums, SBOM and offline signing handoff. Distinguish build self-tests from certification evidence.
4. Run the applicable locked dependency, policy and provider checks and verify available staging evidence. For local dry runs, use synthetic inputs and disposable output and keep signing keys and publishing credentials outside the review.

## Failure handling and deliverable

Record uncovered artifacts, unavailable advisory or hosted CI evidence, and unsupported target or provider claims as release gaps. Return release blockers and the tested target/profile/artifact mapping with exact results and any evidence needed for approval.
