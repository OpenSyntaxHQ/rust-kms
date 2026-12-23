---
name: kms-platform-hardening
description: Review OS and deployment security behavior. Use for unsafe Rust or FFI, filesystem permissions, IPC peer credentials, locked memory, sandboxing, service lifecycle, TPM integration, or host confinement.
---

# Review platform hardening

## Context

Read the affected `kms-os`, listener and sealing code, binary platform entry points, target features, `deploy/linux/` files and applicable CI jobs. Read operational script bodies before deciding which can run.

## Workflow

1. Identify compiled OS, architecture, kernel, provider and feature conditions. Identify the required permissions, service identity, filesystem ownership, inherited descriptors or handles, and error behavior when an OS guarantee is unavailable.
2. Trace unsafe inputs and resource ownership through allocation, transfer, failure and drop. Verify permissions at creation and after replacement, and check privilege or impersonation cleanup on exits.
3. Review compatibility with actual service policy, IPC endpoints, readiness, shutdown and device rules. Identify assumptions that compile checks cannot demonstrate.
4. Run applicable platform unit or subprocess checks. Match TPM simulator settings to CI when simulation is in scope. Require target-host evidence for physical TPM, Windows DACL and service semantics, and Linux confinement claims.

## Failure handling and deliverable

Stop affected operations if required OS protections cannot be obtained. Use `scripts/verify-linux-isolation.sh` only under the root instructions' disposable-host rule. Report changed platform behavior, resource ownership, actual checks and outstanding qualification by target.
