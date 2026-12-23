---
name: kms-change
description: Implement a Rust KMS behavior change or cross-crate refactor through its real entry points. Use when a change must preserve caller contracts across the daemon, router, domain crates, SDK, or CLI.
---

# Implement a KMS change

## Context

Read the root instructions and the affected manifests. Start from the actual entry points, their callers, shared types and the closest tests. Check both the SDK/CLI path and direct router calls when a request contract changes.

## Workflow

1. Trace inputs, identity, domain calls, state writes and responses through the affected path. Locate equivalent operations and direct callers before choosing the change boundary.
2. State the intended behavior, externally visible errors and acceptance cases. Identify contracts that require independent review and use the relevant domain skill.
3. Implement the smallest coherent change across the affected layers. Keep shared rules with their current owner and update request construction and decoding together when contracts change.
4. Exercise the normal entry point and the failure or compatibility case that motivated the change. Use `kms-verification` for the affected profiles and platform boundaries.

## Failure handling and deliverable

If a caller-visible or durable contract cannot be preserved, identify the migration or compatibility decision before proceeding. For an interrupted operation, verify the resulting state through the ordinary read or restart path before considering a retry. Report the changed entry points, the established behavior and verification results.
