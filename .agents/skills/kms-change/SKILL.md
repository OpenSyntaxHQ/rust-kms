---
name: kms-change
description: Implement a scoped Rust KMS behavior change or cross-crate refactor across daemon, router, domain crates, SDK, or CLI.
---

# Implement a KMS change

## Context

Read `AGENTS.md`, `engineering/checkpoints/current-state.md`, affected manifests, and the real entry points with their callers and closest tests. Check `git status` and diffs for concurrent edits.

## Workflow

1. Trace inputs, peer identity, domain calls, durable writes, and responses end to end across direct router, SDK, and CLI paths.
2. State intended behavior, typed errors, lock/publication order, and regression cases; invoke relevant domain skills for security-sensitive boundaries.
3. Make the smallest coherent edit across affected layers. Keep shared rules with their owning crate; if a contract breaks, update every producer, consumer, format, script, fixture, test, and doc together and reject obsolete inputs explicitly (no backward-compat paths or migrations).
4. Test normal entry points plus the failure or rejection path that motivated the change, using `kms-verification` for applicable profiles.

## Failure handling and deliverable

After interrupted or ambiguous mutations, verify state through ordinary read or restart paths before retrying. Report changed entry points, contract/security impact, exact verification results, and update `engineering/checkpoints/current-state.md`.
