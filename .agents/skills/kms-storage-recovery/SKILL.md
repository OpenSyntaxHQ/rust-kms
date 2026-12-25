---
name: kms-storage-recovery
description: Review redb storage, audit writer durability, backups, offline recovery journals, sealing providers, and restore verification.
---

# Review storage, audit, and recovery

## Context

Read affected `kms-store` schema, AEAD, transaction, snapshot, journal (`install.rs`), and backup modules; find direct table callers. Include `kms-audit` (`event.rs`, `writer.rs`, `verify.rs`), sealing providers, CLI restore, and daemon startup.

## Workflow

1. List affected tables, metadata, and writers. Verify record identity/AAD, epoch, authenticated state-root finalization, memory publication order, and whole-image freshness assumptions across reopen, savepoints, and restore.
2. For `kms-audit`, verify canonical encoding, chain/HMAC validation, actor-ordered checkpoints, separation of committed vs candidate batch state across write errors and rotation, fail-closed sync uncertainty, directory namespace sync for new dirs/segments, and request-trace correlation.
3. For current-contract format changes, follow no-backward-compatibility rules (single cutover, explicit rejection of obsolete formats, no fallback readers/migrations, preserve rejected artifacts, document data-access loss).
4. For every affected backup mode, trace snapshot consistency (including Windows `LockFileEx`), size bounds, manifest signing key-version binding, audit checkpoint semantics, signing pins, recipient/escrow custody, staging, interrupted replacement (`install.rs` journal), and reset of restored auth/nonce state.
5. Run focused store, audit, and CLI recovery tests with disposable fixtures covering failed/concurrent writes, rollback/sync faults, blank-target restore, resumed interrupted targets, and invalid input rejection.

## Deliverable

Report affected records/modes, failure-state matrix, audit/backup coordination gaps, observed results, and unverified hardware/power-loss gaps.
