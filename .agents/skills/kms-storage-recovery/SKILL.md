---
name: kms-storage-recovery
description: Review storage changes and operator recovery paths. Use for record authentication, epochs or integrity roots, schema and transaction changes, backup modes, restore, savepoints, or initialization durability.
---

# Review storage and recovery

## Context

Read the affected `kms-store` schema, record AEAD, transaction and backup code. Find direct table callers. For recovery paths, include sealing providers and escrow, CLI restore, daemon startup, and audit checkpoint verification.

## Workflow

1. List affected tables, writers and metadata. Trace record identity and authenticated fields, epoch and root accounting, commit order, and publication to memory. Check which structures influence security decisions.
2. Map migration and reopen paths for existing data. Identify state at each durable boundary, including failed commits, interrupted writes and races between independent writers.
3. For each affected backup mode, identify operator entry points, snapshot and manifest validation, signing-key pins, required escrow or recipient inputs, and separately retained audit material. Trace staging, verification, replacement and restored auth state.
4. Run focused store and dependent-crate checks using disposable fixtures. Exercise reopen after failed and concurrent writes where applicable. For affected recovery modes, verify authenticated restore to a blank target and the relevant interruption and rejection paths.

## Failure handling and deliverable

When a durable step fails, determine what remains recoverable and preserve verified artifacts until the target is confirmed usable. Identify unavailable provider, audit or legacy-format fixtures as evidence gaps. Return affected records and backup modes, a failure-state matrix and observed checks.
