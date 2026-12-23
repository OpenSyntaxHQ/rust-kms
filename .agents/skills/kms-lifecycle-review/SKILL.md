---
name: kms-lifecycle-review
description: Review managed key and version transitions, including generation, rotation, retirement, disabling, deletion, signing controls, usage tracking, caches, and seal-time access.
---

# Review key lifecycle

## Context

Read the affected `KeyManager` methods and tests in `crates/kms-keys`, the corresponding router handlers, store transaction helpers, and daemon maintenance or seal coordination if involved.

## Workflow

1. Build the affected state and operation table. Include active and historical versions, permitted operations, transition preconditions, usage cooldown, approval and deadlines where applicable.
2. Trace alias-to-version resolution, material load and use. Identify the transaction or synchronization point that makes the state decision current.
3. Trace the durable change, usage accounting and cache invalidation or publication. Check concurrent readers, competing rotations, repeated requests and in-flight operations during seal or destruction.
4. Run affected `kms-keys` and transport checks. Exercise successful transitions, rejection of invalid operations, historical-version use and relevant concurrent ordering. Reopen the store when durability is part of the changed contract.

## Failure handling and deliverable

Identify the live and durable state after an aborted transition, failed audit or shutdown. If material persists through a snapshot, backup or in-flight owner, state the observed retention boundary. Return the state table, affected callers and evidence of eligibility, concurrency and failure behavior.
