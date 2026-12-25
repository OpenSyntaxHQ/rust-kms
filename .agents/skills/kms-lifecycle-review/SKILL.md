---
name: kms-lifecycle-review
description: Review KMS key versions, transitions, deletion cooldowns, usage tracking, signing limits, maintenance contention, and seal/unseal admission.
---

# Review key lifecycle

## Context

Read affected `KeyManager` code/tests in `crates/kms-keys`, router handlers, store transactions, generation admission, and daemon startup/seal/maintenance paths.

## Workflow

1. Build the affected state/operation table covering active and historical versions, allowed operations, transition preconditions, approvals, cooldowns, and deadlines.
2. Trace alias/UUID resolution, material load, lock ordering, and the synchronization point governing each state decision.
3. Verify durable coordination for usage accounting (including durable recent-use cooldown safety, globally bounded pending entries, exact tuple-prefix scans), bounded purge/maintenance work, signing-budget scope, and in-flight/cache boundaries across seal, unseal, rotation, and destruction.
4. For seal/unseal transitions, verify authoritative sealed-mode policy and that service admission waits for terminal durable audit acknowledgement.
5. Run `kms-keys`, transport, and reopen tests covering valid/invalid transitions, historical versions, concurrent operations, cooldown durability, and aborted/failed transitions.

## Deliverable

Report the state/lock table, retention boundaries (including backups and client-held DEKs), ambiguous post-commit states, and observed evidence.
