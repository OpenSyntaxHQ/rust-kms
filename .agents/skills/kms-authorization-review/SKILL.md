---
name: kms-authorization-review
description: Review KMS peer identity, lease binding, policy evaluation, step-up approvals, collection visibility, and audit-gated response release.
---

# Review authorization

## Context

Read affected `kms-transport` listener/router handlers, `kms-auth`, `kms-policy`, audit event/call sites, and matching SDK/CLI request and approval forwarding.

## Workflow

1. Trace verified peer identity and principal binding per transport. Verify lease validation, expiry, revocation (including abort vs uncertain commit recovery), and revalidation of persisted leases against current UID/SID/SPKI mappings.
2. Map actions to canonical resources, aliases, and contexts. Verify bootstrap vs managed policy authority, deny precedence, and per-entry collection filtering.
3. For multi-resource or conditional step-up operations, verify one policy snapshot, preflight checks before spending single-use proofs, atomic grouped proof consumption, replay protection, and verified approver/action attribution in durable audit records.
4. Trace side effects, durable audit acknowledgement, and response release; check SDK/CLI proof forwarding parity.
5. Run focused auth, policy, transport, and client tests covering allow/deny, wrong/changed peers, collection filtering, stale/replayed/partial approvals, preflight failure preserving proofs, and audit failure blocking sensitive responses.

## Deliverable

Report the route/action/resource matrix, trust-binding and commit/audit gaps (with safe reconciliation if commit precedes audit failure), and exact test evidence.
