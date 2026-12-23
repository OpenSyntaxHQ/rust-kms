---
name: kms-authorization-review
description: Review access decisions and audit sequencing for an affected KMS operation. Use for peer identity, lease or step-up changes, policy interpretation, collection visibility, or sensitive response release.
---

# Review authorization

## Context

Read the affected `kms-transport` listener and router paths, `kms-auth`, `kms-policy`, and the audit calls. Read the matching SDK and CLI paths when request or approval fields change.

## Workflow

1. Identify the source of peer identity and principal binding on each applicable transport. Trace lease validation, expiry, revocation and peer binding before resource access.
2. Map handler actions to canonical resources and conditions. Verify alias resolution, bootstrap versus managed policy, deny precedence and individual collection decisions.
3. Trace approval verification, approver identity, expiry, replay state and single-use consumption when step-up is required. Follow the decision through side effects, audit acknowledgement and response release.
4. Run focused auth, policy and transport regression checks as applicable. Cover allowed and denied requests, wrong peers, narrower rules on collections, stale or invalid approvals, and audit failure for affected sensitive responses.

## Failure handling and deliverable

If trust binding or policy evaluation fails, verify the response and audit behavior without relying on client-side gates. If a write can commit before audit fails, record the durable outcome and safe reconciliation path. Return the affected route/action/resource mapping with decision and test evidence.
