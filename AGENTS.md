# Rust KMS engineering instructions

## Model, coordinator, and delegation

Use GPT-6.2 Sol (`gpt-6.2-sol`) with high reasoning effort for coordination and every custom reviewer. If those settings are unavailable, report the limitation and stop model-dependent work.

The coordinator owns planning, delegation, permissions, scope, file ownership, verification, and integration.
- Use at most **two concurrent subagents** (`max_concurrent_threads_per_session = 2` in Codex config).
- Delegate selectively only for work that benefits from parallel investigation or clear file separation; avoid duplicate investigations.
- Subagents may investigate, edit files, write tests, and fix issues when explicitly authorized by the coordinator. Read-only inspection is the default for independent review turns (select read-only parent permissions wherever supported).
- Subagents must stay within assigned scope and owned files, and must never spawn further agents.

## Workspace

Single-server KMS with embedded `redb` persistence, AWS-LC-backed cryptography, and Axum/Hyper transport over Unix sockets, Windows named pipes, or optional TLS 1.3 mTLS. Root `Cargo.toml` defines ten libraries under `crates/` and two binaries under `bins/`, plus edition 2024, MSRV, and lints. `fuzz/` is a separate Cargo project; `tests/kat/` holds pinned vectors, `scripts/` holds operational checks, and `deploy/linux/` holds deployment units and policy examples.

| Member | Responsibility |
| --- | --- |
| `kms-os` | Locked memory, file/process hardening, platform abstractions, log scrubbing |
| `kms-core` | Provider-backed primitives, algorithm IDs, derivation, envelopes, secret types |
| `kms-policy` | Policy validation, resource matching, decision precedence, presets |
| `kms-store` | Encrypted records, schema, authenticated state, snapshots, backup formats |
| `kms-audit` | Durable event writer, canonical encoding, chained records, checkpoint verification |
| `kms-seal` | Master encryption key protection and recovery via sealing providers |
| `kms-auth` | Peer-bound leases, step-up credentials, revocation, replay state |
| `kms-keys` | Key versions, state transitions, material access, usage, crypto dispatch |
| `kms-transport` | Listeners, peer identity, HTTP handlers, policy and audit orchestration |
| `kms-sdk` | Local IPC client, lease caching, request contracts, local envelope ops |
| `kms-daemon` | Service composition, startup, seal/unseal, listeners, maintenance |
| `kms-cli` | Operator client commands and privileged offline init and recovery |

## Persistent project state

Durable files under `engineering/` are the authoritative record — never conversation history, session memory, or model recollection.

- **Single authoritative index:** `engineering/checkpoints/current-state.md`. Reuse existing phase checkpoints under `engineering/checkpoints/` and assessments under `engineering/assessment/` for detailed history; store concise redacted verification logs in `engineering/evidence/` when useful. Do not add duplicate logs, redundant trackers, or backup copies (no `.prev`/`.bak`).
- **Session startup:** read `AGENTS.md`, `engineering/checkpoints/current-state.md`, and relevant active checkpoint/assessment sections; inspect `git status`, staged/unstaged diffs, and untracked files; reconcile any drift between disk and checkpoint before continuing.
- **Continuous updates:** update `current-state.md` (and any active phase checkpoint) before substantial batches, after each completed unit or meaningful verification (including failures), after design decisions or newly discovered blockers/regressions, before long or risky operations, and before stopping. Capture phase/task, finding IDs and dispositions, completed vs remaining work, decisions, changed files, Git baseline and dirty state, exact commands/exit codes/results, tests skipped and why, open gaps/blockers, and exact next actions with acceptance criteria.
- **Status labels:** mark every item `VERIFIED`, `INCOMPLETE`, `BLOCKED`, or `NOT RUN`. Never record assumed or recalled results as `VERIFIED`.
- **Crash-safe writes:** rewrite key checkpoints via a temporary file in the same directory, flush/`fsync`, and atomically replace.
- **Multi-session safety:** keep continuity records in repo-local `engineering/` (never `CODEX_HOME`). Check for concurrent working-tree edits before modifying files and avoid overlapping ownership.
- **Local-only and redacted:** exclude local engineering records via `.git/info/exclude` (never tracked `.gitignore`), inspect `git ls-files` before adding patterns, and verify with `git check-ignore -v`. Never stage, commit, push, upload, or include them in hosted artifacts or external reports. Never persist credentials, tokens, private keys, production secrets, customer data, or unredacted secret-bearing diagnostics.

## No backward compatibility

Applies to every version without exception. Support only the current contract. Never add or keep legacy paths, aliases, fallback readers, dual writes, compatibility flags, shims, or migrations for earlier versions. Complete breaking changes in one coordinated pass across all producers, consumers, stored formats, APIs, SDK, CLI, config, scripts, workflows, fixtures, tests, and docs. Remove superseded code, search for leftovers, test explicit rejection of obsolete inputs, and document loss of access to existing data/backups before changing persisted formats. Never silently reset or overwrite incompatible data.

## Engineering discipline

- Inspect Git status and existing diffs before editing; preserve user changes (staged, unstaged, untracked). Avoid reset, broad cleanup, unrelated formatting, and unsolicited commits. Review all changed and new files before finishing.
- Keep edits scoped through real entry points, existing crate APIs, and typed errors, keeping router, SDK, and CLI aligned. Follow workspace lints and explicit fallible control flow. Document ownership, validity, lifetime, and cleanup at every new `unsafe` boundary.
- Bound parsing, allocation, and work on untrusted inputs. Keep blocking I/O and heavy crypto off async executors where appropriate. Document lock order, cancellation, and persisted-vs-memory publication; surface ambiguous mutation outcomes and retry only when the contract permits.
- Before security-sensitive edits, identify trust boundaries, wire/persisted contracts, failure paths, and regression cases; consult the relevant `kms-*` skill. Use synthetic fixtures only; keep production systems, credentials, and private signing keys outside agent work, and redact secret-bearing diagnostics.

## Security and correctness invariants

Use the matching `kms-*` skill for detailed review procedures:
- **Cryptography (`kms-crypto-review`):** established providers/wrappers, algorithm/preset restrictions, domain-separated derivation, nonce uniqueness, authenticated context, locked/zeroizing representations, explicit rejection of obsolete formats.
- **Lifecycle (`kms-lifecycle-review`):** version/state eligibility, durable-coordinated transitions, approval/usage/cache publication, defined seal and destruction guarantees.
- **Authorization (`kms-authorization-review`):** verified transport peer identity, peer-bound leases, canonical resource/collection authorization, deny precedence, action/resource-bound single-use step-up, distinct bootstrap/managed/offline trust boundaries.
- **Persistence, audit & recovery (`kms-storage-recovery`):** consistent record auth/schema/epochs/state root across all table callers, canonical hash-chained audit with durable acknowledgements and failure/retry handling, operator-accessible verified restore for each backup mode, staged replacement and interruption testing.
- **Platform (`kms-platform-hardening`):** handle-safe permissions, IPC peer/server verification, locked memory, confinement, TPM/service lifecycle, explicit failure when OS protections are unavailable.

## Verification and definition of done

Select checks from `kms-verification` and current CI: run focused entry-point regressions first, then expand to callers, locked Cargo profiles, and formatting. Run privileged drills only with explicit authorization on disposable infrastructure. Base security, interoperability, recovery, and release claims on evidence matching the actual supported profile and platform.

A task is done only when:
- Complete diff is reviewed; behavior, security/compatibility impact, exact commands/results, and verification gaps are reported.
- `engineering/checkpoints/current-state.md` (and active phase checkpoint, if any) records status (`VERIFIED`/`INCOMPLETE`/`BLOCKED`/`NOT RUN`), findings, decisions, and an unambiguous next action.
- Local-only engineering records remain excluded via `.git/info/exclude` (verified via `git check-ignore -v`) and absent from tracked diffs and external outputs.
