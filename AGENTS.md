# Rust KMS engineering instructions

Use GPT-6.2 Sol (`gpt-6.2-sol`) with high reasoning effort for coordination and every custom reviewer. If the required settings are unavailable, report the limitation and stop model-dependent work. Use the configured reviewers only for independent technical investigations that benefit from parallel work. Reviewers must remain read-only and must not delegate. Select read-only parent permissions for delegated review turns wherever supported.

## Workspace

This is a single-server KMS with embedded redb persistence, AWS-LC-backed cryptography, and an Axum/Hyper transport. The daemon serves Unix sockets or Windows named pipes and can expose a TLS 1.3 mTLS listener. The root `Cargo.toml` defines ten libraries under `crates/` and two binaries under `bins/`. Rust edition 2024, MSRV and lint settings come from that manifest. `fuzz/` is a separate Cargo project. `tests/kat/` holds pinned test vectors, `scripts/` holds operational checks, and `deploy/linux/` holds deployment examples and service policy.

| Member | Responsibility |
| --- | --- |
| `kms-os` | Locked memory, file and process hardening, platform abstractions, log scrubbing |
| `kms-core` | Provider-backed primitives, algorithm IDs, derivation, envelopes and secret representations |
| `kms-policy` | Policy validation, resource matching, decision precedence and algorithm presets |
| `kms-store` | Encrypted records, schema, authenticated state, snapshots and backup formats |
| `kms-audit` | Durable event writer, canonical encoding, chained records and checkpoint verification |
| `kms-seal` | Master encryption key protection and recovery through sealing providers |
| `kms-auth` | Peer-bound leases, step-up credentials, revocation and replay state |
| `kms-keys` | Key versions, state transitions, material access, usage and crypto dispatch |
| `kms-transport` | Listeners, peer identity, HTTP handlers, policy and audit orchestration |
| `kms-sdk` | Local IPC client, lease caching, request contracts and local envelope operations |
| `kms-daemon` | Service composition, startup, seal/unseal, listeners and maintenance |
| `kms-cli` | Operator client commands and privileged offline initialization and recovery |

Use the local `engineering/assessment/phase-a-assessment.md`, when available, as historical discovery evidence. Revalidate any finding against the current manifest, implementation and callers before relying on it. Keep the report local and out of tracked changes and external outputs.

## No backward compatibility

This rule applies to every version without exception. Support only the current contract. Never add or retain legacy code paths, aliases, fallback readers, dual writes, compatibility flags, shims or migrations for earlier versions.

When a breaking change is required, complete it in one change across the entire repository. Update every producer, consumer, stored format, API, SDK, CLI, configuration, script, workflow, fixture, test and document affected. Remove the superseded implementation and all obsolete references. Search the repository for leftovers, verify the current contract and test that obsolete inputs fail explicitly. Document any loss of access to existing data or backups before changing a persisted format. Never silently reset or overwrite incompatible data.

## Working discipline

- Record Git status and inspect existing diffs before editing. Preserve user changes, including staged and untracked work. Avoid reset, broad cleanup, unrelated formatting and unsolicited commits. Review staged, unstaged and new files before returning.
- Keep changes scoped. Follow the actual entry points and use existing crate APIs and typed errors. Keep SDK, router and CLI contracts aligned. Follow workspace lints and prefer explicit fallible control flow. Document ownership, validity, lifetime and cleanup requirements at each new unsafe boundary.
- Bound parsing, allocation and work on untrusted inputs. Keep synchronous I/O and expensive crypto off async executors when appropriate. Explain lock order, cancellation and publication across persisted and in-memory state. Surface ambiguous mutation outcomes and retry only when the operation's contract permits it.
- Before a security-sensitive edit, identify affected trust boundaries, persisted and wire contracts, failure behavior and regression cases. Use the relevant `kms-*` skills for the detailed review and use synthetic fixtures. Keep production systems, credentials, operational artifacts and private signing material outside agent work. Redact secret-bearing diagnostics and outputs.

## Security and correctness

- **Cryptography.** Use established providers and existing wrappers. Preserve algorithm IDs, provider and preset restrictions, domain-separated derivation, nonce uniqueness requirements and authenticated context. Minimize secret copies and use the established locked or zeroizing representations where appropriate. Reject obsolete ciphertext, backup and sealing formats explicitly.
- **Lifecycle.** Enforce operation eligibility against the relevant key version and state. Coordinate version transitions, material access, approval, usage and cache publication with durable state. Define what seal and destruction guarantee for in-flight operations, retained copies and backups.
- **Access.** Derive identity from the verified transport peer, bind the lease to that identity and authorize canonical resources including collection entries. Preserve deny precedence and action/resource binding for single-use step-up. Treat bootstrap policy, managed policy and offline administration as distinct trust boundaries.
- **Persistence.** Keep record authentication, schema, epochs and authenticated state-root updates consistent with the committed records. Account for direct table callers. Check failure and reopen behavior before publishing dependent cache state or claiming durability.
- **Audit.** Preserve canonical encoding, ordering, chain validation, keyed verification where configured, and durable acknowledgements. Specify attempt, denial and outcome handling. Account for a committed mutation followed by an audit failure when deciding what the caller may see or retry.
- **Recovery.** Show an operator-accessible restore path for each affected backup mode. Verify trusted manifests, required provider and escrow material, integrity, audit checkpoints, and restored lease and approval behavior. Validate staged recovery and interrupted replacement before claiming recoverability.

## Definition of done

Run focused regression checks through the affected entry points and expand to relevant callers, Cargo profiles and platforms. For Rust changes, select applicable locked Cargo checks and formatting from `kms-verification` and current CI. Run privileged drills only with explicit authorization on disposable infrastructure. Inspect the complete diff and report affected behavior, security and compatibility impact, exact commands and observed results, and verification gaps. Base security, interoperability, recovery and release claims on evidence that covers the actual supported profile and platform.
