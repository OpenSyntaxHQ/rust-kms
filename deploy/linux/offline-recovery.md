# Offline backup and recovery

The service writes `RKMSBAK3` backups. Seed-mode backups require the instance MEK recovery inputs. Recipient-mode backups also require the offline recipient private key and its protection passphrase. Restore requires the current AES-GCM invocation ledger, a retained audit directory containing the archive checkpoint, and any audit HMAC key. A signed archive requires an independently retained signing public key. Preserve signing pins for historical signing-key versions.

The current store schema is version 5. It requires authenticated per-version metadata and an invocation-ledger watermark. Schema 4 and earlier databases, persistent savepoints, and backup images are rejected and preserved. This includes `RKMSBAK3` archives with a schema 4 manifest or snapshot. Retain the prior software, ledger, and recovery artifacts for any required historical recovery before rollout. Initialize new state and keys for this version.

For managed keys, `key pubkey`, the public-key endpoint, and `verify-artifact` report `raw_public_key_sha384`, the full SHA-384 hex digest of the decoded raw public key. mTLS identities use the SHA-384 fingerprint of DER SubjectPublicKeyInfo, `spki_sha384`.

## Initialize and deliver credentials

Use `kms-cli init --data-dir data --audit-dir audit --invocation-ledger-path ledger/invocations.redb --shares-output-file custody/recovery.shares` with existing private `ledger` and `custody` directories. Set the daemon's `invocation_ledger_path` to the same ledger. The CLI writes one share per line to a new private file outside the data and audit directories and flushes it before publishing the instance. Deliver the shares to their designated custodians over protected channels. Remove the combined file after confirming custody. If initialization fails after creating files in custody, reconcile the installation journal before treating those files as valid. After a verified rollback of a never-published initialization, use fresh paths for its replacement and preserve the failed artifacts until reconciliation is complete.

### Invocation ledger custody

Provision the ledger parent for the service account with private permissions, outside the data, audit, archive, and backup identity directories. Keep the ledger on durable storage with crash-safe sync and exclusive writer locking. It accounts for up to `2^32` randomized AES-GCM seals per actual managed or store key. The service reserves up to 1,024 invocations before use and charges unused or uncertain reservations against that limit.

Fencing must ensure that exactly one host can use the current ledger and instance keys. Keep the ledger outside data-volume snapshots and rollback workflows. Stop and fence the origin before transferring access to its current ledger for recovery. Never run a second copy with the same instance keys and a cloned ledger. Preserve independently protected, current custody across host loss. Missing, invalid, unavailable, or older-than-required ledger state blocks writes. A restore cannot recreate the ledger from an archive or savepoint. The watermark detects older ledger images relative to the selected data image. Custody must prevent simultaneous rollback of both images.

Read shares, passphrases, and step-up tokens from private files or a protected stdin stream using the corresponding `--*-file` or `--*-stdin` flag. The daemon supports unattended `unseal_mode = "tpm2"` on Linux with TPM support. For passphrase and Shamir unseal, use the CLI over local IPC.

For manual unseal, grant `kms:Unseal` on `*` to a bound local recovery operator in the protected `policy_dir` files. These files authorize unseal after startup and after runtime seal, even when the unsealed service uses database-managed policies. On Linux, send SIGHUP after correcting the policy files. Restart the daemon to apply changes to the configured identity bindings or to reload policy files on Windows.

A persisted lease is usable only while its peer still maps to the principal that received it. After changing a UID, SID or certificate binding, restart the daemon and obtain a fresh lease under the new mapping.

`kms-cli exec --secret DB_PASSWORD=prod/app/db -- /path/to/consumer` sends one UTF-8 JSON object to the consumer's stdin and then closes the pipe. The consumer must read the object from stdin. The CLI starts the consumer with only the inherited path, locale, timezone, and system-root variables available from its environment.

## Configure a recipient

Generate a key on the offline recovery host. Supply the passphrase in a private file.

```sh
kms-cli backup-recipient generate --alg ML-KEM-768 --key-file recipient.key \
  --public-key-file recipient.pub --passphrase-file recipient.pass
```

Copy only the Base64 public key into the daemon's `backup_recipient_pubkey_b64` setting and set `backup_recipient_alg` to the matching algorithm. Keep the encrypted `recipient.key` and passphrase under separate recovery custody. The public output is raw KEM public key bytes in Base64. For a compatible existing key, use `backup-recipient import` to pass the JSON object from a custody system on stdin. Set `alg_id` to the exact application KEM name, such as `ML-KEM-768` or `HYBRID-X25519-MLKEM768`. Encode `pq_secret` as padded Base64 and `pq_public` as an array of bytes. For hybrids, use the same encoding for `classical_raw_secret` and `classical_public`, respectively. Set both classical fields to `null` for pure ML-KEM. Update import producers that serialized the Rust variant name. The command writes the private material in the protected recipient format.

## Restore

Stop the daemon before replacing its data directory. Keep the backup, original audit logs and recovery material until verification succeeds and the restored daemon has reopened and decrypted representative historical data. For signing recovery, pin the managed public key before backup and verify a new signature over a fresh payload from the restored daemon using that pin. Perform this check before signing recovery evidence in either backup mode. Use a target directory owned by the intended service identity.

```sh
kms-cli restore --input archive.rkmsbak --target-dir restored --audit-dir retained-audit \
  --invocation-ledger-path ledger/invocations.redb \
  --backup-identity-file custody/archive.identity \
  --shamir-shares-file recovery-shares --shamir-escrow-file sealed.mek.shamir-escrow \
  --recipient-key-file recipient.key --recipient-passphrase-file recipient.pass \
  --verify-signing-pubkey signing-pin.pub --audit-hmac-key-file audit.key
```

Choose one MEK recovery method. With a Shamir primary seal, omit `--shamir-escrow-file`. For passphrase or TPM recovery, use the primary provider flags or the independently retained matching Shamir escrow and shares. Escrow recovery installs the verified Shamir seal as the primary and retains the original seal as `sealed.mek.original`. The service should use Shamir until the instance is resealed to the intended provider. Omit recipient credentials only for seed-mode recovery. Supply the audit HMAC key when the backup declares keyed checkpoints. Use `--force` only for intentional replacement of existing KMS state.

### TPM and Shamir escrow

On Linux builds with the `tpm2` feature, `init --tpm` and `tpm rekey-tpm` bind the seal to the live SHA-256 PCRs 0 and 7. For direct recovery, use `restore --tpm` in place of the two Shamir flags above. Supply `--tpm-tcti` when the target requires a specific TPM connection. Direct restore and hardware unseal use the sealed object's PCR policy and require the pinned TPM storage root key and matching live PCR values. Daemon startup can unseal directly with `unseal_mode = "tpm2"`. Remove the obsolete `tpm_policy_mode` and `tpm_pcrs` entries from daemon configuration before upgrading. Startup rejects those entries.

Retain a protected copy of `sealed.mek.shamir-escrow` outside the target directory and confirm access to the quorum of independently held shares before replacing any target. A replacement can remove the target's old escrow file. To recover after a change of TPM or PCR values, use the escrow and shares as shown above, omit `unseal_mode` on the restored daemon, and unseal with the shares. The signed PCR recovery branch is a library facility. The stock binaries expose direct TPM recovery and Shamir escrow. See [Cryptographic capabilities](cryptographic-capabilities.md) for build profiles.

`tpm rekey-tpm` requires the daemon to be stopped. It verifies that the recovered MEK matches the active seal and authenticates `state.redb` before replacing the seal. When the active seal is Shamir and no escrow exists, rekey durably creates `sealed.mek.shamir-escrow` first. If escrow publication is unconfirmed, resolve the storage error and retry with the same shares. The original primary seal remains in place.

Restore invalidates all session leases, step-up tokens, and signed step-up approvals from before the restore. Clients must log in again and request new approvals. Restoring the same archive again invalidates credentials from the preceding restore. An ordinary daemon restart preserves unexpired credentials and the approval generation.

Ordinary startup verifies the authenticated root within the local database. A complete older authenticated image can pass that check. Restore additionally requires the independently retained backup identity, which binds the archive SHA-384, instance, and durable audit checkpoint. The audit copy can contain newer records if its chain includes the checkpoint. The checkpoint is the acknowledged backup intent, and the database snapshot is captured afterward under redb's snapshot contract. It identifies a durable audit prefix and does not identify the database snapshot's exact audit cutoff.

Seed archives require the current manifest and its HKDF salt. Restore retains persisted usage and starts the full usage cooldown, seven days by default, before ordinary deletion scheduling and automatic purge resume.

Library extraction uses `restore_encrypted_backup_verified` or `restore_encrypted_backup_pq_hpke_verified` with MEK-derived subkeys, an independently retained `BackupIdentity`, and the current invocation ledger path. Extraction verifies the archive against that identity. Use the restore command to verify the retained audit chain and record the restore event. The backup excludes the separately retained invocation ledger, Shamir escrow file, and audit directory.

## Record an independent recovery drill

Create a dedicated ML-DSA-65 signing key in the independent verifier's KMS. Export its public key with `kms-cli key pubkey` and set `backup_recovery_verifier_pubkey_b64` in the origin daemon's configuration. Keep the signing key under the verifier's custody. Grant the submitting principal `kms:RecordBackupRecovery` on `*` in the origin policy, with step-up if required by that policy.

Before enabling API backups, provision a daemon-owned private `backup_dir` for archives and a daemon-owned private `backup_identity_dir` for identity files. Use disjoint paths outside the data and audit directories. The daemon durably publishes `<archive_sha384>.identity` in `backup_identity_dir` before publishing the archive. Protect origin-side identity files against modification and replacement through independent custody.

Run `kms-cli backup --output /var/backups/rust-kms/archive.rkmsbak --identity-output-file custody/archive.identity` against the origin. The local CLI export is optional. Retain a verified origin-side identity independently of the archive and audit copy.

After a timeout or an unconfirmed response, locate the requested archive and compute its SHA-384 digest, for example with `sha384sum archive.rkmsbak`. Read the corresponding `<archive_sha384>.identity` from the protected origin-side directory and retain that file for `--backup-identity-file`. The digest serves as the filename lookup. The protected origin-side file supplies the trusted identity. Use the same archive with the retained audit chain and the recovery material required by its mode. A custody file may exist after a failed archive publication. Confirm the archive exists and passes verification before relying on it.

Take a stable copy of the audit directory for the drill. Stop and fence the origin before using its current ledger on the recovery daemon. In the verified restore command above, add `--recovery-receipt-output-file custody/restore.receipt`. Use distinct data, audit, and listener paths for the recovery daemon. The receipt contains the exact archive SHA-384, origin UUID, creation time, audit checkpoint, and restore ID. The CLI writes it after verified installation and durable restore audit.

The compacted database image inside an archive is limited to 512 MiB. Backup returns `BackupCapacity` before the temporary image can grow beyond that limit. Monitor key versions, KV history, and replay data so the live database remains within the backup budget. Allow space for the temporary snapshot and encrypted archive. The snapshot uses one redb read transaction, so live writes can continue while it copies.

Start and unseal the recovery daemon. Verify that a pre-restore lease and approval are rejected, fresh credentials follow the recovered policies, and representative historical ciphertext and KV versions can be read. The responsible verifier compares the receipt to the selected archive and signs after checking the drill results. Stop and fence the recovery daemon before returning ledger use to the origin for evidence submission. Keep clocks synchronized on the origin and verifier. Run these commands from a private custody directory and use the absolute listener paths configured on the origin and verifier.

```bash
kms-cli backup-evidence prepare --receipt-file custody/restore.receipt \
  --output custody/recovery.evidence --confirm-drill-passed
kms-cli --socket /run/rust-kms-verifier/kms.sock sign-artifact --key prod/recovery/verifier \
  --input custody/recovery.evidence --output custody/recovery.sig
kms-cli --socket /run/rust-kms/kms.sock backup-evidence submit \
  --evidence-file custody/recovery.evidence --signature-file custody/recovery.sig
kms-cli --socket /run/rust-kms/kms.sock status
```

Supply `--step-up-token-file` or `--step-up-token-stdin` on submission when required. Authorize exactly `kms:RecordBackupRecovery` on `*`. To reconcile the submission, query the audit trace with the action `kms:RecordBackupRecovery` and the archive SHA-384 as the resource.

Health reports the current backup under `backup` with its status, creation and verification times, and staleness. A newly published archive requires its own evidence. The freshness threshold measures archive age. A pin change discards evidence accepted under the former pin. Prepare and sign fresh evidence after provisioning a replacement pin. An interrupted publication can leave status `pending` even when an archive exists. Preserve that archive and create a fresh backup at a different path before repeating the drill. If receipt delivery fails after restore, the installed recovery target is available for reconciliation and a fresh drill can produce a receipt for submission.

## Seal and shutdown

`kms-cli seal` returns after admission closes, admitted requests and maintenance release the generation, and the daemon releases its keys, store, and audit writer. Managed operations acknowledge durable key usage before returning their result. Inspect the request trace and lifecycle state if terminal audit fails. A pending seal can outlive a client timeout. The `lifecycle` field identifies transitions and `kms-cli status` prints the structured response with a failure exit while service is unavailable.

Non-forced deletion scheduling and automatic purge observe durable usage cooldowns. A forced schedule can set the deadline before cooldown expires, and automatic purge waits for both deadline and cooldown. On each maintenance pass it scans at most 128 versions and checks candidates again under the lifecycle writer. An automatic destruction commits the loss of live key material and a receipt in one transaction. The daemon publishes a `kms:PurgeExpiredKeyVersion` audit event with the version and a stable trace ID, then retires the receipt after acknowledgement. If commit or audit acknowledgement is uncertain, the daemon uses the verified database and durable audit prefix to resume publication. Use `kms-cli audit reconcile` with principal `server`, peer `internal:daemon`, and the key alias as the resource.

Readiness requires local IPC and each configured mTLS listener to bind successfully. A listener failure stops the daemon with a failure exit status. Concurrent connections receive five seconds to close during shutdown. Already admitted service work drains after its connection closes. Forced process termination can interrupt that drain and calls for trace reconciliation.

## Step-up approval issuer rollout

Before deploying this version, prepare the external issuer to sign v2 attestations. The issuer must obtain `instance_uuid` and `step_up_approval_context.generation` from `GET /v1/health` over a trusted connection to the target instance. The context identifies `version: 2` and is available when the instance is unsealed and the verifier is configured. Fetch the current context when issuing an approval and request a new approval if the instance has been restored. The v1 attestation format is rejected.

The v2 HMAC-SHA-384 input is the concatenation of these fields in order.

1. The ASCII domain `rust-kms-step-up-v2` followed by a zero byte.
2. The raw 16-byte instance UUID followed by the raw 16-byte approval generation UUID, in the byte order of their hexadecimal representations.
3. The requester principal from its authenticated lease, action, canonical resource, distinct approver principal, and request nonce. Prefix each UTF-8 string with its byte length as an unsigned 32-bit big-endian integer.
4. The approval expiry in Unix seconds as an unsigned 64-bit big-endian integer.

The existing `POST /v1/auth/step-up` fields carry the nonce, expiry and hex-encoded HMAC. Resolve the same canonical resource the daemon authorizes before signing. Treat the generation as public context and keep the HMAC key with the trusted issuer and verifier.

The signed `approval_expires_at_unix` sets the deadline for redeeming the attestation. The daemon requires a future expiry at most five minutes from verification and rechecks it at redemption. A successful redemption uses the attestation nonce and issues a token in one durable transaction. The response's `expires_at_unix` sets the token-use deadline. The token has its own five-minute lifetime from issuance and can be used once for its bound action and resource over the same authenticated peer.

For CLI issuance, send the four attestation fields as a JSON object via a private file or a protected stdin stream. Use the exact resource and action given to the issuer. The daemon binds the result to the authenticated principal and peer. The CLI writes the bearer token exclusively to the requested private file and prints the trace, server-generated approval ID, and expiry. The credential and canonical audit records preserve the verified approver, action, resource, and approval ID.

```bash
kms-cli lease issue-step-up --action kms:PutPolicy --resource '*' \
  --approval-file custody/approval.json --token-output-file custody/policy.token
kms-cli policy apply --dir policies --step-up-token-file custody/policy.token
```

Use `--approval-stdin` or `--step-up-token-stdin` for a protected stream. For global approvals, sign the literal `*` with one of `kms:Metrics`, `kms:Seal`, `kms:ListLeases`, `kms:RevokeLease`, `kms:Backup`, `kms:RecordBackupRecovery`, `kms:GetPolicy`, `kms:PutPolicy`, `kms:GetPqcPreset`, or `kms:SetPqcPreset`. Both revocation routes use `kms:RevokeLease` for authorization. Supply the token on direct HTTP requests in `x-kms-stepup-token`. The policy still determines whether the action is permitted and whether a step-up token is required.

Use the canonical alias or KV path for a resource-bound approval. Eligible key and KV commands accept the protected token options directly. Key and KV listing authorize entries individually, without accepting approval tokens as page credentials.

## Key addressing and inventory

Use `GET /v1/keys/describe`, `GET /v1/keys/usage` or `GET /v1/keys/public-key` with a URL-encoded `key_ref` query parameter containing the canonical alias or UUID. Public-key lookup also accepts `version`. Rotation requires `expected_active_version` in HTTP or `--expected-active-version` in the CLI. A stale version returns a conflict. Refresh the current version and approve the new request where required.

`kms-cli key list` and `kms-cli kv list` accept `--page-size` (1–128, default 64) and `--cursor`. Pass the returned `next_cursor` to the same collection and search until it is null. Short or empty pages can carry a continuation. Each page reflects current data and policy. Key pages follow UUID order and contain summary records. KV pages follow path order and return the latest version for each visible path.

`kms-cli key describe`, `kms-cli key usage`, and `kms-cli lease list` use the same paging flags. The HTTP routes accept `page_size` and `cursor`. Pass `next_cursor` to the same route with the same authenticated principal and, for key routes, the same key. Describe returns logical metadata plus `key.versions` in version order. Usage orders rows by version and principal digest. Leases follow token-hash order and exclude expired records. Each page reads a fresh committed snapshot, so rotation can add later versions and expiry can remove entries before traversal reaches them. A page can carry fewer items than requested when the encoded response approaches the 1 MiB limit. When policy requires step-up, supply a fresh approval for each page. Key-create and key-state responses return logical key metadata. Use describe for version history.

Signing capacity is counted per logical key for the lifetime of the admitted daemon generation. An admitted signing request holds its reservation through approval verification and execution or until cancellation. A completed signing operation counts toward the rate window across rotation. The SDK's local envelope cache can use an already-issued data key for up to five minutes or 10,000 operations. Seal, lease revocation, and key destruction close service-side access. Clients holding a previously returned data key can continue local use for as long as they retain it.

## Reconcile a request after an error or disconnect

Keep the reported trace and the request target. The daemon echoes the trace in `x-kms-trace-id`. Give each independent request a new trace. The mutation, audit, and credential headers describe the server's knowledge when it sent the response.

| Header | Values |
| --- | --- |
| `x-kms-mutation-state` | `not_applied`, `applied`, `partial`, `unknown` |
| `x-kms-audit-state` | `not_recorded`, `confirmed`, `unconfirmed` |
| `x-kms-credential-state` | `unused`, `consumed`, `unknown` |

A mutation can apply even if the outcome audit fails. An unconfirmed audit acknowledgement can correspond to an event present on disk. For a successful no-op, `applied` means that the request completed, including when a delete or revocation found zero matching records. A credential can be spent even if the primary mutation did not apply. Obtain a fresh approval when the credential was consumed or its use is uncertain and another attempt is needed.

Run trace reconciliation against a stable audit copy or a stopped instance. Supply the configured audit HMAC key and an independently retained expected tip or checkpoint where available. Use the audit peer label, including the process ID where recorded. For policy replacement and seal/unseal the audited resource is `*`. For preset writes it is the requested preset, for key changes it is the canonical alias, and for backups it is the requested path. Revocation by hash is audited as `kms:RevokeLeaseHash` with resource `*`. Credential use is recorded against the authorization target. For a global operation with a more specific mutation resource, query the same trace and peer again with resource `*` and the policy action to see the credential evidence.

```bash
kms-cli audit reconcile --dir retained-audit --instance-uuid "$INSTANCE_UUID" \
  --trace-id "$TRACE_ID" --principal "$PRINCIPAL" --peer "$AUDIT_PEER" \
  --action kms:PutPolicy --resource '*' --expected-tip "$EXPECTED_TIP"
```

`ATTEMPT` records acknowledged intent. `APPLIED`, `FAILED`, `PARTIAL`, and `UNKNOWN` record the result known to the daemon. A verified attempt with no terminal record is inconclusive after process loss. Check the key or KV version, current policy or preset, active lease state, archive destination, or daemon health before resubmitting. For a backup with an unconfirmed metadata update, preserve and independently verify the archive even if the request returned an error. If an ambiguous database write latched the store, close and verify the reopened database before evaluating current state. Sealed unseal failures before a writer is available are recorded in the daemon log with their trace.

For manual unseal, the terminal `READY` record authorizes service publication once the writer acknowledges it. Trace reconciliation reports `ready` for this record. Check daemon health to establish whether the generation was admitted. An unseal error with a `partial` mutation state can mean that the daemon removed expired credentials or retired old backup recovery evidence before failing to admit service.

For key rotation, a terminal `APPLIED` event on the request trace reports the verified and committed key UUID and version. A rotation record missing either field remains inconclusive. Check the current version before retrying a rotation with unconfirmed audit.

Envelope encryption accepts up to 256 KiB of plaintext and a 64 KiB canonical encryption context. Decrypt and re-encrypt have separate request budgets for the encoded envelope and each context. For large envelopes, redirect the encrypt output to a file and pass it to `kms-cli key decrypt --envelope-file` or `kms-cli key re-encrypt --envelope-file`.

If policy requires approval for re-encryption, supply the required source `kms:Decrypt` and destination `kms:ReEncrypt` credentials using one `--step-up-token-file` per required credential. The HTTP request carries a separate `x-kms-stepup-token` header for each credential. The daemon checks both actions against one policy snapshot and consumes all required credentials in one durable transaction. Each credential is bound to its action and canonical resource. Policy denial, an incomplete set, or a duplicate or mismatched credential leaves the set unspent.

## Interrupted offline operations

```sh
kms-cli recover-operation --data-dir restored status
```

Use `rollback` before publication. An interrupted initialization before publication requires a fresh share handoff after rollback. For a published operation, use `resume` with `--invocation-ledger-path`, the applicable MEK recovery credentials, and the audit HMAC key. A restore or extraction also requires `--backup-identity-file` with the original retained identity. The CLI checks for the original correlated audit event before appending another. The daemon rejects startup while the journal exists. Keep the journal and its associated staging and previous-image directories intact until recovery completes.

Complete any in-progress restore or extraction before upgrading. The upgraded CLI requires a journal containing the archive identity and a published image with the operation's credential-invalidation proof. If an older journal is rejected, keep the journal and artifacts and rerun the verified restore from the original archive and retained identity into a separate clean directory.

Capture and verify the initialization shares with their designated custodians. Output flushing confirms delivery to the stream. Custody and the ability to reconstruct the MEK must be established in a recovery drill.
