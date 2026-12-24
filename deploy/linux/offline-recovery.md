# Offline backup and recovery

The service writes RKMSBAK2 backups. Seed-mode backups require the instance MEK recovery inputs. Recipient-mode backups also require the offline recipient private key and its protection passphrase. Restore requires a retained audit directory containing the archive checkpoint and any audit HMAC key. A signed archive requires an independently retained signing public key. Preserve signing pins for historical signing-key versions.

The current store schema is version 2. Decide how to retain or dispose of older databases, persistent savepoints, and backup archives before deploying these binaries. The service and recovery commands reject older schemas and retain rejected artifacts for operator review.

For managed keys, `key pubkey`, the public-key endpoint, and `verify-artifact` report `raw_public_key_sha384`, the full SHA-384 hex digest of the decoded raw public key. mTLS identities use the SHA-384 fingerprint of DER SubjectPublicKeyInfo, `spki_sha384`.

## Initialize and deliver credentials

Use `kms-cli init --data-dir data --audit-dir audit --shares-output-file custody/recovery.shares` with an existing private `custody` directory. The CLI writes one share per line to a new private file outside the data and audit directories and flushes it before publishing the instance. Deliver the shares to their designated custodians over protected channels. Remove the combined file after confirming custody. If initialization fails after creating the file, reconcile the installation journal before treating those shares as valid.

Read shares, passphrases, and step-up tokens from private files or a protected stdin stream using the corresponding `--*-file` or `--*-stdin` flag. The daemon supports unattended `unseal_mode = "tpm2"` on Linux with TPM support. For passphrase and Shamir unseal, use the CLI over local IPC.

`kms-cli exec --secret DB_PASSWORD=prod/app/db -- /path/to/consumer` sends one UTF-8 JSON object to the consumer's stdin and then closes the pipe. The consumer must read the object from stdin. The CLI starts the consumer with only the inherited path, locale, timezone, and system-root variables available from its environment.

## Configure a recipient

Generate a key on the offline recovery host. Supply the passphrase in a private file.

```sh
kms-cli backup-recipient generate --alg ML-KEM-768 --key-file recipient.key \
  --public-key-file recipient.pub --passphrase-file recipient.pass
```

Copy only the Base64 public key into the daemon's `backup_recipient_pubkey_b64` setting and set `backup_recipient_alg` to the matching algorithm. Keep the encrypted `recipient.key` and passphrase under separate recovery custody. The public output is raw KEM public key bytes in Base64. For a compatible existing key, `backup-recipient import` accepts the core `StoredKemSecret` JSON on stdin from a custody system. The command writes the private material in the protected recipient format.

## Restore

Stop the daemon before replacing its data directory. Keep the backup, original audit logs and recovery material until verification succeeds and the restored daemon has reopened and decrypted representative historical data. For signing recovery, pin the managed public key before backup and verify a new signature over a fresh payload from the restored daemon using that pin. Perform this check before signing recovery evidence in either backup mode. Use a target directory owned by the intended service identity.

```sh
kms-cli restore --input archive.rkmsbak --target-dir restored --audit-dir retained-audit \
  --shamir-shares-file recovery-shares --shamir-escrow-file sealed.mek.shamir-escrow \
  --recipient-key-file recipient.key --recipient-passphrase-file recipient.pass \
  --verify-signing-pubkey signing-pin.pub --audit-hmac-key-file audit.key
```

Choose one MEK recovery method. With a Shamir primary seal, omit `--shamir-escrow-file`. For passphrase or TPM recovery, use the primary provider flags or the independently retained matching Shamir escrow and shares. Escrow recovery installs the verified Shamir seal as the primary and retains the original seal as `sealed.mek.original`. The service should use Shamir until the instance is resealed to the intended provider. Omit recipient credentials only for seed-mode recovery. Supply the audit HMAC key when the backup declares keyed checkpoints. Use `--force` only for intentional replacement of existing KMS state.

Restore invalidates all session leases, step-up tokens, and signed step-up approvals from before the restore. Clients must log in again and request new approvals. Restoring the same archive again invalidates credentials from the preceding restore. An ordinary daemon restart preserves unexpired credentials and the approval generation.

Starting an instance or verifying a restore requires the current authenticated store root. Seed archives require the current manifest and its HKDF salt. Restore retains persisted usage and starts the full usage cooldown, seven days by default, before ordinary deletion scheduling and automatic purge resume.

Library restores must use `restore_encrypted_backup_verified` or `restore_encrypted_backup_pq_hpke_verified` with MEK-derived subkeys. The backup excludes the separately retained Shamir escrow file and audit directory.

## Record an independent recovery drill

Create a dedicated ML-DSA-65 signing key in the independent verifier's KMS. Export its public key with `kms-cli key pubkey` and set `backup_recovery_verifier_pubkey_b64` in the origin daemon's configuration. Keep the signing key under the verifier's custody. Grant the submitting principal `kms:RecordBackupRecovery` on `*` in the origin policy, with step-up if required by that policy.

Use `kms-cli backup` against the origin and retain the current archive and its audit checkpoint. Take a stable copy of the audit directory for the drill. In the verified restore command above, add `--recovery-receipt-output-file custody/restore.receipt`. Use distinct data, audit, and listener paths for the recovery daemon. The receipt contains the exact archive SHA-384, origin UUID, creation time, audit checkpoint, and restore ID. The CLI writes it after verified installation and durable restore audit.

Start and unseal the recovery daemon. Verify that a pre-restore lease and approval are rejected, fresh credentials follow the recovered policies, and representative historical ciphertext and KV versions can be read. The responsible verifier compares the receipt to the selected archive and signs after checking the drill results. Keep clocks synchronized on the origin and verifier. Run these commands from a private custody directory.

```bash
kms-cli backup-evidence prepare --receipt-file custody/restore.receipt \
  --output custody/recovery.evidence --confirm-drill-passed
kms-cli --socket verifier.sock sign-artifact --key prod/recovery/verifier \
  --input custody/recovery.evidence --output custody/recovery.sig
kms-cli --socket origin.sock backup-evidence submit \
  --evidence-file custody/recovery.evidence --signature-file custody/recovery.sig
kms-cli --socket origin.sock status
```

Supply `--step-up-token-file` or `--step-up-token-stdin` on submission when required. Authorize exactly `kms:RecordBackupRecovery` on `*`. To reconcile the submission, query the audit trace with the action `kms:RecordBackupRecovery` and the archive SHA-384 as the resource.

Health reports the current backup under `backup` with its status, creation and verification times, and staleness. A newly published archive requires its own evidence. The freshness threshold measures archive age. A pin change discards evidence accepted under the former pin. Prepare and sign fresh evidence after provisioning a replacement pin. An interrupted publication can leave status `pending` even when an archive exists. Preserve that archive and create a fresh backup at a different path before repeating the drill. If receipt delivery fails after restore, the installed recovery target is available for reconciliation and a fresh drill can produce a receipt for submission.

## Seal and shutdown

`kms-cli seal` returns after admission closes, admitted requests and maintenance release the generation, usage deltas flush, and the daemon releases its keys, store, and audit writer. Inspect the C6 trace and lifecycle state if the flush or terminal audit fails. A pending seal can outlive a client timeout. The `lifecycle` field identifies transitions and `kms-cli status` prints the structured response with a failure exit while service is unavailable.

Readiness requires local IPC and each configured mTLS listener to bind successfully. A listener failure stops the daemon with a failure exit status. Concurrent connections receive five seconds to close during shutdown. Already admitted service work drains after its connection closes. Forced process termination can interrupt that drain and calls for trace reconciliation.

## Step-up approval issuer rollout

Before deploying this version, prepare the external issuer to sign v2 attestations. The issuer must obtain `instance_uuid` and `step_up_approval_context.generation` from `GET /v1/health` over a trusted connection to the target instance. The context identifies `version: 2` and is available when the instance is unsealed and the verifier is configured. Fetch the current context when issuing an approval and request a new approval if the instance has been restored. The v1 attestation format is rejected.

The v2 HMAC-SHA-384 input is the concatenation of these fields in order.

1. The ASCII domain `rust-kms-step-up-v2` followed by a zero byte.
2. The raw 16-byte instance UUID followed by the raw 16-byte approval generation UUID, in the byte order of their hexadecimal representations.
3. The requester principal from its authenticated lease, action, canonical resource, distinct approver principal, and request nonce. Prefix each UTF-8 string with its byte length as an unsigned 32-bit big-endian integer.
4. The approval expiry in Unix seconds as an unsigned 64-bit big-endian integer.

The existing `POST /v1/auth/step-up` fields carry the nonce, expiry and hex-encoded HMAC. Resolve the same canonical resource the daemon authorizes before signing. Treat the generation as public context and keep the HMAC key with the trusted issuer and verifier.

For CLI issuance, send the four attestation fields as a JSON object via a private file or a protected stdin stream. Use the exact resource and action given to the issuer. The daemon binds the result to the authenticated principal and peer. The CLI writes the bearer token exclusively to the requested private file and prints the trace and expiry.

```bash
kms-cli lease issue-step-up --action kms:PutPolicy --resource '*' \
  --approval-file custody/approval.json --token-output-file custody/policy.token
kms-cli policy apply --dir policies --step-up-token-file custody/policy.token
```

Use `--approval-stdin` or `--step-up-token-stdin` for a protected stream. For global approvals, sign the literal `*` with one of `kms:Metrics`, `kms:Seal`, `kms:ListLeases`, `kms:RevokeLease`, `kms:Backup`, `kms:RecordBackupRecovery`, `kms:GetPolicy`, `kms:PutPolicy`, `kms:GetPqcPreset`, or `kms:SetPqcPreset`. Both revocation routes use `kms:RevokeLease` for authorization. Supply the token on direct HTTP requests in `x-kms-stepup-token`. The policy still determines whether the action is permitted and whether a step-up token is required.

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

## Interrupted offline operations

```sh
kms-cli recover-operation --data-dir restored status
```

Use `rollback` before publication. An interrupted initialization before publication requires a fresh share handoff after rollback. For a published operation, use `resume` with the applicable MEK recovery credentials and audit HMAC key. The CLI checks for the original correlated audit event before appending another. The daemon rejects startup while the journal exists. Keep the journal and its associated staging and previous-image directories intact until recovery completes.

Complete any in-progress restore before upgrading. If a restore published by an older release still has a journal, the upgraded CLI rejects resume because the published image lacks the new operation's credential-invalidation proof. Keep the journal and artifacts and rerun the verified restore from the original archive into a separate clean directory.

Capture and verify the initialization shares with their designated custodians. Output flushing confirms delivery to the stream. Custody and the ability to reconstruct the MEK must be established in a recovery drill.
