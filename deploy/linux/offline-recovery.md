# Offline backup and recovery

The service writes RKMSBAK2 backups. Seed-mode backups require the instance MEK recovery inputs. Recipient-mode backups also require the offline recipient private key and its protection passphrase. Restore requires a retained audit directory containing the archive checkpoint and any audit HMAC key. A signed archive requires an independently retained signing public key. Preserve signing pins for historical signing-key versions.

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

Stop the daemon before replacing its data directory. Keep the backup, original audit logs and recovery material until verification succeeds and the restored daemon has reopened and decrypted representative historical data. Use a target directory owned by the intended service identity.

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

### Step-up approval issuer rollout

Before deploying this version, prepare the external issuer to sign v2 attestations. The issuer must obtain `instance_uuid` and `step_up_approval_context.generation` from `GET /v1/health` over a trusted connection to the target instance. The context identifies `version: 2` and is available when the instance is unsealed and the verifier is configured. Fetch the current context when issuing an approval and request a new approval if the instance has been restored. The v1 attestation format is rejected.

The v2 HMAC-SHA-384 input is the concatenation of these fields in order.

1. The ASCII domain `rust-kms-step-up-v2` followed by a zero byte.
2. The raw 16-byte instance UUID followed by the raw 16-byte approval generation UUID, in the byte order of their hexadecimal representations.
3. The requester principal from its authenticated lease, action, canonical resource, distinct approver principal, and request nonce. Prefix each UTF-8 string with its byte length as an unsigned 32-bit big-endian integer.
4. The approval expiry in Unix seconds as an unsigned 64-bit big-endian integer.

The existing `POST /v1/auth/step-up` fields carry the nonce, expiry and hex-encoded HMAC. Resolve the same canonical resource the daemon authorizes before signing. Treat the generation as public context and keep the HMAC key with the trusted issuer and verifier.

## Interrupted offline operations

```sh
kms-cli recover-operation --data-dir restored status
```

Use `rollback` before publication. An interrupted initialization before publication requires a fresh share handoff after rollback. For a published operation, use `resume` with the applicable MEK recovery credentials and audit HMAC key. The CLI checks for the original correlated audit event before appending another. The daemon rejects startup while the journal exists. Keep the journal and its associated staging and previous-image directories intact until recovery completes.

Complete any in-progress restore before upgrading. If a restore published by an older release still has a journal, the upgraded CLI rejects resume because the published image lacks the new operation's credential-invalidation proof. Keep the journal and artifacts and rerun the verified restore from the original archive into a separate clean directory.

Capture and verify the initialization shares with their designated custodians. Output flushing confirms delivery to the stream. Custody and the ability to reconstruct the MEK must be established in a recovery drill.
