# Offline backup and recovery

The service writes RKMSBAK2 backups. Seed-mode backups require the instance MEK recovery inputs. Recipient-mode backups also require the offline recipient private key and its protection passphrase. Restore requires a retained audit directory containing the archive checkpoint and any audit HMAC key. A signed archive requires an independently retained signing public key. Preserve signing pins for historical signing-key versions.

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

Restored leases and step-up state reflect the snapshot. Where required, reconcile revocations and approvals before reconnecting clients. The backup excludes the separately retained Shamir escrow file and audit directory.

## Interrupted offline operations

```sh
kms-cli recover-operation --data-dir restored status
```

Use `rollback` before publication. An interrupted initialization before publication requires a fresh share handoff after rollback. For a published operation, use `resume` with the applicable MEK recovery credentials and audit HMAC key. The CLI checks for the original correlated audit event before appending another. The daemon rejects startup while the journal exists. Keep the journal and its associated staging and previous-image directories intact until recovery completes.

Capture and verify the initialization shares with their designated custodians. Output flushing confirms delivery to the stream. Custody and the ability to reconstruct the MEK must be established in a recovery drill.
