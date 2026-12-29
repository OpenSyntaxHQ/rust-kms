use redb::TableDefinition;

/// On-disk schema version bound into every record's AEAD AAD.
pub const SCHEMA_VERSION: u32 = 5;

/// Plaintext structural metadata authenticated with HMAC-SHA-384 under `meta_mac_key`.
pub const T_META: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");

/// Key metadata record: `key_uuid ([u8; 16]) -> EncryptedRecordBlob`.
pub const T_KEYS: TableDefinition<&[u8; 16], &[u8]> = TableDefinition::new("keys");

/// Versioned key material: `(key_uuid, version_u32) -> EncryptedRecordBlob`.
pub const T_KEY_VERSIONS: TableDefinition<(&[u8; 16], u32), &[u8]> =
    TableDefinition::new("key_versions");

/// Authenticated lifecycle metadata, including destroyed versions, keyed by UUID and version.
pub const T_KEY_VERSION_META: TableDefinition<(&[u8; 16], u32), &[u8]> =
    TableDefinition::new("key_version_meta");

/// Raw public key bytes authenticated by the state root and the version metadata digest.
pub const T_PUBLIC_KEYS: TableDefinition<(&[u8; 16], u32), &[u8]> =
    TableDefinition::new("public_keys");

/// Atomic human-friendly aliases: `"prod/payments/db-kek" -> EncryptedRecordBlob(key_uuid)`.
pub const T_ALIASES: TableDefinition<&str, &[u8]> = TableDefinition::new("aliases");

type UsageKey = (&'static [u8; 16], u32, &'static [u8; 48]);

/// Usage index keyed by UUID, version and principal digest. The empty principal stores totals.
pub const T_USAGE_INDEX: TableDefinition<UsageKey, &[u8]> = TableDefinition::new("usage_index");

/// Authenticated receipts awaiting durable automatic-destruction audit acknowledgement.
pub const T_PURGE_OUTBOX: TableDefinition<(&[u8; 16], u32), &[u8]> =
    TableDefinition::new("purge_outbox");

/// Declarative policies keyed by policy name: `policy_name -> EncryptedRecordBlob`.
pub const T_POLICIES: TableDefinition<&str, &[u8]> = TableDefinition::new("policies");

/// Active short-TTL leases keyed by `SHA-384(lease_token)`: `[u8; 48] -> EncryptedRecordBlob`.
pub const T_LEASES: TableDefinition<&[u8; 48], &[u8]> = TableDefinition::new("leases");

/// Isolated versioned static KV store: `(canonical_path, version_u32) -> EncryptedRecordBlob`.
pub const T_KV_SECRETS: TableDefinition<(&str, u32), &[u8]> = TableDefinition::new("kv_secrets");

/// Consumed single-use step-up MFA approval nonce hashes: `SHA-384(nonce) -> expires_at_unix`.
pub const T_USED_NONCES: TableDefinition<&[u8; 48], u64> = TableDefinition::new("used_nonces");

/// Canonical metadata keys stored in `T_META`.
pub const META_INSTANCE_UUID: &str = "instance_uuid";
pub const META_SCHEMA_VERSION: &str = "schema_version";
pub(crate) const META_LEDGER_WATERMARK: &str = "ledger_watermark";
pub const META_RECORD_EPOCH: &str = "record_epoch";
pub const META_CANARY_BLOB: &str = "canary_blob";
pub const META_CANARY_DIGEST: &str = "canary_digest";
pub(crate) const META_BACKUP_STATUS: &str = "backup_status";
pub const META_PQC_PRESET: &str = "pqc_preset";
/// Set to `"1"` once `T_POLICIES` is authoritatively managed so emptying it fails closed.
pub const META_POLICIES_MANAGED: &str = "policies_managed";
/// Keyed HMAC-SHA-384 table-state integrity root protecting against offline row rollback/deletion.
pub const META_STATE_ROOT: &str = "state_root";
/// Approval generation (UUID bytes) and usage history start (big-endian Unix seconds).
/// Required by the v2 state root independently of record AAD and backup framing.
pub(crate) const META_SECURITY_HISTORY: &str = "security_history_v2";
