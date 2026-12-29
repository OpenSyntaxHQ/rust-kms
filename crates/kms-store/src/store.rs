use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use kms_core::{Aes256GcmKey, CoreError, DerivedSubkeys, HmacSha384Key, fill_random, sha384};
use redb::{
    CompactionMode, Database, Durability, ReadableDatabase, ReadableTable, ReadableTableMetadata,
    TableDefinition,
};
use thiserror::Error;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::aead::{open_record_with_key, seal_record_with_key};
use crate::invocation::{InvocationLedger, LedgerWatermark};
use crate::recovery_evidence::{
    AcceptedEvidence, BackupHealth, BackupIdentity, BackupStatus, RecoveryEvidence,
    RecoveryVerifier,
};
use crate::schema::{
    META_BACKUP_STATUS, META_CANARY_BLOB, META_CANARY_DIGEST, META_INSTANCE_UUID,
    META_LEDGER_WATERMARK, META_POLICIES_MANAGED, META_PQC_PRESET, META_RECORD_EPOCH,
    META_SCHEMA_VERSION, META_SECURITY_HISTORY, META_STATE_ROOT, SCHEMA_VERSION, T_ALIASES,
    T_KEY_VERSION_META, T_KEY_VERSIONS, T_KEYS, T_KV_SECRETS, T_LEASES, T_META, T_POLICIES,
    T_PUBLIC_KEYS, T_PURGE_OUTBOX, T_USAGE_INDEX, T_USED_NONCES,
};

const CANARY_KEY_NAME: &[u8] = b"__meta_canary__";
const META_MAC_DOMAIN_V2: &[u8] = b"rust-kms-meta-v2\0";
const ROW_MAC_DOMAIN_V1: &[u8] = b"rust-kms-row-v1\0";
const STATE_ROOT_DOMAIN_V3: &[u8] = b"rust-kms-state-root-v3\0";

#[derive(Clone, Copy)]
struct SecurityHistory {
    approval_generation: Uuid,
    usage_since_unix: u64,
}

impl SecurityHistory {
    fn encode(self) -> [u8; 24] {
        let mut bytes = [0; 24];
        bytes[..16].copy_from_slice(self.approval_generation.as_bytes());
        bytes[16..].copy_from_slice(&self.usage_since_unix.to_be_bytes());
        bytes
    }

    fn decode(bytes: &[u8]) -> Result<Self, StoreError> {
        let bytes: &[u8; 24] = bytes
            .try_into()
            .map_err(|_| StoreError::StateRootMismatch)?;
        let (generation, usage_since) = bytes.split_at(16);
        Ok(Self {
            approval_generation: Uuid::from_slice(generation)
                .map_err(|_| StoreError::StateRootMismatch)?,
            usage_since_unix: u64::from_be_bytes(
                usage_since
                    .try_into()
                    .map_err(|_| StoreError::StateRootMismatch)?,
            ),
        })
    }
}

struct RootInputs {
    epoch: u64,
    ledger_watermark: LedgerWatermark,
    preset: Vec<u8>,
    managed: bool,
    history: SecurityHistory,
}

fn read_root_inputs(
    verified: impl Fn(&str) -> Result<Option<Vec<u8>>, StoreError>,
) -> Result<RootInputs, StoreError> {
    let required = |key: &str| {
        verified(key)?.ok_or_else(|| StoreError::MetaMacMismatch(format!("missing {key}")))
    };
    Ok(RootInputs {
        epoch: u64::from_be_bytes(
            required(META_RECORD_EPOCH)?
                .try_into()
                .map_err(|_| StoreError::StateRootMismatch)?,
        ),
        ledger_watermark: LedgerWatermark::decode(&required(META_LEDGER_WATERMARK)?)?,
        preset: required(META_PQC_PRESET)?,
        managed: required(META_POLICIES_MANAGED)? == b"1",
        history: SecurityHistory::decode(&required(META_SECURITY_HISTORY)?)?,
    })
}

/// Errors produced by encrypted `redb` storage operations.
#[derive(Debug, Error)]
pub enum StoreError {
    #[error("redb database error: {0}")]
    Db(#[from] redb::DatabaseError),

    #[error("redb transaction error: {0}")]
    Txn(#[from] redb::TransactionError),

    #[error("redb table error: {0}")]
    Table(#[from] redb::TableError),

    #[error("redb storage error: {0}")]
    Storage(#[from] redb::StorageError),

    #[error("redb commit error: {0}")]
    Commit(#[from] redb::CommitError),

    #[error("commit outcome unknown, close and verify database before retrying")]
    OutcomeUnknown,

    #[error("backup destination publication or durability is unknown")]
    BackupPublicationUnknown(#[source] Box<StoreError>),

    #[error("backup archive is durable but creation metadata was not acknowledged")]
    BackupMetadataUnconfirmed(#[source] Box<StoreError>),

    #[error("backup was not published and the backup status is pending")]
    BackupPending(#[source] Box<StoreError>),

    #[error("backup identity custody was not acknowledged and the archive was not published")]
    BackupIdentityUnconfirmed(#[source] Box<StoreError>),

    #[error("backup database image exceeds {limit_bytes} bytes")]
    BackupCapacity { limit_bytes: u64 },

    #[error("KV path has reached its {limit} version limit")]
    KvVersionCapacity { limit: u32 },

    #[error("invalid backup recovery evidence")]
    InvalidRecoveryEvidence,

    #[error("backup recovery evidence does not match the current published archive")]
    BackupEvidenceMismatch,

    #[error("backup archive does not match its independently retained identity")]
    BackupIdentityMismatch,

    #[error("recovery evidence is already recorded for this archive and verifier")]
    BackupEvidenceRecorded,

    #[error("redb savepoint error: {0}")]
    Savepoint(#[from] redb::SavepointError),

    #[error("redb durability error: {0}")]
    Durability(#[from] redb::SetDurabilityError),

    #[error("cryptographic / AAD error: {0}")]
    Crypto(#[from] CoreError),

    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),

    #[error("metadata MAC verification failed for `{0}`")]
    MetaMacMismatch(String),

    #[error("canary decryption verification failed")]
    CanaryMismatch,

    #[error("store schema version mismatch: found {found}, expected {expected}")]
    SchemaMismatch { found: u32, expected: u32 },

    #[error("database state integrity root mismatch (possible offline row rollback or deletion)")]
    StateRootMismatch,

    #[error("restored image lacks credential and backup status reset for this installation")]
    RestoreAuthenticationState,

    #[error("database already exists at `{0}`")]
    AlreadyExists(String),

    #[error("AES-GCM invocation limit reached for this key")]
    AesGcmInvocationLimit,

    #[error("invocation ledger is unavailable")]
    InvocationLedgerUnavailable(#[source] Box<StoreError>),

    #[error("invocation ledger does not match the authenticated instance or image")]
    InvocationLedgerMismatch,

    #[error("invocation ledger predates the authenticated image watermark")]
    InvocationLedgerTooOld,

    #[error("invocation ledger reservation outcome unknown, close and verify it before retrying")]
    InvocationLedgerUncertain,

    #[error("store record epoch exhausted")]
    RecordEpochExhausted,

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Encrypted `redb` v5.0.1 wrapper enforcing per-record AES-256-GCM + canonical AAD binding
/// and a keyed HMAC-SHA-384 table-state root defending against offline row rollback or deletion.
///
/// Plaintext key material never enters `redb` CoW pages or the OS page cache.
pub struct KmsStore {
    db: Database,
    ledger: Arc<InvocationLedger>,
    instance_uuid: Uuid,
    subkeys: DerivedSubkeys,
    aead_key: Aes256GcmKey,
    meta_mac: HmacSha384Key,
    epoch: AtomicU64,
    history: SecurityHistory,
    needs_reopen: AtomicBool,
    #[cfg(feature = "test-fault-injection")]
    managed_invocation_limit: AtomicU64,
    #[cfg(any(test, feature = "test-fault-injection"))]
    lose_commit_ack: AtomicBool,
    #[cfg(test)]
    lose_backup_publication_ack: AtomicBool,
    /// In-memory XOR accumulator of keyed per-row digests across integrity-protected tables.
    /// Updated strictly after `wtxn.commit()` succeeds so failed commits never desync.
    tables_xor: Mutex<[u8; 48]>,
    pub(crate) backup_creation: Mutex<()>,
}

impl std::fmt::Debug for KmsStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "KmsStore(instance_uuid={}, epoch={}, [KEYS REDACTED])",
            self.instance_uuid,
            self.epoch.load(Ordering::Relaxed)
        )
    }
}

fn meta_mac_input(key: &str, value: &[u8]) -> Vec<u8> {
    let klen = u32::try_from(key.len()).unwrap_or(u32::MAX);
    let vlen = u32::try_from(value.len()).unwrap_or(u32::MAX);
    let mut mac_input = Vec::with_capacity(META_MAC_DOMAIN_V2.len() + 8 + key.len() + value.len());
    mac_input.extend_from_slice(META_MAC_DOMAIN_V2);
    mac_input.extend_from_slice(&klen.to_be_bytes());
    mac_input.extend_from_slice(key.as_bytes());
    mac_input.extend_from_slice(&vlen.to_be_bytes());
    mac_input.extend_from_slice(value);
    mac_input
}

fn meta_mac_encode(mac: &HmacSha384Key, key: &str, value: &[u8]) -> Vec<u8> {
    let mac_input = meta_mac_input(key, value);
    let tag = mac.sign(&mac_input);
    let mut out = Vec::with_capacity(value.len() + 48);
    out.extend_from_slice(value);
    out.extend_from_slice(&tag);
    out
}

fn meta_mac_verify(mac: &HmacSha384Key, key: &str, encoded: &[u8]) -> Result<Vec<u8>, StoreError> {
    if encoded.len() < 48 {
        return Err(StoreError::MetaMacMismatch(key.to_string()));
    }
    let split = encoded.len() - 48;
    let value = &encoded[..split];
    let tag = &encoded[split..];
    let mac_input = meta_mac_input(key, value);
    mac.verify(&mac_input, tag)
        .map_err(|_| StoreError::MetaMacMismatch(key.to_string()))?;
    Ok(value.to_vec())
}

pub fn xor_digest_into(dst: &mut [u8; 48], src: &[u8; 48]) {
    for (d, s) in dst.iter_mut().zip(src.iter()) {
        *d ^= *s;
    }
}

fn compute_row_mac(mac: &HmacSha384Key, table_name: &str, key: &[u8], blob: &[u8]) -> [u8; 48] {
    let tlen = u16::try_from(table_name.len()).unwrap_or(u16::MAX);
    let klen = u32::try_from(key.len()).unwrap_or(u32::MAX);
    let blen = u32::try_from(blob.len()).unwrap_or(u32::MAX);
    let mut buf = Vec::with_capacity(
        ROW_MAC_DOMAIN_V1.len() + 2 + table_name.len() + 4 + key.len() + 4 + blob.len(),
    );
    buf.extend_from_slice(ROW_MAC_DOMAIN_V1);
    buf.extend_from_slice(&tlen.to_be_bytes());
    buf.extend_from_slice(table_name.as_bytes());
    buf.extend_from_slice(&klen.to_be_bytes());
    buf.extend_from_slice(key);
    buf.extend_from_slice(&blen.to_be_bytes());
    buf.extend_from_slice(blob);
    mac.sign(&buf)
}

fn backup_status_row_mac(mac: &HmacSha384Key, blob: &[u8]) -> [u8; 48] {
    compute_row_mac(mac, "meta", META_BACKUP_STATUS.as_bytes(), blob)
}

fn compute_final_state_root(
    mac: &HmacSha384Key,
    tables_xor: &[u8; 48],
    inputs: &RootInputs,
) -> [u8; 48] {
    let pqc_preset = &inputs.preset;
    let plen = u32::try_from(pqc_preset.len()).unwrap_or(u32::MAX);
    let mut buf = Vec::with_capacity(
        STATE_ROOT_DOMAIN_V3.len() + 48 + 8 + 4 + pqc_preset.len() + 1 + 24 + 24,
    );
    buf.extend_from_slice(STATE_ROOT_DOMAIN_V3);
    buf.extend_from_slice(tables_xor);
    buf.extend_from_slice(&inputs.epoch.to_be_bytes());
    buf.extend_from_slice(&plen.to_be_bytes());
    buf.extend_from_slice(pqc_preset);
    buf.push(u8::from(inputs.managed));
    buf.extend_from_slice(&inputs.history.encode());
    buf.extend_from_slice(&inputs.ledger_watermark.encode());
    mac.sign(&buf)
}

// Read and restored write transactions expose different concrete table types.
macro_rules! scan_tables_xor {
    ($mac:expr, $txn:expr) => {{
        let mac = $mac;
        let rtxn = $txn;
        let mut acc = [0u8; 48];
        for item in rtxn.open_table(T_KEYS)?.iter()? {
            let (k, v) = item?;
            xor_digest_into(
                &mut acc,
                &compute_row_mac(mac, "keys", k.value(), v.value()),
            );
        }
        for item in rtxn.open_table(T_KEY_VERSIONS)?.iter()? {
            let (k, v) = item?;
            let (u, ver) = k.value();
            let ek = crate::aead::encode_uuid_version_key(u, ver);
            xor_digest_into(
                &mut acc,
                &compute_row_mac(mac, "key_versions", &ek, v.value()),
            );
        }
        for item in rtxn.open_table(T_KEY_VERSION_META)?.iter()? {
            let (k, v) = item?;
            let (uuid, version) = k.value();
            let key = crate::aead::encode_uuid_version_key(uuid, version);
            xor_digest_into(
                &mut acc,
                &compute_row_mac(mac, "key_version_meta", &key, v.value()),
            );
        }
        for item in rtxn.open_table(T_PUBLIC_KEYS)?.iter()? {
            let (k, v) = item?;
            let (uuid, version) = k.value();
            let key = crate::aead::encode_uuid_version_key(uuid, version);
            xor_digest_into(
                &mut acc,
                &compute_row_mac(mac, "public_keys", &key, v.value()),
            );
        }
        for item in rtxn.open_table(T_ALIASES)?.iter()? {
            let (k, v) = item?;
            xor_digest_into(
                &mut acc,
                &compute_row_mac(mac, "aliases", k.value().as_bytes(), v.value()),
            );
        }
        for item in rtxn.open_table(T_POLICIES)?.iter()? {
            let (k, v) = item?;
            xor_digest_into(
                &mut acc,
                &compute_row_mac(mac, "policies", k.value().as_bytes(), v.value()),
            );
        }
        for item in rtxn.open_table(T_LEASES)?.iter()? {
            let (k, v) = item?;
            xor_digest_into(
                &mut acc,
                &compute_row_mac(mac, "leases", k.value(), v.value()),
            );
        }
        for item in rtxn.open_table(T_KV_SECRETS)?.iter()? {
            let (k, v) = item?;
            let (p, ver) = k.value();
            let ek = crate::aead::encode_kv_key(p, ver);
            xor_digest_into(
                &mut acc,
                &compute_row_mac(mac, "kv_secrets", &ek, v.value()),
            );
        }
        for item in rtxn.open_table(T_USAGE_INDEX)?.iter()? {
            let (k, v) = item?;
            let (uuid, version, principal) = k.value();
            let key = crate::aead::encode_usage_key(uuid, version, principal);
            xor_digest_into(
                &mut acc,
                &compute_row_mac(mac, "usage_index", &key, v.value()),
            );
        }
        for item in rtxn.open_table(T_PURGE_OUTBOX)?.iter()? {
            let (key, value) = item?;
            let (uuid, version) = key.value();
            let encoded = crate::aead::encode_uuid_version_key(uuid, version);
            xor_digest_into(
                &mut acc,
                &compute_row_mac(mac, "purge_outbox", &encoded, value.value()),
            );
        }
        for item in rtxn.open_table(T_USED_NONCES)?.iter()? {
            let (k, v) = item?;
            xor_digest_into(
                &mut acc,
                &compute_row_mac(mac, "used_nonces", k.value(), &v.value().to_be_bytes()),
            );
        }
        if let Some(value) = rtxn.open_table(T_META)?.get(META_BACKUP_STATUS)? {
            let _ = meta_mac_verify(mac, META_BACKUP_STATUS, value.value())?;
            xor_digest_into(&mut acc, &backup_status_row_mac(mac, value.value()));
        }
        acc
    }};
}

fn verify_store_path(path: &Path) -> Result<(), StoreError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        kms_os::verify_private_directory(parent).map_err(std::io::Error::other)?;
    }
    kms_os::verify_private_file(path).map_err(std::io::Error::other)?;
    Ok(())
}

fn verify_schema(raw: &[u8]) -> Result<(), StoreError> {
    let bytes = raw
        .try_into()
        .map_err(|_| StoreError::MetaMacMismatch("invalid schema_version".into()))?;
    let found = u32::from_be_bytes(bytes);
    if found != SCHEMA_VERSION {
        return Err(StoreError::SchemaMismatch {
            found,
            expected: SCHEMA_VERSION,
        });
    }
    Ok(())
}

fn read_preflight_binding(
    db: &impl ReadableDatabase,
    meta_mac: &HmacSha384Key,
) -> Result<(Uuid, LedgerWatermark), StoreError> {
    let txn = db.begin_read()?;
    let meta = txn.open_table(T_META)?;
    let required = |name: &str| {
        let raw = meta
            .get(name)?
            .ok_or_else(|| StoreError::MetaMacMismatch(format!("missing {name}")))?;
        meta_mac_verify(meta_mac, name, raw.value())
    };
    verify_schema(&required(META_SCHEMA_VERSION)?)?;
    let id = Uuid::from_slice(&required(META_INSTANCE_UUID)?)
        .map_err(|_| StoreError::MetaMacMismatch("invalid instance_uuid length".into()))?;
    let floor = LedgerWatermark::decode(&required(META_LEDGER_WATERMARK)?)?;
    Ok((id, floor))
}

fn preflight_binding(
    path: &Path,
    meta_mac: &HmacSha384Key,
) -> Result<(Uuid, LedgerWatermark), StoreError> {
    match Database::builder()
        .set_check_integrity_on_open(true)
        .open_read_only(path)
    {
        Ok(db) => {
            let binding = read_preflight_binding(&db, meta_mac)?;
            db.close()?;
            Ok(binding)
        }
        Err(redb::DatabaseError::RepairAborted) => {
            // After an interrupted writer, redb may have to repair before it can read metadata.
            // Repair a private copy first so rejected images remain byte-for-byte intact.
            struct Probe(std::path::PathBuf);
            impl Drop for Probe {
                fn drop(&mut self) {
                    let _ = std::fs::remove_dir_all(&self.0);
                }
            }
            let dir = path.with_file_name(format!(".schema-probe-{}", Uuid::new_v4()));
            kms_os::offline::private_dir(&dir)?;
            let probe = Probe(dir);
            let image = probe.0.join("state.redb");
            std::fs::copy(path, &image)?;
            let db = Database::open(&image)?;
            read_preflight_binding(&db, meta_mac)
        }
        Err(error) => Err(error.into()),
    }
}

fn verify_read_transaction(
    rtxn: &redb::ReadTransaction,
    aead_key: &Aes256GcmKey,
    meta_mac: &HmacSha384Key,
) -> Result<(Uuid, RootInputs, [u8; 48]), StoreError> {
    let meta = rtxn.open_table(T_META)?;
    let read_verified = |key: &str| {
        meta.get(key)?
            .map(|value| meta_mac_verify(meta_mac, key, value.value()))
            .transpose()
    };
    let read_m = |key: &str| {
        read_verified(key)?.ok_or_else(|| StoreError::MetaMacMismatch(format!("missing {key}")))
    };

    let uuid_raw = read_m(META_INSTANCE_UUID)?;
    let uuid_bytes: [u8; 16] = uuid_raw
        .try_into()
        .map_err(|_| StoreError::MetaMacMismatch("invalid instance_uuid length".into()))?;
    let instance_uuid = Uuid::from_bytes(uuid_bytes);

    verify_schema(&read_m(META_SCHEMA_VERSION)?)?;

    let inputs = read_root_inputs(read_verified)?;

    let canary_blob = read_m(META_CANARY_BLOB)?;
    let canary_digest = read_m(META_CANARY_DIGEST)?;
    let plain = open_record_with_key(
        aead_key,
        instance_uuid.as_bytes(),
        "meta",
        CANARY_KEY_NAME,
        &canary_blob,
        Some(inputs.epoch),
    )
    .map_err(|_| StoreError::CanaryMismatch)?;
    if !kms_core::ct_eq(&sha384(plain.as_slice()), &canary_digest) {
        return Err(StoreError::CanaryMismatch);
    }

    let tables_xor = scan_tables_xor!(meta_mac, rtxn);
    let stored_root = read_m(META_STATE_ROOT)?;
    let computed_root = compute_final_state_root(meta_mac, &tables_xor, &inputs);
    if !kms_core::ct_eq(&stored_root, &computed_root) {
        return Err(StoreError::StateRootMismatch);
    }
    Ok((instance_uuid, inputs, tables_xor))
}

fn renew_security_history(
    txn: &redb::WriteTransaction,
    mac: &HmacSha384Key,
    inputs: &mut RootInputs,
    generation: Uuid,
    watermark: LedgerWatermark,
) -> Result<[u8; 48], StoreError> {
    txn.open_table(T_LEASES)?.retain(|_, _| false)?;
    txn.open_table(T_USED_NONCES)?.retain(|_, _| false)?;
    let history = SecurityHistory {
        approval_generation: generation,
        usage_since_unix: kms_os::unix_now_secs().max(1),
    };
    inputs.history = history;
    inputs.ledger_watermark = watermark;
    txn.open_table(T_META)?.remove(META_BACKUP_STATUS)?;
    let tables_xor = scan_tables_xor!(mac, txn);
    let root = compute_final_state_root(mac, &tables_xor, inputs);
    let mut meta = txn.open_table(T_META)?;
    let entry = meta_mac_encode(mac, META_SECURITY_HISTORY, &history.encode());
    meta.insert(META_SECURITY_HISTORY, entry.as_slice())?;
    let entry = meta_mac_encode(mac, META_LEDGER_WATERMARK, &watermark.encode());
    meta.insert(META_LEDGER_WATERMARK, entry.as_slice())?;
    let entry = meta_mac_encode(mac, META_STATE_ROOT, &root);
    meta.insert(META_STATE_ROOT, entry.as_slice())?;
    Ok(tables_xor)
}

impl KmsStore {
    /// Creates and initializes a new encrypted `redb` database with canary & MAC'd metadata.
    ///
    /// Refuses to overwrite an existing file or symlink and restricts file mode to `0600` on Unix.
    pub fn create(
        path: &Path,
        ledger_path: &Path,
        instance_uuid: Uuid,
        subkeys: DerivedSubkeys,
        initial_pqc_preset: &str,
    ) -> Result<Self, StoreError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            kms_os::verify_private_directory(parent)
                .map_err(|e| StoreError::Io(std::io::Error::other(e.to_string())))?;
        }
        let file = match kms_os::offline::create_private_file(path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(StoreError::AlreadyExists(path.display().to_string()));
            }
            Err(error) => return Err(error.into()),
        };
        let ledger = match InvocationLedger::create(ledger_path, instance_uuid, &subkeys) {
            Ok(ledger) => ledger,
            Err(error) => {
                drop(file);
                let _ = std::fs::remove_file(path);
                return Err(error);
            }
        };
        let db =
            match Database::builder().create_with_backend(redb::backends::FileBackend::new(file)) {
                Ok(db) => db,
                Err(e) => {
                    let _ = std::fs::remove_file(path);
                    return Err(e.into());
                }
            };
        let aead_key = Aes256GcmKey::new(subkeys.store_aead_key.as_bytes())?;
        let meta_mac = HmacSha384Key::new(subkeys.meta_mac_key.as_bytes());
        let history = SecurityHistory {
            approval_generation: Uuid::new_v4(),
            usage_since_unix: 0,
        };
        let mut wtxn = db.begin_write().map_err(|e| {
            let _ = std::fs::remove_file(path);
            StoreError::from(e)
        })?;
        wtxn.set_durability(Durability::Immediate)?;

        // Ensure all tables exist upfront so MVCC readers never fail on missing tables.
        {
            let _ = wtxn.open_table(T_KEYS)?;
            let _ = wtxn.open_table(T_KEY_VERSIONS)?;
            let _ = wtxn.open_table(T_KEY_VERSION_META)?;
            let _ = wtxn.open_table(T_PUBLIC_KEYS)?;
            let _ = wtxn.open_table(T_ALIASES)?;
            let _ = wtxn.open_table(T_USAGE_INDEX)?;
            let _ = wtxn.open_table(T_PURGE_OUTBOX)?;
            let _ = wtxn.open_table(T_POLICIES)?;
            let _ = wtxn.open_table(T_LEASES)?;
            let _ = wtxn.open_table(T_KV_SECRETS)?;
            let _ = wtxn.open_table(T_USED_NONCES)?;

            let mut meta = wtxn.open_table(T_META)?;
            let put_m = |t: &mut redb::Table<'_, &str, &[u8]>,
                         k: &str,
                         v: &[u8]|
             -> Result<(), StoreError> {
                let enc = meta_mac_encode(&meta_mac, k, v);
                t.insert(k, enc.as_slice())?;
                Ok(())
            };
            put_m(&mut meta, META_INSTANCE_UUID, instance_uuid.as_bytes())?;
            put_m(
                &mut meta,
                META_SCHEMA_VERSION,
                &SCHEMA_VERSION.to_be_bytes(),
            )?;
            put_m(&mut meta, META_RECORD_EPOCH, &1u64.to_be_bytes())?;
            put_m(&mut meta, META_PQC_PRESET, initial_pqc_preset.as_bytes())?;
            put_m(&mut meta, META_POLICIES_MANAGED, b"0")?;

            let mut canary = Zeroizing::new([0u8; 32]);
            fill_random(canary.as_mut())?;
            let canary_digest = sha384(canary.as_slice());
            ledger.consume(subkeys.store_aead_key.as_bytes())?;
            let ledger_watermark = ledger.watermark()?;
            put_m(&mut meta, META_LEDGER_WATERMARK, &ledger_watermark.encode())?;
            let canary_blob = seal_record_with_key(
                &aead_key,
                instance_uuid.as_bytes(),
                "meta",
                CANARY_KEY_NAME,
                1,
                canary.as_slice(),
            )?;
            put_m(&mut meta, META_CANARY_BLOB, &canary_blob)?;
            put_m(&mut meta, META_CANARY_DIGEST, &canary_digest)?;
            put_m(&mut meta, META_SECURITY_HISTORY, &history.encode())?;
            let root = compute_final_state_root(
                &meta_mac,
                &[0u8; 48],
                &RootInputs {
                    epoch: 1,
                    ledger_watermark,
                    preset: initial_pqc_preset.as_bytes().to_vec(),
                    managed: false,
                    history,
                },
            );
            put_m(&mut meta, META_STATE_ROOT, &root)?;
        }
        if let Err(e) = wtxn.commit() {
            drop(db);
            let _ = std::fs::remove_file(path);
            return Err(e.into());
        }
        let parent = path
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        kms_os::offline::sync_dir(parent)?;

        Ok(Self {
            db,
            ledger,
            instance_uuid,
            subkeys,
            aead_key,
            meta_mac,
            epoch: AtomicU64::new(1),
            history,
            needs_reopen: AtomicBool::new(false),
            #[cfg(feature = "test-fault-injection")]
            managed_invocation_limit: AtomicU64::new(u64::MAX),
            #[cfg(any(test, feature = "test-fault-injection"))]
            lose_commit_ack: AtomicBool::new(false),
            #[cfg(test)]
            lose_backup_publication_ack: AtomicBool::new(false),
            tables_xor: Mutex::new([0u8; 48]),
            backup_creation: Mutex::new(()),
        })
    }

    /// Opens an existing store and holds the exclusive invocation-ledger writer lock.
    pub fn open(
        path: &Path,
        ledger_path: &Path,
        subkeys: DerivedSubkeys,
    ) -> Result<Self, StoreError> {
        Self::open_image(path, subkeys, None, |instance, keys| {
            InvocationLedger::open(ledger_path, instance, keys)
        })
    }

    /// Opens the store using an invocation ledger already held by an offline operation.
    pub fn open_with_ledger(
        path: &Path,
        subkeys: DerivedSubkeys,
        ledger: Arc<InvocationLedger>,
    ) -> Result<Self, StoreError> {
        Self::open_image(path, subkeys, None, |_, _| Ok(ledger))
    }

    pub(crate) fn open_restored(
        path: &Path,
        subkeys: DerivedSubkeys,
        instance: Uuid,
        generation: Uuid,
        archive_watermark: LedgerWatermark,
        ledger: Arc<InvocationLedger>,
    ) -> Result<Self, StoreError> {
        Self::open_image(
            path,
            subkeys,
            Some((instance, generation, archive_watermark)),
            |_, _| Ok(ledger),
        )
    }

    fn open_image(
        path: &Path,
        subkeys: DerivedSubkeys,
        restore: Option<(Uuid, Uuid, LedgerWatermark)>,
        open_ledger: impl FnOnce(Uuid, &DerivedSubkeys) -> Result<Arc<InvocationLedger>, StoreError>,
    ) -> Result<Self, StoreError> {
        verify_store_path(path)?;
        let aead_key = Aes256GcmKey::new(subkeys.store_aead_key.as_bytes())?;
        let meta_mac = HmacSha384Key::new(subkeys.meta_mac_key.as_bytes());
        let (expected_instance, floor) = preflight_binding(path, &meta_mac)?;
        let ledger = open_ledger(expected_instance, &subkeys)?;
        ledger.require(expected_instance, floor)?;
        let mut db = Database::open(path)?;
        let (instance_uuid, mut inputs, mut tables_xor) =
            verify_read_transaction(&db.begin_read()?, &aead_key, &meta_mac)?;
        if instance_uuid != expected_instance {
            return Err(StoreError::InvocationLedgerMismatch);
        }
        let watermark = ledger.require(instance_uuid, inputs.ledger_watermark)?;

        if let Some((instance, generation, archive_watermark)) = restore {
            if inputs.ledger_watermark != archive_watermark {
                return Err(StoreError::InvocationLedgerMismatch);
            }
            if instance_uuid != instance || !db.check_integrity()? {
                return Err(StoreError::StateRootMismatch);
            }
            let mut txn = db.begin_write()?;
            txn.set_durability(Durability::Immediate)?;
            tables_xor =
                renew_security_history(&txn, &meta_mac, &mut inputs, generation, watermark)?;
            txn.commit()?;
        }

        Ok(Self {
            db,
            ledger,
            instance_uuid,
            subkeys,
            aead_key,
            meta_mac,
            epoch: AtomicU64::new(inputs.epoch),
            history: inputs.history,
            needs_reopen: AtomicBool::new(false),
            #[cfg(feature = "test-fault-injection")]
            managed_invocation_limit: AtomicU64::new(u64::MAX),
            #[cfg(any(test, feature = "test-fault-injection"))]
            lose_commit_ack: AtomicBool::new(false),
            #[cfg(test)]
            lose_backup_publication_ack: AtomicBool::new(false),
            tables_xor: Mutex::new(tables_xor),
            backup_creation: Mutex::new(()),
        })
    }

    /// Verify an offline image without modifying redb's on-disk bookkeeping.
    pub fn verify_offline(path: &Path, subkeys: &DerivedSubkeys) -> Result<Uuid, StoreError> {
        Self::verify_offline_image(path, subkeys, None, None)
    }

    /// Verify a read-only offline image against an already locked invocation ledger.
    pub fn verify_offline_with_ledger(
        path: &Path,
        subkeys: &DerivedSubkeys,
        ledger: &InvocationLedger,
    ) -> Result<Uuid, StoreError> {
        Self::verify_offline_image(path, subkeys, None, Some(ledger))
    }

    /// Verify the authenticated generation, reset credentials and ledger floor for a restore.
    pub fn verify_restored_offline(
        path: &Path,
        subkeys: &DerivedSubkeys,
        generation: Uuid,
        ledger: &InvocationLedger,
    ) -> Result<Uuid, StoreError> {
        Self::verify_offline_image(path, subkeys, Some(generation), Some(ledger))
    }

    fn verify_offline_image(
        path: &Path,
        subkeys: &DerivedSubkeys,
        generation: Option<Uuid>,
        ledger: Option<&InvocationLedger>,
    ) -> Result<Uuid, StoreError> {
        verify_store_path(path)?;
        let aead_key = Aes256GcmKey::new(subkeys.store_aead_key.as_bytes())?;
        let meta_mac = HmacSha384Key::new(subkeys.meta_mac_key.as_bytes());
        let db = Database::builder()
            .set_check_integrity_on_open(true)
            .open_read_only(path)?;
        let instance_uuid = {
            let txn = db.begin_read()?;
            let (instance_uuid, inputs, _) = verify_read_transaction(&txn, &aead_key, &meta_mac)?;
            if let Some(ledger) = ledger {
                ledger.require(instance_uuid, inputs.ledger_watermark)?;
            }
            if let Some(generation) = generation
                && (inputs.history.approval_generation != generation
                    || !txn.open_table(T_LEASES)?.is_empty()?
                    || !txn.open_table(T_USED_NONCES)?.is_empty()?
                    || txn.open_table(T_META)?.get(META_BACKUP_STATUS)?.is_some())
            {
                return Err(StoreError::RestoreAuthenticationState);
            }
            instance_uuid
        };
        db.close()?;
        Ok(instance_uuid)
    }

    pub fn instance_uuid(&self) -> Uuid {
        self.instance_uuid
    }

    pub fn approval_generation(&self) -> Uuid {
        self.history.approval_generation
    }

    /// Start of root-protected usage history after restore, or zero for a new store.
    pub fn usage_history_since_unix(&self) -> u64 {
        self.history.usage_since_unix
    }

    pub fn db(&self) -> &Database {
        &self.db
    }

    pub fn subkeys(&self) -> &DerivedSubkeys {
        &self.subkeys
    }

    /// Consumes the store and returns its locked derived subkeys without re-allocating pages.
    pub fn into_subkeys(self) -> DerivedSubkeys {
        self.subkeys
    }

    /// Computes a keyed HMAC-SHA-384 row digest for updating the table-state root in O(1).
    pub fn row_mac(&self, table_name: &str, encoded_key: &[u8], blob: &[u8]) -> [u8; 48] {
        compute_row_mac(&self.meta_mac, table_name, encoded_key, blob)
    }

    /// Returns whether `T_POLICIES` is authoritatively managed in `redb`.
    pub fn policies_managed(&self) -> Result<bool, StoreError> {
        Ok(self.get_meta(META_POLICIES_MANAGED)?.as_deref() == Some(b"1"))
    }

    /// Runs `redb::Database::compact(CompactionMode::Maximum)` when uniquely owned.
    pub fn compact(&mut self) -> Result<bool, StoreError> {
        self.db
            .compact(CompactionMode::Maximum)
            .map_err(|e| StoreError::Io(std::io::Error::other(e.to_string())))
    }

    fn next_epoch(&self) -> Result<u64, StoreError> {
        let mut current = self.epoch.load(Ordering::Acquire);
        loop {
            let next = current
                .checked_add(1)
                .ok_or(StoreError::RecordEpochExhausted)?;
            match self.epoch.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(next),
                Err(actual) => current = actual,
            }
        }
    }

    pub fn current_epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    pub fn needs_reopen(&self) -> bool {
        self.needs_reopen.load(Ordering::Acquire)
    }

    /// Simulates loss of the next successful commit acknowledgement in a test fixture.
    #[doc(hidden)]
    #[cfg(feature = "test-fault-injection")]
    pub fn lose_next_commit_ack_for_test(&self) {
        self.lose_commit_ack.store(true, Ordering::Release);
    }

    fn commit(&self, txn: redb::WriteTransaction) -> Result<(), StoreError> {
        if self.needs_reopen() {
            return Err(StoreError::OutcomeUnknown);
        }
        #[cfg(any(test, feature = "test-fault-injection"))]
        if self.lose_commit_ack.swap(false, Ordering::AcqRel) {
            txn.commit()?;
            self.needs_reopen.store(true, Ordering::Release);
            return Err(StoreError::OutcomeUnknown);
        }
        match txn.commit() {
            Ok(()) => Ok(()),
            Err(e @ redb::CommitError::TransactionPoisoned) => Err(e.into()),
            Err(_) => {
                // redb latches storage failures. Either generation may be durable.
                self.needs_reopen.store(true, Ordering::Release);
                Err(StoreError::OutcomeUnknown)
            }
        }
    }

    pub fn commit_write_txn(
        &self,
        txn: redb::WriteTransaction,
        delta: Option<[u8; 48]>,
    ) -> Result<(), StoreError> {
        self.finalize(txn, delta, true, || {})
    }

    pub fn commit_managed_policies(
        &self,
        txn: redb::WriteTransaction,
        delta: [u8; 48],
    ) -> Result<(), StoreError> {
        let encoded = meta_mac_encode(&self.meta_mac, META_POLICIES_MANAGED, b"1");
        txn.open_table(T_META)?
            .insert(META_POLICIES_MANAGED, encoded.as_slice())?;
        self.commit_write_txn(txn, Some(delta))
    }

    pub(crate) fn read_ledger_watermark(
        &self,
        txn: &redb::ReadTransaction,
    ) -> Result<LedgerWatermark, StoreError> {
        let meta = txn.open_table(T_META)?;
        let value = meta
            .get(META_LEDGER_WATERMARK)?
            .ok_or(StoreError::InvocationLedgerMismatch)?;
        LedgerWatermark::decode(&meta_mac_verify(
            &self.meta_mac,
            META_LEDGER_WATERMARK,
            value.value(),
        )?)
    }

    // Include recent reservations even when no record transaction followed a provider call.
    pub(crate) fn checkpoint_invocation_ledger(&self) -> Result<(), StoreError> {
        let mut txn = self.db.begin_write()?;
        let floor = self.root_inputs(&txn)?.ledger_watermark;
        if self.ledger.require(self.instance_uuid, floor)? != floor {
            txn.set_durability(Durability::Immediate)?;
            self.finalize(txn, None, false, || {})?;
        }
        Ok(())
    }

    fn root_inputs(&self, txn: &redb::WriteTransaction) -> Result<RootInputs, StoreError> {
        let meta = txn.open_table(T_META)?;
        read_root_inputs(|key| {
            meta.get(key)?
                .map(|value| meta_mac_verify(&self.meta_mac, key, value.value()))
                .transpose()
        })
    }

    // Always acquire the redb writer first. A successor can obtain the writer
    // during commit but must wait here until this generation is published.
    fn finalize(
        &self,
        txn: redb::WriteTransaction,
        delta: Option<[u8; 48]>,
        advance_epoch: bool,
        after_commit: impl FnOnce(),
    ) -> Result<(), StoreError> {
        let mut guard = self
            .tables_xor
            .lock()
            .map_err(|_| StoreError::StateRootMismatch)?;
        let mut next = *guard;
        if let Some(d) = delta {
            xor_digest_into(&mut next, &d);
        }
        let mut inputs = self.root_inputs(&txn)?;
        {
            let mut meta = txn.open_table(T_META)?;
            if advance_epoch {
                inputs.epoch = self.current_epoch().max(inputs.epoch);
                let enc = meta_mac_encode(
                    &self.meta_mac,
                    META_RECORD_EPOCH,
                    &inputs.epoch.to_be_bytes(),
                );
                meta.insert(META_RECORD_EPOCH, enc.as_slice())?;
            }
            inputs.ledger_watermark = self
                .ledger
                .require(self.instance_uuid, inputs.ledger_watermark)?;
            let watermark = meta_mac_encode(
                &self.meta_mac,
                META_LEDGER_WATERMARK,
                &inputs.ledger_watermark.encode(),
            );
            meta.insert(META_LEDGER_WATERMARK, watermark.as_slice())?;
            let root = compute_final_state_root(&self.meta_mac, &next, &inputs);
            let enc = meta_mac_encode(&self.meta_mac, META_STATE_ROOT, &root);
            meta.insert(META_STATE_ROOT, enc.as_slice())?;
        }
        self.commit(txn)?;
        after_commit();
        *guard = next;
        Ok(())
    }

    /// Reads and MAC-verifies a structural metadata value.
    pub fn get_meta(&self, key: &str) -> Result<Option<Vec<u8>>, StoreError> {
        let rtxn = self.db.begin_read()?;
        let meta = rtxn.open_table(T_META)?;
        match meta.get(key)? {
            Some(v) => Ok(Some(meta_mac_verify(&self.meta_mac, key, v.value())?)),
            None => Ok(None),
        }
    }

    /// Writes a MAC-authenticated structural metadata value durably and updates `META_STATE_ROOT`.
    pub fn put_meta(&self, key: &str, value: &[u8]) -> Result<(), StoreError> {
        let mut wtxn = self.db.begin_write()?;
        wtxn.set_durability(Durability::Immediate)?;
        if key != META_PQC_PRESET {
            return Err(StoreError::MetaMacMismatch(
                "reserved metadata field".into(),
            ));
        }
        let enc = meta_mac_encode(&self.meta_mac, key, value);
        wtxn.open_table(T_META)?.insert(key, enc.as_slice())?;
        self.finalize(wtxn, None, false, || {})
    }

    fn update_backup_status(
        &self,
        update: impl FnOnce(Option<BackupStatus>) -> Result<Option<BackupStatus>, StoreError>,
    ) -> Result<bool, StoreError> {
        let mut txn = self.db.begin_write()?;
        txn.set_durability(Durability::Immediate)?;
        let mut delta = [0; 48];
        {
            let mut meta = txn.open_table(T_META)?;
            let current = if let Some(row) = meta.get(META_BACKUP_STATUS)? {
                let bytes = meta_mac_verify(&self.meta_mac, META_BACKUP_STATUS, row.value())?;
                delta = backup_status_row_mac(&self.meta_mac, row.value());
                Some(serde_json::from_slice(&bytes)?)
            } else {
                None
            };
            let Some(updated) = update(current)? else {
                return Ok(false);
            };
            let updated = serde_json::to_vec(&updated)?;
            let row = meta_mac_encode(&self.meta_mac, META_BACKUP_STATUS, &updated);
            xor_digest_into(&mut delta, &backup_status_row_mac(&self.meta_mac, &row));
            meta.insert(META_BACKUP_STATUS, row.as_slice())?;
        }
        self.finalize(txn, Some(delta), false, || {})?;
        Ok(true)
    }

    pub(crate) fn begin_backup(&self, backup: &BackupIdentity) -> Result<(), StoreError> {
        self.update_backup_status(|_| {
            Ok(Some(BackupStatus {
                backup: backup.clone(),
                published: false,
                verified: None,
                verify_after_unix: backup.created_at_unix,
            }))
        })
        .map(|_| ())
    }

    pub(crate) fn publish_backup(&self, backup: &BackupIdentity) -> Result<(), StoreError> {
        #[cfg(test)]
        if self
            .lose_backup_publication_ack
            .swap(false, Ordering::AcqRel)
        {
            self.needs_reopen.store(true, Ordering::Release);
        }
        self.update_backup_status(|status| {
            let mut status = status
                .filter(|status| !status.published && &status.backup == backup)
                .ok_or(StoreError::BackupEvidenceMismatch)?;
            status.published = true;
            Ok(Some(status))
        })
        .map(|_| ())
    }

    /// Discard evidence under a retired pin, returning whether a durable change was made.
    pub fn configure_backup_verifier(
        &self,
        verifier: Option<&RecoveryVerifier>,
    ) -> Result<bool, StoreError> {
        self.update_backup_status(|status| {
            let Some(mut status) = status else {
                return Ok(None);
            };
            if !status
                .verified
                .as_ref()
                .is_some_and(|proof| !verifier.is_some_and(|pin| proof.matches(pin)))
            {
                return Ok(None);
            }
            status.verified = None;
            status.verify_after_unix = status
                .verify_after_unix
                .max(kms_os::unix_now_secs().saturating_add(1));
            Ok(Some(status))
        })
    }

    /// Checks signed evidence and the current backup eligibility before spending approval.
    pub fn check_recovery_evidence(
        &self,
        verifier: &RecoveryVerifier,
        payload: &[u8],
        signature: &[u8],
    ) -> Result<(), StoreError> {
        let evidence = self.authenticate_recovery_evidence(verifier, payload, signature)?;
        let status = self
            .get_meta(META_BACKUP_STATUS)?
            .map(|bytes| serde_json::from_slice(&bytes))
            .transpose()?;
        Self::eligible_backup(status, &evidence, verifier)?;
        Ok(())
    }

    pub fn record_recovery_evidence(
        &self,
        verifier: &RecoveryVerifier,
        payload: &[u8],
        signature: &[u8],
    ) -> Result<RecoveryEvidence, StoreError> {
        let evidence = self.authenticate_recovery_evidence(verifier, payload, signature)?;
        self.update_backup_status(|status| {
            let mut status = Self::eligible_backup(status, &evidence, verifier)?;
            status.verified = Some(AcceptedEvidence::new(&evidence, verifier));
            Ok(Some(status))
        })?;
        Ok(evidence)
    }

    fn authenticate_recovery_evidence(
        &self,
        verifier: &RecoveryVerifier,
        payload: &[u8],
        signature: &[u8],
    ) -> Result<RecoveryEvidence, StoreError> {
        let evidence = RecoveryEvidence::decode(payload)?;
        if evidence.receipt.backup.instance_uuid != self.instance_uuid
            || evidence.verified_at_unix > kms_os::unix_now_secs()
        {
            return Err(StoreError::InvalidRecoveryEvidence);
        }
        verifier.verify(payload, signature)?;
        Ok(evidence)
    }

    fn eligible_backup(
        status: Option<BackupStatus>,
        evidence: &RecoveryEvidence,
        verifier: &RecoveryVerifier,
    ) -> Result<BackupStatus, StoreError> {
        let status = status
            .filter(|status| status.published && status.backup == evidence.receipt.backup)
            .ok_or(StoreError::BackupEvidenceMismatch)?;
        if evidence.verified_at_unix < status.verify_after_unix {
            return Err(StoreError::InvalidRecoveryEvidence);
        }
        if status
            .verified
            .as_ref()
            .is_some_and(|stored| stored.matches(verifier))
        {
            return Err(StoreError::BackupEvidenceRecorded);
        }
        Ok(status)
    }

    pub fn backup_health(
        &self,
        verifier: Option<&RecoveryVerifier>,
        max_age_hours: u64,
    ) -> Result<BackupHealth, StoreError> {
        if self.needs_reopen() {
            return Err(StoreError::OutcomeUnknown);
        }
        let status = self
            .get_meta(META_BACKUP_STATUS)?
            .map(|bytes| serde_json::from_slice(&bytes))
            .transpose()?;
        if self.needs_reopen() {
            return Err(StoreError::OutcomeUnknown);
        }
        Ok(BackupHealth::from_status(
            status,
            verifier,
            kms_os::unix_now_secs(),
            max_age_hours,
        ))
    }

    /// Debits a durable randomized AES-GCM budget before a managed provider seal.
    pub fn consume_aes_gcm_invocation(&self, key_bytes: &[u8]) -> Result<(), StoreError> {
        if self.needs_reopen() {
            return Err(StoreError::OutcomeUnknown);
        }
        #[cfg(feature = "test-fault-injection")]
        {
            let limit = self.managed_invocation_limit.load(Ordering::Acquire);
            if limit != u64::MAX {
                return self.ledger.consume_with_test_limit(key_bytes, limit);
            }
        }
        self.ledger.consume(key_bytes)
    }

    /// Sets a synthetic managed-key limit before any invocation for that test key.
    #[doc(hidden)]
    #[cfg(feature = "test-fault-injection")]
    pub fn set_managed_aes_gcm_limit_for_test(&self, limit: u64) {
        self.managed_invocation_limit
            .store(limit, Ordering::Release);
    }

    /// Encrypts a record value bound to `(table_name, encoded_key)` and returns the wire blob.
    pub fn seal_value(
        &self,
        table_name: &str,
        encoded_key: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, StoreError> {
        if self.needs_reopen() {
            return Err(StoreError::OutcomeUnknown);
        }
        let epoch = self.next_epoch()?;
        self.ledger
            .consume(self.subkeys.store_aead_key.as_bytes())?;
        Ok(seal_record_with_key(
            &self.aead_key,
            self.instance_uuid.as_bytes(),
            table_name,
            encoded_key,
            epoch,
            plaintext,
        )?)
    }

    /// Decrypts a record value verifying AAD binding and rejecting forged future epochs.
    pub fn open_value(
        &self,
        table_name: &str,
        encoded_key: &[u8],
        blob: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, StoreError> {
        Ok(open_record_with_key(
            &self.aead_key,
            self.instance_uuid.as_bytes(),
            table_name,
            encoded_key,
            blob,
            Some(self.current_epoch()),
        )?)
    }

    /// Begins a durable immediate write transaction and persists a savepoint ID helper.
    pub fn create_migration_savepoint(&self) -> Result<u64, StoreError> {
        let wtxn = self.db.begin_write()?;
        let sp_id = wtxn.persistent_savepoint()?;
        self.commit(wtxn)?;
        Ok(sp_id)
    }

    /// Atomically rolls back database state to a previously created persistent savepoint and
    /// refreshes the in-memory `record_epoch` floor and `tables_xor` root from restored state.
    pub fn restore_persistent_savepoint(&mut self, id: u64) -> Result<(), StoreError> {
        let mut wtxn = self.db.begin_write()?;
        wtxn.set_durability(Durability::Immediate)?;
        let sp = wtxn.get_persistent_savepoint(id)?;
        wtxn.restore_savepoint(&sp)?;
        {
            let meta = wtxn.open_table(T_META)?;
            let raw = meta
                .get(META_SCHEMA_VERSION)?
                .ok_or_else(|| StoreError::MetaMacMismatch("missing schema_version".into()))?;
            verify_schema(&meta_mac_verify(
                &self.meta_mac,
                META_SCHEMA_VERSION,
                raw.value(),
            )?)?;
        }
        let mut inputs = self.root_inputs(&wtxn)?;
        let restored = scan_tables_xor!(&self.meta_mac, &wtxn);
        let root = compute_final_state_root(&self.meta_mac, &restored, &inputs);
        {
            let meta = wtxn.open_table(T_META)?;
            let raw = meta
                .get(META_STATE_ROOT)?
                .ok_or(StoreError::StateRootMismatch)?;
            let expected = meta_mac_verify(&self.meta_mac, META_STATE_ROOT, raw.value())?;
            if !kms_core::ct_eq(&root, &expected) {
                return Err(StoreError::StateRootMismatch);
            }
        }
        let watermark = self
            .ledger
            .require(self.instance_uuid, inputs.ledger_watermark)?;
        let restored = renew_security_history(
            &wtxn,
            &self.meta_mac,
            &mut inputs,
            Uuid::new_v4(),
            watermark,
        )?;
        let mut guard = self
            .tables_xor
            .lock()
            .map_err(|_| StoreError::StateRootMismatch)?;
        self.commit(wtxn)?;
        *guard = restored;
        self.epoch.store(inputs.epoch, Ordering::Release);
        self.history = inputs.history;
        Ok(())
    }

    /// Deletes a persistent savepoint once migration verification completes.
    pub fn delete_persistent_savepoint(&self, id: u64) -> Result<bool, StoreError> {
        let wtxn = self.db.begin_write()?;
        let removed = wtxn.delete_persistent_savepoint(id)?;
        self.commit(wtxn)?;
        Ok(removed)
    }

    /// Runs `redb::Database::check_integrity()` (verifying persistent savepoint trees as well).
    pub fn check_integrity(&mut self) -> Result<bool, StoreError> {
        Ok(self.db.check_integrity()?)
    }

    /// Helper for writing a single encrypted `&str`-keyed table row durably.
    pub fn put_str_encrypted(
        &self,
        table: TableDefinition<&str, &[u8]>,
        table_name: &str,
        key: &str,
        plaintext: &[u8],
    ) -> Result<(), StoreError> {
        let blob = self.seal_value(table_name, key.as_bytes(), plaintext)?;
        let mut wtxn = self.db.begin_write()?;
        wtxn.set_durability(Durability::Immediate)?;
        let mut delta = [0u8; 48];
        {
            let mut t = wtxn.open_table(table)?;
            if let Some(prev) = t.get(key)? {
                xor_digest_into(
                    &mut delta,
                    &self.row_mac(table_name, key.as_bytes(), prev.value()),
                );
            }
            t.insert(key, blob.as_slice())?;
            xor_digest_into(&mut delta, &self.row_mac(table_name, key.as_bytes(), &blob));
        }
        self.commit_write_txn(wtxn, Some(delta))?;
        Ok(())
    }

    /// Helper for reading and decrypting a single `&str`-keyed table row via MVCC read txn.
    pub fn get_str_encrypted(
        &self,
        table: TableDefinition<&str, &[u8]>,
        table_name: &str,
        key: &str,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError> {
        let rtxn = self.db.begin_read()?;
        let t = rtxn.open_table(table)?;
        match t.get(key)? {
            Some(v) => Ok(Some(self.open_value(
                table_name,
                key.as_bytes(),
                v.value(),
            )?)),
            None => Ok(None),
        }
    }

    /// Reads and decrypts all `&str`-keyed rows from `table` in one consistent MVCC read txn.
    pub fn list_str_encrypted(
        &self,
        table: TableDefinition<&str, &[u8]>,
        table_name: &str,
    ) -> Result<Vec<DecryptedRow>, StoreError> {
        let rtxn = self.db.begin_read()?;
        let t = rtxn.open_table(table)?;
        let mut out = Vec::new();
        for item in t.iter()? {
            let (k, v) = item?;
            let key = k.value().to_string();
            let pt = self.open_value(table_name, key.as_bytes(), v.value())?;
            out.push((key, pt));
        }
        Ok(out)
    }
}

/// Decrypted `(key, zeroizing_plaintext)` entry returned by [`KmsStore::list_str_encrypted`].
pub type DecryptedRow = (String, Zeroizing<Vec<u8>>);

#[cfg(test)]
mod integrity_tests {
    use super::*;

    #[test]
    fn savepoint_preserves_ledger_floor_and_startup_refuses_bad_ledger()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        kms_os::set_private_path_permissions(dir.path(), 0o700)?;
        let db_path = dir.path().join("state.redb");
        let ledger_path = dir.path().join("current.redb");
        let old_ledger = dir.path().join("old.redb");
        let foreign_ledger = dir.path().join("foreign.redb");
        let missing_ledger = dir.path().join("missing.redb");
        let uuid = Uuid::new_v4();
        let mek = kms_core::random_locked::<32>(true)?;
        let derive = || kms_core::derive_mek_subkeys(&mek, uuid.as_bytes());
        let store = KmsStore::create(&db_path, &ledger_path, uuid, derive()?, "pq-hybrid")?;
        let initial = store.read_ledger_watermark(&store.db().begin_read()?)?;
        assert_eq!(
            initial.reservation, 1,
            "initialization must debit the canary"
        );
        let savepoint = store.create_migration_savepoint()?;
        drop(store);
        std::fs::copy(&ledger_path, &old_ledger)?;
        kms_os::set_private_path_permissions(&old_ledger, 0o600)?;
        drop(InvocationLedger::create(&foreign_ledger, uuid, &derive()?)?);

        let mut store = KmsStore::open(&db_path, &ledger_path, derive()?)?;
        store.consume_aes_gcm_invocation(&[4; 16])?;
        store.put_str_encrypted(T_POLICIES, "policies", "rollback", b"discard")?;
        let advanced = store.read_ledger_watermark(&store.db().begin_read()?)?;
        assert_eq!(advanced.reservation, initial.reservation + 2);
        store.restore_persistent_savepoint(savepoint)?;
        assert!(
            store
                .get_str_encrypted(T_POLICIES, "policies", "rollback")?
                .is_none()
        );
        assert_eq!(
            store.read_ledger_watermark(&store.db().begin_read()?)?,
            advanced
        );
        let refusal = match KmsStore::open(&db_path, &ledger_path, derive()?) {
            Ok(_) => return Err("opened a second writer for the same database".into()),
            Err(error) => error,
        };
        let writer_excluded = match &refusal {
            StoreError::Db(redb::DatabaseError::DatabaseAlreadyOpen) => true,
            #[cfg(windows)]
            StoreError::Io(error) => {
                // The private-file verification handle can conflict with the
                // existing writable handle before the redb lock is attempted.
                const ERROR_SHARING_VIOLATION: i32 = 32;
                let os_error = error
                    .get_ref()
                    .and_then(|source| source.downcast_ref::<kms_os::OsError>());
                matches!(
                    os_error,
                    Some(kms_os::OsError::Io { path, source })
                        if Path::new(path) == db_path
                            && source.raw_os_error() == Some(ERROR_SHARING_VIOLATION)
                )
            }
            _ => false,
        };
        assert!(writer_excluded, "unexpected second-open error: {refusal:?}");
        drop(store);

        let original_db = std::fs::read(&db_path)?;
        assert!(matches!(
            KmsStore::open(&db_path, &missing_ledger, derive()?),
            Err(StoreError::InvocationLedgerUnavailable(_))
        ));
        assert!(matches!(
            KmsStore::open(&db_path, &foreign_ledger, derive()?),
            Err(StoreError::InvocationLedgerMismatch)
        ));
        assert!(matches!(
            KmsStore::open(&db_path, &old_ledger, derive()?),
            Err(StoreError::InvocationLedgerTooOld)
        ));
        assert_eq!(KmsStore::verify_offline(&db_path, &derive()?)?, uuid);
        let old = InvocationLedger::open(&old_ledger, uuid, &derive()?)?;
        assert!(matches!(
            KmsStore::verify_offline_with_ledger(&db_path, &derive()?, &old),
            Err(StoreError::InvocationLedgerTooOld)
        ));
        assert!(std::fs::read(&db_path)? == original_db);
        let current = InvocationLedger::open(&ledger_path, uuid, &derive()?)?;
        assert_eq!(
            KmsStore::verify_offline_with_ledger(&db_path, &derive()?, &current)?,
            uuid
        );
        assert!(std::fs::read(&db_path)? == original_db);

        let reopened = KmsStore::open_with_ledger(&db_path, derive()?, current)?;
        reopened.epoch.store(u64::MAX, Ordering::Release);
        assert!(matches!(
            reopened.seal_value("policies", b"overflow", b"not sealed"),
            Err(StoreError::RecordEpochExhausted)
        ));
        assert_eq!(reopened.current_epoch(), u64::MAX);
        Ok(())
    }

    #[test]
    fn ordinary_reopen_verifies_the_selected_authenticated_image()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        kms_os::set_private_path_permissions(dir.path(), 0o700)?;
        let current = dir.path().join("state.redb");
        let earlier = dir.path().join("earlier.redb");
        let uuid = Uuid::new_v4();
        let mek = kms_core::random_locked::<32>(true)?;
        let derive = || kms_core::derive_mek_subkeys(&mek, uuid.as_bytes());
        let store = KmsStore::create(
            &current,
            &current.with_extension("invocation.redb"),
            uuid,
            derive()?,
            "pq-hybrid",
        )?;
        store.put_str_encrypted(T_POLICIES, "policies", "rule", b"before")?;
        drop(store);
        std::fs::copy(&current, &earlier)?;
        kms_os::set_private_path_permissions(&earlier, 0o600)?;
        let store = KmsStore::open(
            &current,
            &current.with_extension("invocation.redb"),
            derive()?,
        )?;
        store.put_str_encrypted(T_POLICIES, "policies", "rule", b"after")?;
        drop(store);
        for (path, expected) in [(&earlier, b"before".as_slice()), (&current, b"after")] {
            let store =
                KmsStore::open(path, &current.with_extension("invocation.redb"), derive()?)?;
            assert_eq!(store.instance_uuid(), uuid);
            assert_eq!(
                store
                    .get_str_encrypted(T_POLICIES, "policies", "rule")?
                    .ok_or("missing rule")?
                    .as_slice(),
                expected,
            );
        }
        Ok(())
    }

    #[test]
    fn public_row_tampering_fails_verified_reopen() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        kms_os::set_private_path_permissions(dir.path(), 0o700)?;
        let uuid = Uuid::new_v4();
        let key = (uuid.as_bytes(), 1);
        let encoded = crate::aead::encode_uuid_version_key(key.0, key.1);
        let mek = kms_core::random_locked::<32>(true)?;
        let derive = || kms_core::derive_mek_subkeys(&mek, uuid.as_bytes());
        for modification in ["remove", "substitute", "add"] {
            let path = dir.path().join(modification);
            let store = KmsStore::create(
                &path,
                &path.with_extension("invocation.redb"),
                uuid,
                derive()?,
                "pq-hybrid",
            )?;
            let txn = store.db().begin_write()?;
            txn.open_table(T_PUBLIC_KEYS)?
                .insert(key, b"public".as_slice())?;
            store.commit_write_txn(txn, Some(store.row_mac("public_keys", &encoded, b"public")))?;
            drop(store);
            drop(KmsStore::open(
                &path,
                &path.with_extension("invocation.redb"),
                derive()?,
            )?);
            let db = Database::open(&path)?;
            let txn = db.begin_write()?;
            {
                let mut public = txn.open_table(T_PUBLIC_KEYS)?;
                match modification {
                    "remove" => {
                        public.remove(key)?;
                    }
                    "substitute" => {
                        public.insert(key, b"unrelated".as_slice())?;
                    }
                    _ => {
                        public.insert((uuid.as_bytes(), 2), b"injected".as_slice())?;
                    }
                }
            }
            txn.commit()?;
            drop(db);
            assert!(matches!(
                KmsStore::open(&path, &path.with_extension("invocation.redb"), derive()?),
                Err(StoreError::StateRootMismatch)
            ));
        }
        Ok(())
    }

    #[test]
    fn obsolete_schema_leaves_store_savepoint_and_staging_intact()
    -> Result<(), Box<dyn std::error::Error>> {
        const CHILD_PATH: &str = "KMS_TEST_DIRTY_SCHEMA_FIXTURE";
        if let Some(path) = std::env::var_os(CHILD_PATH) {
            let db = Database::open(path)?;
            db.begin_write()?.commit()?;
            // Leave redb's recovery flag in place as an interrupted daemon would.
            std::process::exit(0);
        }
        use crate::backup::{
            BackupOptions, create_encrypted_backup_with_options, restore_encrypted_backup_verified,
        };
        use crate::install::{Install, Phase};
        use kms_os::offline::InstanceLock;

        let dir = tempfile::tempdir()?;
        kms_os::set_private_path_permissions(dir.path(), 0o700)?;
        let path = dir.path().join("state.redb");
        let sealed = dir.path().join("sealed.mek");
        let archive = dir.path().join("obsolete-state.rkmsbak");
        let target = dir.path().join("target");
        kms_os::offline::create_private(&sealed, b"synthetic seal")?;
        kms_os::offline::private_dir(&target)?;
        let uuid = Uuid::new_v4();
        let mek = kms_core::random_locked::<32>(true)?;
        let derive = || kms_core::derive_mek_subkeys(&mek, uuid.as_bytes());
        let mut store = KmsStore::create(
            &path,
            &path.with_extension("invocation.redb"),
            uuid,
            derive()?,
            "pq-hybrid",
        )?;
        let write_version = |store: &KmsStore, version: u32| -> Result<(), StoreError> {
            let txn = store.db().begin_write()?;
            let value =
                meta_mac_encode(&store.meta_mac, META_SCHEMA_VERSION, &version.to_be_bytes());
            txn.open_table(T_META)?
                .insert(META_SCHEMA_VERSION, value.as_slice())?;
            txn.commit()?;
            Ok(())
        };
        let obsolete = |error| {
            matches!(
                error,
                StoreError::SchemaMismatch {
                    found: 4,
                    expected: SCHEMA_VERSION
                }
            )
        };
        write_version(&store, 4)?;
        let savepoint = store.create_migration_savepoint()?;
        // Form an authenticated test archive whose outer schema is current but whose image is old.
        let created = create_encrypted_backup_with_options(
            &store,
            &path,
            &sealed,
            &archive,
            1,
            "00".repeat(48),
            BackupOptions::default(),
        )?;
        write_version(&store, SCHEMA_VERSION)?;
        let generation = store.approval_generation();
        for _ in 0..2 {
            assert!(
                store
                    .restore_persistent_savepoint(savepoint)
                    .is_err_and(obsolete)
            );
            assert_eq!(store.approval_generation(), generation);
            read_preflight_binding(store.db(), &store.meta_mac)?;
        }
        let archived = std::fs::read(&archive)?;
        write_version(&store, 4)?;
        drop(store);
        assert!(
            restore_encrypted_backup_verified(
                &archive,
                derive()?,
                &target,
                None,
                &created.identity,
                &path.with_extension("invocation.redb"),
            )
            .is_err_and(obsolete)
        );
        assert_eq!(std::fs::read(&archive)?, archived);
        let op = Install::load(InstanceLock::acquire(&target)?)?;
        assert_eq!(op.journal().phase, Phase::Preparing);
        assert!(!target.join("state.redb").exists());
        assert!(
            KmsStore::verify_offline(&op.stage().join("state.redb"), &derive()?)
                .is_err_and(obsolete)
        );
        assert_eq!(
            std::fs::read(op.stage().join("sealed.mek"))?,
            b"synthetic seal"
        );
        drop(op);

        let assert_untouched = || -> Result<(), Box<dyn std::error::Error>> {
            let bytes = std::fs::read(&path)?;
            assert!(
                KmsStore::open(&path, &path.with_extension("invocation.redb"), derive()?)
                    .is_err_and(obsolete)
            );
            assert_eq!(std::fs::read(&path)?, bytes);
            Ok(())
        };
        assert_untouched()?;
        let status = std::process::Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "store::integrity_tests::obsolete_schema_leaves_store_savepoint_and_staging_intact",
            ])
            .env(CHILD_PATH, &path)
            .output()?;
        assert!(status.status.success(), "{:?}", status);
        assert!(matches!(
            Database::builder().open_read_only(&path),
            Err(redb::DatabaseError::RepairAborted)
        ));
        assert_untouched()?;
        Ok(())
    }

    #[test]
    fn commit_with_lost_ack_requires_verified_reopen() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        kms_os::set_private_path_permissions(dir.path(), 0o700)?;
        let instance = Uuid::new_v4();
        let mek = kms_core::random_locked::<32>(true)?;
        let derive = || kms_core::derive_mek_subkeys(&mek, instance.as_bytes());
        let database = dir.path().join("state.redb");
        let store = KmsStore::create(
            &database,
            &database.with_extension("invocation.redb"),
            instance,
            derive()?,
            "pq-hybrid",
        )?;
        store.lose_commit_ack.store(true, Ordering::Release);
        assert!(matches!(
            store.put_meta(META_PQC_PRESET, b"pq-strict"),
            Err(StoreError::OutcomeUnknown)
        ));
        assert!(store.needs_reopen());
        assert!(matches!(
            store.put_meta(META_PQC_PRESET, b"audit-warn"),
            Err(StoreError::OutcomeUnknown)
        ));
        drop(store);
        let reopened = KmsStore::open(
            &database,
            &database.with_extension("invocation.redb"),
            derive()?,
        )?;
        assert!(!reopened.needs_reopen());
        assert_eq!(
            reopened.get_meta(META_PQC_PRESET)?.as_deref(),
            Some(b"pq-strict".as_slice())
        );
        Ok(())
    }

    #[test]
    fn backup_publication_is_reported_when_metadata_commit_is_unconfirmed()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::{
            BackupIdentity, BackupOptions, restore_encrypted_backup_pq_hpke_verified,
            restore_encrypted_backup_verified,
        };
        use kms_core::{AlgId, generate_kem_keypair, sha384_reader};

        for recipient in [None, Some(generate_kem_keypair(AlgId::MlKem768)?)] {
            let dir = tempfile::tempdir()?;
            kms_os::set_private_path_permissions(dir.path(), 0o700)?;
            let instance = Uuid::new_v4();
            let mek = kms_core::random_locked::<32>(true)?;
            let derive = || kms_core::derive_mek_subkeys(&mek, instance.as_bytes());
            let database = dir.path().join("state.redb");
            let store = KmsStore::create(
                &database,
                &database.with_extension("invocation.redb"),
                instance,
                derive()?,
                "pq-hybrid",
            )?;
            let seal = dir.path().join("sealed.mek");
            kms_os::offline::create_private(&seal, b"synthetic seal")?;
            let custody = dir.path().join("custody");
            kms_os::offline::private_dir(&custody)?;
            let archive = dir.path().join("archive.rkmsbak");
            let recipient_pk = recipient.as_ref().map(|key| key.public_key_bytes());
            // The archive is durable when the publication commit encounters the latch.
            store
                .lose_backup_publication_ack
                .store(true, Ordering::Release);
            assert!(matches!(
                crate::create_encrypted_backup_with_options(
                    &store, &database, &seal, &archive, 0, "00".repeat(48),
                    BackupOptions {
                        identity_dir: Some(&custody),
                        recipient_kem: recipient_pk.as_deref().map(|pk| (AlgId::MlKem768, pk)),
                        ..BackupOptions::default()
                    },
                ),
                Err(StoreError::BackupMetadataUnconfirmed(source))
                    if matches!(*source, StoreError::OutcomeUnknown)
            ));
            let digest = hex::encode(sha384_reader(std::fs::File::open(&archive)?)?);
            let identity: BackupIdentity = serde_json::from_reader(
                kms_os::open_verified_private_file(&custody.join(format!("{digest}.identity")))?,
            )?;
            let restore = dir.path().join("restore");
            kms_os::offline::private_dir(&restore)?;
            drop(store);
            let ledger_path = database.with_extension("invocation.redb");
            let (_, recovered) = if let Some(key) = &recipient {
                restore_encrypted_backup_pq_hpke_verified(
                    &archive,
                    key,
                    derive()?,
                    &restore,
                    None,
                    &identity,
                    &ledger_path,
                )?
            } else {
                restore_encrypted_backup_verified(
                    &archive,
                    derive()?,
                    &restore,
                    None,
                    &identity,
                    &ledger_path,
                )?
            };
            assert_eq!(recovered.instance_uuid(), instance);
            drop(recovered);
            let reopened = KmsStore::open(
                &database,
                &database.with_extension("invocation.redb"),
                derive()?,
            )?;
            assert_eq!(reopened.backup_health(None, 24)?.status, "pending");
        }
        Ok(())
    }

    #[test]
    fn recovery_evidence_is_bound_to_the_current_archive_and_verifier()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::RecoveryReceipt;
        use kms_core::{AlgId, artifact_signing_digest, generate_signing_keypair, sign_message};

        let dir = tempfile::tempdir()?;
        kms_os::set_private_path_permissions(dir.path(), 0o700)?;
        let uuid = Uuid::new_v4();
        let mek = kms_core::random_locked::<32>(true)?;
        let derive = || kms_core::derive_mek_subkeys(&mek, uuid.as_bytes());
        let path = dir.path().join("state.redb");
        let store = KmsStore::create(
            &path,
            &path.with_extension("invocation.redb"),
            uuid,
            derive()?,
            "pq-hybrid",
        )?;
        let signer = generate_signing_keypair(AlgId::MlDsa65)?;
        let verifier = RecoveryVerifier::new(signer.public_key.clone())?;
        let other_signer = generate_signing_keypair(AlgId::MlDsa65)?;
        let other = RecoveryVerifier::new(other_signer.public_key.clone())?;
        let now = kms_os::unix_now_secs();
        let backup = BackupIdentity {
            instance_uuid: uuid,
            archive_sha384: "0a".repeat(48),
            created_at_unix: now - 2,
            audit_seq: 3,
            audit_tip_hash: "fe".repeat(48),
        };
        let evidence = RecoveryEvidence {
            receipt: RecoveryReceipt {
                backup: backup.clone(),
                restore_id: Uuid::new_v4(),
            },
            verified_at_unix: now,
        };
        let payload = evidence.encode()?;
        let sig = sign_message(&signer, &artifact_signing_digest(&sha384(&payload)))?;
        let record = |store: &KmsStore| store.record_recovery_evidence(&verifier, &payload, &sig);
        store.begin_backup(&backup)?;
        assert!(matches!(
            record(&store),
            Err(StoreError::BackupEvidenceMismatch)
        ));
        store.publish_backup(&backup)?;
        assert!(matches!(
            store.record_recovery_evidence(&other, &payload, &sig),
            Err(StoreError::InvalidRecoveryEvidence)
        ));
        let mut tampered = payload.clone();
        tampered[44] ^= 1;
        assert!(matches!(
            store.record_recovery_evidence(&verifier, &tampered, &sig),
            Err(StoreError::InvalidRecoveryEvidence)
        ));
        let mut foreign = evidence.clone();
        foreign.receipt.backup.instance_uuid = Uuid::new_v4();
        let foreign = foreign.encode()?;
        let foreign_sig = sign_message(&signer, &artifact_signing_digest(&sha384(&foreign)))?;
        assert!(matches!(
            store.record_recovery_evidence(&verifier, &foreign, &foreign_sig),
            Err(StoreError::InvalidRecoveryEvidence)
        ));
        store.lose_commit_ack.store(true, Ordering::Release);
        assert!(matches!(record(&store), Err(StoreError::OutcomeUnknown)));
        assert!(store.backup_health(Some(&verifier), 24).is_err());
        drop(store);
        let store = KmsStore::open(&path, &path.with_extension("invocation.redb"), derive()?)?;
        assert_eq!(store.backup_health(Some(&verifier), 24)?.status, "verified");
        assert_eq!(store.backup_health(Some(&verifier), 0)?.status, "stale");
        assert_eq!(store.backup_health(Some(&other), 24)?.status, "unverified");
        assert!(matches!(
            record(&store),
            Err(StoreError::BackupEvidenceRecorded)
        ));
        assert!(store.configure_backup_verifier(Some(&other))?);
        assert!(!store.configure_backup_verifier(Some(&verifier))?);
        assert_eq!(
            store.backup_health(Some(&verifier), 24)?.status,
            "unverified"
        );
        assert!(matches!(
            record(&store),
            Err(StoreError::InvalidRecoveryEvidence)
        ));
        let newer = BackupIdentity {
            archive_sha384: "0b".repeat(48),
            ..backup.clone()
        };
        store.begin_backup(&newer)?;
        assert_eq!(store.backup_health(Some(&verifier), 24)?.status, "pending");
        store.publish_backup(&newer)?;
        assert!(matches!(
            record(&store),
            Err(StoreError::BackupEvidenceMismatch)
        ));
        assert_eq!(
            store.backup_health(Some(&verifier), 24)?.status,
            "unverified"
        );
        drop(store);
        let db = Database::open(&path)?;
        let txn = db.begin_write()?;
        txn.open_table(T_META)?.remove(META_BACKUP_STATUS)?;
        txn.commit()?;
        drop(db);
        assert!(matches!(
            KmsStore::open(&path, &path.with_extension("invocation.redb"), derive()?),
            Err(StoreError::StateRootMismatch)
        ));
        Ok(())
    }

    #[test]
    fn history_rows_are_covered_by_the_state_root() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        kms_os::set_private_path_permissions(dir.path(), 0o700)?;
        let mek = kms_core::random_locked::<32>(true)?;
        let instance = Uuid::new_v4();
        let derive = || kms_core::derive_mek_subkeys(&mek, instance.as_bytes());
        let id = Uuid::new_v4();
        let principal = kms_core::sha384(b"svc:test");
        let key = (id.as_bytes(), 1, &principal);
        let encoded = crate::aead::encode_usage_key(key.0, key.1, key.2);
        let version_key = crate::aead::encode_uuid_version_key(id.as_bytes(), 1);
        let nonce = [9; 48];
        for modification in [
            "usage removed",
            "nonce removed",
            "nonce expiry changed",
            "old usage",
            "version metadata removed",
        ] {
            let path = dir.path().join(modification);
            let store = KmsStore::create(
                &path,
                &path.with_extension("invocation.redb"),
                instance,
                derive()?,
                "pq-hybrid",
            )?;
            let saved = store.seal_value("usage_index", &encoded, b"first usage")?;
            let latest = store.seal_value("usage_index", &encoded, b"more usage")?;
            let metadata = store.seal_value("key_version_meta", &version_key, b"metadata")?;
            let txn = store.db.begin_write()?;
            txn.open_table(T_USAGE_INDEX)?
                .insert(key, latest.as_slice())?;
            txn.open_table(T_USED_NONCES)?.insert(&nonce, 1000)?;
            txn.open_table(T_KEY_VERSION_META)?
                .insert((id.as_bytes(), 1), metadata.as_slice())?;
            let mut delta = store.row_mac("usage_index", &encoded, &latest);
            xor_digest_into(
                &mut delta,
                &store.row_mac("key_version_meta", &version_key, &metadata),
            );
            xor_digest_into(
                &mut delta,
                &store.row_mac("used_nonces", &nonce, &1000u64.to_be_bytes()),
            );
            store.commit_write_txn(txn, Some(delta))?;
            drop(store);
            drop(KmsStore::open(
                &path,
                &path.with_extension("invocation.redb"),
                derive()?,
            )?);
            let db = Database::open(&path)?;
            let txn = db.begin_write()?;
            match modification {
                "usage removed" => {
                    txn.open_table(T_USAGE_INDEX)?.remove(key)?;
                }
                "nonce removed" => {
                    txn.open_table(T_USED_NONCES)?.remove(&nonce)?;
                }
                "nonce expiry changed" => {
                    txn.open_table(T_USED_NONCES)?.insert(&nonce, 1200)?;
                }
                "version metadata removed" => {
                    txn.open_table(T_KEY_VERSION_META)?
                        .remove((id.as_bytes(), 1))?;
                }
                _ => {
                    txn.open_table(T_USAGE_INDEX)?
                        .insert(key, saved.as_slice())?;
                }
            }
            txn.commit()?;
            db.close()?;
            assert!(matches!(
                KmsStore::open(&path, &path.with_extension("invocation.redb"), derive()?),
                Err(StoreError::StateRootMismatch)
            ));
        }
        Ok(())
    }

    #[test]
    fn store_without_current_history_is_rejected() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        kms_os::set_private_path_permissions(dir.path(), 0o700)?;
        let path = dir.path().join("legacy.redb");
        let mek = kms_core::random_locked::<32>(true)?;
        let uuid = Uuid::new_v4();
        let derive = || kms_core::derive_mek_subkeys(&mek, uuid.as_bytes());
        let store = KmsStore::create(
            &path,
            &path.with_extension("invocation.redb"),
            uuid,
            derive()?,
            "pq-hybrid",
        )?;
        let txn = store.db.begin_write()?;
        txn.open_table(T_META)?.remove(META_SECURITY_HISTORY)?;
        txn.commit()?;
        drop(store);
        let original = std::fs::read(&path)?;
        assert!(matches!(
            KmsStore::verify_offline(&path, &derive()?),
            Err(StoreError::MetaMacMismatch(_))
        ));
        assert_eq!(std::fs::read(&path)?, original);
        assert!(matches!(
            KmsStore::open(&path, &path.with_extension("invocation.redb"), derive()?),
            Err(StoreError::MetaMacMismatch(_))
        ));

        Ok(())
    }

    #[test]
    fn integrity_root_writer_handoff() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        kms_os::set_private_path_permissions(dir.path(), 0o700)?;
        let uuid = Uuid::new_v4();
        let path = dir.path().join("state.redb");
        let mek = kms_core::random_locked::<32>(true)?;
        let derive = || kms_core::derive_mek_subkeys(&mek, uuid.as_bytes());
        let store = KmsStore::create(
            &path,
            &path.with_extension("invocation.redb"),
            uuid,
            derive()?,
            "pq-hybrid",
        )?;
        let txn = store.db.begin_write()?;
        let blob = store.seal_value("policies", b"a", b"one")?;
        txn.open_table(T_POLICIES)?.insert("a", blob.as_slice())?;
        let delta = store.row_mac("policies", b"a", &blob);
        store.finalize(txn, Some(delta), true, || {
            let next = store.db.begin_write();
            assert!(next.is_ok());
            assert!(matches!(
                store.tables_xor.try_lock(),
                Err(std::sync::TryLockError::WouldBlock)
            ));
        })?;
        store.put_str_encrypted(T_POLICIES, "policies", "b", b"two")?;
        let txn = store.db.begin_write()?;
        txn.open_table(T_POLICIES)?.remove("a")?;
        txn.abort()?;
        drop(store);
        let reopened = KmsStore::open(&path, &path.with_extension("invocation.redb"), derive()?)?;
        assert_eq!(
            reopened
                .get_str_encrypted(T_POLICIES, "policies", "a")?
                .as_deref()
                .map(Vec::as_slice),
            Some(b"one".as_slice())
        );
        assert_eq!(
            reopened
                .get_str_encrypted(T_POLICIES, "policies", "b")?
                .as_deref()
                .map(Vec::as_slice),
            Some(b"two".as_slice())
        );
        Ok(())
    }
}
