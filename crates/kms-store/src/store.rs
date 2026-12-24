use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use kms_core::{Aes256GcmKey, CoreError, DerivedSubkeys, HmacSha384Key, fill_random, sha384};
use redb::{
    CompactionMode, Database, Durability, ReadableDatabase, ReadableTable, TableDefinition,
};
use thiserror::Error;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::aead::{open_record_with_key, seal_record_with_key};
use crate::schema::{
    META_CANARY_BLOB, META_CANARY_DIGEST, META_INSTANCE_UUID, META_LAST_CREATED_BACKUP,
    META_LAST_VERIFIED_BACKUP, META_POLICIES_MANAGED, META_PQC_PRESET, META_RECORD_EPOCH,
    META_SCHEMA_VERSION, META_STATE_ROOT, SCHEMA_VERSION, T_ALIASES, T_KEY_VERSIONS, T_KEYS,
    T_KV_SECRETS, T_LEASES, T_META, T_POLICIES, T_USAGE_INDEX, T_USED_NONCES,
};

const CANARY_KEY_NAME: &[u8] = b"__meta_canary__";
const META_MAC_DOMAIN_V2: &[u8] = b"rust-kms-meta-v2\0";
const ROW_MAC_DOMAIN_V1: &[u8] = b"rust-kms-row-v1\0";
const STATE_ROOT_DOMAIN_V1: &[u8] = b"rust-kms-state-root-v1\0";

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

    #[error("database already exists at `{0}`")]
    AlreadyExists(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Encrypted `redb` v5.0.1 wrapper enforcing per-record AES-256-GCM + canonical AAD binding
/// and a keyed HMAC-SHA-384 table-state root defending against offline row rollback or deletion.
///
/// Plaintext key material never enters `redb` CoW pages or the OS page cache.
pub struct KmsStore {
    db: Database,
    instance_uuid: Uuid,
    subkeys: DerivedSubkeys,
    aead_key: Aes256GcmKey,
    meta_mac: HmacSha384Key,
    epoch: AtomicU64,
    needs_reopen: AtomicBool,
    /// In-memory XOR accumulator of keyed per-row digests across integrity-protected tables.
    /// Updated strictly after `wtxn.commit()` succeeds so failed commits never desync.
    tables_xor: Mutex<[u8; 48]>,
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

fn compute_final_state_root(
    mac: &HmacSha384Key,
    tables_xor: &[u8; 48],
    epoch: u64,
    pqc_preset: &[u8],
    policies_managed: bool,
) -> [u8; 48] {
    let plen = u32::try_from(pqc_preset.len()).unwrap_or(u32::MAX);
    let mut buf =
        Vec::with_capacity(STATE_ROOT_DOMAIN_V1.len() + 48 + 8 + 4 + pqc_preset.len() + 1);
    buf.extend_from_slice(STATE_ROOT_DOMAIN_V1);
    buf.extend_from_slice(tables_xor);
    buf.extend_from_slice(&epoch.to_be_bytes());
    buf.extend_from_slice(&plen.to_be_bytes());
    buf.extend_from_slice(pqc_preset);
    buf.push(u8::from(policies_managed));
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
        acc
    }};
}

fn verify_store_path(path: &Path) -> Result<(), StoreError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        kms_os::verify_private_directory(parent)
            .map_err(|e| StoreError::Io(std::io::Error::other(e.to_string())))?;
    }
    kms_os::verify_private_file(path)
        .map_err(|e| StoreError::Io(std::io::Error::other(e.to_string())))?;
    Ok(())
}

fn verify_read_transaction(
    rtxn: &redb::ReadTransaction,
    aead_key: &Aes256GcmKey,
    meta_mac: &HmacSha384Key,
) -> Result<(Uuid, u64, [u8; 48]), StoreError> {
    let meta = rtxn.open_table(T_META)?;
    let read_m = |k: &str| -> Result<Vec<u8>, StoreError> {
        let raw = meta
            .get(k)?
            .ok_or_else(|| StoreError::MetaMacMismatch(format!("missing {k}")))?;
        meta_mac_verify(meta_mac, k, raw.value())
    };

    let uuid_raw = read_m(META_INSTANCE_UUID)?;
    let uuid_bytes: [u8; 16] = uuid_raw
        .try_into()
        .map_err(|_| StoreError::MetaMacMismatch("invalid instance_uuid length".into()))?;
    let instance_uuid = Uuid::from_bytes(uuid_bytes);

    let ver_raw = read_m(META_SCHEMA_VERSION)?;
    let ver_bytes: [u8; 4] = ver_raw
        .try_into()
        .map_err(|_| StoreError::MetaMacMismatch("invalid schema_version".into()))?;
    let found_ver = u32::from_be_bytes(ver_bytes);
    if found_ver != SCHEMA_VERSION {
        return Err(StoreError::SchemaMismatch {
            found: found_ver,
            expected: SCHEMA_VERSION,
        });
    }

    let epoch_raw = read_m(META_RECORD_EPOCH)?;
    let epoch_bytes: [u8; 8] = epoch_raw
        .try_into()
        .map_err(|_| StoreError::MetaMacMismatch("invalid record_epoch".into()))?;
    let epoch = u64::from_be_bytes(epoch_bytes);

    let canary_blob = read_m(META_CANARY_BLOB)?;
    let canary_digest = read_m(META_CANARY_DIGEST)?;
    let plain = open_record_with_key(
        aead_key,
        instance_uuid.as_bytes(),
        "meta",
        CANARY_KEY_NAME,
        &canary_blob,
        Some(epoch),
    )
    .map_err(|_| StoreError::CanaryMismatch)?;
    if !kms_core::ct_eq(&sha384(plain.as_slice()), &canary_digest) {
        return Err(StoreError::CanaryMismatch);
    }

    let tables_xor = scan_tables_xor!(meta_mac, rtxn);
    let stored_root = read_m(META_STATE_ROOT)?;
    let preset_raw = read_m(META_PQC_PRESET)?;
    let managed = read_m(META_POLICIES_MANAGED)? == b"1";
    let computed_root =
        compute_final_state_root(meta_mac, &tables_xor, epoch, &preset_raw, managed);
    if !kms_core::ct_eq(&stored_root, &computed_root) {
        return Err(StoreError::StateRootMismatch);
    }
    Ok((instance_uuid, epoch, tables_xor))
}

impl KmsStore {
    /// Creates and initializes a new encrypted `redb` database with canary & MAC'd metadata.
    ///
    /// Refuses to overwrite an existing file or symlink and restricts file mode to `0600` on Unix.
    pub fn create(
        path: &Path,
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
        if std::fs::symlink_metadata(path).is_ok() {
            return Err(StoreError::AlreadyExists(path.display().to_string()));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true).mode(0o600);
            let _f = kms_os::open_file_nofollow(path, &mut opts)
                .map_err(|e| StoreError::Io(std::io::Error::other(e.to_string())))?;
        }
        let db = match Database::create(path) {
            Ok(db) => db,
            Err(e) => {
                let _ = std::fs::remove_file(path);
                return Err(e.into());
            }
        };
        kms_os::set_private_path_permissions(path, 0o600)
            .map_err(|e| StoreError::Io(std::io::Error::other(e.to_string())))?;
        let aead_key = Aes256GcmKey::new(subkeys.store_aead_key.as_bytes())?;
        let meta_mac = HmacSha384Key::new(subkeys.meta_mac_key.as_bytes());
        let mut wtxn = db.begin_write().map_err(|e| {
            let _ = std::fs::remove_file(path);
            StoreError::from(e)
        })?;
        wtxn.set_durability(Durability::Immediate)?;

        // Ensure all tables exist upfront so MVCC readers never fail on missing tables.
        {
            let _ = wtxn.open_table(T_KEYS)?;
            let _ = wtxn.open_table(T_KEY_VERSIONS)?;
            let _ = wtxn.open_table(T_ALIASES)?;
            let _ = wtxn.open_table(T_USAGE_INDEX)?;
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
            put_m(&mut meta, META_LAST_CREATED_BACKUP, &0u64.to_be_bytes())?;
            put_m(&mut meta, META_LAST_VERIFIED_BACKUP, &0u64.to_be_bytes())?;

            let mut canary = Zeroizing::new([0u8; 32]);
            fill_random(canary.as_mut())?;
            let canary_digest = sha384(canary.as_slice());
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
            let root = compute_final_state_root(
                &meta_mac,
                &[0u8; 48],
                1,
                initial_pqc_preset.as_bytes(),
                false,
            );
            put_m(&mut meta, META_STATE_ROOT, &root)?;
        }
        if let Err(e) = wtxn.commit() {
            let _ = std::fs::remove_file(path);
            return Err(e.into());
        }

        Ok(Self {
            db,
            instance_uuid,
            subkeys,
            aead_key,
            meta_mac,
            epoch: AtomicU64::new(1),
            needs_reopen: AtomicBool::new(false),
            tables_xor: Mutex::new([0u8; 48]),
        })
    }

    /// Opens an existing database, verifying file/dir permissions, schema version, `T_META` HMACs,
    /// canary decryption, and table-state integrity root.
    pub fn open(path: &Path, subkeys: DerivedSubkeys) -> Result<Self, StoreError> {
        verify_store_path(path)?;
        let aead_key = Aes256GcmKey::new(subkeys.store_aead_key.as_bytes())?;
        let meta_mac = HmacSha384Key::new(subkeys.meta_mac_key.as_bytes());
        let db = Database::open(path)?;
        let (instance_uuid, epoch, tables_xor) =
            verify_read_transaction(&db.begin_read()?, &aead_key, &meta_mac)?;

        Ok(Self {
            db,
            instance_uuid,
            subkeys,
            aead_key,
            meta_mac,
            epoch: AtomicU64::new(epoch),
            needs_reopen: AtomicBool::new(false),
            tables_xor: Mutex::new(tables_xor),
        })
    }

    /// Verify an offline image without modifying redb's on-disk bookkeeping.
    pub fn verify_offline(path: &Path, subkeys: &DerivedSubkeys) -> Result<Uuid, StoreError> {
        verify_store_path(path)?;
        let aead_key = Aes256GcmKey::new(subkeys.store_aead_key.as_bytes())?;
        let meta_mac = HmacSha384Key::new(subkeys.meta_mac_key.as_bytes());
        let db = Database::builder()
            .set_check_integrity_on_open(true)
            .open_read_only(path)?;
        let (instance_uuid, _, _) =
            verify_read_transaction(&db.begin_read()?, &aead_key, &meta_mac)?;
        db.close()?;
        Ok(instance_uuid)
    }

    pub fn instance_uuid(&self) -> Uuid {
        self.instance_uuid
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

    pub fn next_epoch(&self) -> u64 {
        self.epoch.fetch_add(1, Ordering::AcqRel) + 1
    }

    pub fn current_epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    pub fn needs_reopen(&self) -> bool {
        self.needs_reopen.load(Ordering::Acquire)
    }

    fn commit(&self, txn: redb::WriteTransaction) -> Result<(), StoreError> {
        if self.needs_reopen() {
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

    fn root_inputs(
        &self,
        txn: &redb::WriteTransaction,
    ) -> Result<(u64, Vec<u8>, bool), StoreError> {
        let meta = txn.open_table(T_META)?;
        let read = |key: &str| {
            let value = meta
                .get(key)?
                .ok_or_else(|| StoreError::MetaMacMismatch(key.into()))?;
            meta_mac_verify(&self.meta_mac, key, value.value())
        };
        let epoch = u64::from_be_bytes(
            read(META_RECORD_EPOCH)?
                .try_into()
                .map_err(|_| StoreError::StateRootMismatch)?,
        );
        Ok((
            epoch,
            read(META_PQC_PRESET)?,
            read(META_POLICIES_MANAGED)? == b"1",
        ))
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
        let (mut epoch, preset, managed) = self.root_inputs(&txn)?;
        {
            let mut meta = txn.open_table(T_META)?;
            if advance_epoch {
                epoch = self.current_epoch().max(epoch);
                let enc = meta_mac_encode(&self.meta_mac, META_RECORD_EPOCH, &epoch.to_be_bytes());
                meta.insert(META_RECORD_EPOCH, enc.as_slice())?;
            }
            let root = compute_final_state_root(&self.meta_mac, &next, epoch, &preset, managed);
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
        if !matches!(
            key,
            META_LAST_CREATED_BACKUP | META_LAST_VERIFIED_BACKUP | META_PQC_PRESET
        ) {
            return Err(StoreError::MetaMacMismatch(
                "reserved metadata field".into(),
            ));
        }
        let enc = meta_mac_encode(&self.meta_mac, key, value);
        wtxn.open_table(T_META)?.insert(key, enc.as_slice())?;
        self.finalize(wtxn, None, false, || {})
    }

    /// Encrypts a record value bound to `(table_name, encoded_key)` and returns the wire blob.
    pub fn seal_value(
        &self,
        table_name: &str,
        encoded_key: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, StoreError> {
        let epoch = self.next_epoch();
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
        let (epoch, preset, managed) = self.root_inputs(&wtxn)?;
        let restored = scan_tables_xor!(&self.meta_mac, &wtxn);
        let root = compute_final_state_root(&self.meta_mac, &restored, epoch, &preset, managed);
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
        let mut guard = self
            .tables_xor
            .lock()
            .map_err(|_| StoreError::StateRootMismatch)?;
        self.commit(wtxn)?;
        *guard = restored;
        self.epoch.store(epoch, Ordering::Release);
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
    fn integrity_root_writer_handoff() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        kms_os::set_private_path_permissions(dir.path(), 0o700)?;
        let uuid = Uuid::new_v4();
        let path = dir.path().join("state.redb");
        let mek = kms_core::random_locked::<32>(true)?;
        let derive = || kms_core::derive_mek_subkeys(&mek, uuid.as_bytes());
        let store = KmsStore::create(&path, uuid, derive()?, "pq-hybrid")?;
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
        let reopened = KmsStore::open(&path, derive()?)?;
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
