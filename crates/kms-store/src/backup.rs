use std::io::{Read, Write};
use std::ops::Bound;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use kms_core::{
    AEAD_NONCE_LEN, AEAD_TAG_LEN, Aes256GcmKey, AlgId, DerivedSubkeys, EncryptionContext,
    KmsEnvelopeV1, StoredKemSecret, StoredSigningSecret, ct_eq, fill_random, hkdf_sha384_locked,
    hpke_open_secret, hpke_seal_to_public, random_locked, sha384, sha384_reader, sign_message,
    verify_signature,
};
use redb::backends::FileBackend;
use redb::{
    BackendError, Database, Key, ReadTransaction, ReadableDatabase, ReadableTable, StorageBackend,
    TableDefinition, Value, WriteTransaction,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::schema::{
    SCHEMA_VERSION, T_ALIASES, T_KEY_VERSION_META, T_KEY_VERSIONS, T_KEYS, T_KV_SECRETS, T_LEASES,
    T_META, T_POLICIES, T_PUBLIC_KEYS, T_PURGE_OUTBOX, T_USAGE_INDEX, T_USED_NONCES,
};
use crate::store::{KmsStore, StoreError};
use crate::{BackupIdentity, InvocationLedger, LedgerWatermark};

/// Binary-framed backup bundle magic exposing `sealed.mek` in the authenticated outer header
/// (resolving Drill A chicken-and-egg recovery) and encrypting raw `db_bytes` without JSON bloat.
pub const BACKUP_MAGIC_V3: [u8; 8] = *b"RKMSBAK3";

pub const BACKUP_MODE_MEK_SEED: &str = "mek-seed";
pub const BACKUP_MODE_PQ_HPKE: &str = "pq-hpke";

const MAX_MANIFEST_LEN: usize = 64 * 1024;
const MAX_SEALED_MEK_LEN: usize = 1024 * 1024;
const MAX_WRAPPED_CEK_LEN: usize = 16 * 1024;
const MAX_SIG_LEN: usize = 16 * 1024;
const MAX_BACKUP_DB_BYTES: usize = 512 * 1024 * 1024;

/// Authenticated backup manifest embedded in `.rkmsbak`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupManifest {
    pub instance_uuid: Uuid,
    pub schema_version: u32,
    pub ledger_watermark: LedgerWatermark,
    pub created_at_unix: u64,
    pub audit_seq: u64,
    pub audit_tip_hash: String,
    pub db_sha384: String,
    pub sealed_mek_sha384: String,
    pub backup_mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipient_kem_alg: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_sig_alg: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_sig_pubkey_hex: Option<String>,
    /// Random 32-byte salt hex for per-backup HKDF-SHA-384 key derivation in `mek-seed` mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hkdf_salt_hex: Option<String>,
    /// True when keyed HMAC-SHA-384 audit checkpoints were active at backup time.
    pub audit_hmac_enabled: bool,
}

impl BackupManifest {
    /// Parse the bounded archive framing and manifest syntax without authenticating either.
    pub fn parse_unverified(raw: &[u8]) -> Result<Self, StoreError> {
        Ok(parse_backup_v3(raw)?.manifest)
    }

    fn identity(&self, digest: [u8; 48]) -> Result<BackupIdentity, StoreError> {
        let mut tip = [0; 48];
        hex::decode_to_slice(&self.audit_tip_hash, &mut tip)
            .map_err(|_| StoreError::InvalidRecoveryEvidence)?;
        Ok(BackupIdentity {
            instance_uuid: self.instance_uuid,
            archive_sha384: hex::encode(digest),
            created_at_unix: self.created_at_unix,
            audit_seq: self.audit_seq,
            audit_tip_hash: hex::encode(tip),
        })
    }
}

#[derive(Debug, Serialize)]
pub struct CreatedBackup {
    pub manifest: BackupManifest,
    pub identity: BackupIdentity,
}

type HeaderSignFn<'a> = Box<dyn FnOnce(&[u8]) -> Result<Vec<u8>, StoreError> + 'a>;

/// Non-exportable header-signing callback allowing callers (such as `KeyManager`) to sign the
/// authenticated `RKMSBAK3` outer header prefix without exposing private key material.
pub struct BackupHeaderSigner<'a> {
    pub alg_id: AlgId,
    pub public_key: Vec<u8>,
    pub sign_fn: HeaderSignFn<'a>,
}

impl std::fmt::Debug for BackupHeaderSigner<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BackupHeaderSigner")
            .field("alg_id", &self.alg_id)
            .field("public_key_len", &self.public_key.len())
            .finish()
    }
}

/// Optional PQ-HPKE encryption and ML-DSA manifest signing controls for backup creation.
#[derive(Default)]
pub struct BackupOptions<'a> {
    /// Origin-side custody directory for a durable identity before archive publication.
    pub identity_dir: Option<&'a Path>,
    /// Offline recipient KEM public key (`(AlgId, raw_public_key_bytes)`) for `"pq-hpke"` mode.
    pub recipient_kem: Option<(AlgId, &'a [u8])>,
    /// Optional signing key (e.g. `ML-DSA-65`) authenticating the full outer header prefix.
    pub signing_key: Option<&'a StoredSigningSecret>,
    /// Optional non-exportable signing callback (mutually exclusive with `signing_key`).
    pub header_signer: Option<BackupHeaderSigner<'a>>,
    /// Whether keyed HMAC-SHA-384 audit checkpoints were enabled when creating this backup.
    pub audit_hmac_enabled: bool,
}

impl std::fmt::Debug for BackupOptions<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BackupOptions")
            .field("identity_dir", &self.identity_dir)
            .field(
                "recipient_kem",
                &self.recipient_kem.map(|(a, pk)| (a, pk.len())),
            )
            .field("signing_key", &self.signing_key.map(|k| k.alg_id))
            .field("header_signer", &self.header_signer)
            .field("audit_hmac_enabled", &self.audit_hmac_enabled)
            .finish()
    }
}

struct ParsedBackupV3<'a> {
    manifest: BackupManifest,
    sealed_mek_bytes: &'a [u8],
    wrapped_cek_bytes: &'a [u8],
    signed_prefix: &'a [u8],
    sig_bytes: &'a [u8],
    aad_bytes: &'a [u8],
    nonce: [u8; AEAD_NONCE_LEN],
    ct_bytes: &'a [u8],
}

fn read_file_capped(path: &Path, max_bytes: usize) -> Result<Zeroizing<Vec<u8>>, StoreError> {
    #[cfg(unix)]
    let mut file = kms_os::open_file_nofollow(path, std::fs::OpenOptions::new().read(true))
        .map_err(|e| StoreError::Io(std::io::Error::other(e.to_string())))?;
    #[cfg(not(unix))]
    let mut file = std::fs::File::open(path)?;

    let len = usize::try_from(file.metadata()?.len())
        .map_err(|_| StoreError::Io(std::io::Error::other("file size overflows usize")))?;
    if len > max_bytes {
        return Err(StoreError::Io(std::io::Error::other(format!(
            "file `{}` exceeds max backup cap ({max_bytes} bytes)",
            path.display()
        ))));
    }
    let mut buf = Zeroizing::new(Vec::new());
    buf.try_reserve_exact(len).map_err(std::io::Error::other)?;
    buf.resize(len, 0);
    file.read_exact(&mut buf)?;
    let mut extra = Zeroizing::new([0u8; 1]);
    match file.read_exact(extra.as_mut()) {
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => Ok(buf),
        Err(error) => Err(error.into()),
        Ok(()) => Err(std::io::Error::other("backup input grew while reading").into()),
    }
}

fn sync_dir(dir: &Path) -> Result<(), StoreError> {
    Ok(kms_os::offline::sync_dir(dir)?)
}

fn write_file_atomic_exclusive(path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    if std::fs::symlink_metadata(path).is_ok() {
        return Err(StoreError::AlreadyExists(path.display().to_string()));
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("backup");
    let tmp = parent.join(format!(".{fname}.{}.tmp", Uuid::new_v4()));

    let write_res = (|| -> Result<(), StoreError> {
        let mut f = kms_os::offline::create_private_file(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        #[cfg(all(unix, not(target_os = "linux")))]
        {
            // hard_link atomically refuses to overwrite any pre-existing target file.
            std::fs::hard_link(&tmp, path)?;
            std::fs::remove_file(&tmp)?;
        }
        #[cfg(any(windows, target_os = "linux"))]
        kms_os::offline::rename(&tmp, path, false)?;
        sync_dir(parent)?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    write_res
}

fn ensure_dir_empty(dir: &Path) -> Result<(), StoreError> {
    if std::fs::read_dir(dir)?.next().is_some() {
        return Err(StoreError::AlreadyExists(format!(
            "restore target directory `{}` is not empty",
            dir.display()
        )));
    }
    Ok(())
}

fn read_u32_be(
    raw: &[u8],
    cursor: &mut usize,
    max_len: usize,
    label: &str,
) -> Result<usize, StoreError> {
    let end = cursor
        .checked_add(4)
        .ok_or_else(|| StoreError::MetaMacMismatch(format!("{label} length overflow")))?;
    if end > raw.len() {
        return Err(StoreError::MetaMacMismatch(format!(
            "truncated {label} length"
        )));
    }
    let val = u32::from_be_bytes([
        raw[*cursor],
        raw[*cursor + 1],
        raw[*cursor + 2],
        raw[*cursor + 3],
    ]) as usize;
    *cursor = end;
    if val > max_len {
        return Err(StoreError::MetaMacMismatch(format!(
            "{label} exceeds cap ({max_len} bytes)"
        )));
    }
    Ok(val)
}

fn take_slice<'a>(
    raw: &'a [u8],
    cursor: &mut usize,
    len: usize,
    label: &str,
) -> Result<&'a [u8], StoreError> {
    let end = cursor
        .checked_add(len)
        .ok_or_else(|| StoreError::MetaMacMismatch(format!("{label} offset overflow")))?;
    if end > raw.len() {
        return Err(StoreError::MetaMacMismatch(format!("truncated {label}")));
    }
    let slice = &raw[*cursor..end];
    *cursor = end;
    Ok(slice)
}

fn parse_backup_v3(raw: &[u8]) -> Result<ParsedBackupV3<'_>, StoreError> {
    if raw.len() < 8 + 4 + 4 + 4 + 4 + AEAD_NONCE_LEN + 8 {
        return Err(StoreError::MetaMacMismatch(
            "truncated backup bundle".into(),
        ));
    }
    if raw[0..8] != BACKUP_MAGIC_V3 {
        return Err(StoreError::MetaMacMismatch(
            "unsupported backup magic (expected RKMSBAK3)".into(),
        ));
    }
    let mut cursor = 8usize;
    let m_len = read_u32_be(raw, &mut cursor, MAX_MANIFEST_LEN, "manifest")?;
    let manifest_bytes = take_slice(raw, &mut cursor, m_len, "manifest")?;
    let sm_len = read_u32_be(raw, &mut cursor, MAX_SEALED_MEK_LEN, "sealed_mek")?;
    let sealed_mek_bytes = take_slice(raw, &mut cursor, sm_len, "sealed_mek")?;
    let wc_len = read_u32_be(raw, &mut cursor, MAX_WRAPPED_CEK_LEN, "wrapped_cek")?;
    let wrapped_cek_bytes = take_slice(raw, &mut cursor, wc_len, "wrapped_cek")?;
    let signed_prefix = &raw[..cursor];

    let sig_len = read_u32_be(raw, &mut cursor, MAX_SIG_LEN, "signature")?;
    let sig_bytes = take_slice(raw, &mut cursor, sig_len, "signature")?;
    let aad_bytes = &raw[..cursor];

    let nonce_slice = take_slice(raw, &mut cursor, AEAD_NONCE_LEN, "nonce")?;
    let mut nonce = [0u8; AEAD_NONCE_LEN];
    nonce.copy_from_slice(nonce_slice);

    let ct_len_slice = take_slice(raw, &mut cursor, 8, "ct_len")?;
    let ct_len_u64 = u64::from_be_bytes([
        ct_len_slice[0],
        ct_len_slice[1],
        ct_len_slice[2],
        ct_len_slice[3],
        ct_len_slice[4],
        ct_len_slice[5],
        ct_len_slice[6],
        ct_len_slice[7],
    ]);
    let ct_len = usize::try_from(ct_len_u64)
        .map_err(|_| StoreError::MetaMacMismatch("backup ciphertext length overflow".into()))?;
    let max_ct = MAX_BACKUP_DB_BYTES.saturating_add(kms_core::AEAD_TAG_LEN);
    if ct_len < kms_core::AEAD_TAG_LEN || ct_len > max_ct {
        return Err(StoreError::MetaMacMismatch(
            "backup ciphertext length out of bounds".into(),
        ));
    }
    if cursor.checked_add(ct_len) != Some(raw.len()) {
        return Err(StoreError::MetaMacMismatch(
            "backup payload length mismatch".into(),
        ));
    }
    let ct_bytes = &raw[cursor..];
    let manifest: BackupManifest = serde_json::from_slice(manifest_bytes)?;
    Ok(ParsedBackupV3 {
        manifest,
        sealed_mek_bytes,
        wrapped_cek_bytes,
        signed_prefix,
        sig_bytes,
        aad_bytes,
        nonce,
        ct_bytes,
    })
}

fn verify_manifest_signature(
    parsed: &ParsedBackupV3<'_>,
    expected_pubkey: Option<(AlgId, &[u8])>,
) -> Result<(), StoreError> {
    match (&parsed.manifest.manifest_sig_alg, expected_pubkey) {
        (Some(sig_alg_str), Some((expected_alg, expected_pk))) => {
            if parsed.sig_bytes.is_empty() {
                return Err(StoreError::MetaMacMismatch(
                    "missing backup signature bytes".into(),
                ));
            }
            if sig_alg_str != expected_alg.as_str() {
                return Err(StoreError::MetaMacMismatch(
                    "backup signature algorithm mismatch".into(),
                ));
            }
            let expected_hex = hex::encode(expected_pk);
            if parsed
                .manifest
                .manifest_sig_pubkey_hex
                .as_deref()
                .is_none_or(|h| !ct_eq(h.as_bytes(), expected_hex.as_bytes()))
            {
                return Err(StoreError::MetaMacMismatch(
                    "backup signing pubkey mismatch".into(),
                ));
            }
            let ok = verify_signature(
                expected_alg,
                expected_pk,
                parsed.signed_prefix,
                parsed.sig_bytes,
            )?;
            if !ok {
                return Err(StoreError::MetaMacMismatch(
                    "backup manifest signature invalid".into(),
                ));
            }
            Ok(())
        }
        (None, Some(_)) => Err(StoreError::MetaMacMismatch(
            "backup is unsigned but caller required signature verification".into(),
        )),
        (Some(_), None) => Err(StoreError::MetaMacMismatch(
            "backup manifest is signed but caller provided no pinned verification key (refusing self-signed trust)".into(),
        )),
        (None, None) => Ok(()),
    }
}

fn hpke_backup_context(instance_uuid: Uuid) -> EncryptionContext {
    EncryptionContext::new()
        .insert("purpose", "rkmsbak-v3")
        .insert("instance_uuid", instance_uuid.to_string())
        .insert("backup_mode", BACKUP_MODE_PQ_HPKE)
}

fn derive_backup_enc_key(
    backup_kek_seed: &[u8; 32],
    manifest: &BackupManifest,
) -> Result<kms_os::LockedBuf<32>, StoreError> {
    let salt_hex = manifest
        .hkdf_salt_hex
        .as_deref()
        .ok_or_else(|| StoreError::MetaMacMismatch("seed backup requires an HKDF salt".into()))?;
    let mut salt = [0; 32];
    hex::decode_to_slice(salt_hex, &mut salt)
        .map_err(|_| StoreError::MetaMacMismatch("invalid backup HKDF salt".into()))?;
    Ok(hkdf_sha384_locked::<32>(
        backup_kek_seed,
        &salt,
        b"rust-kms-backup-v3-key",
        true,
    )?)
}

struct TempSnapGuard(std::path::PathBuf);

impl Drop for TempSnapGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[derive(Debug)]
struct SnapshotBackend {
    file: FileBackend,
    limit: u64,
    capacity_reached: Arc<AtomicBool>,
}

impl SnapshotBackend {
    fn check_end(&self, end: Option<u64>) -> Result<(), BackendError> {
        if end.is_some_and(|end| end <= self.limit) {
            return Ok(());
        }
        self.capacity_reached.store(true, Ordering::Relaxed);
        Err(BackendError::Io(std::io::ErrorKind::FileTooLarge.into()))
    }
}

impl StorageBackend for SnapshotBackend {
    fn len(&self) -> Result<u64, BackendError> {
        self.file.len()
    }

    fn read(&self, offset: u64, out: &mut [u8]) -> Result<(), BackendError> {
        self.file.read(offset, out)
    }

    fn set_len(&self, len: u64) -> Result<(), BackendError> {
        self.check_end(Some(len))?;
        self.file.set_len(len)
    }

    fn sync_data(&self) -> Result<(), BackendError> {
        self.file.sync_data()
    }

    fn write(&self, offset: u64, data: &[u8]) -> Result<(), BackendError> {
        self.check_end(offset.checked_add(data.len() as u64))?;
        self.file.write(offset, data)
    }

    fn close(&self) -> Result<(), BackendError> {
        self.file.close()
    }

    fn try_lock_range(&self, start: Bound<u64>, end: Bound<u64>) -> Result<bool, BackendError> {
        self.file.try_lock_range(start, end)
    }

    fn try_lock_shared_range(
        &self,
        start: Bound<u64>,
        end: Bound<u64>,
    ) -> Result<bool, BackendError> {
        self.file.try_lock_shared_range(start, end)
    }

    fn lock_range(&self, start: Bound<u64>, end: Bound<u64>) -> Result<(), BackendError> {
        self.file.lock_range(start, end)
    }

    fn lock_shared_range(&self, start: Bound<u64>, end: Bound<u64>) -> Result<(), BackendError> {
        self.file.lock_shared_range(start, end)
    }

    fn unlock_range(&self, start: Bound<u64>, end: Bound<u64>) -> Result<(), BackendError> {
        self.file.unlock_range(start, end)
    }

    fn query_lock_range(&self, start: Bound<u64>, end: Bound<u64>) -> Result<bool, BackendError> {
        self.file.query_lock_range(start, end)
    }
}

fn copy_table<K: Key + 'static, V: Value + 'static>(
    src: &ReadTransaction,
    dst: &WriteTransaction,
    def: TableDefinition<K, V>,
) -> Result<(), StoreError> {
    let src_t = src.open_table(def)?;
    let mut dst_t = dst.open_table(def)?;
    for entry in src_t.iter()? {
        let (k, v) = entry?;
        dst_t.insert(k.value(), v.value())?;
    }
    Ok(())
}

/// Copies one committed redb read transaction into a size-limited, compact temporary database.
/// Close the temporary database before reading its bytes so Windows has released the file locks.
fn snapshot_db_bytes(
    store: &KmsStore,
    snap_parent: &Path,
    limit: usize,
    after_read: impl FnOnce() -> Result<(), StoreError>,
) -> Result<(Zeroizing<Vec<u8>>, LedgerWatermark), StoreError> {
    let snap_path = snap_parent.join(format!(".rust-kms-snap-{}.redb", Uuid::new_v4()));
    let file = kms_os::offline::create_private_file(&snap_path)?;
    let _guard = TempSnapGuard(snap_path.clone());
    let capacity_reached = Arc::new(AtomicBool::new(false));
    let copied = (|| -> Result<LedgerWatermark, StoreError> {
        let snap_db = Database::builder().create_with_backend(SnapshotBackend {
            file: FileBackend::new(file),
            limit: limit as u64,
            capacity_reached: capacity_reached.clone(),
        })?;
        let rtxn = store.db().begin_read()?;
        let watermark = store.read_ledger_watermark(&rtxn)?;
        after_read()?;
        let wtxn = snap_db.begin_write()?;
        copy_table(&rtxn, &wtxn, T_META)?;
        copy_table(&rtxn, &wtxn, T_KEYS)?;
        copy_table(&rtxn, &wtxn, T_KEY_VERSIONS)?;
        copy_table(&rtxn, &wtxn, T_KEY_VERSION_META)?;
        copy_table(&rtxn, &wtxn, T_PUBLIC_KEYS)?;
        copy_table(&rtxn, &wtxn, T_ALIASES)?;
        copy_table(&rtxn, &wtxn, T_USAGE_INDEX)?;
        copy_table(&rtxn, &wtxn, T_PURGE_OUTBOX)?;
        copy_table(&rtxn, &wtxn, T_POLICIES)?;
        copy_table(&rtxn, &wtxn, T_LEASES)?;
        copy_table(&rtxn, &wtxn, T_KV_SECRETS)?;
        copy_table(&rtxn, &wtxn, T_USED_NONCES)?;
        drop(rtxn);
        wtxn.commit()?;
        snap_db.close()?;
        Ok(watermark)
    })();
    if capacity_reached.load(Ordering::Relaxed) {
        return Err(StoreError::BackupCapacity {
            limit_bytes: limit as u64,
        });
    }
    let watermark = copied?;
    Ok((read_file_capped(&snap_path, limit)?, watermark))
}

/// Creates a `RKMSBAK3` encrypted backup supporting offline PQ-HPKE recipient encryption and
/// optional `ML-DSA-65` manifest signing. The snapshot uses a single MVCC read transaction.
#[allow(clippy::too_many_arguments)]
pub fn create_encrypted_backup_with_options(
    store: &KmsStore,
    db_path: &Path,
    sealed_mek_path: &Path,
    output_path: &Path,
    audit_seq: u64,
    audit_tip_hash: String,
    options: BackupOptions<'_>,
) -> Result<CreatedBackup, StoreError> {
    create_backup(
        store,
        db_path,
        sealed_mek_path,
        output_path,
        audit_seq,
        audit_tip_hash,
        options,
        |store, parent| snapshot_db_bytes(store, parent, MAX_BACKUP_DB_BYTES, || Ok(())),
    )
}

#[allow(clippy::too_many_arguments)]
fn create_backup(
    store: &KmsStore,
    db_path: &Path,
    sealed_mek_path: &Path,
    output_path: &Path,
    audit_seq: u64,
    audit_tip_hash: String,
    options: BackupOptions<'_>,
    snapshot: impl FnOnce(&KmsStore, &Path) -> Result<(Zeroizing<Vec<u8>>, LedgerWatermark), StoreError>,
) -> Result<CreatedBackup, StoreError> {
    let _creation = store
        .backup_creation
        .lock()
        .map_err(|_| StoreError::StateRootMismatch)?;
    if let Some(parent) = output_path.parent()
        && !parent.as_os_str().is_empty()
    {
        kms_os::verify_private_directory(parent)
            .map_err(|e| StoreError::Io(std::io::Error::other(e.to_string())))?;
    }
    if let Some(parent) = db_path.parent()
        && !parent.as_os_str().is_empty()
    {
        kms_os::verify_private_directory(parent)
            .map_err(|e| StoreError::Io(std::io::Error::other(e.to_string())))?;
    }
    if let Some(parent) = sealed_mek_path.parent()
        && !parent.as_os_str().is_empty()
    {
        kms_os::verify_private_directory(parent)
            .map_err(|e| StoreError::Io(std::io::Error::other(e.to_string())))?;
    }
    match std::fs::symlink_metadata(output_path) {
        Ok(_) => return Err(StoreError::AlreadyExists(output_path.display().to_string())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let snap_parent = output_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .or_else(|| db_path.parent().filter(|p| !p.as_os_str().is_empty()))
        .unwrap_or_else(|| Path::new("."));
    store.checkpoint_invocation_ledger()?;
    let (mut db_bytes, ledger_watermark) = snapshot(store, snap_parent)?;
    let sealed_mek_bytes = read_file_capped(sealed_mek_path, MAX_SEALED_MEK_LEN)?;
    let now = kms_os::unix_now_secs();

    let (backup_mode, recipient_kem_alg, wrapped_cek_bytes, cek_opt) = match options.recipient_kem {
        None => (BACKUP_MODE_MEK_SEED.to_string(), None, Vec::new(), None),
        Some((alg_id, recipient_pk)) => {
            let cek = random_locked::<32>(true)?;
            let ctx = hpke_backup_context(store.instance_uuid());
            let env = hpke_seal_to_public(
                alg_id,
                recipient_pk,
                store.instance_uuid(),
                1,
                cek.as_bytes(),
                &ctx,
                None,
            )?;
            let wrapped = env.encode()?;
            (
                BACKUP_MODE_PQ_HPKE.to_string(),
                Some(alg_id.as_str().to_string()),
                wrapped,
                Some(cek),
            )
        }
    };

    let hkdf_salt_hex = if cek_opt.is_none() {
        let mut salt = [0u8; 32];
        fill_random(&mut salt)?;
        Some(hex::encode(salt))
    } else {
        None
    };

    if options.signing_key.is_some() && options.header_signer.is_some() {
        return Err(StoreError::Io(std::io::Error::other(
            "cannot specify both signing_key and header_signer",
        )));
    }
    let manifest_sig_alg = options
        .header_signer
        .as_ref()
        .map(|s| s.alg_id.as_str().to_string())
        .or_else(|| options.signing_key.map(|sk| sk.alg_id.as_str().to_string()));
    let manifest_sig_pubkey_hex = options
        .header_signer
        .as_ref()
        .map(|s| hex::encode(&s.public_key))
        .or_else(|| options.signing_key.map(|sk| hex::encode(&sk.public_key)));

    let manifest = BackupManifest {
        instance_uuid: store.instance_uuid(),
        schema_version: SCHEMA_VERSION,
        ledger_watermark,
        created_at_unix: now,
        audit_seq,
        audit_tip_hash,
        db_sha384: hex::encode(sha384(&db_bytes)),
        sealed_mek_sha384: hex::encode(sha384(&sealed_mek_bytes)),
        backup_mode,
        recipient_kem_alg,
        manifest_sig_alg,
        manifest_sig_pubkey_hex,
        hkdf_salt_hex,
        audit_hmac_enabled: options.audit_hmac_enabled,
    };
    let manifest_bytes = serde_json::to_vec(&manifest)?;
    if manifest_bytes.len() > MAX_MANIFEST_LEN {
        return Err(StoreError::Io(std::io::Error::other(
            "manifest exceeds cap",
        )));
    }

    let m_len = u32::try_from(manifest_bytes.len())
        .map_err(|_| StoreError::Io(std::io::Error::other("manifest too large")))?;
    let sm_len = u32::try_from(sealed_mek_bytes.len())
        .map_err(|_| StoreError::Io(std::io::Error::other("sealed_mek too large")))?;
    let wc_len = u32::try_from(wrapped_cek_bytes.len())
        .map_err(|_| StoreError::Io(std::io::Error::other("wrapped_cek too large")))?;

    let mut header = Vec::with_capacity(
        8 + 4 + manifest_bytes.len() + 4 + sealed_mek_bytes.len() + 4 + wrapped_cek_bytes.len(),
    );
    header.extend_from_slice(&BACKUP_MAGIC_V3);
    header.extend_from_slice(&m_len.to_be_bytes());
    header.extend_from_slice(&manifest_bytes);
    header.extend_from_slice(&sm_len.to_be_bytes());
    header.extend_from_slice(&sealed_mek_bytes);
    header.extend_from_slice(&wc_len.to_be_bytes());
    header.extend_from_slice(&wrapped_cek_bytes);

    let sig_bytes = if let Some(signer) = options.header_signer {
        let sig = (signer.sign_fn)(&header)?;
        if sig.len() > MAX_SIG_LEN {
            return Err(StoreError::Io(std::io::Error::other(
                "signature exceeds cap",
            )));
        }
        if !verify_signature(signer.alg_id, &signer.public_key, &header, &sig)? {
            return Err(StoreError::MetaMacMismatch(
                "backup signing key does not match its pin".into(),
            ));
        }
        sig
    } else if let Some(sk) = options.signing_key {
        let sig = sign_message(sk, &header)?;
        if sig.len() > MAX_SIG_LEN {
            return Err(StoreError::Io(std::io::Error::other(
                "signature exceeds cap",
            )));
        }
        sig
    } else {
        Vec::new()
    };
    let sig_len = u32::try_from(sig_bytes.len())
        .map_err(|_| StoreError::Io(std::io::Error::other("signature too large")))?;
    header.extend_from_slice(&sig_len.to_be_bytes());
    header.extend_from_slice(&sig_bytes);

    let mut nonce = [0u8; AEAD_NONCE_LEN];
    fill_random(&mut nonce)?;
    let derived_key = match cek_opt {
        Some(cek) => cek,
        None => derive_backup_enc_key(store.subkeys().backup_kek_seed.as_bytes(), &manifest)?,
    };
    // The tag stays separate so sealing and writing never grow the payload allocation.
    let key = Aes256GcmKey::new(derived_key.as_bytes())?;
    let tag = key.seal_in_place(&nonce, &header, &mut db_bytes)?;
    let ct_len = (db_bytes.len() as u64 + AEAD_TAG_LEN as u64).to_be_bytes();
    let identity = manifest.identity(sha384_reader(
        header
            .as_slice()
            .chain(nonce.as_slice())
            .chain(ct_len.as_slice())
            .chain(db_bytes.as_slice())
            .chain(tag.as_slice()),
    )?)?;

    let parent = output_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let fname = output_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("backup.rkmsbak");
    let tmp = parent.join(format!(".{fname}.{}.tmp", Uuid::new_v4()));

    let write_res = (|| -> Result<(), StoreError> {
        let mut f = kms_os::offline::create_private_file(&tmp)?;
        f.write_all(&header)?;
        f.write_all(&nonce)?;
        f.write_all(&ct_len)?;
        f.write_all(&db_bytes)?;
        f.write_all(&tag)?;
        drop(db_bytes);
        f.sync_all()?;
        drop(f);
        if let Some(dir) = options.identity_dir {
            let publish_identity = || -> Result<(), StoreError> {
                kms_os::verify_private_directory(dir).map_err(std::io::Error::other)?;
                let path = dir.join(format!("{}.identity", identity.archive_sha384));
                write_file_atomic_exclusive(&path, &serde_json::to_vec(&identity)?)
            };
            publish_identity()
                .map_err(|error| StoreError::BackupIdentityUnconfirmed(Box::new(error)))?;
        }
        // Invalidate previous evidence before any new destination is visible.
        store.begin_backup(&identity)?;
        #[cfg(test)]
        archive_interruption_tests::pause("staged")?;
        #[cfg(unix)]
        let publication = std::fs::hard_link(&tmp, output_path);
        #[cfg(windows)]
        let publication = kms_os::offline::rename(&tmp, output_path, false);
        publication.map_err(|error| {
            if error.kind() == std::io::ErrorKind::AlreadyExists {
                StoreError::BackupPending(Box::new(error.into()))
            } else {
                StoreError::BackupPublicationUnknown(Box::new(error.into()))
            }
        })?;
        #[cfg(unix)]
        std::fs::remove_file(&tmp)
            .map_err(|e| StoreError::BackupPublicationUnknown(Box::new(e.into())))?;
        sync_dir(parent).map_err(|e| StoreError::BackupPublicationUnknown(Box::new(e)))?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    write_res?;

    #[cfg(test)]
    archive_interruption_tests::pause("published")?;
    store
        .publish_backup(&identity)
        .map_err(|e| StoreError::BackupMetadataUnconfirmed(Box::new(e)))?;
    Ok(CreatedBackup { manifest, identity })
}

fn stage_restore_files(
    manifest: &BackupManifest,
    sealed_mek: &[u8],
    db_bytes: &[u8],
    staging_dir: &Path,
) -> Result<(), StoreError> {
    if !ct_eq(
        hex::encode(sha384(db_bytes)).as_bytes(),
        manifest.db_sha384.as_bytes(),
    ) || !ct_eq(
        hex::encode(sha384(sealed_mek)).as_bytes(),
        manifest.sealed_mek_sha384.as_bytes(),
    ) {
        return Err(StoreError::MetaMacMismatch(
            "backup payload SHA-384 mismatch".into(),
        ));
    }
    write_file_atomic_exclusive(&staging_dir.join("state.redb"), db_bytes)?;
    write_file_atomic_exclusive(&staging_dir.join("sealed.mek"), sealed_mek)?;
    Ok(())
}

/// A bounded archive image shared by preflight and payload verification.
pub struct BackupReader {
    bytes: Zeroizing<Vec<u8>>,
    manifest: BackupManifest,
    sealed: Vec<u8>,
    identity: BackupIdentity,
}

impl std::fmt::Debug for BackupReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BackupReader")
            .field("instance", &self.manifest.instance_uuid)
            .finish_non_exhaustive()
    }
}

enum Unlock<'a> {
    Seed(&'a [u8; 32]),
    Recipient(&'a StoredKemSecret),
}

impl BackupReader {
    pub fn open(path: &Path, pin: Option<(AlgId, &[u8])>) -> Result<Self, StoreError> {
        let bytes = read_file_capped(
            path,
            MAX_BACKUP_DB_BYTES
                + MAX_MANIFEST_LEN
                + MAX_SEALED_MEK_LEN
                + MAX_WRAPPED_CEK_LEN
                + MAX_SIG_LEN
                + 1024,
        )?;
        let parsed = parse_backup_v3(&bytes)?;
        let m = &parsed.manifest;
        if m.schema_version != SCHEMA_VERSION {
            return Err(StoreError::SchemaMismatch {
                found: m.schema_version,
                expected: SCHEMA_VERSION,
            });
        }
        verify_manifest_signature(&parsed, pin)?;
        if m.manifest_sig_alg.is_some() != m.manifest_sig_pubkey_hex.is_some()
            || m.manifest_sig_alg.is_some() == parsed.sig_bytes.is_empty()
            || !ct_eq(
                hex::encode(sha384(parsed.sealed_mek_bytes)).as_bytes(),
                m.sealed_mek_sha384.as_bytes(),
            )
        {
            return Err(StoreError::MetaMacMismatch("invalid backup header".into()));
        }
        match m.backup_mode.as_str() {
            BACKUP_MODE_MEK_SEED
                if m.recipient_kem_alg.is_none() && parsed.wrapped_cek_bytes.is_empty() =>
            {
                let salt = m.hkdf_salt_hex.as_deref().unwrap_or_default();
                if salt.len() != 64 || !salt.bytes().all(|c| c.is_ascii_hexdigit()) {
                    return Err(StoreError::MetaMacMismatch(
                        "invalid backup HKDF salt".into(),
                    ));
                }
            }
            BACKUP_MODE_PQ_HPKE if m.hkdf_salt_hex.is_none() => {
                let env = KmsEnvelopeV1::decode(parsed.wrapped_cek_bytes)?;
                if env.key_uuid != m.instance_uuid
                    || env.key_version != 1
                    || !env.alg_id.is_kem()
                    || env.mode != kms_core::EnvelopeMode::HpkeBase
                    || m.recipient_kem_alg.as_deref() != Some(env.alg_id.as_str())
                {
                    return Err(StoreError::MetaMacMismatch(
                        "recipient envelope mismatch".into(),
                    ));
                }
            }
            _ => {
                return Err(StoreError::MetaMacMismatch(
                    "invalid backup mode or parameters".into(),
                ));
            }
        }
        Ok(Self {
            sealed: parsed.sealed_mek_bytes.to_vec(),
            identity: parsed.manifest.identity(sha384(&bytes))?,
            manifest: parsed.manifest,
            bytes,
        })
    }

    pub fn manifest(&self) -> &BackupManifest {
        &self.manifest
    }
    pub fn verify_identity(&self, expected: &BackupIdentity) -> Result<(), StoreError> {
        if &self.identity != expected {
            return Err(StoreError::BackupIdentityMismatch);
        }
        Ok(())
    }
    pub fn sealed_mek(&self) -> &[u8] {
        &self.sealed
    }

    fn stage(
        &mut self,
        unlock: Unlock<'_>,
        dir: &Path,
        ledger: &InvocationLedger,
    ) -> Result<(), StoreError> {
        ensure_dir_empty(dir)?;
        let parsed = parse_backup_v3(&self.bytes)?;
        let key = match unlock {
            Unlock::Seed(seed) if self.manifest.backup_mode == BACKUP_MODE_MEK_SEED => {
                let key = derive_backup_enc_key(seed, &self.manifest)?;
                Aes256GcmKey::new(key.as_bytes())?
            }
            Unlock::Recipient(secret)
                if self.manifest.recipient_kem_alg.as_deref() == Some(secret.alg_id.as_str()) =>
            {
                let env = KmsEnvelopeV1::decode(parsed.wrapped_cek_bytes)?;
                let cek = hpke_open_secret(
                    secret,
                    &env,
                    &hpke_backup_context(self.manifest.instance_uuid),
                    None,
                )?;
                let key: &[u8; 32] = cek
                    .as_slice()
                    .try_into()
                    .map_err(|_| StoreError::MetaMacMismatch("invalid CEK length".into()))?;
                Aes256GcmKey::new(key)?
            }
            _ => {
                return Err(StoreError::MetaMacMismatch(
                    "backup mode or recipient mismatch".into(),
                ));
            }
        };
        let aad_len = parsed.aad_bytes.len();
        let payload_start = self.bytes.len() - parsed.ct_bytes.len();
        let nonce = parsed.nonce;
        // Keep the authenticated outer header and encrypted payload in disjoint
        // slices of the same allocation. AWS-LC authenticates before release.
        let (header, ciphertext) = self.bytes.split_at_mut(payload_start);
        let plain = key.open_in_place(&nonce, &header[..aad_len], ciphertext)?;
        ledger.require(self.manifest.instance_uuid, self.manifest.ledger_watermark)?;
        stage_restore_files(&self.manifest, &self.sealed, plain, dir)
    }

    /// Verify the archive and the authenticated store in the private installation workspace.
    pub fn stage_verified(
        mut self,
        op: &crate::install::Install,
        keys: DerivedSubkeys,
        recipient: Option<&StoredKemSecret>,
        ledger: Arc<InvocationLedger>,
    ) -> Result<KmsStore, StoreError> {
        if op.journal().instance != self.manifest.instance_uuid
            || op.journal().phase != crate::install::Phase::Preparing
        {
            return Err(StoreError::StateRootMismatch);
        }
        self.verify_identity(
            op.journal()
                .kind
                .backup()
                .ok_or(StoreError::BackupIdentityMismatch)?,
        )?;
        let unlock = recipient.map_or(
            Unlock::Seed(keys.backup_kek_seed.as_bytes()),
            Unlock::Recipient,
        );
        let staging = op.stage();
        self.stage(unlock, &staging, &ledger)?;
        drop(self.bytes);
        KmsStore::open_restored(
            &staging.join("state.redb"),
            keys,
            self.manifest.instance_uuid,
            op.journal().id,
            self.manifest.ledger_watermark,
            ledger,
        )
    }

    fn begin(
        &self,
        dir: &Path,
        expected: &BackupIdentity,
    ) -> Result<crate::install::Install, StoreError> {
        self.verify_identity(expected)?;
        let lock = kms_os::offline::InstanceLock::acquire(dir)?;
        for entry in std::fs::read_dir(dir)? {
            if entry?.file_name() != kms_os::offline::LOCK {
                return Err(StoreError::AlreadyExists(dir.display().to_string()));
            }
        }
        Ok(crate::install::Install::begin(
            lock,
            self.manifest.instance_uuid,
            crate::install::Kind::Extract {
                backup: expected.clone(),
            },
            None,
            false,
            false,
        )?)
    }

    fn restore(
        self,
        dir: &Path,
        keys: DerivedSubkeys,
        recipient: Option<&StoredKemSecret>,
        expected: &BackupIdentity,
        ledger_path: &Path,
    ) -> Result<(BackupManifest, KmsStore), StoreError> {
        self.verify_identity(expected)?;
        let manifest = self.manifest.clone();
        let ledger = InvocationLedger::open(ledger_path, manifest.instance_uuid, &keys)?;
        let mut op = self.begin(dir, expected)?;
        let staged = match self.stage_verified(&op, keys, recipient, Arc::clone(&ledger)) {
            Ok(store) => store,
            Err(error @ StoreError::SchemaMismatch { .. }) => return Err(error),
            Err(error) => {
                op.rollback()?;
                return Err(error);
            }
        };
        let keys = staged.into_subkeys();
        op.prepare()?;
        let generation = op.journal().id;
        op.publish(|target| {
            let uuid = KmsStore::verify_restored_offline(
                &target.join("state.redb"),
                &keys,
                generation,
                &ledger,
            )
            .map_err(std::io::Error::other)?;
            if uuid != manifest.instance_uuid {
                return Err(std::io::Error::other(
                    "installed database identity mismatch",
                ));
            }
            Ok(())
        })?;
        let lock = op.finish()?;
        let store = KmsStore::open_with_ledger(&lock.dir().join("state.redb"), keys, ledger)?;
        Ok((manifest, store))
    }
}

pub fn restore_encrypted_backup_verified(
    path: &Path,
    keys: DerivedSubkeys,
    dir: &Path,
    pin: Option<(AlgId, &[u8])>,
    expected: &BackupIdentity,
    ledger_path: &Path,
) -> Result<(BackupManifest, KmsStore), StoreError> {
    BackupReader::open(path, pin)?.restore(dir, keys, None, expected, ledger_path)
}

pub fn restore_encrypted_backup_pq_hpke_verified(
    path: &Path,
    secret: &StoredKemSecret,
    keys: DerivedSubkeys,
    dir: &Path,
    pin: Option<(AlgId, &[u8])>,
    expected: &BackupIdentity,
    ledger_path: &Path,
) -> Result<(BackupManifest, KmsStore), StoreError> {
    BackupReader::open(path, pin)?.restore(dir, keys, Some(secret), expected, ledger_path)
}

#[cfg(test)]
mod archive_interruption_tests {
    use super::*;
    use std::cell::Cell;
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};

    const CHILD_DIR: &str = "KMS_TEST_ARCHIVE_INTERRUPTION_DIR";
    const CHILD_STAGE: &str = "KMS_TEST_ARCHIVE_INTERRUPTION_STAGE";
    const READY: &str = "READY TO INTERRUPT ARCHIVE PUBLICATION";
    const TEST: &str =
        "backup::archive_interruption_tests::archive_publication_process_interruption";

    thread_local! {
        static PAUSE_AT: Cell<Option<&'static str>> = const { Cell::new(None) };
    }

    pub(super) fn pause(stage: &str) -> std::io::Result<()> {
        if PAUSE_AT.get() != Some(stage) {
            return Ok(());
        }
        println!("{READY}");
        std::io::stdout().flush()?;
        std::thread::sleep(std::time::Duration::from_secs(30));
        Err(std::io::Error::other("parent did not terminate writer"))
    }

    #[test]
    fn archive_publication_process_interruption() -> Result<(), Box<dyn std::error::Error>> {
        // The child and the offline reader share a synthetic MEK and instance ID.
        let instance = Uuid::from_u128(1);
        let mek = kms_os::LockedBuf::from_slice_copy(&[0x34; 32])?;
        let derive = || kms_core::derive_mek_subkeys(&mek, instance.as_bytes());
        if let Some(path) = std::env::var_os(CHILD_DIR) {
            let path = Path::new(&path);
            let stage = match std::env::var(CHILD_STAGE)?.as_str() {
                "staged" => "staged",
                "published" => "published",
                _ => return Err("invalid publication stage".into()),
            };
            PAUSE_AT.set(Some(stage));
            let db = path.join("state.redb");
            let store = KmsStore::open(&db, &path.join("invocation.redb"), derive()?)?;
            create_encrypted_backup_with_options(
                &store,
                &db,
                &path.join("sealed.mek"),
                &path.join("archives/backup.rkmsbak"),
                0,
                hex::encode([0; 48]),
                BackupOptions {
                    identity_dir: Some(&path.join("custody")),
                    ..BackupOptions::default()
                },
            )?;
            return Err("writer missed the publication stage".into());
        }

        for stage in ["staged", "published"] {
            let dir = tempfile::tempdir()?;
            let path = dir.path();
            kms_os::set_private_path_permissions(path, 0o700)?;
            let db = path.join("state.redb");
            let ledger = path.join("invocation.redb");
            let archives = path.join("archives");
            let custody = path.join("custody");
            let archive = archives.join("backup.rkmsbak");
            kms_os::offline::private_dir(&archives)?;
            kms_os::offline::private_dir(&custody)?;
            kms_os::offline::create_private(&path.join("sealed.mek"), b"synthetic seal")?;
            let store = KmsStore::create(&db, &ledger, instance, derive()?, "pq-hybrid")?;
            store.put_str_encrypted(T_POLICIES, "policies", "fixture", b"retained policy")?;
            drop(store);

            let mut child = Command::new(std::env::current_exe()?)
                .args([TEST, "--exact", "--nocapture"])
                .env(CHILD_DIR, path)
                .env(CHILD_STAGE, stage)
                .stdout(Stdio::piped())
                .spawn()?;
            let stdout = child.stdout.take().ok_or("missing child stdout")?;
            let ready = BufReader::new(stdout)
                .lines()
                .any(|line| line.is_ok_and(|line| line == READY));
            let termination = if ready { child.kill() } else { Ok(()) };
            let status = child.wait()?;
            assert!(ready, "writer never reached {stage}: {status}");
            termination?;
            assert!(!status.success());

            let store = KmsStore::open(&db, &ledger, derive()?)?;
            assert_eq!(store.backup_health(None, 24)?.status, "pending");
            drop(store);
            let mut receipts = std::fs::read_dir(&custody)?;
            let receipt = receipts.next().ok_or("missing origin custody file")??;
            assert!(receipts.next().is_none());
            let identity: BackupIdentity =
                serde_json::from_reader(std::fs::File::open(receipt.path())?)?;
            assert_eq!(
                receipt.file_name(),
                format!("{}.identity", identity.archive_sha384).as_str()
            );
            if stage == "staged" {
                assert!(!archive.try_exists()?);
                let mut staged = std::fs::read_dir(&archives)?;
                let candidate = staged.next().ok_or("missing staged archive")??;
                assert!(staged.next().is_none());
                BackupReader::open(&candidate.path(), None)?.verify_identity(&identity)?;
            } else {
                assert_eq!(std::fs::read_dir(&archives)?.count(), 1);
                let restored = path.join("restored");
                kms_os::offline::private_dir(&restored)?;
                let (_, store) = restore_encrypted_backup_verified(
                    &archive,
                    derive()?,
                    &restored,
                    None,
                    &identity,
                    &ledger,
                )?;
                assert_eq!(
                    store
                        .get_str_encrypted(T_POLICIES, "policies", "fixture")?
                        .ok_or("missing restored policy")?
                        .as_slice(),
                    b"retained policy"
                );
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod snapshot_tests {
    use super::*;

    #[test]
    #[ignore = "requires a disposable 512 MiB payload and its encrypted file"]
    fn near_cap_backup_payload_seals_and_opens_in_its_read_allocation()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        kms_os::set_private_path_permissions(dir.path(), 0o700)?;
        let snapshot = dir.path().join("synthetic.redb");
        let mut file = kms_os::offline::create_private_file(&snapshot)?;
        file.write_all(b"synthetic payload")?;
        file.set_len(MAX_BACKUP_DB_BYTES as u64)?;
        drop(file);

        let key = Aes256GcmKey::new(&[0x34; 32])?;
        let nonce = [0x45; AEAD_NONCE_LEN];
        let aad = b"synthetic backup header";
        let mut db = read_file_capped(&snapshot, MAX_BACKUP_DB_BYTES)?;
        let addr = db.as_ptr();
        let tag = key.seal_in_place(&nonce, aad, &mut db)?;
        assert_eq!(db.as_ptr(), addr);
        let encrypted = dir.path().join("payload-with-tag");
        let mut file = kms_os::offline::create_private_file(&encrypted)?;
        file.write_all(&db)?;
        file.write_all(&tag)?;
        drop(db);
        drop(file);

        let mut archive = read_file_capped(&encrypted, MAX_BACKUP_DB_BYTES + AEAD_TAG_LEN)?;
        let addr = archive.as_ptr();
        let plain = key.open_in_place(&nonce, aad, &mut archive)?;
        assert_eq!(plain.as_ptr(), addr);
        assert_eq!(plain.len(), MAX_BACKUP_DB_BYTES);
        assert!(plain.starts_with(b"synthetic payload"));
        assert_eq!(plain.last(), Some(&0));
        Ok(())
    }

    #[test]
    fn snapshot_capacity_is_enforced_before_exceeding_the_file_limit()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        kms_os::set_private_path_permissions(dir.path(), 0o700)?;
        let path = dir.path().join("state.redb");
        let instance = Uuid::new_v4();
        let mek = random_locked::<32>(true)?;
        let keys = kms_core::derive_mek_subkeys(&mek, instance.as_bytes())?;
        let store = KmsStore::create(
            &path,
            &path.with_extension("invocation.redb"),
            instance,
            keys,
            "pq-hybrid",
        )?;
        store.put_str_encrypted(T_POLICIES, "policies", "fixture", b"retained policy")?;
        let enough = 8 * 1024 * 1024;
        assert!(
            !snapshot_db_bytes(&store, dir.path(), enough, || Ok(()))?
                .0
                .is_empty()
        );
        assert!(matches!(
            snapshot_db_bytes(&store, dir.path(), 1, || Ok(())),
            Err(StoreError::BackupCapacity { limit_bytes: 1 })
        ));
        let names = std::fs::read_dir(dir.path())?.collect::<std::io::Result<Vec<_>>>()?;
        assert_eq!(names.len(), 2);
        assert!(names.iter().any(|entry| entry.path() == path));
        assert!(
            names
                .iter()
                .any(|entry| entry.path() == path.with_extension("invocation.redb"))
        );
        assert!(
            store
                .get_str_encrypted(T_POLICIES, "policies", "fixture")?
                .is_some()
        );
        Ok(())
    }

    #[test]
    fn backup_capacity_never_publishes_and_snapshot_allows_a_concurrent_commit()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        kms_os::set_private_path_permissions(dir.path(), 0o700)?;
        let db = dir.path().join("state.redb");
        let seal = dir.path().join("sealed.mek");
        let archive = dir.path().join("backup.rkmsbak");
        kms_os::offline::create_private(&seal, b"synthetic seal")?;
        let instance = Uuid::new_v4();
        let mek = random_locked::<32>(true)?;
        let derive = || kms_core::derive_mek_subkeys(&mek, instance.as_bytes());
        let store = Arc::new(KmsStore::create(
            &db,
            &db.with_extension("invocation.redb"),
            instance,
            derive()?,
            "pq-hybrid",
        )?);
        let put = |store: &KmsStore, value: &[u8]| {
            store.put_str_encrypted(T_POLICIES, "policies", "fixture", value)
        };
        let get = |store: &KmsStore| store.get_str_encrypted(T_POLICIES, "policies", "fixture");
        put(&store, b"before")?;
        let small_limit = snapshot_db_bytes(&store, dir.path(), MAX_BACKUP_DB_BYTES, || Ok(()))?
            .0
            .len();
        put(&store, &vec![0xA5; small_limit])?;
        let result = create_backup(
            &store,
            &db,
            &seal,
            &archive,
            0,
            hex::encode([0; 48]),
            BackupOptions::default(),
            |store, parent| snapshot_db_bytes(store, parent, small_limit, || Ok(())),
        );
        assert!(matches!(
            result,
            Err(StoreError::BackupCapacity { limit_bytes }) if limit_bytes == small_limit as u64
        ));
        assert!(!archive.exists());
        assert_eq!(std::fs::read_dir(dir.path())?.count(), 3);
        put(&store, b"before")?;

        let written = create_backup(
            &store,
            &db,
            &seal,
            &archive,
            0,
            hex::encode([0; 48]),
            BackupOptions::default(),
            |store_ref, parent| {
                snapshot_db_bytes(store_ref, parent, MAX_BACKUP_DB_BYTES, || {
                    let (tx, rx) = std::sync::mpsc::channel();
                    let live = store.clone();
                    std::thread::spawn(move || {
                        let result = live
                            .consume_aes_gcm_invocation(&[3; 16])
                            .and_then(|()| put(&live, b"after"));
                        let _ = tx.send(result);
                    });
                    rx.recv_timeout(std::time::Duration::from_secs(5))
                        .map_err(std::io::Error::other)?
                })
            },
        )?;
        assert_eq!(
            get(&store)?.ok_or("live value missing")?.as_slice(),
            b"after"
        );
        let live_watermark = store.read_ledger_watermark(&store.db().begin_read()?)?;
        assert_eq!(
            live_watermark.ledger_id,
            written.manifest.ledger_watermark.ledger_id
        );
        assert_eq!(
            live_watermark.reservation,
            written.manifest.ledger_watermark.reservation + 1
        );
        drop(store);
        let restored = tempfile::tempdir()?;
        kms_os::set_private_path_permissions(restored.path(), 0o700)?;
        let (_, recovered) = restore_encrypted_backup_verified(
            &archive,
            derive()?,
            restored.path(),
            None,
            &written.identity,
            &db.with_extension("invocation.redb"),
        )?;
        assert_eq!(
            get(&recovered)?.ok_or("snapshot value missing")?.as_slice(),
            b"before"
        );
        assert_eq!(
            recovered.read_ledger_watermark(&recovered.db().begin_read()?)?,
            live_watermark
        );
        Ok(())
    }

    #[test]
    fn backup_publication_race_keeps_destination_and_staged_identity()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        kms_os::set_private_path_permissions(dir.path(), 0o700)?;
        let db = dir.path().join("state.redb");
        let seal = dir.path().join("sealed.mek");
        let archive = dir.path().join("backup.rkmsbak");
        let custody = dir.path().join("custody");
        kms_os::offline::create_private(&seal, b"synthetic seal")?;
        kms_os::offline::private_dir(&custody)?;
        let instance = Uuid::new_v4();
        let mek = random_locked::<32>(true)?;
        let store = KmsStore::create(
            &db,
            &db.with_extension("invocation.redb"),
            instance,
            kms_core::derive_mek_subkeys(&mek, instance.as_bytes())?,
            "pq-hybrid",
        )?;
        let result = create_backup(
            &store,
            &db,
            &seal,
            &archive,
            0,
            hex::encode([0; 48]),
            BackupOptions {
                identity_dir: Some(&custody),
                ..BackupOptions::default()
            },
            |store, parent| {
                kms_os::offline::create_private(&archive, b"won publication race")?;
                snapshot_db_bytes(store, parent, MAX_BACKUP_DB_BYTES, || Ok(()))
            },
        );
        assert!(matches!(result, Err(StoreError::BackupPending(_))));
        assert_eq!(std::fs::read(&archive)?, b"won publication race");
        assert_eq!(std::fs::read_dir(&custody)?.count(), 1);
        assert_eq!(store.backup_health(None, 24)?.status, "pending");
        Ok(())
    }

    #[test]
    #[ignore = "writes more than 512 MiB of synthetic state"]
    fn production_backup_over_capacity_leaves_no_archive() -> Result<(), Box<dyn std::error::Error>>
    {
        let dir = tempfile::tempdir()?;
        kms_os::set_private_path_permissions(dir.path(), 0o700)?;
        let db = dir.path().join("state.redb");
        let seal = dir.path().join("sealed.mek");
        let archive = dir.path().join("backup.rkmsbak");
        kms_os::offline::create_private(&seal, b"synthetic seal")?;
        let instance = Uuid::new_v4();
        let mek = random_locked::<32>(true)?;
        let store = KmsStore::create(
            &db,
            &db.with_extension("invocation.redb"),
            instance,
            kms_core::derive_mek_subkeys(&mek, instance.as_bytes())?,
            "pq-hybrid",
        )?;
        let row = vec![0xA5; 1024 * 1024];
        for index in 0..=MAX_BACKUP_DB_BYTES / row.len() {
            store.put_str_encrypted(
                T_POLICIES,
                "policies",
                &format!("fixture-{index:04}"),
                &row,
            )?;
        }
        let result = create_encrypted_backup_with_options(
            &store,
            &db,
            &seal,
            &archive,
            0,
            hex::encode([0; 48]),
            BackupOptions::default(),
        );
        assert!(matches!(
            result,
            Err(StoreError::BackupCapacity {
                limit_bytes: 536_870_912,
            })
        ));
        assert!(!archive.exists());
        assert_eq!(std::fs::read_dir(dir.path())?.count(), 3);
        store.put_str_encrypted(T_POLICIES, "policies", "live", b"after capacity error")?;
        assert!(
            store
                .get_str_encrypted(T_POLICIES, "policies", "live")?
                .is_some()
        );
        Ok(())
    }

    #[test]
    fn production_snapshot_backend_rejects_growth_past_512_mib() -> Result<(), std::io::Error> {
        let file = tempfile::tempfile()?;
        let observed = file.try_clone()?;
        let capacity_reached = Arc::new(AtomicBool::new(false));
        let backend = SnapshotBackend {
            file: FileBackend::new(file),
            limit: MAX_BACKUP_DB_BYTES as u64,
            capacity_reached: capacity_reached.clone(),
        };
        let boundary = 512 * 1024 * 1024;
        assert!(backend.check_end(Some(boundary)).is_ok());
        assert!(backend.set_len(boundary + 1).is_err());
        assert!(backend.write(boundary, &[0]).is_err());
        assert!(capacity_reached.load(Ordering::Relaxed));
        assert_eq!(observed.metadata()?.len(), 0);
        Ok(())
    }
}
