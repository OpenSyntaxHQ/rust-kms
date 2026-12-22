use std::io::{Read, Write};
use std::path::Path;

use kms_core::{
    AEAD_NONCE_LEN, AlgId, DerivedSubkeys, EncryptionContext, KmsEnvelopeV1, StoredKemSecret,
    StoredSigningSecret, aes256_gcm_open_raw, aes256_gcm_seal_raw, ct_eq, fill_random,
    hkdf_sha384_locked, hpke_open_secret, hpke_seal_to_public, random_locked, sha384, sign_message,
    verify_signature,
};
use redb::{
    Database, Key, ReadTransaction, ReadableDatabase, ReadableTable, TableDefinition, Value,
    WriteTransaction,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::schema::{
    META_LAST_CREATED_BACKUP, META_LAST_VERIFIED_BACKUP, SCHEMA_VERSION, T_ALIASES, T_KEY_VERSIONS,
    T_KEYS, T_KV_SECRETS, T_LEASES, T_META, T_POLICIES, T_USAGE_INDEX, T_USED_NONCES,
};
use crate::store::{KmsStore, StoreError};

/// Legacy JSON-framed backup magic retained for identification.
pub const BACKUP_MAGIC: [u8; 8] = *b"RKMSBAK1";
/// Binary-framed backup bundle magic exposing `sealed.mek` in the authenticated outer header
/// (resolving Drill A chicken-and-egg recovery) and encrypting raw `db_bytes` without JSON bloat.
pub const BACKUP_MAGIC_V2: [u8; 8] = *b"RKMSBAK2";

pub const BACKUP_MODE_MEK_SEED: &str = "mek-seed";
pub const BACKUP_MODE_PQ_HPKE: &str = "pq-hpke";

const MAX_MANIFEST_LEN: usize = 64 * 1024;
const MAX_SEALED_MEK_LEN: usize = 1024 * 1024;
const MAX_WRAPPED_CEK_LEN: usize = 16 * 1024;
const MAX_SIG_LEN: usize = 16 * 1024;
const MAX_BACKUP_DB_BYTES: usize = 512 * 1024 * 1024;

fn default_backup_mode() -> String {
    BACKUP_MODE_MEK_SEED.to_string()
}

/// Authenticated backup manifest embedded in `.rkmsbak`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupManifest {
    pub instance_uuid: Uuid,
    pub schema_version: u32,
    pub created_at_unix: u64,
    pub audit_seq: u64,
    pub audit_tip_hash: String,
    pub db_sha384: String,
    pub sealed_mek_sha384: String,
    #[serde(default = "default_backup_mode")]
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
    #[serde(default)]
    pub audit_hmac_enabled: bool,
}

type HeaderSignFn<'a> = Box<dyn FnOnce(&[u8]) -> Result<Vec<u8>, StoreError> + 'a>;

/// Non-exportable header-signing callback allowing callers (such as `KeyManager`) to sign the
/// authenticated `RKMSBAK2` outer header prefix without exposing private key material.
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

struct ParsedBackupV2<'a> {
    manifest: BackupManifest,
    sealed_mek_bytes: &'a [u8],
    wrapped_cek_bytes: &'a [u8],
    signed_prefix: &'a [u8],
    sig_bytes: &'a [u8],
    aad_bytes: &'a [u8],
    nonce: [u8; AEAD_NONCE_LEN],
    ct_bytes: &'a [u8],
}

fn read_file_capped(path: &Path, max_bytes: usize) -> Result<Vec<u8>, StoreError> {
    #[cfg(unix)]
    let file = kms_os::open_file_nofollow(path, std::fs::OpenOptions::new().read(true))
        .map_err(|e| StoreError::Io(std::io::Error::other(e.to_string())))?;
    #[cfg(not(unix))]
    let file = std::fs::File::open(path)?;

    let len = usize::try_from(file.metadata()?.len())
        .map_err(|_| StoreError::Io(std::io::Error::other("file size overflows usize")))?;
    if len > max_bytes {
        return Err(StoreError::Io(std::io::Error::other(format!(
            "file `{}` exceeds max backup cap ({max_bytes} bytes)",
            path.display()
        ))));
    }
    let mut buf = Vec::with_capacity(len);
    file.take(max_bytes as u64 + 1).read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(StoreError::Io(std::io::Error::other(format!(
            "file `{}` grew beyond max backup cap ({max_bytes} bytes)",
            path.display()
        ))));
    }
    Ok(buf)
}

fn sync_dir(dir: &Path) -> Result<(), StoreError> {
    #[cfg(unix)]
    {
        if let Ok(d) = std::fs::File::open(dir) {
            d.sync_all()?;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    Ok(())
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
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        let mut f = {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
            kms_os::open_file_nofollow(&tmp, &mut opts)
                .map_err(|e| StoreError::Io(std::io::Error::other(e.to_string())))?
        };
        #[cfg(not(unix))]
        let mut f = opts.open(&tmp)?;

        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        #[cfg(target_os = "windows")]
        kms_os::set_private_path_permissions(&tmp, 0o600)
            .map_err(|e| StoreError::Io(std::io::Error::other(e.to_string())))?;
        #[cfg(unix)]
        {
            // hard_link atomically refuses to overwrite any pre-existing target file.
            std::fs::hard_link(&tmp, path)?;
            std::fs::remove_file(&tmp)?;
        }
        #[cfg(not(unix))]
        {
            if std::fs::symlink_metadata(path).is_ok() {
                return Err(StoreError::AlreadyExists(path.display().to_string()));
            }
            std::fs::rename(&tmp, path)?;
        }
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

fn read_exact_capped<R: Read>(
    reader: &mut R,
    len: usize,
    label: &str,
) -> Result<Vec<u8>, StoreError> {
    let mut buf = vec![0u8; len];
    reader
        .read_exact(&mut buf)
        .map_err(|e| StoreError::MetaMacMismatch(format!("truncated {label}: {e}")))?;
    Ok(buf)
}

fn read_stream_u32_be<R: Read>(
    reader: &mut R,
    max_len: usize,
    label: &str,
) -> Result<usize, StoreError> {
    let mut b = [0u8; 4];
    reader
        .read_exact(&mut b)
        .map_err(|e| StoreError::MetaMacMismatch(format!("truncated {label} length: {e}")))?;
    let val = u32::from_be_bytes(b) as usize;
    if val > max_len {
        return Err(StoreError::MetaMacMismatch(format!(
            "{label} exceeds cap ({max_len} bytes)"
        )));
    }
    Ok(val)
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

fn parse_backup_v2(raw: &[u8]) -> Result<ParsedBackupV2<'_>, StoreError> {
    if raw.len() < 8 + 4 + 4 + 4 + 4 + AEAD_NONCE_LEN + 8 {
        return Err(StoreError::MetaMacMismatch(
            "truncated backup bundle".into(),
        ));
    }
    if raw[0..8] != BACKUP_MAGIC_V2 {
        return Err(StoreError::MetaMacMismatch(
            "unsupported backup magic (expected RKMSBAK2)".into(),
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
    Ok(ParsedBackupV2 {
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
    parsed: &ParsedBackupV2<'_>,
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
        .insert("purpose", "rkmsbak-v2")
        .insert("instance_uuid", instance_uuid.to_string())
        .insert("backup_mode", BACKUP_MODE_PQ_HPKE)
}

fn derive_backup_enc_key(
    backup_kek_seed: &[u8; 32],
    manifest: &BackupManifest,
) -> Result<kms_os::LockedBuf<32>, StoreError> {
    match &manifest.hkdf_salt_hex {
        Some(salt_hex) => {
            let salt = hex::decode(salt_hex)
                .map_err(|_| StoreError::MetaMacMismatch("invalid backup hkdf_salt_hex".into()))?;
            if salt.len() != 32 {
                return Err(StoreError::MetaMacMismatch(
                    "backup hkdf_salt_hex must decode to 32 bytes".into(),
                ));
            }
            Ok(hkdf_sha384_locked::<32>(
                backup_kek_seed,
                &salt,
                b"rust-kms-backup-v2-key",
                true,
            )?)
        }
        None => kms_os::LockedBuf::<32>::from_slice_secret_mem(backup_kek_seed)
            .map_err(|e| StoreError::Io(std::io::Error::other(e.to_string()))),
    }
}

/// Extracts `(manifest, sealed_mek_bytes)` by streaming only the `RKMSBAK2` outer header
/// **without** loading the entire encrypted database into RAM, optionally verifying the
/// manifest signature **before** any caller runs KDF/TPM unseal on `sealed_mek_bytes`.
pub fn read_backup_sealed_mek_verified(
    backup_path: &Path,
    verify_signing_pubkey: Option<(AlgId, &[u8])>,
) -> Result<(BackupManifest, Vec<u8>), StoreError> {
    #[cfg(unix)]
    let mut file = kms_os::open_file_nofollow(backup_path, std::fs::OpenOptions::new().read(true))
        .map_err(|e| StoreError::Io(std::io::Error::other(e.to_string())))?;
    #[cfg(not(unix))]
    let mut file = std::fs::File::open(backup_path)?;

    let mut magic = [0u8; 8];
    file.read_exact(&mut magic)
        .map_err(|_| StoreError::MetaMacMismatch("truncated backup bundle".into()))?;
    if magic != BACKUP_MAGIC_V2 {
        return Err(StoreError::MetaMacMismatch(
            "unsupported backup magic (expected RKMSBAK2)".into(),
        ));
    }
    let m_len = read_stream_u32_be(&mut file, MAX_MANIFEST_LEN, "manifest")?;
    let manifest_bytes = read_exact_capped(&mut file, m_len, "manifest")?;
    let sm_len = read_stream_u32_be(&mut file, MAX_SEALED_MEK_LEN, "sealed_mek")?;
    let sealed_mek_bytes = read_exact_capped(&mut file, sm_len, "sealed_mek")?;
    let wc_len = read_stream_u32_be(&mut file, MAX_WRAPPED_CEK_LEN, "wrapped_cek")?;
    let wrapped_cek_bytes = read_exact_capped(&mut file, wc_len, "wrapped_cek")?;
    let sig_len = read_stream_u32_be(&mut file, MAX_SIG_LEN, "signature")?;
    let sig_bytes = read_exact_capped(&mut file, sig_len, "signature")?;

    let manifest: BackupManifest = serde_json::from_slice(&manifest_bytes)?;
    if manifest.schema_version != SCHEMA_VERSION {
        return Err(StoreError::SchemaMismatch {
            found: manifest.schema_version,
            expected: SCHEMA_VERSION,
        });
    }
    if !ct_eq(
        hex::encode(sha384(&sealed_mek_bytes)).as_bytes(),
        manifest.sealed_mek_sha384.as_bytes(),
    ) {
        return Err(StoreError::MetaMacMismatch(
            "outer sealed_mek SHA-384 mismatch".into(),
        ));
    }
    if verify_signing_pubkey.is_some() || manifest.manifest_sig_alg.is_some() {
        let mut signed_prefix = Vec::with_capacity(
            8 + 4 + manifest_bytes.len() + 4 + sealed_mek_bytes.len() + 4 + wrapped_cek_bytes.len(),
        );
        signed_prefix.extend_from_slice(&BACKUP_MAGIC_V2);
        signed_prefix.extend_from_slice(&(m_len as u32).to_be_bytes());
        signed_prefix.extend_from_slice(&manifest_bytes);
        signed_prefix.extend_from_slice(&(sm_len as u32).to_be_bytes());
        signed_prefix.extend_from_slice(&sealed_mek_bytes);
        signed_prefix.extend_from_slice(&(wc_len as u32).to_be_bytes());
        signed_prefix.extend_from_slice(&wrapped_cek_bytes);
        let parsed = ParsedBackupV2 {
            manifest: manifest.clone(),
            sealed_mek_bytes: &sealed_mek_bytes,
            wrapped_cek_bytes: &wrapped_cek_bytes,
            signed_prefix: &signed_prefix,
            sig_bytes: &sig_bytes,
            aad_bytes: &[],
            nonce: [0u8; AEAD_NONCE_LEN],
            ct_bytes: &[],
        };
        verify_manifest_signature(&parsed, verify_signing_pubkey)?;
    }
    Ok((manifest, sealed_mek_bytes))
}

/// Backward-compatible wrapper reading `(manifest, sealed_mek_bytes)` without a signature pin.
pub fn read_backup_sealed_mek(backup_path: &Path) -> Result<(BackupManifest, Vec<u8>), StoreError> {
    read_backup_sealed_mek_verified(backup_path, None)
}

/// Creates an atomic, binary-framed, AES-256-GCM-encrypted `RKMSBAK2` backup bundle using
/// `backup_kek_seed` (backward-compatible entry point).
#[allow(clippy::too_many_arguments)]
pub fn create_encrypted_backup(
    store: &KmsStore,
    db_path: &Path,
    sealed_mek_path: &Path,
    output_path: &Path,
    audit_seq: u64,
    audit_tip_hash: String,
) -> Result<BackupManifest, StoreError> {
    create_encrypted_backup_with_options(
        store,
        db_path,
        sealed_mek_path,
        output_path,
        audit_seq,
        audit_tip_hash,
        BackupOptions::default(),
    )
}

struct TempSnapGuard(std::path::PathBuf);

impl Drop for TempSnapGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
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

/// Copies a consistent committed MVCC snapshot into a fresh temp `redb` file, closes it
/// (releasing Windows `LockFileEx` locks), reads the raw bytes, and deletes the temp file.
/// This avoids OS Error 33 (`ERROR_LOCK_VIOLATION`) on Windows and compacts out dead pages.
fn snapshot_db_bytes(store: &KmsStore, snap_parent: &Path) -> Result<Vec<u8>, StoreError> {
    let snap_path = snap_parent.join(format!(".rust-kms-snap-{}.redb", Uuid::new_v4()));
    let _guard = TempSnapGuard(snap_path.clone());
    {
        let _write_lock = store.db().begin_write()?;
        let rtxn = store.db().begin_read()?;
        let snap_db = Database::create(&snap_path)?;
        let wtxn = snap_db.begin_write()?;
        copy_table(&rtxn, &wtxn, T_META)?;
        copy_table(&rtxn, &wtxn, T_KEYS)?;
        copy_table(&rtxn, &wtxn, T_KEY_VERSIONS)?;
        copy_table(&rtxn, &wtxn, T_ALIASES)?;
        copy_table(&rtxn, &wtxn, T_USAGE_INDEX)?;
        copy_table(&rtxn, &wtxn, T_POLICIES)?;
        copy_table(&rtxn, &wtxn, T_LEASES)?;
        copy_table(&rtxn, &wtxn, T_KV_SECRETS)?;
        copy_table(&rtxn, &wtxn, T_USED_NONCES)?;
        wtxn.commit()?;
        drop(rtxn);
        snap_db.close()?;
    }
    read_file_capped(&snap_path, MAX_BACKUP_DB_BYTES)
}

/// Creates a `RKMSBAK2` encrypted backup supporting offline PQ-HPKE recipient encryption and
/// optional `ML-DSA-65` manifest signing. Snapshots committed state via an MVCC read transaction
/// while holding the `redb` write lock so concurrent writers cannot tear the snapshot and Windows
/// `LockFileEx` locks do not block reads.
#[allow(clippy::too_many_arguments)]
pub fn create_encrypted_backup_with_options(
    store: &KmsStore,
    db_path: &Path,
    sealed_mek_path: &Path,
    output_path: &Path,
    audit_seq: u64,
    audit_tip_hash: String,
    options: BackupOptions<'_>,
) -> Result<BackupManifest, StoreError> {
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
    if let Ok(meta) = std::fs::symlink_metadata(output_path)
        && meta.file_type().is_symlink()
    {
        return Err(StoreError::Io(std::io::Error::other(
            "refusing to overwrite symlink backup output path",
        )));
    }
    let snap_parent = output_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .or_else(|| db_path.parent().filter(|p| !p.as_os_str().is_empty()))
        .unwrap_or_else(|| Path::new("."));
    let db_bytes = snapshot_db_bytes(store, snap_parent)?;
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
    header.extend_from_slice(&BACKUP_MAGIC_V2);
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
    let derived_key = match &cek_opt {
        Some(cek) => kms_os::LockedBuf::<32>::from_slice_secret_mem(cek.as_bytes())
            .map_err(|e| StoreError::Io(std::io::Error::other(e.to_string())))?,
        None => derive_backup_enc_key(store.subkeys().backup_kek_seed.as_bytes(), &manifest)?,
    };
    let ct = aes256_gcm_seal_raw(derived_key.as_bytes(), &nonce, &header, &db_bytes)?;
    let ct_len = u64::try_from(ct.len())
        .map_err(|_| StoreError::Io(std::io::Error::other("backup payload too large")))?;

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
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        let mut f = {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
            kms_os::open_file_nofollow(&tmp, &mut opts)
                .map_err(|e| StoreError::Io(std::io::Error::other(e.to_string())))?
        };
        #[cfg(not(unix))]
        let mut f = opts.open(&tmp)?;

        f.write_all(&header)?;
        f.write_all(&nonce)?;
        f.write_all(&ct_len.to_be_bytes())?;
        f.write_all(&ct)?;
        f.sync_all()?;
        drop(f);
        #[cfg(target_os = "windows")]
        kms_os::set_private_path_permissions(&tmp, 0o600)
            .map_err(|e| StoreError::Io(std::io::Error::other(e.to_string())))?;
        // SEC-17: refuse overwriting an existing backup file atomically via hard_link.
        std::fs::hard_link(&tmp, output_path)?;
        let _ = std::fs::remove_file(&tmp);
        sync_dir(parent)?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    write_res?;

    store.put_meta(META_LAST_CREATED_BACKUP, &now.to_be_bytes())?;
    Ok(manifest)
}

fn create_staging_dir(target_dir: &Path) -> Result<std::path::PathBuf, StoreError> {
    let staging = target_dir.join(format!(".restore-staging-{}", Uuid::new_v4()));
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().mode(0o700).create(&staging)?;
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir(&staging)?;
        if let Err(e) = kms_os::set_private_path_permissions(&staging, 0o700) {
            let _ = std::fs::remove_dir(&staging);
            return Err(StoreError::Io(std::io::Error::other(e.to_string())));
        }
    }
    Ok(staging)
}

fn commit_staging_to_empty_target(staging: &Path, target_dir: &Path) -> Result<(), StoreError> {
    let pairs = [
        (staging.join("state.redb"), target_dir.join("state.redb")),
        (staging.join("sealed.mek"), target_dir.join("sealed.mek")),
    ];
    let mut placed = Vec::new();
    let res = (|| -> Result<(), StoreError> {
        for (src, dst) in &pairs {
            #[cfg(unix)]
            {
                std::fs::hard_link(src, dst)?;
                placed.push(dst.clone());
            }
            #[cfg(not(unix))]
            {
                if std::fs::symlink_metadata(dst).is_ok() {
                    return Err(StoreError::AlreadyExists(dst.display().to_string()));
                }
                std::fs::rename(src, dst)?;
                placed.push(dst.clone());
            }
        }
        sync_dir(target_dir)?;
        Ok(())
    })();
    if res.is_err() {
        for dst in placed {
            let _ = std::fs::remove_file(dst);
        }
    }
    res
}

fn stage_restore_files(
    parsed: &ParsedBackupV2<'_>,
    db_bytes: &[u8],
    staging_dir: &Path,
) -> Result<(), StoreError> {
    if !ct_eq(
        hex::encode(sha384(db_bytes)).as_bytes(),
        parsed.manifest.db_sha384.as_bytes(),
    ) || !ct_eq(
        hex::encode(sha384(parsed.sealed_mek_bytes)).as_bytes(),
        parsed.manifest.sealed_mek_sha384.as_bytes(),
    ) {
        return Err(StoreError::MetaMacMismatch(
            "backup payload SHA-384 mismatch".into(),
        ));
    }
    write_file_atomic_exclusive(&staging_dir.join("state.redb"), db_bytes)?;
    write_file_atomic_exclusive(&staging_dir.join("sealed.mek"), parsed.sealed_mek_bytes)?;
    Ok(())
}

/// Decrypts and verifies a `mek-seed` `RKMSBAK2` backup bundle into an empty non-symlink `0700`
/// `target_dir` via a `0700` staging directory.
pub fn restore_encrypted_backup(
    backup_path: &Path,
    backup_kek_seed: &[u8; 32],
    target_dir: &Path,
) -> Result<BackupManifest, StoreError> {
    kms_os::verify_private_directory(target_dir)
        .map_err(|e| StoreError::Io(std::io::Error::other(e.to_string())))?;
    ensure_dir_empty(target_dir)?;

    let raw = read_file_capped(
        backup_path,
        MAX_BACKUP_DB_BYTES
            + MAX_MANIFEST_LEN
            + MAX_SEALED_MEK_LEN
            + MAX_WRAPPED_CEK_LEN
            + MAX_SIG_LEN
            + 1024,
    )?;
    let parsed = parse_backup_v2(&raw)?;
    if parsed.manifest.schema_version != SCHEMA_VERSION {
        return Err(StoreError::SchemaMismatch {
            found: parsed.manifest.schema_version,
            expected: SCHEMA_VERSION,
        });
    }
    if parsed.manifest.backup_mode != BACKUP_MODE_MEK_SEED {
        return Err(StoreError::MetaMacMismatch(format!(
            "backup mode `{}` requires PQ-HPKE restore",
            parsed.manifest.backup_mode
        )));
    }
    verify_manifest_signature(&parsed, None)?;
    let enc_key = derive_backup_enc_key(backup_kek_seed, &parsed.manifest)?;
    let plain = aes256_gcm_open_raw(
        enc_key.as_bytes(),
        &parsed.nonce,
        parsed.aad_bytes,
        parsed.ct_bytes,
    )?;
    let staging = create_staging_dir(target_dir)?;
    let res = (|| -> Result<(), StoreError> {
        stage_restore_files(&parsed, plain.as_slice(), &staging)?;
        commit_staging_to_empty_target(&staging, target_dir)?;
        Ok(())
    })();
    let _ = std::fs::remove_dir_all(&staging);
    res?;
    Ok(parsed.manifest)
}

/// Restores a `mek-seed` `RKMSBAK2` backup into a sibling/child `0700` staging directory,
/// verifies `KmsStore::open` + `check_integrity()`, commits into the verified-empty `target_dir`
/// only after verification passes, and updates `META_LAST_VERIFIED_BACKUP`.
pub fn restore_encrypted_backup_verified(
    backup_path: &Path,
    subkeys: DerivedSubkeys,
    target_dir: &Path,
    verify_signing_pubkey: Option<(AlgId, &[u8])>,
) -> Result<(BackupManifest, KmsStore), StoreError> {
    kms_os::verify_private_directory(target_dir)
        .map_err(|e| StoreError::Io(std::io::Error::other(e.to_string())))?;
    ensure_dir_empty(target_dir)?;

    let raw = read_file_capped(
        backup_path,
        MAX_BACKUP_DB_BYTES
            + MAX_MANIFEST_LEN
            + MAX_SEALED_MEK_LEN
            + MAX_WRAPPED_CEK_LEN
            + MAX_SIG_LEN
            + 1024,
    )?;
    let parsed = parse_backup_v2(&raw)?;
    if parsed.manifest.schema_version != SCHEMA_VERSION {
        return Err(StoreError::SchemaMismatch {
            found: parsed.manifest.schema_version,
            expected: SCHEMA_VERSION,
        });
    }
    if parsed.manifest.backup_mode != BACKUP_MODE_MEK_SEED {
        return Err(StoreError::MetaMacMismatch(format!(
            "backup mode `{}` requires PQ-HPKE restore",
            parsed.manifest.backup_mode
        )));
    }
    verify_manifest_signature(&parsed, verify_signing_pubkey)?;
    let enc_key = derive_backup_enc_key(subkeys.backup_kek_seed.as_bytes(), &parsed.manifest)?;
    let plain = aes256_gcm_open_raw(
        enc_key.as_bytes(),
        &parsed.nonce,
        parsed.aad_bytes,
        parsed.ct_bytes,
    )?;
    let staging = create_staging_dir(target_dir)?;
    let store_res = (|| -> Result<KmsStore, StoreError> {
        stage_restore_files(&parsed, plain.as_slice(), &staging)?;
        let mut staged_store = KmsStore::open(&staging.join("state.redb"), subkeys)?;
        if parsed.manifest.instance_uuid != staged_store.instance_uuid() {
            return Err(StoreError::MetaMacMismatch(
                "backup manifest instance_uuid does not match database".into(),
            ));
        }
        if !staged_store.check_integrity()? {
            return Err(StoreError::MetaMacMismatch(
                "restored database failed redb integrity check".into(),
            ));
        }
        let now = kms_os::unix_now_secs();
        staged_store.put_meta(META_LAST_VERIFIED_BACKUP, &now.to_be_bytes())?;
        let kept_subkeys = staged_store.into_subkeys();
        commit_staging_to_empty_target(&staging, target_dir)?;
        KmsStore::open(&target_dir.join("state.redb"), kept_subkeys)
    })();
    let _ = std::fs::remove_dir_all(&staging);
    Ok((parsed.manifest, store_res?))
}

/// Restores a `pq-hpke` `RKMSBAK2` backup using the offline recipient's KEM private key into an
/// empty non-symlink `0700` `target_dir` via a `0700` staging directory.
pub fn restore_encrypted_backup_pq_hpke(
    backup_path: &Path,
    recipient_kem: &StoredKemSecret,
    target_dir: &Path,
    verify_signing_pubkey: Option<(AlgId, &[u8])>,
) -> Result<BackupManifest, StoreError> {
    kms_os::verify_private_directory(target_dir)
        .map_err(|e| StoreError::Io(std::io::Error::other(e.to_string())))?;
    ensure_dir_empty(target_dir)?;

    let raw = read_file_capped(
        backup_path,
        MAX_BACKUP_DB_BYTES
            + MAX_MANIFEST_LEN
            + MAX_SEALED_MEK_LEN
            + MAX_WRAPPED_CEK_LEN
            + MAX_SIG_LEN
            + 1024,
    )?;
    let parsed = parse_backup_v2(&raw)?;
    if parsed.manifest.schema_version != SCHEMA_VERSION {
        return Err(StoreError::SchemaMismatch {
            found: parsed.manifest.schema_version,
            expected: SCHEMA_VERSION,
        });
    }
    if parsed.manifest.backup_mode != BACKUP_MODE_PQ_HPKE {
        return Err(StoreError::MetaMacMismatch(format!(
            "backup mode `{}` is not pq-hpke",
            parsed.manifest.backup_mode
        )));
    }
    if parsed.manifest.recipient_kem_alg.as_deref() != Some(recipient_kem.alg_id.as_str()) {
        return Err(StoreError::MetaMacMismatch(
            "backup recipient_kem_alg mismatch".into(),
        ));
    }
    verify_manifest_signature(&parsed, verify_signing_pubkey)?;

    let env = KmsEnvelopeV1::decode(parsed.wrapped_cek_bytes)?;
    let ctx = hpke_backup_context(parsed.manifest.instance_uuid);
    let cek_vec = hpke_open_secret(recipient_kem, &env, &ctx, None)?;
    let cek: [u8; 32] = cek_vec
        .as_slice()
        .try_into()
        .map_err(|_| StoreError::MetaMacMismatch("unwrapped backup CEK length != 32".into()))?;
    let plain = aes256_gcm_open_raw(&cek, &parsed.nonce, parsed.aad_bytes, parsed.ct_bytes)?;
    let staging = create_staging_dir(target_dir)?;
    let res = (|| -> Result<(), StoreError> {
        stage_restore_files(&parsed, plain.as_slice(), &staging)?;
        commit_staging_to_empty_target(&staging, target_dir)?;
        Ok(())
    })();
    let _ = std::fs::remove_dir_all(&staging);
    res?;
    Ok(parsed.manifest)
}

/// Restores a `pq-hpke` `RKMSBAK2` backup via a `0700` staging directory, verifies
/// `KmsStore::open` + `check_integrity()`, commits into the verified-empty `target_dir` only
/// after verification succeeds, and updates `META_LAST_VERIFIED_BACKUP`.
pub fn restore_encrypted_backup_pq_hpke_verified(
    backup_path: &Path,
    recipient_kem: &StoredKemSecret,
    subkeys: DerivedSubkeys,
    target_dir: &Path,
    verify_signing_pubkey: Option<(AlgId, &[u8])>,
) -> Result<(BackupManifest, KmsStore), StoreError> {
    kms_os::verify_private_directory(target_dir)
        .map_err(|e| StoreError::Io(std::io::Error::other(e.to_string())))?;
    ensure_dir_empty(target_dir)?;

    let raw = read_file_capped(
        backup_path,
        MAX_BACKUP_DB_BYTES
            + MAX_MANIFEST_LEN
            + MAX_SEALED_MEK_LEN
            + MAX_WRAPPED_CEK_LEN
            + MAX_SIG_LEN
            + 1024,
    )?;
    let parsed = parse_backup_v2(&raw)?;
    if parsed.manifest.schema_version != SCHEMA_VERSION {
        return Err(StoreError::SchemaMismatch {
            found: parsed.manifest.schema_version,
            expected: SCHEMA_VERSION,
        });
    }
    if parsed.manifest.backup_mode != BACKUP_MODE_PQ_HPKE {
        return Err(StoreError::MetaMacMismatch(format!(
            "backup mode `{}` is not pq-hpke",
            parsed.manifest.backup_mode
        )));
    }
    if parsed.manifest.recipient_kem_alg.as_deref() != Some(recipient_kem.alg_id.as_str()) {
        return Err(StoreError::MetaMacMismatch(
            "backup recipient_kem_alg mismatch".into(),
        ));
    }
    verify_manifest_signature(&parsed, verify_signing_pubkey)?;

    let env = KmsEnvelopeV1::decode(parsed.wrapped_cek_bytes)?;
    let ctx = hpke_backup_context(parsed.manifest.instance_uuid);
    let cek_vec = hpke_open_secret(recipient_kem, &env, &ctx, None)?;
    let cek: [u8; 32] = cek_vec
        .as_slice()
        .try_into()
        .map_err(|_| StoreError::MetaMacMismatch("unwrapped backup CEK length != 32".into()))?;
    let plain = aes256_gcm_open_raw(&cek, &parsed.nonce, parsed.aad_bytes, parsed.ct_bytes)?;

    let staging = create_staging_dir(target_dir)?;
    let store_res = (|| -> Result<KmsStore, StoreError> {
        stage_restore_files(&parsed, plain.as_slice(), &staging)?;
        let mut staged_store = KmsStore::open(&staging.join("state.redb"), subkeys)?;
        if parsed.manifest.instance_uuid != staged_store.instance_uuid() {
            return Err(StoreError::MetaMacMismatch(
                "backup manifest instance_uuid does not match database".into(),
            ));
        }
        if !staged_store.check_integrity()? {
            return Err(StoreError::MetaMacMismatch(
                "restored database failed redb integrity check".into(),
            ));
        }
        let now = kms_os::unix_now_secs();
        staged_store.put_meta(META_LAST_VERIFIED_BACKUP, &now.to_be_bytes())?;
        let kept_subkeys = staged_store.into_subkeys();
        commit_staging_to_empty_target(&staging, target_dir)?;
        KmsStore::open(&target_dir.join("state.redb"), kept_subkeys)
    })();
    let _ = std::fs::remove_dir_all(&staging);
    Ok((parsed.manifest, store_res?))
}
