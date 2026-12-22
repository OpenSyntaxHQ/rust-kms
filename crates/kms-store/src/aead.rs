use kms_core::{
    AEAD_NONCE_LEN, AEAD_TAG_LEN, Aes256GcmKey, aes256_gcm_open_raw, aes256_gcm_seal_raw,
    fill_random,
};
use zeroize::Zeroizing;

use crate::schema::SCHEMA_VERSION;

/// On-disk record encryption blob version.
pub const RECORD_BLOB_VERSION: u8 = 0x01;
const RECORD_AAD_DOMAIN: &[u8] = b"rust-kms-store-v1";
const HEADER_LEN: usize = 1 + 8 + AEAD_NONCE_LEN; // version + epoch + nonce

/// Constructs deterministic Associated Authenticated Data binding every record to its exact
/// KMS instance, explicit schema version, table name, encoded key, and monotonic write epoch.
pub fn build_record_aad_v(
    schema_version: u32,
    instance_uuid: &[u8; 16],
    table_name: &str,
    encoded_key: &[u8],
    record_epoch: u64,
) -> Result<Vec<u8>, kms_core::CoreError> {
    let table_len = u16::try_from(table_name.len()).map_err(|_| {
        kms_core::CoreError::InvalidEnvelope("table name exceeds u16 length".into())
    })?;
    let key_len = u32::try_from(encoded_key.len()).map_err(|_| {
        kms_core::CoreError::InvalidEnvelope("encoded key exceeds u32 length".into())
    })?;

    let mut aad = Vec::with_capacity(
        RECORD_AAD_DOMAIN.len() + 16 + 4 + 2 + table_name.len() + 4 + encoded_key.len() + 8,
    );
    aad.extend_from_slice(RECORD_AAD_DOMAIN);
    aad.extend_from_slice(instance_uuid);
    aad.extend_from_slice(&schema_version.to_be_bytes());
    aad.extend_from_slice(&table_len.to_be_bytes());
    aad.extend_from_slice(table_name.as_bytes());
    aad.extend_from_slice(&key_len.to_be_bytes());
    aad.extend_from_slice(encoded_key);
    aad.extend_from_slice(&record_epoch.to_be_bytes());
    Ok(aad)
}

/// Constructs deterministic Associated Authenticated Data using the active [`SCHEMA_VERSION`].
pub fn build_record_aad(
    instance_uuid: &[u8; 16],
    table_name: &str,
    encoded_key: &[u8],
    record_epoch: u64,
) -> Result<Vec<u8>, kms_core::CoreError> {
    build_record_aad_v(
        SCHEMA_VERSION,
        instance_uuid,
        table_name,
        encoded_key,
        record_epoch,
    )
}

/// Encrypts `plaintext` using a pre-built [`Aes256GcmKey`] (hot-path zero-schedule overhead).
pub fn seal_record_with_key(
    lsk: &Aes256GcmKey,
    instance_uuid: &[u8; 16],
    table_name: &str,
    encoded_key: &[u8],
    record_epoch: u64,
    plaintext: &[u8],
) -> Result<Vec<u8>, kms_core::CoreError> {
    let mut nonce = [0u8; AEAD_NONCE_LEN];
    fill_random(&mut nonce)?;
    let aad = build_record_aad(instance_uuid, table_name, encoded_key, record_epoch)?;
    let ct = lsk.seal_raw(&nonce, &aad, plaintext)?;

    let mut blob = Vec::with_capacity(HEADER_LEN + ct.len());
    blob.push(RECORD_BLOB_VERSION);
    blob.extend_from_slice(&record_epoch.to_be_bytes());
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&ct);
    Ok(blob)
}

/// Decrypts and authenticates an `EncryptedRecordBlob` using a pre-built [`Aes256GcmKey`],
/// rejecting bit flips, key swaps, and (when `max_epoch` is supplied) forged future epochs.
pub fn open_record_with_key(
    lsk: &Aes256GcmKey,
    instance_uuid: &[u8; 16],
    table_name: &str,
    encoded_key: &[u8],
    blob: &[u8],
    max_epoch: Option<u64>,
) -> Result<Zeroizing<Vec<u8>>, kms_core::CoreError> {
    if blob.len() < HEADER_LEN + AEAD_TAG_LEN {
        return Err(kms_core::CoreError::InvalidEnvelope(
            "truncated encrypted record blob".into(),
        ));
    }
    if blob[0] != RECORD_BLOB_VERSION {
        return Err(kms_core::CoreError::InvalidEnvelope(format!(
            "unsupported record blob version {}",
            blob[0]
        )));
    }
    let record_epoch = u64::from_be_bytes([
        blob[1], blob[2], blob[3], blob[4], blob[5], blob[6], blob[7], blob[8],
    ]);
    if let Some(ceiling) = max_epoch
        && record_epoch > ceiling
    {
        return Err(kms_core::CoreError::InvalidEnvelope(format!(
            "record_epoch {record_epoch} exceeds committed store epoch {ceiling}"
        )));
    }
    let mut nonce = [0u8; AEAD_NONCE_LEN];
    nonce.copy_from_slice(&blob[9..HEADER_LEN]);
    let ct = &blob[HEADER_LEN..];

    let aad = build_record_aad(instance_uuid, table_name, encoded_key, record_epoch)?;
    lsk.open_raw(&nonce, &aad, ct)
}

/// Encrypts `plaintext` into `EncryptedRecordBlob`:
/// `[version:1B][record_epoch:8B][nonce:12B][ciphertext_and_tag:N+16B]`.
pub fn seal_record(
    store_aead_key: &[u8; 32],
    instance_uuid: &[u8; 16],
    table_name: &str,
    encoded_key: &[u8],
    record_epoch: u64,
    plaintext: &[u8],
) -> Result<Vec<u8>, kms_core::CoreError> {
    let mut nonce = [0u8; AEAD_NONCE_LEN];
    fill_random(&mut nonce)?;
    let aad = build_record_aad(instance_uuid, table_name, encoded_key, record_epoch)?;
    let ct = aes256_gcm_seal_raw(store_aead_key, &nonce, &aad, plaintext)?;

    let mut blob = Vec::with_capacity(HEADER_LEN + ct.len());
    blob.push(RECORD_BLOB_VERSION);
    blob.extend_from_slice(&record_epoch.to_be_bytes());
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&ct);
    Ok(blob)
}

/// Decrypts and authenticates an `EncryptedRecordBlob`, rejecting any bit flip or key swap.
pub fn open_record(
    store_aead_key: &[u8; 32],
    instance_uuid: &[u8; 16],
    table_name: &str,
    encoded_key: &[u8],
    blob: &[u8],
) -> Result<Zeroizing<Vec<u8>>, kms_core::CoreError> {
    if blob.len() < HEADER_LEN + AEAD_TAG_LEN {
        return Err(kms_core::CoreError::InvalidEnvelope(
            "truncated encrypted record blob".into(),
        ));
    }
    if blob[0] != RECORD_BLOB_VERSION {
        return Err(kms_core::CoreError::InvalidEnvelope(format!(
            "unsupported record blob version {}",
            blob[0]
        )));
    }
    let record_epoch = u64::from_be_bytes([
        blob[1], blob[2], blob[3], blob[4], blob[5], blob[6], blob[7], blob[8],
    ]);
    let mut nonce = [0u8; AEAD_NONCE_LEN];
    nonce.copy_from_slice(&blob[9..HEADER_LEN]);
    let ct = &blob[HEADER_LEN..];

    let aad = build_record_aad(instance_uuid, table_name, encoded_key, record_epoch)?;
    aes256_gcm_open_raw(store_aead_key, &nonce, &aad, ct)
}

/// Helper encoding a `(uuid[16], version_u32)` composite key canonically for AAD binding.
pub fn encode_uuid_version_key(uuid: &[u8; 16], version: u32) -> [u8; 20] {
    let mut out = [0u8; 20];
    out[0..16].copy_from_slice(uuid);
    out[16..20].copy_from_slice(&version.to_be_bytes());
    out
}

/// Helper encoding a `(uuid[16], version_u32, principal)` composite key canonically for AAD binding.
pub fn encode_usage_key(uuid: &[u8; 16], version: u32, principal: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(20 + principal.len());
    out.extend_from_slice(uuid);
    out.extend_from_slice(&version.to_be_bytes());
    out.extend_from_slice(principal.as_bytes());
    out
}

/// Helper encoding a `(path, version_u32)` composite key canonically for AAD binding.
pub fn encode_kv_key(path: &str, version: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(path.len() + 5);
    out.extend_from_slice(path.as_bytes());
    out.push(0x00);
    out.extend_from_slice(&version.to_be_bytes());
    out
}
