use aws_lc_rs::aead::{AES_128_GCM, AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::alg::{AlgId, HPKE_AEAD_AES_128_GCM, HPKE_AEAD_AES_256_GCM, HPKE_KDF_NONE};
use crate::envelope::{
    AEAD_NONCE_LEN, AEAD_TAG_LEN, EncryptionContext, EnvelopeMode, KmsEnvelopeV1,
    MAX_CIPHERTEXT_LEN,
};
use crate::error::CoreError;
use crate::kdf::fill_random;

/// Pre-built AES-256-GCM key schedule (reusable across threads without exposing raw bytes).
pub struct Aes256GcmKey(LessSafeKey);

impl std::fmt::Debug for Aes256GcmKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Aes256GcmKey([REDACTED])")
    }
}

impl Aes256GcmKey {
    pub fn new(key: &[u8; 32]) -> Result<Self, CoreError> {
        let unbound = UnboundKey::new(&AES_256_GCM, key).map_err(|_| CoreError::CryptoFailed)?;
        Ok(Self(LessSafeKey::new(unbound)))
    }

    pub fn seal_raw(
        &self,
        nonce_bytes: &[u8; AEAD_NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CoreError> {
        aes256_gcm_seal_raw_with_key(&self.0, nonce_bytes, aad, plaintext)
    }

    pub fn open_raw(
        &self,
        nonce_bytes: &[u8; AEAD_NONCE_LEN],
        aad: &[u8],
        ciphertext_and_tag: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        aes256_gcm_open_raw_with_key(&self.0, nonce_bytes, aad, ciphertext_and_tag)
    }

    /// Seals a caller-owned mutable buffer and returns the separate authentication tag.
    /// Use a zeroizing buffer and discard it on failure.
    pub fn seal_in_place(
        &self,
        nonce: &[u8; AEAD_NONCE_LEN],
        aad: &[u8],
        plaintext: &mut [u8],
    ) -> Result<[u8; AEAD_TAG_LEN], CoreError> {
        aes256_gcm_seal_in_place(&self.0, nonce, aad, plaintext)
    }

    /// Opens authenticated ciphertext in the same buffer and returns the plaintext slice.
    /// Use a zeroizing buffer and discard it on failure.
    pub fn open_in_place<'buf>(
        &self,
        nonce: &[u8; AEAD_NONCE_LEN],
        aad: &[u8],
        ciphertext_and_tag: &'buf mut [u8],
    ) -> Result<&'buf [u8], CoreError> {
        aes256_gcm_open_in_place(&self.0, nonce, aad, ciphertext_and_tag)
    }
}

fn aes256_gcm_seal_in_place(
    key: &LessSafeKey,
    nonce: &[u8; AEAD_NONCE_LEN],
    aad: &[u8],
    plaintext: &mut [u8],
) -> Result<[u8; AEAD_TAG_LEN], CoreError> {
    let tag = key
        .seal_in_place_separate_tag(
            Nonce::assume_unique_for_key(*nonce),
            Aad::from(aad),
            plaintext,
        )
        .map_err(|_| CoreError::CryptoFailed)?;
    tag.as_ref().try_into().map_err(|_| CoreError::CryptoFailed)
}

fn aes256_gcm_open_in_place<'buf>(
    key: &LessSafeKey,
    nonce: &[u8; AEAD_NONCE_LEN],
    aad: &[u8],
    ciphertext_and_tag: &'buf mut [u8],
) -> Result<&'buf [u8], CoreError> {
    key.open_in_place(
        Nonce::assume_unique_for_key(*nonce),
        Aad::from(aad),
        ciphertext_and_tag,
    )
    .map(|plain| &*plain)
    .map_err(|_| CoreError::AuthTagMismatch)
}

/// Low-level AES-256-GCM seal using a pre-built [`LessSafeKey`] (avoids per-call key schedule).
pub fn aes256_gcm_seal_raw_with_key(
    lsk: &LessSafeKey,
    nonce_bytes: &[u8; AEAD_NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CoreError> {
    let mut buf = Zeroizing::new(Vec::with_capacity(plaintext.len() + AEAD_TAG_LEN));
    buf.extend_from_slice(plaintext);
    let tag = aes256_gcm_seal_in_place(lsk, nonce_bytes, aad, buf.as_mut_slice())?;
    buf.extend_from_slice(&tag);
    Ok(std::mem::take(&mut *buf))
}

/// Low-level AES-256-GCM open using a pre-built [`LessSafeKey`] (avoids per-call key schedule).
pub fn aes256_gcm_open_raw_with_key(
    lsk: &LessSafeKey,
    nonce_bytes: &[u8; AEAD_NONCE_LEN],
    aad: &[u8],
    ciphertext_and_tag: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    if ciphertext_and_tag.len() < AEAD_TAG_LEN {
        return Err(CoreError::AuthTagMismatch);
    }
    let mut buf = Zeroizing::new(ciphertext_and_tag.to_vec());
    let plain_len = aes256_gcm_open_in_place(lsk, nonce_bytes, aad, buf.as_mut_slice())?.len();
    buf.truncate(plain_len);
    Ok(buf)
}

/// Low-level AES-256-GCM seal returning `ciphertext_and_tag` with caller-supplied nonce.
///
/// The in-place scratch buffer is wrapped in [`Zeroizing`] so plaintext bytes are wiped if
/// encryption fails before completion.
pub fn aes256_gcm_seal_raw(
    key: &[u8; 32],
    nonce_bytes: &[u8; AEAD_NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CoreError> {
    let unbound = UnboundKey::new(&AES_256_GCM, key).map_err(|_| CoreError::CryptoFailed)?;
    let lsk = LessSafeKey::new(unbound);
    aes256_gcm_seal_raw_with_key(&lsk, nonce_bytes, aad, plaintext)
}

/// Low-level AES-256-GCM open taking `ciphertext_and_tag` and returning zeroizing plaintext.
pub fn aes256_gcm_open_raw(
    key: &[u8; 32],
    nonce_bytes: &[u8; AEAD_NONCE_LEN],
    aad: &[u8],
    ciphertext_and_tag: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    if ciphertext_and_tag.len() < AEAD_TAG_LEN {
        return Err(CoreError::AuthTagMismatch);
    }
    let unbound = UnboundKey::new(&AES_256_GCM, key).map_err(|_| CoreError::CryptoFailed)?;
    let lsk = LessSafeKey::new(unbound);
    aes256_gcm_open_raw_with_key(&lsk, nonce_bytes, aad, ciphertext_and_tag)
}

/// Low-level legacy AES-128-GCM seal strictly for `audit-warn` compatibility and migration tests.
pub fn aes128_gcm_seal_raw(
    key: &[u8; 16],
    nonce_bytes: &[u8; AEAD_NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CoreError> {
    let unbound = UnboundKey::new(&AES_128_GCM, key).map_err(|_| CoreError::CryptoFailed)?;
    let lsk = LessSafeKey::new(unbound);
    let nonce = Nonce::assume_unique_for_key(*nonce_bytes);
    let mut buf = Zeroizing::new(Vec::with_capacity(plaintext.len() + AEAD_TAG_LEN));
    buf.extend_from_slice(plaintext);
    let tag = lsk
        .seal_in_place_separate_tag(nonce, Aad::from(aad), buf.as_mut_slice())
        .map_err(|_| CoreError::CryptoFailed)?;
    buf.extend_from_slice(tag.as_ref());
    Ok(std::mem::take(&mut *buf))
}

/// Low-level legacy AES-128-GCM open strictly for `audit-warn` compatibility and migration tests.
pub fn aes128_gcm_open_raw(
    key: &[u8; 16],
    nonce_bytes: &[u8; AEAD_NONCE_LEN],
    aad: &[u8],
    ciphertext_and_tag: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    if ciphertext_and_tag.len() < AEAD_TAG_LEN {
        return Err(CoreError::AuthTagMismatch);
    }
    let unbound = UnboundKey::new(&AES_128_GCM, key).map_err(|_| CoreError::CryptoFailed)?;
    let lsk = LessSafeKey::new(unbound);
    let nonce = Nonce::assume_unique_for_key(*nonce_bytes);
    let mut buf = Zeroizing::new(ciphertext_and_tag.to_vec());
    let plain_len = lsk
        .open_in_place(nonce, Aad::from(aad), buf.as_mut_slice())
        .map_err(|_| CoreError::AuthTagMismatch)?
        .len();
    buf.truncate(plain_len);
    Ok(buf)
}

/// Encrypts `plaintext` directly into a self-describing [`KmsEnvelopeV1`] using AES-256-GCM.
pub fn seal_direct_envelope(
    key: &[u8; 32],
    key_uuid: Uuid,
    key_version: u32,
    plaintext: &[u8],
    ctx: &EncryptionContext,
) -> Result<KmsEnvelopeV1, CoreError> {
    if plaintext.len() > MAX_CIPHERTEXT_LEN {
        return Err(CoreError::PayloadTooLarge {
            max: MAX_CIPHERTEXT_LEN,
        });
    }
    let mut nonce = [0u8; AEAD_NONCE_LEN];
    fill_random(&mut nonce)?;

    let mut env = KmsEnvelopeV1 {
        mode: EnvelopeMode::DirectAead,
        alg_id: AlgId::Aes256Gcm,
        kdf_id: HPKE_KDF_NONE,
        aead_id: HPKE_AEAD_AES_256_GCM,
        key_uuid,
        key_version,
        spec_rev: AlgId::Aes256Gcm.spec_rev().to_string(),
        kem_ciphertext: Vec::new(),
        nonce,
        ciphertext_and_tag: Vec::new(),
    };
    let aad = env.compute_aad(ctx)?;
    env.ciphertext_and_tag = aes256_gcm_seal_raw(key, &nonce, &aad, plaintext)?;
    Ok(env)
}

/// Decrypts a direct-AEAD [`KmsEnvelopeV1`], verifying the full header, suite IDs, `spec_rev`,
/// and encryption context.
pub fn open_direct_envelope(
    key: &[u8; 32],
    env: &KmsEnvelopeV1,
    ctx: &EncryptionContext,
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    if env.mode != EnvelopeMode::DirectAead
        || env.alg_id != AlgId::Aes256Gcm
        || env.kdf_id != HPKE_KDF_NONE
        || env.aead_id != HPKE_AEAD_AES_256_GCM
        || env.spec_rev != env.alg_id.spec_rev()
        || !env.kem_ciphertext.is_empty()
    {
        return Err(CoreError::WrongOperation(
            "expected DirectAead AES-256-GCM envelope",
        ));
    }
    let aad = env.compute_aad(ctx)?;
    aes256_gcm_open_raw(key, &env.nonce, &aad, &env.ciphertext_and_tag)
}

/// Encrypts `plaintext` into a legacy AES-128-GCM [`KmsEnvelopeV1`] (strictly for `audit-warn`
/// legacy key support and migration tests).
pub fn seal_aes128_legacy_envelope(
    key: &[u8; 16],
    key_uuid: Uuid,
    key_version: u32,
    plaintext: &[u8],
    ctx: &EncryptionContext,
) -> Result<KmsEnvelopeV1, CoreError> {
    if plaintext.len() > MAX_CIPHERTEXT_LEN {
        return Err(CoreError::PayloadTooLarge {
            max: MAX_CIPHERTEXT_LEN,
        });
    }
    let mut nonce = [0u8; AEAD_NONCE_LEN];
    fill_random(&mut nonce)?;

    let mut env = KmsEnvelopeV1 {
        mode: EnvelopeMode::DirectAead,
        alg_id: AlgId::Aes128GcmLegacy,
        kdf_id: HPKE_KDF_NONE,
        aead_id: HPKE_AEAD_AES_128_GCM,
        key_uuid,
        key_version,
        spec_rev: AlgId::Aes128GcmLegacy.spec_rev().to_string(),
        kem_ciphertext: Vec::new(),
        nonce,
        ciphertext_and_tag: Vec::new(),
    };
    let aad = env.compute_aad(ctx)?;
    env.ciphertext_and_tag = aes128_gcm_seal_raw(key, &nonce, &aad, plaintext)?;
    Ok(env)
}

/// Decrypts a legacy AES-128-GCM [`KmsEnvelopeV1`] (strictly for `audit-warn` legacy key
/// support and migration tests).
pub fn open_aes128_legacy_envelope(
    key: &[u8; 16],
    env: &KmsEnvelopeV1,
    ctx: &EncryptionContext,
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    if env.mode != EnvelopeMode::DirectAead
        || env.alg_id != AlgId::Aes128GcmLegacy
        || env.kdf_id != HPKE_KDF_NONE
        || env.aead_id != HPKE_AEAD_AES_128_GCM
        || env.spec_rev != env.alg_id.spec_rev()
        || !env.kem_ciphertext.is_empty()
    {
        return Err(CoreError::WrongOperation(
            "expected DirectAead AES-128-GCM legacy envelope",
        ));
    }
    let aad = env.compute_aad(ctx)?;
    aes128_gcm_open_raw(key, &env.nonce, &aad, &env.ciphertext_and_tag)
}
