use kms_os::LockedBuf;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::aead::{aes256_gcm_open_raw, aes256_gcm_seal_raw};
use crate::alg::{AlgId, HPKE_AEAD_AES_256_GCM, HPKE_KDF_HKDF_SHA384};
use crate::envelope::{
    AEAD_NONCE_LEN, EncryptionContext, EnvelopeMode, KmsEnvelopeV1, MAX_CIPHERTEXT_LEN,
};
use crate::error::CoreError;
use crate::kdf::{ct_eq, hkdf_sha384_expand_from_prk, hkdf_sha384_extract};
use crate::kem::{
    StoredKemSecret, kem_decapsulate_secret, kem_encapsulate_public, validate_kem_ciphertext_len,
};

const HPKE_VERSION_LABEL: &[u8] = b"HPKE-v1";
const HPKE_MIN_PSK_LEN: usize = 32;
pub const HPKE_MAX_PSK_LEN: usize = 1024;
pub const HPKE_MAX_PSK_ID_LEN: usize = 1024;

fn suite_id(kem_id: u16, kdf_id: u16, aead_id: u16) -> [u8; 10] {
    let mut s = [0u8; 10];
    s[0..4].copy_from_slice(b"HPKE");
    s[4..6].copy_from_slice(&kem_id.to_be_bytes());
    s[6..8].copy_from_slice(&kdf_id.to_be_bytes());
    s[8..10].copy_from_slice(&aead_id.to_be_bytes());
    s
}

pub fn validate_psk_inputs(psk: Option<(&[u8], &[u8])>) -> Result<(), CoreError> {
    if let Some((p, id)) = psk
        && (!(HPKE_MIN_PSK_LEN..=HPKE_MAX_PSK_LEN).contains(&p.len())
            || !(1..=HPKE_MAX_PSK_ID_LEN).contains(&id.len()))
    {
        return Err(CoreError::InvalidEnvelope(format!(
            "HPKE PSK must have {HPKE_MIN_PSK_LEN}–{HPKE_MAX_PSK_LEN} bytes and PSK ID 1–{HPKE_MAX_PSK_ID_LEN} bytes"
        )));
    }
    Ok(())
}

/// Validates public envelope fields and PSK inputs before any private operation.
pub fn validate_hpke_open_inputs(
    env: &KmsEnvelopeV1,
    psk: Option<(&[u8], &[u8])>,
) -> Result<(), CoreError> {
    if env.kdf_id != HPKE_KDF_HKDF_SHA384 || env.aead_id != HPKE_AEAD_AES_256_GCM {
        return Err(CoreError::InvalidEnvelope("unsupported HPKE suite".into()));
    }
    if env.spec_rev != env.alg_id.spec_rev() {
        return Err(CoreError::InvalidEnvelope(
            "envelope spec_rev mismatch".into(),
        ));
    }
    if !matches!(
        (env.mode, psk),
        (EnvelopeMode::HpkeBase, None) | (EnvelopeMode::HpkePsk, Some(_))
    ) {
        return Err(CoreError::InvalidEnvelope(
            "HPKE mode does not match PSK presence".into(),
        ));
    }
    validate_psk_inputs(psk)?;
    validate_kem_ciphertext_len(env.alg_id, env.kem_ciphertext.len())
}

fn labeled_extract(salt: &[u8], suite: &[u8; 10], label: &[u8], ikm: &[u8]) -> Zeroizing<[u8; 48]> {
    let mut labeled = Zeroizing::new(Vec::with_capacity(
        HPKE_VERSION_LABEL.len() + suite.len() + label.len() + ikm.len(),
    ));
    labeled.extend_from_slice(HPKE_VERSION_LABEL);
    labeled.extend_from_slice(suite);
    labeled.extend_from_slice(label);
    labeled.extend_from_slice(ikm);
    hkdf_sha384_extract(salt, labeled.as_slice())
}

fn labeled_expand(
    prk: &[u8; 48],
    suite: &[u8; 10],
    label: &[u8],
    info: &[u8],
    out: &mut [u8],
) -> Result<(), CoreError> {
    let out_len = u16::try_from(out.len()).map_err(|_| CoreError::CryptoFailed)?;
    let mut labeled =
        Vec::with_capacity(2 + HPKE_VERSION_LABEL.len() + suite.len() + label.len() + info.len());
    labeled.extend_from_slice(&out_len.to_be_bytes());
    labeled.extend_from_slice(HPKE_VERSION_LABEL);
    labeled.extend_from_slice(suite);
    labeled.extend_from_slice(label);
    labeled.extend_from_slice(info);
    hkdf_sha384_expand_from_prk(prk, &labeled, out)
}

struct KeyScheduleOutput {
    key: LockedBuf<32>,
    base_nonce: [u8; AEAD_NONCE_LEN],
    exporter_secret: Zeroizing<[u8; 48]>,
}

/// Derives RFC 9180 `(key[32], base_nonce[12], exporter_secret[48])` using HKDF-SHA-384 + AES-256-GCM.
fn key_schedule(
    mode_byte: u8,
    kem_id: u16,
    shared_secret: &LockedBuf<32>,
    info: &[u8],
    psk: &[u8],
    psk_id: &[u8],
) -> Result<KeyScheduleOutput, CoreError> {
    let suite = suite_id(kem_id, HPKE_KDF_HKDF_SHA384, HPKE_AEAD_AES_256_GCM);
    let psk_id_hash = labeled_extract(b"", &suite, b"psk_id_hash", psk_id);
    let info_hash = labeled_extract(b"", &suite, b"info_hash", info);

    let mut ks_context = Vec::with_capacity(1 + 48 + 48);
    ks_context.push(mode_byte);
    ks_context.extend_from_slice(psk_id_hash.as_slice());
    ks_context.extend_from_slice(info_hash.as_slice());

    let secret = labeled_extract(shared_secret.as_bytes(), &suite, b"secret", psk);
    let mut key = LockedBuf::<32>::zeroed()?;
    labeled_expand(
        secret
            .as_slice()
            .try_into()
            .map_err(|_| CoreError::CryptoFailed)?,
        &suite,
        b"key",
        &ks_context,
        key.as_bytes_mut(),
    )?;
    let mut base_nonce = [0u8; AEAD_NONCE_LEN];
    labeled_expand(&secret, &suite, b"base_nonce", &ks_context, &mut base_nonce)?;
    let mut exporter_secret = Zeroizing::new([0u8; 48]);
    labeled_expand(
        &secret,
        &suite,
        b"exp",
        &ks_context,
        exporter_secret.as_mut(),
    )?;
    Ok(KeyScheduleOutput {
        key,
        base_nonce,
        exporter_secret,
    })
}

/// Sender-side PQ-HPKE seal using only the recipient's public key (keeps private key in KMS).
#[allow(clippy::too_many_arguments)]
pub fn hpke_seal_to_public(
    alg_id: AlgId,
    recipient_public_key: &[u8],
    key_uuid: Uuid,
    key_version: u32,
    plaintext: &[u8],
    ctx: &EncryptionContext,
    psk: Option<(&[u8], &[u8])>,
) -> Result<KmsEnvelopeV1, CoreError> {
    if !alg_id.is_kem() {
        return Err(CoreError::WrongOperation("HPKE requires a KEM algorithm"));
    }
    if plaintext.len() > MAX_CIPHERTEXT_LEN {
        return Err(CoreError::PayloadTooLarge {
            max: MAX_CIPHERTEXT_LEN,
        });
    }
    validate_psk_inputs(psk)?;
    let (mode, mode_byte, psk_bytes, psk_id_bytes) = match psk {
        None => (EnvelopeMode::HpkeBase, 0x00u8, &[][..], &[][..]),
        Some((p, id)) => (EnvelopeMode::HpkePsk, 0x01u8, p, id),
    };

    let (kem_ct, ss) = kem_encapsulate_public(alg_id, recipient_public_key)?;
    let ctx_bytes = ctx.canonical_bytes()?;
    let ks = key_schedule(
        mode_byte,
        alg_id as u16,
        &ss,
        &ctx_bytes,
        psk_bytes,
        psk_id_bytes,
    )?;

    let mut env = KmsEnvelopeV1 {
        mode,
        alg_id,
        kdf_id: HPKE_KDF_HKDF_SHA384,
        aead_id: HPKE_AEAD_AES_256_GCM,
        key_uuid,
        key_version,
        spec_rev: alg_id.spec_rev().to_string(),
        kem_ciphertext: kem_ct,
        nonce: ks.base_nonce,
        ciphertext_and_tag: Vec::new(),
    };
    let aad = env.compute_aad_with_ctx_bytes(&ctx_bytes)?;
    env.ciphertext_and_tag =
        aes256_gcm_seal_raw(ks.key.as_bytes(), &ks.base_nonce, &aad, plaintext)?;
    Ok(env)
}

/// Server-side custody-safe PQ-HPKE open: decapsulates and decrypts strictly inside KMS memory.
pub fn hpke_open_secret(
    secret: &StoredKemSecret,
    env: &KmsEnvelopeV1,
    ctx: &EncryptionContext,
    psk: Option<(&[u8], &[u8])>,
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    if env.alg_id != secret.alg_id {
        return Err(CoreError::InvalidEnvelope(
            "envelope alg_id mismatch".into(),
        ));
    }
    validate_hpke_open_inputs(env, psk)?;
    let (mode_byte, psk_bytes, psk_id_bytes) =
        psk.map_or((0, &[][..], &[][..]), |(p, id)| (1, p, id));

    let ss = kem_decapsulate_secret(secret, &env.kem_ciphertext)?;
    let ctx_bytes = ctx.canonical_bytes()?;
    let ks = key_schedule(
        mode_byte,
        env.alg_id as u16,
        &ss,
        &ctx_bytes,
        psk_bytes,
        psk_id_bytes,
    )?;
    if !ct_eq(&env.nonce, &ks.base_nonce) {
        return Err(CoreError::AuthTagMismatch);
    }
    let aad = env.compute_aad_with_ctx_bytes(&ctx_bytes)?;
    aes256_gcm_open_raw(
        ks.key.as_bytes(),
        &ks.base_nonce,
        &aad,
        &env.ciphertext_and_tag,
    )
}

/// RFC 9180 §5.3 HPKE secret exporter derived from the recipient's KEM secret and envelope.
pub fn hpke_export_secret(
    secret: &StoredKemSecret,
    env: &KmsEnvelopeV1,
    ctx: &EncryptionContext,
    psk: Option<(&[u8], &[u8])>,
    exporter_context: &[u8],
    out: &mut [u8],
) -> Result<(), CoreError> {
    if env.alg_id != secret.alg_id {
        return Err(CoreError::InvalidEnvelope(
            "envelope alg_id mismatch".into(),
        ));
    }
    validate_hpke_open_inputs(env, psk)?;
    let (mode_byte, psk_bytes, psk_id_bytes) =
        psk.map_or((0, &[][..], &[][..]), |(p, id)| (1, p, id));
    let ss = kem_decapsulate_secret(secret, &env.kem_ciphertext)?;
    let ctx_bytes = ctx.canonical_bytes()?;
    let ks = key_schedule(
        mode_byte,
        env.alg_id as u16,
        &ss,
        &ctx_bytes,
        psk_bytes,
        psk_id_bytes,
    )?;
    if !ct_eq(&env.nonce, &ks.base_nonce) {
        return Err(CoreError::AuthTagMismatch);
    }
    let suite = suite_id(
        env.alg_id as u16,
        HPKE_KDF_HKDF_SHA384,
        HPKE_AEAD_AES_256_GCM,
    );
    labeled_expand(&ks.exporter_secret, &suite, b"sec", exporter_context, out)
}
