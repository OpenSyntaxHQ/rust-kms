use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::alg::AlgId;
use crate::error::CoreError;
use crate::kdf::sha384;

/// Magic header bytes identifying a `KmsEnvelopeV1` binary ciphertext envelope.
pub const ENVELOPE_MAGIC: [u8; 4] = *b"RKME";
pub const ENVELOPE_FORMAT_VERSION: u8 = 0x01;
pub const MAX_SPEC_REV_LEN: usize = 64;
pub const MAX_KEM_CT_LEN: usize = 4096;
pub const MAX_CIPHERTEXT_LEN: usize = 256 * 1024;
pub const AEAD_NONCE_LEN: usize = 12;
pub const AEAD_TAG_LEN: usize = 16;
pub const MAX_ENCRYPTION_CONTEXT_BYTES: usize = 64 * 1024;
const FIXED_HEADER_BYTES: usize = 35;
pub const MAX_ENVELOPE_BYTES: usize = FIXED_HEADER_BYTES
    + MAX_SPEC_REV_LEN
    + MAX_KEM_CT_LEN
    + AEAD_NONCE_LEN
    + std::mem::size_of::<u32>()
    + MAX_CIPHERTEXT_LEN
    + AEAD_TAG_LEN;
pub const MAX_ENVELOPE_BASE64_BYTES: usize = MAX_ENVELOPE_BYTES.div_ceil(3) * 4;

/// Envelope encryption mode indicator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum EnvelopeMode {
    DirectAead = 0x00,
    HpkeBase = 0x01,
    HpkePsk = 0x02,
}

impl EnvelopeMode {
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0x00 => Some(Self::DirectAead),
            0x01 => Some(Self::HpkeBase),
            0x02 => Some(Self::HpkePsk),
            _ => None,
        }
    }
}

/// Non-secret key-value pairs cryptographically bound to every ciphertext via AEAD AAD
/// (following AWS KMS `EncryptionContext` best practice).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptionContext(pub BTreeMap<String, String>);

impl EncryptionContext {
    pub fn new() -> Self {
        Self(BTreeMap::new())
    }

    pub fn insert(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.0.insert(key.into(), value.into());
        self
    }

    pub fn contains_key(&self, key: &str) -> bool {
        self.0.contains_key(key)
    }

    /// Returns the canonical size without allocating the encoded context.
    pub fn canonical_len(&self) -> Result<usize, CoreError> {
        self.0.iter().try_fold(4usize, |len, (key, value)| {
            let len = len
                .saturating_add(8)
                .saturating_add(key.len())
                .saturating_add(value.len());
            if len > MAX_ENCRYPTION_CONTEXT_BYTES {
                return Err(CoreError::InvalidEnvelope(
                    "encryption context exceeds 64 KiB cap".into(),
                ));
            }
            Ok(len)
        })
    }

    /// Deterministic length-prefixed canonical byte encoding (collision-free across splits).
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, CoreError> {
        let mut out = Vec::with_capacity(self.canonical_len()?);
        let count = u32::try_from(self.0.len())
            .map_err(|_| CoreError::InvalidEnvelope("encryption context too large".into()))?;
        out.extend_from_slice(&count.to_be_bytes());
        for (k, v) in &self.0 {
            let kl = u32::try_from(k.len())
                .map_err(|_| CoreError::InvalidEnvelope("context key too long".into()))?;
            let vl = u32::try_from(v.len())
                .map_err(|_| CoreError::InvalidEnvelope("context value too long".into()))?;
            out.extend_from_slice(&kl.to_be_bytes());
            out.extend_from_slice(k.as_bytes());
            out.extend_from_slice(&vl.to_be_bytes());
            out.extend_from_slice(v.as_bytes());
        }
        Ok(out)
    }
}

/// Self-describing binary ciphertext / wrapped-DEK envelope.
///
/// Header bytes (everything before `nonce` and `ciphertext_and_tag`) plus
/// `SHA-384(canonical_encryption_context)` are authenticated as AES-256-GCM AAD.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KmsEnvelopeV1 {
    pub mode: EnvelopeMode,
    pub alg_id: AlgId,
    pub kdf_id: u16,
    pub aead_id: u16,
    pub key_uuid: Uuid,
    pub key_version: u32,
    pub spec_rev: String,
    pub kem_ciphertext: Vec<u8>,
    pub nonce: [u8; AEAD_NONCE_LEN],
    pub ciphertext_and_tag: Vec<u8>,
}

impl KmsEnvelopeV1 {
    /// Serializes just the authenticated header portion (bytes `0..header_end`).
    pub fn encode_header(&self) -> Result<Vec<u8>, CoreError> {
        if self.spec_rev.len() > MAX_SPEC_REV_LEN {
            return Err(CoreError::InvalidEnvelope(
                "spec_rev exceeds 64 bytes".into(),
            ));
        }
        if self.kem_ciphertext.len() > MAX_KEM_CT_LEN {
            return Err(CoreError::InvalidEnvelope(
                "kem_ciphertext exceeds max".into(),
            ));
        }
        let spec_len = u8::try_from(self.spec_rev.len())
            .map_err(|_| CoreError::InvalidEnvelope("spec_rev length overflow".into()))?;
        let kem_len = u16::try_from(self.kem_ciphertext.len())
            .map_err(|_| CoreError::InvalidEnvelope("kem_ct length overflow".into()))?;

        let mut buf = Vec::with_capacity(
            FIXED_HEADER_BYTES + self.spec_rev.len() + self.kem_ciphertext.len(),
        );
        buf.extend_from_slice(&ENVELOPE_MAGIC);
        buf.push(ENVELOPE_FORMAT_VERSION);
        buf.push(self.mode as u8);
        buf.extend_from_slice(&(self.alg_id as u16).to_be_bytes());
        buf.extend_from_slice(&self.kdf_id.to_be_bytes());
        buf.extend_from_slice(&self.aead_id.to_be_bytes());
        buf.extend_from_slice(self.key_uuid.as_bytes());
        buf.extend_from_slice(&self.key_version.to_be_bytes());
        buf.push(spec_len);
        buf.extend_from_slice(self.spec_rev.as_bytes());
        buf.extend_from_slice(&kem_len.to_be_bytes());
        buf.extend_from_slice(&self.kem_ciphertext);
        Ok(buf)
    }

    /// Computes canonical `EnvelopeAAD = header_bytes || SHA384(canonical_encryption_context)`.
    pub fn compute_aad(&self, ctx: &EncryptionContext) -> Result<Vec<u8>, CoreError> {
        let ctx_bytes = ctx.canonical_bytes()?;
        self.compute_aad_with_ctx_bytes(&ctx_bytes)
    }

    /// Computes canonical `EnvelopeAAD` using pre-encoded `canonical_bytes()` output.
    pub fn compute_aad_with_ctx_bytes(&self, ctx_bytes: &[u8]) -> Result<Vec<u8>, CoreError> {
        let mut aad = self.encode_header()?;
        let ctx_hash = sha384(ctx_bytes);
        aad.extend_from_slice(&ctx_hash);
        Ok(aad)
    }

    /// Encodes the full envelope into big-endian binary format.
    pub fn encode(&self) -> Result<Vec<u8>, CoreError> {
        if self.ciphertext_and_tag.len() < AEAD_TAG_LEN
            || self.ciphertext_and_tag.len() > MAX_CIPHERTEXT_LEN + AEAD_TAG_LEN
        {
            return Err(CoreError::InvalidEnvelope(
                "ciphertext_and_tag length out of bounds".into(),
            ));
        }
        let ct_len = u32::try_from(self.ciphertext_and_tag.len())
            .map_err(|_| CoreError::InvalidEnvelope("ciphertext length overflow".into()))?;
        let mut out = self.encode_header()?;
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&ct_len.to_be_bytes());
        out.extend_from_slice(&self.ciphertext_and_tag);
        Ok(out)
    }

    /// Strictly parses an untrusted byte slice into a [`KmsEnvelopeV1`] without panicking or OOM.
    pub fn decode(input: &[u8]) -> Result<Self, CoreError> {
        const FIXED_PREFIX: usize = 33; // 4+1+1+2+2+2+16+4+1
        if input.len() < FIXED_PREFIX {
            return Err(CoreError::InvalidEnvelope("truncated header".into()));
        }
        if input[0..4] != ENVELOPE_MAGIC {
            return Err(CoreError::InvalidEnvelope("bad magic bytes".into()));
        }
        if input[4] != ENVELOPE_FORMAT_VERSION {
            return Err(CoreError::InvalidEnvelope(format!(
                "unsupported format version {}",
                input[4]
            )));
        }
        let mode = EnvelopeMode::from_u8(input[5])
            .ok_or_else(|| CoreError::InvalidEnvelope("invalid envelope mode".into()))?;
        let alg_raw = u16::from_be_bytes([input[6], input[7]]);
        let alg_id = AlgId::from_u16(alg_raw)
            .ok_or_else(|| CoreError::InvalidEnvelope(format!("unknown alg_id {alg_raw:#06x}")))?;
        let kdf_id = u16::from_be_bytes([input[8], input[9]]);
        let aead_id = u16::from_be_bytes([input[10], input[11]]);

        let mut uuid_bytes = [0u8; 16];
        uuid_bytes.copy_from_slice(&input[12..28]);
        let key_uuid = Uuid::from_bytes(uuid_bytes);
        let key_version = u32::from_be_bytes([input[28], input[29], input[30], input[31]]);

        let spec_len = usize::from(input[32]);
        if spec_len > MAX_SPEC_REV_LEN {
            return Err(CoreError::InvalidEnvelope("spec_rev exceeds limit".into()));
        }
        let mut cursor = FIXED_PREFIX;
        let spec_end = cursor
            .checked_add(spec_len)
            .ok_or_else(|| CoreError::InvalidEnvelope("offset overflow".into()))?;
        if spec_end.saturating_add(2) > input.len() {
            return Err(CoreError::InvalidEnvelope("truncated spec_rev".into()));
        }
        let spec_rev = std::str::from_utf8(&input[cursor..spec_end])
            .map_err(|_| CoreError::InvalidEnvelope("spec_rev not UTF-8".into()))?
            .to_string();
        cursor = spec_end;

        let kem_len = usize::from(u16::from_be_bytes([input[cursor], input[cursor + 1]]));
        cursor += 2;
        if kem_len > MAX_KEM_CT_LEN {
            return Err(CoreError::InvalidEnvelope("kem_ct exceeds limit".into()));
        }
        let kem_end = cursor
            .checked_add(kem_len)
            .ok_or_else(|| CoreError::InvalidEnvelope("offset overflow".into()))?;
        if kem_end.saturating_add(AEAD_NONCE_LEN + 4) > input.len() {
            return Err(CoreError::InvalidEnvelope("truncated kem_ct/nonce".into()));
        }
        let kem_ciphertext = input[cursor..kem_end].to_vec();
        cursor = kem_end;

        let mut nonce = [0u8; AEAD_NONCE_LEN];
        nonce.copy_from_slice(&input[cursor..cursor + AEAD_NONCE_LEN]);
        cursor += AEAD_NONCE_LEN;

        let ct_len = u32::from_be_bytes([
            input[cursor],
            input[cursor + 1],
            input[cursor + 2],
            input[cursor + 3],
        ]) as usize;
        cursor += 4;
        if !(AEAD_TAG_LEN..=MAX_CIPHERTEXT_LEN + AEAD_TAG_LEN).contains(&ct_len) {
            return Err(CoreError::InvalidEnvelope(
                "ciphertext length out of bounds".into(),
            ));
        }
        let ct_end = cursor
            .checked_add(ct_len)
            .ok_or_else(|| CoreError::InvalidEnvelope("offset overflow".into()))?;
        if ct_end != input.len() {
            return Err(CoreError::InvalidEnvelope(
                "ciphertext length mismatch or trailing bytes".into(),
            ));
        }
        let ciphertext_and_tag = input[cursor..ct_end].to_vec();

        Ok(Self {
            mode,
            alg_id,
            kdf_id,
            aead_id,
            key_uuid,
            key_version,
            spec_rev,
            kem_ciphertext,
            nonce,
            ciphertext_and_tag,
        })
    }
}
