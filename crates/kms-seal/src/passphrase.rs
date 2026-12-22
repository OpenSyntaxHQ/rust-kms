use argon2::{Algorithm, Argon2, Params, Version};
use kms_core::{
    AEAD_NONCE_LEN, aes256_gcm_open_raw, aes256_gcm_seal_raw, fill_random, hkdf_sha384_locked,
    hmac_sha384, hmac_sha384_verify, pbkdf2_hmac_sha384_locked,
};
use kms_os::LockedBuf;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::provider::{
    PROVIDER_ARGON2ID_V1, PROVIDER_PBKDF2_V1, SEAL_FORMAT_VERSION, SEAL_MAGIC, SealError,
    SealProvider, SealedMekFile, UnsealInput,
};

/// RFC 9106 Argon2id default parameters exceeding OWASP 2024 baseline (`m=128 MiB`, `t=4`, `p=4`).
pub const ARGON2_M_COST_KIB: u32 = 131_072;
pub const ARGON2_T_COST: u32 = 4;
pub const ARGON2_P_COST: u32 = 4;

/// Strict Argon2id lower and upper bounds preventing weak or DoS parameter metadata.
pub const ARGON2_MIN_M_COST_KIB: u32 = 65_536;
pub const ARGON2_MAX_M_COST_KIB: u32 = 1_048_576;
pub const ARGON2_MIN_T_COST: u32 = 3;
pub const ARGON2_MAX_T_COST: u32 = 16;
pub const ARGON2_MIN_P_COST: u32 = 1;
pub const ARGON2_MAX_P_COST: u32 = 16;

/// Strict FIPS PBKDF2-HMAC-SHA-384 iteration bounds preventing weak or DoS metadata.
pub const PBKDF2_MIN_ITERATIONS: u32 = 600_000;
pub const PBKDF2_MAX_ITERATIONS: u32 = 5_000_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Argon2Meta {
    salt: [u8; 32],
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
    nonce: [u8; AEAD_NONCE_LEN],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Pbkdf2Meta {
    salt: [u8; 32],
    iterations: u32,
    nonce: [u8; AEAD_NONCE_LEN],
}

fn validate_argon2_bounds(m: u32, t: u32, p: u32) -> Result<(), SealError> {
    if !(ARGON2_MIN_M_COST_KIB..=ARGON2_MAX_M_COST_KIB).contains(&m) {
        return Err(SealError::InvalidFormat(format!(
            "Argon2 m_cost_kib {m} outside allowed range {ARGON2_MIN_M_COST_KIB}..={ARGON2_MAX_M_COST_KIB}"
        )));
    }
    if !(ARGON2_MIN_T_COST..=ARGON2_MAX_T_COST).contains(&t) {
        return Err(SealError::InvalidFormat(format!(
            "Argon2 t_cost {t} outside allowed range {ARGON2_MIN_T_COST}..={ARGON2_MAX_T_COST}"
        )));
    }
    if !(ARGON2_MIN_P_COST..=ARGON2_MAX_P_COST).contains(&p) {
        return Err(SealError::InvalidFormat(format!(
            "Argon2 p_cost {p} outside allowed range {ARGON2_MIN_P_COST}..={ARGON2_MAX_P_COST}"
        )));
    }
    Ok(())
}

fn validate_pbkdf2_bounds(iterations: u32) -> Result<(), SealError> {
    if !(PBKDF2_MIN_ITERATIONS..=PBKDF2_MAX_ITERATIONS).contains(&iterations) {
        return Err(SealError::InvalidFormat(format!(
            "PBKDF2 iterations {iterations} outside allowed range {PBKDF2_MIN_ITERATIONS}..={PBKDF2_MAX_ITERATIONS}"
        )));
    }
    Ok(())
}

fn mac_input_with_ciphertext(aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, SealError> {
    let ct_len = u32::try_from(ciphertext.len())
        .map_err(|_| SealError::InvalidFormat("ciphertext exceeds u32 length".into()))?;
    let mut out = Vec::with_capacity(aad.len() + 4 + ciphertext.len());
    out.extend_from_slice(aad);
    out.extend_from_slice(&ct_len.to_be_bytes());
    out.extend_from_slice(ciphertext);
    Ok(out)
}

/// Non-FIPS passphrase sealing provider using RFC 9106 Argon2id (`argon2 0.6.0`).
///
/// Automatically refuses to operate whenever `feature = "fips"` or runtime FIPS mode is active.
#[derive(Clone)]
pub struct Argon2idSealProvider {
    passphrase: Zeroizing<Vec<u8>>,
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
}

impl std::fmt::Debug for Argon2idSealProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Argon2idSealProvider")
            .field("passphrase", &"[REDACTED]")
            .field("m_cost_kib", &self.m_cost_kib)
            .field("t_cost", &self.t_cost)
            .field("p_cost", &self.p_cost)
            .finish()
    }
}

impl Argon2idSealProvider {
    pub fn new(passphrase: Vec<u8>) -> Result<Self, SealError> {
        if cfg!(feature = "fips") || kms_core::is_fips_mode() {
            return Err(SealError::ForbiddenInFips(PROVIDER_ARGON2ID_V1));
        }
        if passphrase.is_empty() {
            return Err(SealError::InvalidPassphrase);
        }
        validate_argon2_bounds(ARGON2_M_COST_KIB, ARGON2_T_COST, ARGON2_P_COST)?;
        Ok(Self {
            passphrase: Zeroizing::new(passphrase),
            m_cost_kib: ARGON2_M_COST_KIB,
            t_cost: ARGON2_T_COST,
            p_cost: ARGON2_P_COST,
        })
    }

    /// Creates a minimum-compliant test-only instance for faster unit testing while still
    /// enforcing the exact production parameter bounds.
    #[cfg(test)]
    pub fn new_for_test(passphrase: Vec<u8>) -> Result<Self, SealError> {
        if cfg!(feature = "fips") || kms_core::is_fips_mode() {
            return Err(SealError::ForbiddenInFips(PROVIDER_ARGON2ID_V1));
        }
        if passphrase.is_empty() {
            return Err(SealError::InvalidPassphrase);
        }
        validate_argon2_bounds(ARGON2_MIN_M_COST_KIB, ARGON2_MIN_T_COST, ARGON2_MIN_P_COST)?;
        Ok(Self {
            passphrase: Zeroizing::new(passphrase),
            m_cost_kib: ARGON2_MIN_M_COST_KIB,
            t_cost: ARGON2_MIN_T_COST,
            p_cost: ARGON2_MIN_P_COST,
        })
    }

    fn derive_base_kek(
        passphrase: &[u8],
        salt: &[u8; 32],
        m: u32,
        t: u32,
        p: u32,
    ) -> Result<LockedBuf<32>, SealError> {
        validate_argon2_bounds(m, t, p)?;
        let params = Params::new(m, t, p, Some(32))
            .map_err(|e| SealError::InvalidFormat(format!("invalid Argon2 params: {e}")))?;
        let ctx = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut base = LockedBuf::<32>::zeroed_secret_mem()?;
        ctx.hash_password_into(passphrase, salt, base.as_bytes_mut())
            .map_err(|_| SealError::InvalidPassphrase)?;
        Ok(base)
    }
}

impl SealProvider for Argon2idSealProvider {
    fn provider_id(&self) -> &'static str {
        PROVIDER_ARGON2ID_V1
    }

    fn seal_mek(
        &self,
        instance_uuid: Uuid,
        mek: &LockedBuf<32>,
    ) -> Result<SealedMekFile, SealError> {
        if cfg!(feature = "fips") || kms_core::is_fips_mode() {
            return Err(SealError::ForbiddenInFips(PROVIDER_ARGON2ID_V1));
        }
        if self.passphrase.is_empty() {
            return Err(SealError::InvalidPassphrase);
        }
        validate_argon2_bounds(self.m_cost_kib, self.t_cost, self.p_cost)?;
        let mut salt = [0u8; 32];
        fill_random(&mut salt)?;
        let mut nonce = [0u8; AEAD_NONCE_LEN];
        fill_random(&mut nonce)?;

        let meta = Argon2Meta {
            salt,
            m_cost_kib: self.m_cost_kib,
            t_cost: self.t_cost,
            p_cost: self.p_cost,
            nonce,
        };
        let meta_bytes = serde_json::to_vec(&meta)?;
        let base_kek = Self::derive_base_kek(
            self.passphrase.as_slice(),
            &salt,
            meta.m_cost_kib,
            meta.t_cost,
            meta.p_cost,
        )?;
        let kek_wrap = hkdf_sha384_locked::<32>(
            base_kek.as_bytes(),
            instance_uuid.as_bytes(),
            b"rust-kms-v1-argon2-wrap",
            true,
        )?;
        let kek_mac = hkdf_sha384_locked::<48>(
            base_kek.as_bytes(),
            instance_uuid.as_bytes(),
            b"rust-kms-v1-argon2-mac",
            true,
        )?;

        let mek_check = SealedMekFile::compute_mek_check(instance_uuid, mek.as_bytes());
        let mut sealed = SealedMekFile {
            magic: SEAL_MAGIC,
            format_version: SEAL_FORMAT_VERSION,
            instance_uuid,
            provider_id: PROVIDER_ARGON2ID_V1.to_string(),
            created_at_unix: kms_os::unix_now_secs(),
            provider_metadata: meta_bytes,
            ciphertext: Vec::new(),
            mek_check,
            header_mac: [0u8; 48],
        };
        let aad = sealed.try_canonical_aad()?;
        sealed.ciphertext = aes256_gcm_seal_raw(kek_wrap.as_bytes(), &nonce, &aad, mek.as_bytes())?;
        let mac_in = mac_input_with_ciphertext(&aad, &sealed.ciphertext)?;
        sealed.header_mac = hmac_sha384(kek_mac.as_bytes(), &mac_in);
        Ok(sealed)
    }

    fn unseal_mek(
        &self,
        sealed: &SealedMekFile,
        input: UnsealInput<'_>,
    ) -> Result<LockedBuf<32>, SealError> {
        if cfg!(feature = "fips") || kms_core::is_fips_mode() {
            return Err(SealError::ForbiddenInFips(PROVIDER_ARGON2ID_V1));
        }
        sealed.validate_header()?;
        if sealed.provider_id != PROVIDER_ARGON2ID_V1 {
            return Err(SealError::InvalidFormat("provider_id mismatch".into()));
        }
        let pass = match input {
            UnsealInput::Passphrase(p) if !p.is_empty() => p,
            _ => return Err(SealError::InvalidPassphrase),
        };
        const MAX_PASSPHRASE_META_BYTES: usize = 4096;
        if sealed.provider_metadata.len() > MAX_PASSPHRASE_META_BYTES
            || sealed.ciphertext.len() != 32 + kms_core::AEAD_TAG_LEN
        {
            return Err(SealError::InvalidFormat(
                "invalid passphrase sealed metadata or ciphertext length".into(),
            ));
        }
        let meta: Argon2Meta = serde_json::from_slice(&sealed.provider_metadata)?;
        validate_argon2_bounds(meta.m_cost_kib, meta.t_cost, meta.p_cost)?;
        let base_kek =
            Self::derive_base_kek(pass, &meta.salt, meta.m_cost_kib, meta.t_cost, meta.p_cost)?;
        let kek_wrap = hkdf_sha384_locked::<32>(
            base_kek.as_bytes(),
            sealed.instance_uuid.as_bytes(),
            b"rust-kms-v1-argon2-wrap",
            true,
        )?;
        let kek_mac = hkdf_sha384_locked::<48>(
            base_kek.as_bytes(),
            sealed.instance_uuid.as_bytes(),
            b"rust-kms-v1-argon2-mac",
            true,
        )?;
        let aad = sealed.try_canonical_aad()?;
        let mac_in = mac_input_with_ciphertext(&aad, &sealed.ciphertext)?;
        hmac_sha384_verify(kek_mac.as_bytes(), &mac_in, &sealed.header_mac)
            .map_err(|_| SealError::InvalidPassphrase)?;
        let raw_mek =
            aes256_gcm_open_raw(kek_wrap.as_bytes(), &meta.nonce, &aad, &sealed.ciphertext)
                .map_err(|_| SealError::InvalidPassphrase)?;
        if raw_mek.len() != 32 {
            return Err(SealError::InvalidFormat("unsealed MEK len != 32".into()));
        }
        let mut arr = Zeroizing::new([0u8; 32]);
        arr.copy_from_slice(raw_mek.as_slice());
        let mek = LockedBuf::<32>::from_slice_secret_mem(&arr)?;
        sealed.verify_mek(&mek)?;
        Ok(mek)
    }
}

/// FIPS-approved passphrase sealing provider using `PBKDF2-HMAC-SHA-384`
/// (`600_000..=5_000_000` iterations).
#[derive(Clone)]
pub struct Pbkdf2SealProvider {
    passphrase: Zeroizing<Vec<u8>>,
    iterations: u32,
}

impl std::fmt::Debug for Pbkdf2SealProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pbkdf2SealProvider")
            .field("passphrase", &"[REDACTED]")
            .field("iterations", &self.iterations)
            .finish()
    }
}

impl Pbkdf2SealProvider {
    pub fn new(passphrase: Vec<u8>, iterations: u32) -> Result<Self, SealError> {
        if passphrase.is_empty() {
            return Err(SealError::InvalidPassphrase);
        }
        validate_pbkdf2_bounds(iterations)?;
        Ok(Self {
            passphrase: Zeroizing::new(passphrase),
            iterations,
        })
    }
}

impl SealProvider for Pbkdf2SealProvider {
    fn provider_id(&self) -> &'static str {
        PROVIDER_PBKDF2_V1
    }

    fn seal_mek(
        &self,
        instance_uuid: Uuid,
        mek: &LockedBuf<32>,
    ) -> Result<SealedMekFile, SealError> {
        if self.passphrase.is_empty() {
            return Err(SealError::InvalidPassphrase);
        }
        validate_pbkdf2_bounds(self.iterations)?;
        let mut salt = [0u8; 32];
        fill_random(&mut salt)?;
        let mut nonce = [0u8; AEAD_NONCE_LEN];
        fill_random(&mut nonce)?;
        let meta = Pbkdf2Meta {
            salt,
            iterations: self.iterations,
            nonce,
        };
        let meta_bytes = serde_json::to_vec(&meta)?;
        let base_kek =
            pbkdf2_hmac_sha384_locked(self.passphrase.as_slice(), &salt, self.iterations)?;
        let kek_wrap = hkdf_sha384_locked::<32>(
            base_kek.as_bytes(),
            instance_uuid.as_bytes(),
            b"rust-kms-v1-pbkdf2-wrap",
            true,
        )?;
        let kek_mac = hkdf_sha384_locked::<48>(
            base_kek.as_bytes(),
            instance_uuid.as_bytes(),
            b"rust-kms-v1-pbkdf2-mac",
            true,
        )?;
        let mek_check = SealedMekFile::compute_mek_check(instance_uuid, mek.as_bytes());
        let mut sealed = SealedMekFile {
            magic: SEAL_MAGIC,
            format_version: SEAL_FORMAT_VERSION,
            instance_uuid,
            provider_id: PROVIDER_PBKDF2_V1.to_string(),
            created_at_unix: kms_os::unix_now_secs(),
            provider_metadata: meta_bytes,
            ciphertext: Vec::new(),
            mek_check,
            header_mac: [0u8; 48],
        };
        let aad = sealed.try_canonical_aad()?;
        sealed.ciphertext = aes256_gcm_seal_raw(kek_wrap.as_bytes(), &nonce, &aad, mek.as_bytes())?;
        let mac_in = mac_input_with_ciphertext(&aad, &sealed.ciphertext)?;
        sealed.header_mac = hmac_sha384(kek_mac.as_bytes(), &mac_in);
        Ok(sealed)
    }

    fn unseal_mek(
        &self,
        sealed: &SealedMekFile,
        input: UnsealInput<'_>,
    ) -> Result<LockedBuf<32>, SealError> {
        sealed.validate_header()?;
        if sealed.provider_id != PROVIDER_PBKDF2_V1 {
            return Err(SealError::InvalidFormat("provider_id mismatch".into()));
        }
        let pass = match input {
            UnsealInput::Passphrase(p) if !p.is_empty() => p,
            _ => return Err(SealError::InvalidPassphrase),
        };
        const MAX_PASSPHRASE_META_BYTES: usize = 4096;
        if sealed.provider_metadata.len() > MAX_PASSPHRASE_META_BYTES
            || sealed.ciphertext.len() != 32 + kms_core::AEAD_TAG_LEN
        {
            return Err(SealError::InvalidFormat(
                "invalid passphrase sealed metadata or ciphertext length".into(),
            ));
        }
        let meta: Pbkdf2Meta = serde_json::from_slice(&sealed.provider_metadata)?;
        validate_pbkdf2_bounds(meta.iterations)?;
        let base_kek = pbkdf2_hmac_sha384_locked(pass, &meta.salt, meta.iterations)?;
        let kek_wrap = hkdf_sha384_locked::<32>(
            base_kek.as_bytes(),
            sealed.instance_uuid.as_bytes(),
            b"rust-kms-v1-pbkdf2-wrap",
            true,
        )?;
        let kek_mac = hkdf_sha384_locked::<48>(
            base_kek.as_bytes(),
            sealed.instance_uuid.as_bytes(),
            b"rust-kms-v1-pbkdf2-mac",
            true,
        )?;
        let aad = sealed.try_canonical_aad()?;
        let mac_in = mac_input_with_ciphertext(&aad, &sealed.ciphertext)?;
        hmac_sha384_verify(kek_mac.as_bytes(), &mac_in, &sealed.header_mac)
            .map_err(|_| SealError::InvalidPassphrase)?;
        let raw_mek =
            aes256_gcm_open_raw(kek_wrap.as_bytes(), &meta.nonce, &aad, &sealed.ciphertext)
                .map_err(|_| SealError::InvalidPassphrase)?;
        if raw_mek.len() != 32 {
            return Err(SealError::InvalidFormat("unsealed MEK len != 32".into()));
        }
        let mut arr = Zeroizing::new([0u8; 32]);
        arr.copy_from_slice(raw_mek.as_slice());
        let mek = LockedBuf::<32>::from_slice_secret_mem(&arr)?;
        sealed.verify_mek(&mek)?;
        Ok(mek)
    }
}
