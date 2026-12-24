use std::num::NonZeroU32;

use aws_lc_rs::{digest, hkdf, hmac, pbkdf2, rand};
use kms_os::LockedBuf;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::error::CoreError;

/// Derived root subkeys kept strictly inside page-locked secret memory (`memfd_secret` when
/// available on Linux, otherwise `mmap` + `mlock` + `MADV_DONTDUMP`).
#[derive(Debug)]
pub struct DerivedSubkeys {
    pub store_aead_key: LockedBuf<32>,
    pub meta_mac_key: LockedBuf<48>,
    pub audit_hmac_key: LockedBuf<48>,
    pub backup_kek_seed: LockedBuf<32>,
}

/// Computes SHA-256 digest (used for TPM 2.0 `PolicyAuthorize` `aHash` with SHA-256 `nameAlg`).
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let d = digest::digest(&digest::SHA256, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// Computes SHA-384 digest (minimum hash floor for audit chains, fingerprints, and KDFs).
pub fn sha384(data: &[u8]) -> [u8; 48] {
    let d = digest::digest(&digest::SHA384, data);
    let mut out = [0u8; 48];
    out.copy_from_slice(d.as_ref());
    out
}

/// Computes SHA-384 incrementally from any [`std::io::Read`] source using a fixed 64 KiB buffer
/// (constant memory on multi-gigabyte release artifacts).
pub fn sha384_reader<R: std::io::Read>(mut reader: R) -> Result<[u8; 48], std::io::Error> {
    let mut ctx = digest::Context::new(&digest::SHA384);
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        ctx.update(&buf[..n]);
    }
    let d = ctx.finish();
    let mut out = [0u8; 48];
    out.copy_from_slice(d.as_ref());
    Ok(out)
}

/// Domain-separated signing input for an artifact's SHA-384 digest.
pub fn artifact_signing_digest(file_digest: &[u8; 48]) -> [u8; 48] {
    const DOMAIN: &[u8] = b"rust-kms-artifact-v1\0";
    let mut message = [0; DOMAIN.len() + 48];
    message[..DOMAIN.len()].copy_from_slice(DOMAIN);
    message[DOMAIN.len()..].copy_from_slice(file_digest);
    sha384(&message)
}

/// Computes SHA-512 digest.
pub fn sha512(data: &[u8]) -> [u8; 64] {
    let d = digest::digest(&digest::SHA512, data);
    let mut out = [0u8; 64];
    out.copy_from_slice(d.as_ref());
    out
}

/// Computes SHA3-256 digest (used in X-Wing combiner specification).
pub fn sha3_256(data: &[u8]) -> [u8; 32] {
    let d = digest::digest(&digest::SHA3_256, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// Computes the lowercase SHA-384 hex fingerprint of a DER SubjectPublicKeyInfo.
pub fn spki_sha384_hex(spki_der: &[u8]) -> String {
    hex::encode(sha384(spki_der))
}

/// Fills `dest` with cryptographically secure random bytes from `aws_lc_rs::rand`.
pub fn fill_random(dest: &mut [u8]) -> Result<(), CoreError> {
    rand::fill(dest).map_err(|_| CoreError::CryptoFailed)
}

/// Generates a random fixed-size buffer in locked secret memory.
pub fn random_locked<const N: usize>(prefer_secret_mem: bool) -> Result<LockedBuf<N>, CoreError> {
    let mut buf = if prefer_secret_mem {
        LockedBuf::<N>::zeroed_secret_mem()?
    } else {
        LockedBuf::<N>::zeroed()?
    };
    fill_random(buf.as_bytes_mut())?;
    Ok(buf)
}

/// Pre-built HMAC-SHA-384 key schedule (reusable across threads without exposing raw bytes).
#[derive(Clone)]
pub struct HmacSha384Key(hmac::Key);

impl std::fmt::Debug for HmacSha384Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HmacSha384Key([REDACTED])")
    }
}

impl HmacSha384Key {
    pub fn new(key: &[u8]) -> Self {
        Self(hmac::Key::new(hmac::HMAC_SHA384, key))
    }

    pub fn sign(&self, msg: &[u8]) -> [u8; 48] {
        let tag = hmac::sign(&self.0, msg);
        let mut out = [0u8; 48];
        out.copy_from_slice(tag.as_ref());
        out
    }

    pub fn verify(&self, msg: &[u8], tag: &[u8]) -> Result<(), CoreError> {
        hmac::verify(&self.0, msg, tag).map_err(|_| CoreError::AuthTagMismatch)
    }
}

/// Computes HMAC-SHA-384 over `data`.
pub fn hmac_sha384(key: &[u8], data: &[u8]) -> [u8; 48] {
    let k = hmac::Key::new(hmac::HMAC_SHA384, key);
    let tag = hmac::sign(&k, data);
    let mut out = [0u8; 48];
    out.copy_from_slice(tag.as_ref());
    out
}

/// Verifies HMAC-SHA-384 in constant time.
pub fn hmac_sha384_verify(key: &[u8], data: &[u8], expected_tag: &[u8]) -> Result<(), CoreError> {
    let k = hmac::Key::new(hmac::HMAC_SHA384, key);
    hmac::verify(&k, data, expected_tag).map_err(|_| CoreError::AuthTagMismatch)
}

/// Computes HMAC-SHA-512 over `data`.
pub fn hmac_sha512(key: &[u8], data: &[u8]) -> [u8; 64] {
    let k = hmac::Key::new(hmac::HMAC_SHA512, key);
    let tag = hmac::sign(&k, data);
    let mut out = [0u8; 64];
    out.copy_from_slice(tag.as_ref());
    out
}

/// Verifies HMAC-SHA-512 in constant time.
pub fn hmac_sha512_verify(key: &[u8], data: &[u8], expected_tag: &[u8]) -> Result<(), CoreError> {
    let k = hmac::Key::new(hmac::HMAC_SHA512, key);
    hmac::verify(&k, data, expected_tag).map_err(|_| CoreError::AuthTagMismatch)
}

/// Helper struct implementing `hkdf::KeyType` for runtime-sized output lengths.
struct DynKeyLen(usize);

impl hkdf::KeyType for DynKeyLen {
    fn len(&self) -> usize {
        self.0
    }
}

/// HKDF-SHA-384 Extract step (RFC 5869), zeroizing the pseudorandom key on drop.
pub fn hkdf_sha384_extract(salt: &[u8], ikm: &[u8]) -> Zeroizing<[u8; 48]> {
    let s = hmac::Key::new(hmac::HMAC_SHA384, salt);
    let tag = hmac::sign(&s, ikm);
    let mut out = Zeroizing::new([0u8; 48]);
    out.copy_from_slice(tag.as_ref());
    out
}

/// NIST SP 800-108 Rev. 1 Counter Mode KDF with HMAC-SHA-384 PRF:
/// `K(i) = HMAC-SHA-384(ki, [i]_32 || label || 0x00 || context || [L_bits]_32)`.
pub fn sp800_108_counter_kdf_sha384(
    ki: &[u8],
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Result<(), CoreError> {
    if out.is_empty() {
        return Ok(());
    }
    let out_bits = out
        .len()
        .checked_mul(8)
        .and_then(|b| u32::try_from(b).ok())
        .ok_or(CoreError::PayloadTooLarge {
            max: (u32::MAX / 8) as usize,
        })?;
    let key = hmac::Key::new(hmac::HMAC_SHA384, ki);
    let mut input = Vec::with_capacity(4 + label.len() + 1 + context.len() + 4);
    let mut written = 0usize;
    let mut counter = 1u32;
    while written < out.len() {
        input.clear();
        input.extend_from_slice(&counter.to_be_bytes());
        input.extend_from_slice(label);
        input.push(0x00);
        input.extend_from_slice(context);
        input.extend_from_slice(&out_bits.to_be_bytes());

        let block = hmac::sign(&key, &input);
        let mut block_bytes = Zeroizing::new([0u8; 48]);
        block_bytes.copy_from_slice(block.as_ref());
        let take = (out.len() - written).min(block_bytes.len());
        out[written..written + take].copy_from_slice(&block_bytes[..take]);
        written += take;
        counter = counter.checked_add(1).ok_or(CoreError::CryptoFailed)?;
    }
    Ok(())
}

/// HKDF-SHA-384 Expand step from a PRK directly into `out`.
pub fn hkdf_sha384_expand_from_prk(
    prk_bytes: &[u8],
    info: &[u8],
    out: &mut [u8],
) -> Result<(), CoreError> {
    let prk = hkdf::Prk::new_less_safe(hkdf::HKDF_SHA384, prk_bytes);
    let info_slices = [info];
    let okm = prk
        .expand(&info_slices, DynKeyLen(out.len()))
        .map_err(|_| CoreError::CryptoFailed)?;
    okm.fill(out).map_err(|_| CoreError::CryptoFailed)
}

/// Single-shot HKDF-SHA-384 derive into caller-provided slice.
pub fn hkdf_sha384_derive(
    ikm: &[u8],
    salt: &[u8],
    info: &[u8],
    out: &mut [u8],
) -> Result<(), CoreError> {
    let s = hkdf::Salt::new(hkdf::HKDF_SHA384, salt);
    let prk = s.extract(ikm);
    let info_slices = [info];
    let okm = prk
        .expand(&info_slices, DynKeyLen(out.len()))
        .map_err(|_| CoreError::CryptoFailed)?;
    okm.fill(out).map_err(|_| CoreError::CryptoFailed)
}

/// Derives a fixed-size key via HKDF-SHA-384 directly into locked secret memory.
pub fn hkdf_sha384_locked<const N: usize>(
    ikm: &[u8],
    salt: &[u8],
    info: &[u8],
    prefer_secret_mem: bool,
) -> Result<LockedBuf<N>, CoreError> {
    let mut out = if prefer_secret_mem {
        LockedBuf::<N>::zeroed_secret_mem()?
    } else {
        LockedBuf::<N>::zeroed()?
    };
    hkdf_sha384_derive(ikm, salt, info, out.as_bytes_mut())?;
    Ok(out)
}

/// Derives the four domain-separated root subkeys from the unsealed MEK.
pub fn derive_mek_subkeys(
    mek: &LockedBuf<32>,
    instance_uuid: &[u8; 16],
) -> Result<DerivedSubkeys, CoreError> {
    Ok(DerivedSubkeys {
        store_aead_key: hkdf_sha384_locked::<32>(
            mek.as_bytes(),
            instance_uuid,
            b"rust-kms-v1-store-aead",
            true,
        )?,
        meta_mac_key: hkdf_sha384_locked::<48>(
            mek.as_bytes(),
            instance_uuid,
            b"rust-kms-v1-meta-mac",
            true,
        )?,
        audit_hmac_key: hkdf_sha384_locked::<48>(
            mek.as_bytes(),
            instance_uuid,
            b"rust-kms-v1-audit-hmac",
            true,
        )?,
        backup_kek_seed: hkdf_sha384_locked::<32>(
            mek.as_bytes(),
            instance_uuid,
            b"rust-kms-v1-backup-seed",
            true,
        )?,
    })
}

/// Derives a 32-byte key via FIPS-approved PBKDF2-HMAC-SHA-384 into locked memory.
pub fn pbkdf2_hmac_sha384_locked(
    passphrase: &[u8],
    salt: &[u8],
    iterations: u32,
) -> Result<LockedBuf<32>, CoreError> {
    let nz = NonZeroU32::new(iterations).ok_or(CoreError::CryptoFailed)?;
    let mut out = LockedBuf::<32>::zeroed_secret_mem()?;
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA384,
        nz,
        salt,
        passphrase,
        out.as_bytes_mut(),
    );
    Ok(out)
}

/// Constant-time equality check returning `true` iff slices match byte-for-byte.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}
