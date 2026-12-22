use aws_lc_rs::agreement::{
    self, ECDH_P256, ECDH_P384, EphemeralPrivateKey, UnparsedPublicKey, X25519,
};
use aws_lc_rs::kem::{
    self, Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768, ML_KEM_1024,
};
use aws_lc_rs::rand::SystemRandom;
use kms_os::LockedBuf;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::alg::AlgId;
use crate::error::CoreError;
use crate::kdf::{ct_eq, hkdf_sha384_derive, sha3_256};

/// X-Wing domain separation label from `draft-connolly-cfrg-xwing-kem` (`\./` + `/^\`).
pub const XWING_LABEL: [u8; 6] = [0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c];

/// Stored private KEM material (always kept encrypted at rest in `redb`).
///
/// Stores **both** the private and public halves because `aws_lc_rs::kem::DecapsulationKey::new`
/// cannot reconstruct the `EncapsulationKey` from raw decapsulation bytes alone.
#[derive(Serialize, Deserialize)]
pub struct StoredKemSecret {
    pub alg_id: AlgId,
    /// ML-KEM raw decapsulation key bytes.
    #[serde(with = "crate::serde_zeroizing")]
    pub pq_secret: Zeroizing<Vec<u8>>,
    /// ML-KEM raw encapsulation (public) key bytes.
    pub pq_public: Vec<u8>,
    /// Optional classical raw private scalar/seed bytes (for hybrid KEMs; serialized encrypted only).
    #[serde(with = "crate::serde_zeroizing::opt")]
    pub classical_raw_secret: Option<Zeroizing<Vec<u8>>>,
    /// Optional classical raw public key bytes (for hybrid KEMs).
    pub classical_public: Option<Vec<u8>>,
}

impl std::fmt::Debug for StoredKemSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "StoredKemSecret(alg={:?}, pk_len={}, [REDACTED])",
            self.alg_id,
            self.public_key_bytes().len()
        )
    }
}

impl StoredKemSecret {
    /// Returns the combined public key bytes (`pq_public || classical_public` for hybrids).
    pub fn public_key_bytes(&self) -> Vec<u8> {
        let mut out = self.pq_public.clone();
        if let Some(cpk) = &self.classical_public {
            out.extend_from_slice(cpk);
        }
        out
    }
}

fn pq_alg(alg_id: AlgId) -> Result<&'static kem::Algorithm<kem::AlgorithmId>, CoreError> {
    match alg_id {
        AlgId::MlKem768 | AlgId::MlKem768P256 | AlgId::HybridX25519MlKem768 => Ok(&ML_KEM_768),
        AlgId::MlKem1024 | AlgId::MlKem1024P384 => Ok(&ML_KEM_1024),
        _ => Err(CoreError::WrongOperation("algorithm is not a KEM")),
    }
}

fn pq_sizes(alg_id: AlgId) -> Result<(usize, usize), CoreError> {
    match alg_id {
        AlgId::MlKem768 | AlgId::MlKem768P256 | AlgId::HybridX25519MlKem768 => Ok((1184, 1088)),
        AlgId::MlKem1024 | AlgId::MlKem1024P384 => Ok((1568, 1568)),
        _ => Err(CoreError::WrongOperation("algorithm is not a KEM")),
    }
}

fn classical_secret_len(alg_id: AlgId) -> usize {
    match alg_id {
        AlgId::MlKem768P256 | AlgId::HybridX25519MlKem768 => 32,
        AlgId::MlKem1024P384 => 48,
        _ => 0,
    }
}

fn classical_public_len(alg_id: AlgId) -> usize {
    match alg_id {
        AlgId::MlKem768P256 => 65,         // SEC1 uncompressed P-256 point
        AlgId::MlKem1024P384 => 97,        // SEC1 uncompressed P-384 point
        AlgId::HybridX25519MlKem768 => 32, // raw X25519 public key
        _ => 0,
    }
}

fn classical_alg(alg_id: AlgId) -> Option<&'static agreement::Algorithm> {
    match alg_id {
        AlgId::MlKem768P256 => Some(&ECDH_P256),
        AlgId::MlKem1024P384 => Some(&ECDH_P384),
        AlgId::HybridX25519MlKem768 => Some(&X25519),
        _ => None,
    }
}

/// Generates a pure ML-KEM or hybrid KEM key pair and verifies pairwise consistency immediately.
pub fn generate_kem_keypair(alg_id: AlgId) -> Result<StoredKemSecret, CoreError> {
    let pq = pq_alg(alg_id)?;
    let dk = DecapsulationKey::generate(pq).map_err(|_| CoreError::CryptoFailed)?;
    let ek = dk
        .encapsulation_key()
        .map_err(|_| CoreError::CryptoFailed)?;
    let pq_secret = Zeroizing::new(
        dk.key_bytes()
            .map_err(|_| CoreError::CryptoFailed)?
            .as_ref()
            .to_vec(),
    );
    let pq_public = ek
        .key_bytes()
        .map_err(|_| CoreError::CryptoFailed)?
        .as_ref()
        .to_vec();

    let (classical_raw_secret, classical_public) = if let Some(c_alg) = classical_alg(alg_id) {
        let sk_len = classical_secret_len(alg_id);
        let mut raw = Zeroizing::new(vec![0u8; sk_len]);
        let mut found = None;
        for _ in 0..1024 {
            crate::kdf::fill_random(raw.as_mut_slice())?;
            if let Ok(sk) = agreement::PrivateKey::from_private_key(c_alg, raw.as_slice()) {
                let pk = sk
                    .compute_public_key()
                    .map_err(|_| CoreError::CryptoFailed)?;
                found = Some((raw.clone(), pk.as_ref().to_vec()));
                break;
            }
        }
        let (sk_bytes, pk_bytes) = found.ok_or(CoreError::CryptoFailed)?;
        (Some(sk_bytes), Some(pk_bytes))
    } else {
        (None, None)
    };

    let secret = StoredKemSecret {
        alg_id,
        pq_secret,
        pq_public,
        classical_raw_secret,
        classical_public,
    };
    check_kem_consistency(&secret)?;
    Ok(secret)
}

/// Performs a pairwise consistency check (encapsulate to stored `pk`, decapsulate with `sk`).
pub fn check_kem_consistency(secret: &StoredKemSecret) -> Result<(), CoreError> {
    let pk = secret.public_key_bytes();
    let (ct, ss_enc) = kem_encapsulate_public(secret.alg_id, &pk)?;
    let ss_dec = kem_decapsulate_secret(secret, &ct)?;
    if !ct_eq(ss_enc.as_bytes(), ss_dec.as_bytes()) {
        return Err(CoreError::KeyRejected(
            "KEM pairwise consistency check failed".into(),
        ));
    }
    Ok(())
}

/// Encapsulates to a recipient's raw public key, returning `(kem_ciphertext, shared_secret[32])`.
pub fn kem_encapsulate_public(
    alg_id: AlgId,
    public_key_bytes: &[u8],
) -> Result<(Vec<u8>, LockedBuf<32>), CoreError> {
    let pq = pq_alg(alg_id)?;
    let (pq_pk_len, _) = pq_sizes(alg_id)?;

    if let Some(c_alg) = classical_alg(alg_id) {
        let c_pk_len = classical_public_len(alg_id);
        let expected_len = pq_pk_len + c_pk_len;
        if public_key_bytes.len() != expected_len {
            return Err(CoreError::InvalidLength {
                expected: expected_len,
                got: public_key_bytes.len(),
            });
        }
        let pq_pk_bytes = &public_key_bytes[..pq_pk_len];
        let c_pk_bytes = &public_key_bytes[pq_pk_len..];

        let ek = EncapsulationKey::new(pq, pq_pk_bytes)
            .map_err(|_| CoreError::KeyRejected("invalid ML-KEM public key".into()))?;
        let (pq_ct, pq_ss) = ek.encapsulate().map_err(|_| CoreError::CryptoFailed)?;

        let rng = SystemRandom::new();
        let eph_sk =
            EphemeralPrivateKey::generate(c_alg, &rng).map_err(|_| CoreError::CryptoFailed)?;
        let eph_pk = eph_sk
            .compute_public_key()
            .map_err(|_| CoreError::CryptoFailed)?;
        let peer_pk = UnparsedPublicKey::new(c_alg, c_pk_bytes);

        let mut kem_ct = Vec::with_capacity(pq_ct.as_ref().len() + eph_pk.as_ref().len());
        kem_ct.extend_from_slice(pq_ct.as_ref());
        kem_ct.extend_from_slice(eph_pk.as_ref());

        let combined =
            agreement::agree_ephemeral(eph_sk, peer_pk, CoreError::CryptoFailed, |classical_ss| {
                combine_hybrid_hkdf384(
                    alg_id,
                    pq_ss.as_ref(),
                    classical_ss,
                    pq_ct.as_ref(),
                    eph_pk.as_ref(),
                    c_pk_bytes,
                )
            })?;
        Ok((kem_ct, combined))
    } else {
        let ek = EncapsulationKey::new(pq, public_key_bytes)
            .map_err(|_| CoreError::KeyRejected("invalid ML-KEM public key".into()))?;
        let (ct, ss) = ek.encapsulate().map_err(|_| CoreError::CryptoFailed)?;
        let mut locked = LockedBuf::<32>::zeroed()?;
        let src = ss.as_ref();
        if src.len() != 32 {
            return Err(CoreError::InvalidLength {
                expected: 32,
                got: src.len(),
            });
        }
        locked.as_bytes_mut().copy_from_slice(src);
        Ok((ct.as_ref().to_vec(), locked))
    }
}

/// Decapsulates `kem_ciphertext` using stored secret material (implicit rejection via ML-KEM).
pub fn kem_decapsulate_secret(
    secret: &StoredKemSecret,
    kem_ciphertext: &[u8],
) -> Result<LockedBuf<32>, CoreError> {
    let pq = pq_alg(secret.alg_id)?;
    let (_, pq_ct_len) = pq_sizes(secret.alg_id)?;
    let dk = DecapsulationKey::new(pq, secret.pq_secret.as_slice())
        .map_err(|_| CoreError::KeyRejected("invalid ML-KEM decapsulation key".into()))?;

    if let Some(c_alg) = classical_alg(secret.alg_id) {
        let c_ct_len = classical_public_len(secret.alg_id);
        let expected_len = pq_ct_len + c_ct_len;
        if kem_ciphertext.len() != expected_len {
            return Err(CoreError::InvalidLength {
                expected: expected_len,
                got: kem_ciphertext.len(),
            });
        }
        let pq_ct = &kem_ciphertext[..pq_ct_len];
        let c_ct = &kem_ciphertext[pq_ct_len..];
        let pq_ss = dk
            .decapsulate(Ciphertext::from(pq_ct))
            .map_err(|_| CoreError::CryptoFailed)?;

        let c_raw = secret
            .classical_raw_secret
            .as_ref()
            .ok_or_else(|| CoreError::KeyRejected("missing classical private key".into()))?;
        let c_pk = secret
            .classical_public
            .as_ref()
            .ok_or_else(|| CoreError::KeyRejected("missing classical public key".into()))?;
        let c_sk = agreement::PrivateKey::from_private_key(c_alg, c_raw.as_slice())
            .map_err(|_| CoreError::KeyRejected("invalid classical raw private key".into()))?;
        let eph_pk = UnparsedPublicKey::new(c_alg, c_ct);

        agreement::agree(&c_sk, eph_pk, CoreError::CryptoFailed, |classical_ss| {
            combine_hybrid_hkdf384(
                secret.alg_id,
                pq_ss.as_ref(),
                classical_ss,
                pq_ct,
                c_ct,
                c_pk,
            )
        })
    } else {
        if kem_ciphertext.len() != pq_ct_len {
            return Err(CoreError::InvalidLength {
                expected: pq_ct_len,
                got: kem_ciphertext.len(),
            });
        }
        let ss = dk
            .decapsulate(Ciphertext::from(kem_ciphertext))
            .map_err(|_| CoreError::CryptoFailed)?;
        let mut locked = LockedBuf::<32>::zeroed()?;
        if ss.as_ref().len() != 32 {
            return Err(CoreError::InvalidLength {
                expected: 32,
                got: ss.as_ref().len(),
            });
        }
        locked.as_bytes_mut().copy_from_slice(ss.as_ref());
        Ok(locked)
    }
}

/// Domain-separated HKDF-SHA-384 hybrid combiner binding both shared secrets, both ciphertexts,
/// and the classical recipient public key (protects against key/ciphertext substitution).
fn combine_hybrid_hkdf384(
    alg_id: AlgId,
    pq_ss: &[u8],
    classical_ss: &[u8],
    pq_ct: &[u8],
    classical_ct: &[u8],
    classical_pk: &[u8],
) -> Result<LockedBuf<32>, CoreError> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(pq_ss.len() + classical_ss.len()));
    ikm.extend_from_slice(pq_ss);
    ikm.extend_from_slice(classical_ss);

    let pq_ct_len = u16::try_from(pq_ct.len()).map_err(|_| CoreError::PayloadTooLarge {
        max: u16::MAX as usize,
    })?;
    let classical_ct_len =
        u16::try_from(classical_ct.len()).map_err(|_| CoreError::PayloadTooLarge {
            max: u16::MAX as usize,
        })?;
    let classical_pk_len =
        u16::try_from(classical_pk.len()).map_err(|_| CoreError::PayloadTooLarge {
            max: u16::MAX as usize,
        })?;

    let mut info = Vec::with_capacity(
        alg_id.spec_rev().len() + pq_ct.len() + classical_ct.len() + classical_pk.len() + 8,
    );
    info.extend_from_slice(alg_id.spec_rev().as_bytes());
    info.extend_from_slice(&pq_ct_len.to_be_bytes());
    info.extend_from_slice(pq_ct);
    info.extend_from_slice(&classical_ct_len.to_be_bytes());
    info.extend_from_slice(classical_ct);
    info.extend_from_slice(&classical_pk_len.to_be_bytes());
    info.extend_from_slice(classical_pk);

    let mut out = LockedBuf::<32>::zeroed()?;
    hkdf_sha384_derive(
        ikm.as_slice(),
        b"rust-kms-hybrid-kem-v1",
        &info,
        out.as_bytes_mut(),
    )?;
    Ok(out)
}

/// Exact X-Wing combiner (`SHA3-256(ss_M || ss_X || ct_X || pk_X || "\./" || "/^\")`).
/// Provided as a verified spec primitive for future RFC/seed-import interoperability.
pub fn xwing_combiner(
    ss_m: &[u8; 32],
    ss_x: &[u8; 32],
    ct_x: &[u8; 32],
    pk_x: &[u8; 32],
) -> [u8; 32] {
    let mut input = Zeroizing::new([0u8; 134]);
    input[0..32].copy_from_slice(ss_m);
    input[32..64].copy_from_slice(ss_x);
    input[64..96].copy_from_slice(ct_x);
    input[96..128].copy_from_slice(pk_x);
    input[128..134].copy_from_slice(&XWING_LABEL);
    sha3_256(input.as_slice())
}
