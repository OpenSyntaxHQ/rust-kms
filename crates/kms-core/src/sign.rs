use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    self, ECDSA_P384_SHA384_ASN1, ECDSA_P384_SHA384_ASN1_SIGNING, ED25519, EcdsaKeyPair,
    Ed25519KeyPair, KeyPair, ML_DSA_44, ML_DSA_44_SIGNING, ML_DSA_65, ML_DSA_65_SIGNING, ML_DSA_87,
    ML_DSA_87_SIGNING, PqdsaKeyPair, PqdsaSigningAlgorithm, UnparsedPublicKey,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::alg::AlgId;
use crate::error::CoreError;

/// Stored signing key material (always kept AEAD-encrypted inside `redb`).
#[derive(Serialize, Deserialize)]
pub struct StoredSigningSecret {
    pub alg_id: AlgId,
    #[serde(with = "crate::serde_zeroizing")]
    pub pkcs8_der: Zeroizing<Vec<u8>>,
    pub public_key: Vec<u8>,
}

impl std::fmt::Debug for StoredSigningSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "StoredSigningSecret(alg={:?}, pk_len={}, [REDACTED])",
            self.alg_id,
            self.public_key.len()
        )
    }
}

fn pqdsa_signing_alg(alg_id: AlgId) -> Result<&'static PqdsaSigningAlgorithm, CoreError> {
    match alg_id {
        AlgId::MlDsa44 => Ok(&ML_DSA_44_SIGNING),
        AlgId::MlDsa65 => Ok(&ML_DSA_65_SIGNING),
        AlgId::MlDsa87 => Ok(&ML_DSA_87_SIGNING),
        _ => Err(CoreError::WrongOperation("not an ML-DSA algorithm")),
    }
}

fn pqdsa_verify_alg(
    alg_id: AlgId,
) -> Result<&'static signature::PqdsaVerificationAlgorithm, CoreError> {
    match alg_id {
        AlgId::MlDsa44 => Ok(&ML_DSA_44),
        AlgId::MlDsa65 => Ok(&ML_DSA_65),
        AlgId::MlDsa87 => Ok(&ML_DSA_87),
        _ => Err(CoreError::WrongOperation("not an ML-DSA algorithm")),
    }
}

/// Validates whether a non-empty ML-DSA context string is allowed under the active crypto module
/// and build configuration.
///
/// Verified against `aws-lc-rs 1.20.0`: bundled FIPS module v4 rejects non-empty context strings,
/// and non-`unstable` builds do not expose `sign_with_context`.
pub fn validate_mldsa_context(context: &[u8]) -> Result<(), CoreError> {
    if context.is_empty() {
        return Ok(());
    }
    if aws_lc_rs::try_fips_mode().is_ok() && !matches!(aws_lc_rs::fips_version(), Some(v) if v >= 5)
    {
        return Err(CoreError::FipsContextForbidden);
    }
    Err(CoreError::UnsupportedAlgorithm(
        "ML-DSA non-empty context requires aws-lc-rs feature `unstable`".into(),
    ))
}

/// Generates a signing keypair (`ML-DSA-44/65/87`, `Ed25519`, or `ECDSA-P384-SHA384`).
pub fn generate_signing_keypair(alg_id: AlgId) -> Result<StoredSigningSecret, CoreError> {
    match alg_id {
        AlgId::MlDsa44 | AlgId::MlDsa65 | AlgId::MlDsa87 => {
            let alg = pqdsa_signing_alg(alg_id)?;
            let kp = PqdsaKeyPair::generate(alg).map_err(|_| CoreError::CryptoFailed)?;
            let pkcs8 = kp.to_pkcs8v1().map_err(|_| CoreError::CryptoFailed)?;
            let pk = kp.public_key().as_ref().to_vec();
            Ok(StoredSigningSecret {
                alg_id,
                pkcs8_der: Zeroizing::new(pkcs8.as_ref().to_vec()),
                public_key: pk,
            })
        }
        AlgId::Ed25519 => {
            let rng = SystemRandom::new();
            let pkcs8 =
                Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| CoreError::CryptoFailed)?;
            let kp =
                Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).map_err(|_| CoreError::CryptoFailed)?;
            Ok(StoredSigningSecret {
                alg_id,
                pkcs8_der: Zeroizing::new(pkcs8.as_ref().to_vec()),
                public_key: kp.public_key().as_ref().to_vec(),
            })
        }
        AlgId::EcdsaP384Sha384 => {
            let rng = SystemRandom::new();
            let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, &rng)
                .map_err(|_| CoreError::CryptoFailed)?;
            let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, pkcs8.as_ref())
                .map_err(|_| CoreError::CryptoFailed)?;
            Ok(StoredSigningSecret {
                alg_id,
                pkcs8_der: Zeroizing::new(pkcs8.as_ref().to_vec()),
                public_key: kp.public_key().as_ref().to_vec(),
            })
        }
        _ => Err(CoreError::WrongOperation("algorithm is not a signing key")),
    }
}

/// Signs `message` strictly inside the KMS process boundary.
pub fn sign_message(secret: &StoredSigningSecret, message: &[u8]) -> Result<Vec<u8>, CoreError> {
    sign_message_with_context(secret, message, b"")
}

/// Signs `message` with an optional ML-DSA context string, enforcing FIPS module v4's
/// empty-context restriction via [`validate_mldsa_context`].
pub fn sign_message_with_context(
    secret: &StoredSigningSecret,
    message: &[u8],
    context: &[u8],
) -> Result<Vec<u8>, CoreError> {
    match secret.alg_id {
        AlgId::MlDsa44 | AlgId::MlDsa65 | AlgId::MlDsa87 => {
            validate_mldsa_context(context)?;
            let alg = pqdsa_signing_alg(secret.alg_id)?;
            let kp = PqdsaKeyPair::from_pkcs8(alg, secret.pkcs8_der.as_slice())
                .map_err(|_| CoreError::KeyRejected("invalid ML-DSA PKCS#8 key".into()))?;
            let mut sig = vec![0u8; kp.algorithm().signature_len()];
            if !context.is_empty() {
                return Err(CoreError::UnsupportedAlgorithm(
                    "ML-DSA non-empty context requires aws-lc-rs feature `unstable`".into(),
                ));
            }
            let written = kp
                .sign(message, &mut sig)
                .map_err(|_| CoreError::CryptoFailed)?;
            sig.truncate(written);
            Ok(sig)
        }
        AlgId::Ed25519 => {
            if !context.is_empty() {
                return Err(CoreError::WrongOperation(
                    "context string is only supported for ML-DSA signing",
                ));
            }
            let kp = Ed25519KeyPair::from_pkcs8(secret.pkcs8_der.as_slice())
                .map_err(|_| CoreError::KeyRejected("invalid Ed25519 PKCS#8 key".into()))?;
            Ok(kp.sign(message).as_ref().to_vec())
        }
        AlgId::EcdsaP384Sha384 => {
            if !context.is_empty() {
                return Err(CoreError::WrongOperation(
                    "context string is only supported for ML-DSA signing",
                ));
            }
            let rng = SystemRandom::new();
            let kp = EcdsaKeyPair::from_pkcs8(
                &ECDSA_P384_SHA384_ASN1_SIGNING,
                secret.pkcs8_der.as_slice(),
            )
            .map_err(|_| CoreError::KeyRejected("invalid ECDSA-P384 PKCS#8 key".into()))?;
            let sig = kp
                .sign(&rng, message)
                .map_err(|_| CoreError::CryptoFailed)?;
            Ok(sig.as_ref().to_vec())
        }
        _ => Err(CoreError::WrongOperation("algorithm is not a signing key")),
    }
}

/// Verifies `signature` over `message` using only the exported public key bytes.
pub fn verify_signature(
    alg_id: AlgId,
    public_key_bytes: &[u8],
    message: &[u8],
    signature_bytes: &[u8],
) -> Result<bool, CoreError> {
    let ok = match alg_id {
        AlgId::MlDsa44 | AlgId::MlDsa65 | AlgId::MlDsa87 => {
            let alg = pqdsa_verify_alg(alg_id)?;
            let pk = UnparsedPublicKey::new(alg, public_key_bytes);
            pk.verify(message, signature_bytes).is_ok()
        }
        AlgId::Ed25519 => {
            let pk = UnparsedPublicKey::new(&ED25519, public_key_bytes);
            pk.verify(message, signature_bytes).is_ok()
        }
        AlgId::EcdsaP384Sha384 => {
            let pk = UnparsedPublicKey::new(&ECDSA_P384_SHA384_ASN1, public_key_bytes);
            pk.verify(message, signature_bytes).is_ok()
        }
        _ => return Err(CoreError::WrongOperation("algorithm is not a signing key")),
    };
    Ok(ok)
}
