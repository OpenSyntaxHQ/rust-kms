//! Offline recipient credentials protected by the existing seal and AEAD providers.
use base64::{Engine, engine::general_purpose::STANDARD};
use kms_core::serde_zeroizing::SecretBuffer;
use kms_core::{
    AlgId, EncryptionContext, KmsEnvelopeV1, StoredKemSecret, check_kem_consistency,
    open_direct_envelope, random_locked, seal_direct_envelope, sha384,
};
use kms_os::{LockedBuf, offline::create_private, open_verified_private_file};
use kms_seal::{Argon2idSealProvider, Pbkdf2SealProvider, SealProvider, SealedMekFile};
use serde::{Deserialize, Serialize};
use std::path::Path;
use uuid::Uuid;
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const MAX_FILE: u64 = 128 * 1024;
const VERSION: u32 = 1;

/// Input from an offline custodian using the public application algorithm vocabulary.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ImportedRecipient {
    alg_id: String,
    #[serde(with = "kms_core::serde_zeroizing")]
    pq_secret: Zeroizing<Vec<u8>>,
    pq_public: Vec<u8>,
    #[serde(with = "kms_core::serde_zeroizing::opt")]
    classical_raw_secret: Option<Zeroizing<Vec<u8>>>,
    classical_public: Option<Vec<u8>>,
}

pub(super) fn import(input: &[u8]) -> Result<StoredKemSecret> {
    let material: ImportedRecipient =
        serde_json::from_slice(input).map_err(|_| "invalid recipient key")?;
    let alg_id = AlgId::parse_name(&material.alg_id)
        .filter(|algorithm| algorithm.is_kem())
        .ok_or("unknown recipient KEM")?;
    Ok(StoredKemSecret {
        alg_id,
        pq_secret: material.pq_secret,
        pq_public: material.pq_public,
        classical_raw_secret: material.classical_raw_secret,
        classical_public: material.classical_public,
    })
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecipientFile {
    version: u32,
    algorithm: AlgId,
    public_sha384: String,
    seal: SealedMekFile,
    envelope: String,
}

impl RecipientFile {
    fn context(&self) -> EncryptionContext {
        EncryptionContext::new()
            .insert("purpose", "rust-kms-backup-recipient")
            .insert("version", self.version.to_string())
            .insert("algorithm", self.algorithm.as_str())
            .insert("public_sha384", &self.public_sha384)
            .insert("provider", &self.seal.provider_id)
    }
}

pub(super) fn save(
    secret: &StoredKemSecret,
    key_file: &Path,
    public_file: &Path,
    pass: &str,
) -> Result<()> {
    check_kem_consistency(secret)?;
    let pair_public = secret.public_key_bytes();
    let wrapping = random_locked::<32>(true)?;
    let id = Uuid::new_v4();
    let pass = pass.as_bytes();
    let seal = if kms_core::is_fips_mode() {
        Pbkdf2SealProvider::new(pass, kms_seal::PBKDF2_MIN_ITERATIONS)?.seal_mek(id, &wrapping)?
    } else {
        Argon2idSealProvider::new(pass)?.seal_mek(id, &wrapping)?
    };
    let mut file = RecipientFile {
        version: VERSION,
        algorithm: secret.alg_id,
        public_sha384: hex::encode(sha384(&pair_public)),
        seal,
        envelope: String::new(),
    };
    let mut secret_json = SecretBuffer::new(MAX_FILE as usize);
    serde_json::to_writer(&mut secret_json, secret)?;
    let envelope = seal_direct_envelope(
        wrapping.as_bytes(),
        id,
        VERSION,
        secret_json.as_ref(),
        &file.context(),
    )?;
    file.envelope = STANDARD.encode(envelope.encode()?);
    if std::fs::symlink_metadata(key_file).is_ok() || std::fs::symlink_metadata(public_file).is_ok()
    {
        return Err("recipient output files must be absent".into());
    }
    create_private(key_file, &serde_json::to_vec(&file)?)?;
    if let Err(error) = create_private(public_file, STANDARD.encode(&pair_public).as_bytes()) {
        return Err(format!(
            "protected key retained at {}. Public key export failed: {error}",
            key_file.display()
        )
        .into());
    }
    Ok(())
}

pub(super) fn load(
    path: &Path,
    pass: &Zeroizing<String>,
    expected: Option<&str>,
) -> Result<StoredKemSecret> {
    let bytes = super::read_capped_bytes(
        open_verified_private_file(path)?,
        MAX_FILE,
        "recipient key file",
    )?;
    let file: RecipientFile =
        serde_json::from_slice(&bytes).map_err(|_| "invalid recipient key file")?;
    if file.version != VERSION
        || !file.algorithm.is_kem()
        || expected.is_some_and(|alg| alg != file.algorithm.as_str())
        || file.public_sha384.len() != 96
        || !matches!(
            file.seal.provider_id.as_str(),
            kms_seal::PROVIDER_PBKDF2_V1 | kms_seal::PROVIDER_ARGON2ID_V1
        )
    {
        return Err("unsupported recipient file or algorithm mismatch".into());
    }
    file.seal.validate_header()?;
    let envelope = KmsEnvelopeV1::decode(
        &STANDARD
            .decode(&file.envelope)
            .map_err(|_| "invalid recipient envelope")?,
    )?;
    if envelope.key_uuid != file.seal.instance_uuid || envelope.key_version != VERSION {
        return Err("recipient envelope identity mismatch".into());
    }
    let key: LockedBuf<32> = super::unseal_sealed_file(&file.seal, None, Some(pass), false, None)?;
    let plain = open_direct_envelope(key.as_bytes(), &envelope, &file.context())?;
    let secret: StoredKemSecret =
        serde_json::from_slice(&plain).map_err(|_| "malformed recipient key")?;
    if secret.alg_id != file.algorithm
        || hex::encode(sha384(&secret.public_key_bytes())) != file.public_sha384
    {
        return Err("recipient key identity mismatch".into());
    }
    check_kem_consistency(&secret)?;
    Ok(secret)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preset_algorithm_contract_recipient_import_rejects_obsolete_names() -> Result<()> {
        let fixture = |name: &str| {
            serde_json::json!({
                "alg_id": name,
                "pq_secret": "",
                "pq_public": [],
                "classical_raw_secret": null,
                "classical_public": null,
            })
        };
        let alg = AlgId::HybridX25519MlKem768;
        let canonical = serde_json::to_vec(&fixture(alg.as_str()))?;
        assert_eq!(import(&canonical)?.alg_id, alg);
        for obsolete in [
            "HybridX25519MlKem768",
            "X25519MLKEM768",
            "X-WING",
            "AES-256-GCM",
        ] {
            let bytes = serde_json::to_vec(&fixture(obsolete))?;
            assert!(import(&bytes).is_err());
        }
        Ok(())
    }
}
