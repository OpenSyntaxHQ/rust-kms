//! Master Encryption Key (MEK) sealing providers (Shamir M-of-N, Argon2id/PBKDF2, Linux TPM 2.0, Windows CNG).

pub mod passphrase;
pub mod provider;
pub mod shamir;
pub mod windows_cng;

#[cfg(all(target_os = "linux", feature = "tpm2"))]
pub mod linux_tpm2;

pub use passphrase::{
    ARGON2_M_COST_KIB, ARGON2_MAX_M_COST_KIB, ARGON2_MAX_P_COST, ARGON2_MAX_T_COST,
    ARGON2_MIN_M_COST_KIB, ARGON2_MIN_P_COST, ARGON2_MIN_T_COST, ARGON2_P_COST, ARGON2_T_COST,
    Argon2idSealProvider, PBKDF2_MAX_ITERATIONS, PBKDF2_MIN_ITERATIONS, Pbkdf2SealProvider,
};
pub use provider::{
    PROVIDER_ARGON2ID_V1, PROVIDER_LINUX_TPM2_V1, PROVIDER_PBKDF2_V1, PROVIDER_SHAMIR_V1,
    PROVIDER_WIN_CNG_PCP_V1, SEAL_FORMAT_VERSION, SEAL_MAGIC, SealError, SealProvider,
    SealedMekFile, UnsealInput,
};
pub use shamir::{SHARE_ENVELOPE_VERSION, ShamirMetadata, ShamirSealProvider};
pub use windows_cng::{
    WIN_NCRYPT_PERSIST_DACL_COLLISION, WIN_PCP_ECC_SRK_HANDLE, WindowsCngSealProvider,
};

#[cfg(test)]
mod tests {
    use super::*;
    use kms_core::random_locked;
    use uuid::Uuid;

    #[test]
    fn shamir_3_of_5_roundtrip_and_tamper_rejection() -> Result<(), Box<dyn std::error::Error>> {
        let provider = ShamirSealProvider::new(3, 5)?;
        let uuid = Uuid::new_v4();
        let mek = random_locked::<32>(true)?;
        let (sealed, shares) = provider.seal_and_split(uuid, &mek)?;
        assert_eq!(shares.len(), 5);

        // Any 3 distinct shares reconstruct exact MEK
        let subset = vec![
            shares[0].to_string(),
            shares[2].to_string(),
            shares[4].to_string(),
        ];
        let got = provider.unseal_mek(&sealed, UnsealInput::ShamirShares(&subset))?;
        assert_eq!(got.as_bytes(), mek.as_bytes());

        // Fewer than threshold fails
        let too_few = vec![shares[0].to_string(), shares[1].to_string()];
        assert!(
            provider
                .unseal_mek(&sealed, UnsealInput::ShamirShares(&too_few))
                .is_err()
        );

        // Duplicate share fails
        let dup = vec![
            shares[0].to_string(),
            shares[0].to_string(),
            shares[1].to_string(),
        ];
        assert!(
            provider
                .unseal_mek(&sealed, UnsealInput::ShamirShares(&dup))
                .is_err()
        );

        // Mutated share fails checksum check
        let mut bad = shares[0].to_string();
        let last = bad.pop().ok_or("empty share")?;
        bad.push(if last == 'A' { 'B' } else { 'A' });
        let with_bad = vec![bad, shares[1].to_string(), shares[2].to_string()];
        assert!(
            provider
                .unseal_mek(&sealed, UnsealInput::ShamirShares(&with_bad))
                .is_err()
        );

        // Inconsistent extra share with valid checksum must be rejected
        use base64::Engine;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let rebuild_share = |mut raw: Vec<u8>| -> String {
            let body_len = raw.len() - 16;
            let csum = kms_core::sha384(&raw[..body_len]);
            raw[body_len..].copy_from_slice(&csum[..16]);
            format!("rkms1.{}", URL_SAFE_NO_PAD.encode(&raw))
        };
        let s3_raw = URL_SAFE_NO_PAD.decode(shares[3].trim_start_matches("rkms1."))?;
        let mut bad_extra = s3_raw.clone();
        bad_extra[25] ^= 0x01;
        let with_inconsistent_extra = vec![
            shares[0].to_string(),
            shares[1].to_string(),
            shares[2].to_string(),
            rebuild_share(bad_extra),
        ];
        assert!(
            provider
                .unseal_mek(&sealed, UnsealInput::ShamirShares(&with_inconsistent_extra))
                .is_err()
        );

        // idx == 0, idx > total_n, and wrong total_n rejected even with valid checksums
        let mut idx0 = s3_raw.clone();
        idx0[19] = 0;
        idx0[20] = 0;
        assert!(
            ShamirSealProvider::decode_share_envelope_with_total(&rebuild_share(idx0), uuid, 3, 5)
                .is_err()
        );
        let mut idx6 = s3_raw.clone();
        idx6[19] = 6;
        idx6[20] = 6;
        assert!(
            ShamirSealProvider::decode_share_envelope_with_total(&rebuild_share(idx6), uuid, 3, 5)
                .is_err()
        );
        let mut wrong_n = s3_raw;
        wrong_n[18] = 6;
        assert!(
            ShamirSealProvider::decode_share_envelope_with_total(
                &rebuild_share(wrong_n),
                uuid,
                3,
                5
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn passphrase_rejects_empty_dos_bounds_and_ciphertext_tamper()
    -> Result<(), Box<dyn std::error::Error>> {
        let uuid = Uuid::new_v4();
        let mek = random_locked::<32>(true)?;

        // Empty passphrase rejected at construction and unseal
        assert!(matches!(
            Pbkdf2SealProvider::new(Vec::new(), PBKDF2_MIN_ITERATIONS),
            Err(SealError::InvalidPassphrase)
        ));
        assert!(Pbkdf2SealProvider::new(b"pw".to_vec(), u32::MAX).is_err());

        let pbkdf2 = Pbkdf2SealProvider::new(b"strong-pass".to_vec(), PBKDF2_MIN_ITERATIONS)?;
        let sealed = pbkdf2.seal_mek(uuid, &mek)?;
        assert!(matches!(
            pbkdf2.unseal_mek(&sealed, UnsealInput::Passphrase(b"")),
            Err(SealError::InvalidPassphrase)
        ));

        // DoS iterations = u32::MAX in metadata rejected immediately
        let mut dos_pb = sealed.clone();
        let mut pb_meta: serde_json::Value = serde_json::from_slice(&dos_pb.provider_metadata)?;
        pb_meta["iterations"] = serde_json::Value::from(u32::MAX);
        dos_pb.provider_metadata = serde_json::to_vec(&pb_meta)?;
        assert!(
            pbkdf2
                .unseal_mek(&dos_pb, UnsealInput::Passphrase(b"strong-pass"))
                .is_err()
        );

        // Ciphertext tamper rejected by header_mac
        let mut ct_bad = sealed;
        if let Some(b) = ct_bad.ciphertext.last_mut() {
            *b ^= 0x01;
        }
        assert!(matches!(
            pbkdf2.unseal_mek(&ct_bad, UnsealInput::Passphrase(b"strong-pass")),
            Err(SealError::InvalidPassphrase)
        ));

        if !(cfg!(feature = "fips") || kms_core::is_fips_mode()) {
            assert!(matches!(
                Argon2idSealProvider::new_for_test(Vec::new()),
                Err(SealError::InvalidPassphrase)
            ));
            let argon = Argon2idSealProvider::new_for_test(b"argon-pw".to_vec())?;
            let a_sealed = argon.seal_mek(uuid, &mek)?;
            for (field, val) in [
                ("m_cost_kib", u32::MAX),
                ("m_cost_kib", 8192),
                ("t_cost", 17),
                ("t_cost", 2),
                ("p_cost", 17),
                ("p_cost", 0),
            ] {
                let mut dos_a = a_sealed.clone();
                let mut a_meta: serde_json::Value =
                    serde_json::from_slice(&dos_a.provider_metadata)?;
                a_meta[field] = serde_json::Value::from(val);
                dos_a.provider_metadata = serde_json::to_vec(&a_meta)?;
                assert!(
                    argon
                        .unseal_mek(&dos_a, UnsealInput::Passphrase(b"argon-pw"))
                        .is_err(),
                    "Argon2 field {field}={val} should be rejected"
                );
            }
            let mut a_ct_bad = a_sealed;
            if let Some(b) = a_ct_bad.ciphertext.last_mut() {
                *b ^= 0x01;
            }
            assert!(matches!(
                argon.unseal_mek(&a_ct_bad, UnsealInput::Passphrase(b"argon-pw")),
                Err(SealError::InvalidPassphrase)
            ));
        }
        Ok(())
    }

    #[test]
    fn pbkdf2_and_argon2id_respect_fips_boundary() -> Result<(), Box<dyn std::error::Error>> {
        let uuid = Uuid::new_v4();
        let mek = random_locked::<32>(true)?;
        let pbkdf2 = Pbkdf2SealProvider::new(
            b"correct horse battery staple".to_vec(),
            PBKDF2_MIN_ITERATIONS,
        )?;
        let sealed = pbkdf2.seal_mek(uuid, &mek)?;
        let unsealed = pbkdf2.unseal_mek(
            &sealed,
            UnsealInput::Passphrase(b"correct horse battery staple"),
        )?;
        assert_eq!(mek.as_bytes(), unsealed.as_bytes());
        assert!(
            pbkdf2
                .unseal_mek(&sealed, UnsealInput::Passphrase(b"wrong"))
                .is_err()
        );

        if cfg!(feature = "fips") || kms_core::is_fips_mode() {
            assert!(matches!(
                Argon2idSealProvider::new_for_test(b"pw".to_vec()),
                Err(SealError::ForbiddenInFips(_))
            ));
        } else {
            let argon = Argon2idSealProvider::new_for_test(b"pw".to_vec())?;
            let a_sealed = argon.seal_mek(uuid, &mek)?;
            let a_unsealed = argon.unseal_mek(&a_sealed, UnsealInput::Passphrase(b"pw"))?;
            assert_eq!(mek.as_bytes(), a_unsealed.as_bytes());
            assert!(
                argon
                    .unseal_mek(&a_sealed, UnsealInput::Passphrase(b"bad"))
                    .is_err()
            );
        }
        Ok(())
    }
}
