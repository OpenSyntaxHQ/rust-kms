//! Non-exportable cryptographic execution engine backed by `aws-lc-rs`.

pub mod aead;
pub mod alg;
pub mod envelope;
pub mod error;
pub mod hpke;
pub mod kdf;
pub mod kem;
pub mod serde_zeroizing;
pub mod sign;

pub use aead::{
    Aes256GcmKey, aes128_gcm_open_raw, aes128_gcm_seal_raw, aes256_gcm_open_raw,
    aes256_gcm_seal_raw, open_aes128_legacy_envelope, open_direct_envelope,
    seal_aes128_legacy_envelope, seal_direct_envelope,
};
pub use alg::{
    AlgId, HPKE_AEAD_AES_128_GCM, HPKE_AEAD_AES_256_GCM, HPKE_KDF_HKDF_SHA384, HPKE_KDF_NONE,
};
pub use envelope::{
    AEAD_NONCE_LEN, AEAD_TAG_LEN, ENVELOPE_FORMAT_VERSION, ENVELOPE_MAGIC, EncryptionContext,
    EnvelopeMode, KmsEnvelopeV1,
};
pub use error::CoreError;
pub use hpke::{hpke_export_secret, hpke_open_secret, hpke_seal_to_public};
pub use kdf::{
    DerivedSubkeys, HmacSha384Key, artifact_signing_digest, ct_eq, derive_mek_subkeys, fill_random,
    hkdf_sha384_derive, hkdf_sha384_locked, hmac_sha384, hmac_sha384_verify, hmac_sha512,
    hmac_sha512_verify, pbkdf2_hmac_sha384_locked, random_locked, sha3_256, sha256, sha384,
    sha384_reader, sha512, sp800_108_counter_kdf_sha384, spki_sha384_hex,
};
pub use kem::{
    StoredKemSecret, XWING_LABEL, check_kem_consistency, generate_kem_keypair,
    kem_decapsulate_secret, kem_encapsulate_public, xwing_combiner,
};
pub use sign::{
    StoredSigningSecret, generate_signing_keypair, sign_message, sign_message_with_context,
    validate_mldsa_context, verify_signature,
};

/// Returns true if the active `aws-lc-rs` cryptographic module is operating in FIPS mode.
pub fn is_fips_mode() -> bool {
    aws_lc_rs::try_fips_mode().is_ok()
}

/// Returns the active AWS-LC FIPS module major version when available (e.g., `Some(4)`).
pub fn fips_version() -> Option<u32> {
    aws_lc_rs::fips_version()
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use uuid::Uuid;

    #[test]
    fn sha384_empty_matches_nist_vector() {
        let got = sha384(b"");
        assert_eq!(got[0], 0x38);
        assert_eq!(got[1], 0xb0);
        assert_eq!(got[47], 0x5b);
    }

    #[test]
    fn direct_envelope_roundtrip_and_aad_rejection() -> Result<(), CoreError> {
        let key = [0x42u8; 32];
        let ctx = EncryptionContext::new()
            .insert("tenant_id", "acme")
            .insert("table", "orders");
        let env = seal_direct_envelope(&key, Uuid::new_v4(), 1, b"secret-payload", &ctx)?;
        let encoded = env.encode()?;
        let decoded = KmsEnvelopeV1::decode(&encoded)?;
        let pt = open_direct_envelope(&key, &decoded, &ctx)?;
        assert_eq!(pt.as_slice(), b"secret-payload");

        let wrong_ctx = EncryptionContext::new().insert("tenant_id", "evil");
        assert!(open_direct_envelope(&key, &decoded, &wrong_ctx).is_err());

        let mut tampered_ver = decoded.clone();
        tampered_ver.key_version = 2;
        assert!(open_direct_envelope(&key, &tampered_ver, &ctx).is_err());
        Ok(())
    }

    #[test]
    fn hybrid_kem_and_hpke_roundtrip() -> Result<(), CoreError> {
        for alg in [
            AlgId::MlKem768,
            AlgId::MlKem1024,
            AlgId::MlKem768P256,
            AlgId::MlKem1024P384,
            AlgId::HybridX25519MlKem768,
        ] {
            let sk = generate_kem_keypair(alg)?;
            let pk = sk.public_key_bytes();
            let ctx = EncryptionContext::new().insert("purpose", "hpke-test");
            let env = hpke_seal_to_public(alg, &pk, Uuid::new_v4(), 1, b"pq-hello", &ctx, None)?;
            let pt = hpke_open_secret(&sk, &env, &ctx, None)?;
            assert_eq!(pt.as_slice(), b"pq-hello");

            // PSK mode roundtrip + wrong PSK rejection
            let psk = (
                b"shared-psk-value-32-bytes-min!!!" as &[u8],
                b"psk-id-1" as &[u8],
            );
            let env_psk =
                hpke_seal_to_public(alg, &pk, Uuid::new_v4(), 1, b"pq-psk", &ctx, Some(psk))?;
            let pt_psk = hpke_open_secret(&sk, &env_psk, &ctx, Some(psk))?;
            assert_eq!(pt_psk.as_slice(), b"pq-psk");
            assert!(
                hpke_open_secret(&sk, &env_psk, &ctx, Some((b"wrong-psk", b"psk-id-1"))).is_err()
            );
        }
        Ok(())
    }

    #[test]
    fn mldsa_and_classical_sign_verify() -> Result<(), CoreError> {
        for alg in [
            AlgId::MlDsa44,
            AlgId::MlDsa65,
            AlgId::MlDsa87,
            AlgId::Ed25519,
            AlgId::EcdsaP384Sha384,
        ] {
            let sk = generate_signing_keypair(alg)?;
            let sig = sign_message(&sk, b"release-digest-v1")?;
            assert!(verify_signature(
                alg,
                &sk.public_key,
                b"release-digest-v1",
                &sig
            )?);
            assert!(!verify_signature(
                alg,
                &sk.public_key,
                b"tampered-digest",
                &sig
            )?);
        }
        Ok(())
    }

    #[test]
    fn mldsa_context_rule_matches_fips_version() {
        assert!(validate_mldsa_context(b"ctx").is_err());
        assert!(validate_mldsa_context(b"").is_ok());
    }

    #[test]
    fn preset_algorithm_contract_rejects_obsolete_names() {
        for name in [
            "aes-256-gcm",
            " AES-256-GCM",
            "AES_256_GCM",
            "AES256GCM",
            "AES128GCM",
            "AES-128-GCM-LEGACY",
            "ML_KEM_768",
            "MLKEM768",
            "ML_KEM_1024",
            "MLKEM1024",
            "ML_KEM_768_P256",
            "ML-KEM-768-P256",
            "ML_KEM_1024_P384",
            "ML-KEM-1024-P384",
            "X25519-MLKEM768",
            "X25519MLKEM768",
            "SECP384R1MLKEM1024",
            "ML_DSA_44",
            "MLDSA44",
            "ML_DSA_65",
            "MLDSA65",
            "ML_DSA_87",
            "MLDSA87",
            "ED25519",
            "ECDSA-P384",
            "ECDSA_P384_SHA384",
            "HMAC_SHA384",
            "HMAC-SHA384",
            "HMAC_SHA512",
            "HMAC-SHA512",
            "SLH-DSA-128S",
            "X-WING",
            "SHA-384",
            "SHA3-256",
            "0x647A",
        ] {
            assert_eq!(AlgId::parse_name(name), None, "accepted {name}");
        }
    }

    #[test]
    fn alg_id_from_u16_and_parse_name_roundtrip() {
        let all = [
            AlgId::Aes256Gcm,
            AlgId::Aes128GcmLegacy,
            AlgId::MlKem768,
            AlgId::MlKem1024,
            AlgId::MlKem768P256,
            AlgId::MlKem1024P384,
            AlgId::HybridX25519MlKem768,
            AlgId::MlDsa44,
            AlgId::MlDsa65,
            AlgId::MlDsa87,
            AlgId::Ed25519,
            AlgId::EcdsaP384Sha384,
            AlgId::HmacSha384,
            AlgId::HmacSha512,
        ];
        for alg in all {
            assert_eq!(AlgId::from_u16(alg as u16), Some(alg));
            assert_eq!(AlgId::parse_name(alg.as_str()), Some(alg));
        }
        assert_eq!(AlgId::from_u16(0xFFFF), None);
        assert_eq!(AlgId::from_u16(0x647A), None);
        assert_eq!(
            AlgId::parse_name("ECDSA-P384-SHA384"),
            Some(AlgId::EcdsaP384Sha384)
        );
    }

    #[test]
    fn serde_zeroizing_uses_base64_string() -> Result<(), Box<dyn std::error::Error>> {
        let sk = generate_signing_keypair(AlgId::Ed25519)?;
        let json = serde_json::to_string(&sk)?;
        let val: serde_json::Value = serde_json::from_str(&json)?;
        assert!(val["pkcs8_der"].is_string(), "must encode as Base64 string");
        let back: StoredSigningSecret = serde_json::from_str(&json)?;
        assert_eq!(back.pkcs8_der.as_slice(), sk.pkcs8_der.as_slice());

        let kem = generate_kem_keypair(AlgId::MlKem768P256)?;
        let kjson = serde_json::to_string(&kem)?;
        let kval: serde_json::Value = serde_json::from_str(&kjson)?;
        assert!(kval["pq_secret"].is_string());
        assert!(kval["classical_raw_secret"].is_string());
        let kback: StoredKemSecret = serde_json::from_str(&kjson)?;
        assert_eq!(
            kback.classical_raw_secret.as_ref().map(|v| v.as_slice()),
            kem.classical_raw_secret.as_ref().map(|v| v.as_slice())
        );
        Ok(())
    }

    #[test]
    fn aes128_legacy_envelope_and_sp800_108_kdf() -> Result<(), CoreError> {
        let key = [0x24u8; 16];
        let ctx = EncryptionContext::new().insert("mode", "audit-warn");
        let env = seal_aes128_legacy_envelope(&key, Uuid::new_v4(), 1, b"legacy", &ctx)?;
        assert_eq!(env.aead_id, HPKE_AEAD_AES_128_GCM);
        let pt = open_aes128_legacy_envelope(&key, &env, &ctx)?;
        assert_eq!(pt.as_slice(), b"legacy");

        let mut bad_suite = env.clone();
        bad_suite.kdf_id = HPKE_KDF_HKDF_SHA384;
        assert!(open_aes128_legacy_envelope(&key, &bad_suite, &ctx).is_err());

        let mut d1 = [0u8; 64];
        let mut d2 = [0u8; 64];
        let mut d3 = [0u8; 64];
        sp800_108_counter_kdf_sha384(b"ki-key", b"kms-label", b"ctx-a", &mut d1)?;
        sp800_108_counter_kdf_sha384(b"ki-key", b"kms-label", b"ctx-a", &mut d2)?;
        sp800_108_counter_kdf_sha384(b"ki-key", b"kms-label", b"ctx-b", &mut d3)?;
        assert_eq!(d1, d2);
        assert_ne!(d1, d3);
        Ok(())
    }

    #[test]
    fn envelope_decode_rejects_truncation_overflow_and_trailing() -> Result<(), CoreError> {
        let key = [0x42u8; 32];
        let ctx = EncryptionContext::new();
        let env = seal_direct_envelope(&key, Uuid::nil(), 1, b"hello", &ctx)?;
        let raw = env.encode()?;
        assert!(KmsEnvelopeV1::decode(&raw).is_ok());
        for cut in 0..raw.len() {
            assert!(KmsEnvelopeV1::decode(&raw[..cut]).is_err());
        }
        let mut trailing = raw.clone();
        trailing.push(0x00);
        assert!(KmsEnvelopeV1::decode(&trailing).is_err());

        let mut bad_spec_len = raw.clone();
        bad_spec_len[32] = 65;
        assert!(KmsEnvelopeV1::decode(&bad_spec_len).is_err());

        let mut bad_kem_len = raw.clone();
        let kem_off = 33 + env.spec_rev.len();
        bad_kem_len[kem_off..kem_off + 2].copy_from_slice(&4097u16.to_be_bytes());
        assert!(KmsEnvelopeV1::decode(&bad_kem_len).is_err());

        let mut bad_ct_len = raw;
        let ct_off = bad_ct_len.len() - env.ciphertext_and_tag.len() - 4;
        bad_ct_len[ct_off..ct_off + 4].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(KmsEnvelopeV1::decode(&bad_ct_len).is_err());
        Ok(())
    }

    #[test]
    fn hpke_psk_validation_and_exporter_and_nonce_rejection() -> Result<(), CoreError> {
        let sk = generate_kem_keypair(AlgId::MlKem768)?;
        let pk = sk.public_key_bytes();
        let ctx = EncryptionContext::new().insert("p", "exp");
        // Short PSK and empty psk_id must be rejected per RFC 9180 §5.1
        assert!(
            hpke_seal_to_public(
                AlgId::MlKem768,
                &pk,
                Uuid::nil(),
                1,
                b"x",
                &ctx,
                Some((b"too-short", b"id"))
            )
            .is_err()
        );
        assert!(
            hpke_seal_to_public(
                AlgId::MlKem768,
                &pk,
                Uuid::nil(),
                1,
                b"x",
                &ctx,
                Some((&[0x33u8; 32], b""))
            )
            .is_err()
        );

        let env = hpke_seal_to_public(AlgId::MlKem768, &pk, Uuid::nil(), 1, b"ok", &ctx, None)?;
        for i in 0..AEAD_NONCE_LEN {
            let mut flipped = env.clone();
            flipped.nonce[i] ^= 0x01;
            assert!(hpke_open_secret(&sk, &flipped, &ctx, None).is_err());
        }
        let mut exp_a = [0u8; 32];
        let mut exp_b = [0u8; 32];
        let mut exp_c = [0u8; 32];
        hpke_export_secret(&sk, &env, &ctx, None, b"label-a", &mut exp_a)?;
        hpke_export_secret(&sk, &env, &ctx, None, b"label-a", &mut exp_b)?;
        hpke_export_secret(&sk, &env, &ctx, None, b"label-b", &mut exp_c)?;
        assert_eq!(exp_a, exp_b);
        assert_ne!(exp_a, exp_c);
        Ok(())
    }

    #[test]
    fn xwing_combiner_binds_all_inputs() {
        let ss_m = [1u8; 32];
        let ss_x = [2u8; 32];
        let ct_x = [3u8; 32];
        let pk_x = [4u8; 32];
        let base = xwing_combiner(&ss_m, &ss_x, &ct_x, &pk_x);
        assert_eq!(base, xwing_combiner(&ss_m, &ss_x, &ct_x, &pk_x));
        let mut manual = Vec::with_capacity(134);
        manual.extend_from_slice(&ss_m);
        manual.extend_from_slice(&ss_x);
        manual.extend_from_slice(&ct_x);
        manual.extend_from_slice(&pk_x);
        manual.extend_from_slice(&XWING_LABEL);
        assert_eq!(base, sha3_256(&manual));
        assert_ne!(base, xwing_combiner(&[9u8; 32], &ss_x, &ct_x, &pk_x));
        assert_ne!(base, xwing_combiner(&ss_m, &[9u8; 32], &ct_x, &pk_x));
        assert_ne!(base, xwing_combiner(&ss_m, &ss_x, &[9u8; 32], &pk_x));
        assert_ne!(base, xwing_combiner(&ss_m, &ss_x, &ct_x, &[9u8; 32]));
    }

    #[test]
    fn hpke_base_and_psk_single_bit_flips_rejected() -> Result<(), CoreError> {
        let sk = generate_kem_keypair(AlgId::MlKem768P256)?;
        let pk = sk.public_key_bytes();
        let ctx = EncryptionContext::new().insert("suite", "hybrid");
        let psk = (&[0x77u8; 32][..], b"psk-id-1" as &[u8]);

        let base_env = hpke_seal_to_public(
            AlgId::MlKem768P256,
            &pk,
            Uuid::nil(),
            1,
            b"base-msg",
            &ctx,
            None,
        )?;
        let base_raw = base_env.encode()?;
        let psk_env = hpke_seal_to_public(
            AlgId::MlKem768P256,
            &pk,
            Uuid::nil(),
            1,
            b"psk-msg",
            &ctx,
            Some(psk),
        )?;
        let psk_raw = psk_env.encode()?;

        for idx in 0..base_raw.len() {
            let mut mutated = base_raw.clone();
            mutated[idx] ^= 0x01;
            if let Ok(decoded) = KmsEnvelopeV1::decode(&mutated) {
                assert!(hpke_open_secret(&sk, &decoded, &ctx, None).is_err());
            }
        }
        for idx in 0..psk_raw.len() {
            let mut mutated = psk_raw.clone();
            mutated[idx] ^= 0x01;
            if let Ok(decoded) = KmsEnvelopeV1::decode(&mutated) {
                assert!(hpke_open_secret(&sk, &decoded, &ctx, Some(psk)).is_err());
            }
        }
        Ok(())
    }

    proptest! {
        #[test]
        fn proptest_hpke_single_bit_flip_rejected(
            msg in proptest::collection::vec(any::<u8>(), 1..64),
            flip_idx_seed in any::<usize>(),
            flip_bit in 0u8..8,
            use_psk in any::<bool>(),
        ) {
            let sk = generate_kem_keypair(AlgId::MlKem768)
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
            let pk = sk.public_key_bytes();
            let ctx = EncryptionContext::new().insert("k", "hpke");
            let psk_val = [0x5Au8; 32];
            let psk = if use_psk {
                Some((&psk_val[..], b"id-1" as &[u8]))
            } else {
                None
            };
            let env = hpke_seal_to_public(AlgId::MlKem768, &pk, Uuid::nil(), 1, &msg, &ctx, psk)
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
            let mut raw = env.encode().map_err(|e| TestCaseError::fail(e.to_string()))?;
            let idx = flip_idx_seed % raw.len();
            raw[idx] ^= 1u8 << flip_bit;
            if let Ok(decoded) = KmsEnvelopeV1::decode(&raw) {
                prop_assert!(hpke_open_secret(&sk, &decoded, &ctx, psk).is_err());
            }
        }
    }

    proptest! {
        #[test]
        fn single_bit_flip_anywhere_in_envelope_rejected(
            msg in proptest::collection::vec(any::<u8>(), 1..128),
            flip_idx_seed in any::<usize>(),
            flip_bit in 0u8..8,
        ) {
            let key = [0x11u8; 32];
            let ctx = EncryptionContext::new().insert("k", "v");
            let env = seal_direct_envelope(&key, Uuid::nil(), 1, &msg, &ctx)
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
            let mut raw = env.encode().map_err(|e| TestCaseError::fail(e.to_string()))?;
            let idx = flip_idx_seed % raw.len();
            raw[idx] ^= 1u8 << flip_bit;
            if let Ok(decoded) = KmsEnvelopeV1::decode(&raw) {
                prop_assert!(open_direct_envelope(&key, &decoded, &ctx).is_err());
            }
        }
    }
}
