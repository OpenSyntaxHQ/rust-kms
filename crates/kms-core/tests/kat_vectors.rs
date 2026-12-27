//! Pinned provider and application known-answer test (KAT) verification.
//! Vector SHA-256 checksums are pinned in `tests/kat/PROVENANCE.md`.

use std::path::PathBuf;

use aws_lc_rs::agreement::{self, ECDH_P256, ECDH_P384, PrivateKey, UnparsedPublicKey, X25519};
use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, ML_KEM_768, ML_KEM_1024};
use kms_core::{
    AlgId, CoreError, EncryptionContext, EnvelopeMode, KmsEnvelopeV1, StoredKemSecret,
    aes128_gcm_open_raw, aes256_gcm_open_raw, hkdf_sha384_derive, hmac_sha384_verify,
    hmac_sha512_verify, hpke_export_secret, hpke_open_secret, sha256, verify_signature,
};
use serde_json::Value;
use zeroize::Zeroizing;

fn kat_path(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("tests/kat")
        .join(rel)
}

fn load_json(rel: &str) -> Result<Value, Box<dyn std::error::Error>> {
    let text = std::fs::read_to_string(kat_path(rel))?;
    Ok(serde_json::from_str(&text)?)
}

fn dec_hex(v: &Value, field: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let s = v[field]
        .as_str()
        .ok_or_else(|| format!("missing hex field `{field}`"))?;
    Ok(hex::decode(s)?)
}

#[test]
fn wycheproof_aes_gcm_128_and_256() -> Result<(), Box<dyn std::error::Error>> {
    let doc = load_json("wycheproof/aes_gcm_test.json")?;
    let groups = doc["testGroups"].as_array().ok_or("missing testGroups")?;
    let mut checked = 0usize;
    for g in groups {
        let key_bits = g["keySize"].as_u64().unwrap_or(0);
        let iv_bits = g["ivSize"].as_u64().unwrap_or(0);
        let tag_bits = g["tagSize"].as_u64().unwrap_or(0);
        if iv_bits != 96 || tag_bits != 128 || (key_bits != 128 && key_bits != 256) {
            continue;
        }
        let tests = g["tests"].as_array().ok_or("missing tests")?;
        for t in tests {
            let key = dec_hex(t, "key")?;
            let iv: [u8; 12] = dec_hex(t, "iv")?.try_into().map_err(|_| "bad iv")?;
            let aad = dec_hex(t, "aad")?;
            let msg = dec_hex(t, "msg")?;
            let mut ct_tag = dec_hex(t, "ct")?;
            ct_tag.extend_from_slice(&dec_hex(t, "tag")?);
            let result = t["result"].as_str().unwrap_or("");
            let res = if key_bits == 256 {
                let k: [u8; 32] = key.try_into().map_err(|_| "bad k256")?;
                aes256_gcm_open_raw(&k, &iv, &aad, &ct_tag)
            } else {
                let k: [u8; 16] = key.try_into().map_err(|_| "bad k128")?;
                aes128_gcm_open_raw(&k, &iv, &aad, &ct_tag)
            };
            match result {
                "valid" => assert_eq!(res?.as_slice(), msg.as_slice()),
                "invalid" => assert!(res.is_err(), "expected invalid AES-GCM tcId={}", t["tcId"]),
                _ => continue,
            }
            checked += 1;
        }
    }
    assert!(
        checked >= 50,
        "expected >= 50 AES-GCM vectors, got {checked}"
    );
    Ok(())
}

#[test]
fn wycheproof_hmac_sha384_and_sha512() -> Result<(), Box<dyn std::error::Error>> {
    for (file, is_384) in [
        ("wycheproof/hmac_sha384_test.json", true),
        ("wycheproof/hmac_sha512_test.json", false),
    ] {
        let doc = load_json(file)?;
        let expected_tag_bits = if is_384 { 384 } else { 512 };
        let groups = doc["testGroups"].as_array().ok_or("missing testGroups")?;
        let mut checked = 0usize;
        for g in groups {
            if g["tagSize"].as_u64().unwrap_or(0) != expected_tag_bits {
                continue;
            }
            for t in g["tests"].as_array().ok_or("missing tests")? {
                let key = dec_hex(t, "key")?;
                let msg = dec_hex(t, "msg")?;
                let tag = dec_hex(t, "tag")?;
                let res = if is_384 {
                    hmac_sha384_verify(&key, &msg, &tag)
                } else {
                    hmac_sha512_verify(&key, &msg, &tag)
                };
                match t["result"].as_str().unwrap_or("") {
                    "valid" => assert!(res.is_ok(), "{file} valid tcId={}", t["tcId"]),
                    "invalid" => assert!(res.is_err(), "{file} invalid tcId={}", t["tcId"]),
                    _ => continue,
                }
                checked += 1;
            }
        }
        assert!(
            checked >= 20,
            "expected >= 20 vectors in {file}, got {checked}"
        );
    }
    Ok(())
}

#[test]
fn wycheproof_hkdf_sha384() -> Result<(), Box<dyn std::error::Error>> {
    let doc = load_json("wycheproof/hkdf_sha384_test.json")?;
    let mut checked = 0usize;
    for g in doc["testGroups"].as_array().ok_or("missing testGroups")? {
        for t in g["tests"].as_array().ok_or("missing tests")? {
            let ikm = dec_hex(t, "ikm")?;
            let salt = dec_hex(t, "salt")?;
            let info = dec_hex(t, "info")?;
            let size = usize::try_from(t["size"].as_u64().unwrap_or(0))?;
            let okm = dec_hex(t, "okm")?;
            let mut out = vec![0u8; size];
            let res = hkdf_sha384_derive(&ikm, &salt, &info, &mut out);
            match t["result"].as_str().unwrap_or("") {
                "valid" => {
                    res?;
                    assert_eq!(out, okm, "HKDF-SHA384 mismatch tcId={}", t["tcId"]);
                }
                "invalid" => assert!(res.is_err(), "expected invalid HKDF tcId={}", t["tcId"]),
                _ => continue,
            }
            checked += 1;
        }
    }
    assert!(checked >= 15, "expected >= 15 HKDF vectors, got {checked}");
    Ok(())
}

#[test]
fn wycheproof_ed25519_verify() -> Result<(), Box<dyn std::error::Error>> {
    let doc = load_json("wycheproof/ed25519_test.json")?;
    let mut checked = 0usize;
    for g in doc["testGroups"].as_array().ok_or("missing testGroups")? {
        let pk = hex::decode(g["publicKey"]["pk"].as_str().ok_or("missing pk")?)?;
        for t in g["tests"].as_array().ok_or("missing tests")? {
            let msg = dec_hex(t, "msg")?;
            let sig = dec_hex(t, "sig")?;
            let ok = verify_signature(AlgId::Ed25519, &pk, &msg, &sig).unwrap_or(false);
            match t["result"].as_str().unwrap_or("") {
                "valid" => assert!(ok, "Ed25519 valid tcId={} rejected", t["tcId"]),
                "invalid" => assert!(!ok, "Ed25519 invalid tcId={} accepted", t["tcId"]),
                _ => continue,
            }
            checked += 1;
        }
    }
    assert!(
        checked >= 50,
        "expected >= 50 Ed25519 vectors, got {checked}"
    );
    Ok(())
}

#[test]
fn nist_acvp_fips204_ml_dsa_sigver() -> Result<(), Box<dyn std::error::Error>> {
    let doc = load_json("acvp/ml_dsa_sigver_fips204.json")?;
    let mut checked = 0usize;
    for g in doc["testGroups"].as_array().ok_or("missing testGroups")? {
        if g["signatureInterface"].as_str() != Some("external")
            || g["preHash"].as_str() != Some("pure")
            || g["externalMu"].as_bool() == Some(true)
        {
            continue;
        }
        let alg = match g["parameterSet"].as_str() {
            Some("ML-DSA-44") => AlgId::MlDsa44,
            Some("ML-DSA-65") => AlgId::MlDsa65,
            Some("ML-DSA-87") => AlgId::MlDsa87,
            _ => continue,
        };
        for t in g["tests"].as_array().ok_or("missing tests")? {
            // Skip non-empty context strings because aws-lc-rs FIPS v4 rejects them by design.
            let ctx = t["context"].as_str().unwrap_or("");
            if !ctx.is_empty() {
                continue;
            }
            let pk = dec_hex(t, "pk")?;
            let msg = dec_hex(t, "message")?;
            let sig = dec_hex(t, "signature")?;
            let expected = t["testPassed"].as_bool().ok_or("missing testPassed")?;
            let actual = verify_signature(alg, &pk, &msg, &sig).unwrap_or(false);
            assert_eq!(
                actual, expected,
                "ACVP FIPS 204 {alg:?} tg={} tc={} mismatch",
                g["tgId"], t["tcId"]
            );
            checked += 1;
        }
    }
    assert!(
        checked >= 4,
        "expected >= 4 pure empty-context ACVP ML-DSA vectors, got {checked}"
    );
    Ok(())
}

/// Extracts the raw EC point bytes from a strict named-curve ASN.1 SubjectPublicKeyInfo header
/// for `secp256r1` or `secp384r1` (rejecting explicit/unnamed curves and malformed wrappers).
fn spki_named_curve_ec_point(spki: &[u8], is_p384: bool) -> Option<&[u8]> {
    const P256_SPKI_PREFIX: &[u8] = &[
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
    ];
    const P384_SPKI_PREFIX: &[u8] = &[
        0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05,
        0x2b, 0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00,
    ];
    let prefix = if is_p384 {
        P384_SPKI_PREFIX
    } else {
        P256_SPKI_PREFIX
    };
    spki.strip_prefix(prefix)
}

#[test]
fn wycheproof_x25519_agreement() -> Result<(), Box<dyn std::error::Error>> {
    let doc = load_json("wycheproof/x25519_test.json")?;
    let mut checked = 0usize;
    for g in doc["testGroups"].as_array().ok_or("missing testGroups")? {
        for t in g["tests"].as_array().ok_or("missing tests")? {
            let pub_bytes = dec_hex(t, "public")?;
            let priv_bytes = dec_hex(t, "private")?;
            let expected_shared = dec_hex(t, "shared")?;
            let result = t["result"].as_str().unwrap_or("");
            let res = PrivateKey::from_private_key(&X25519, &priv_bytes)
                .map_err(|_| ())
                .and_then(|sk| {
                    let peer = UnparsedPublicKey::new(&X25519, &pub_bytes);
                    agreement::agree(&sk, peer, (), |ss| Ok(ss.to_vec()))
                });
            match result {
                "valid" => {
                    let got =
                        res.map_err(|_| format!("X25519 valid tcId={} rejected", t["tcId"]))?;
                    assert_eq!(got, expected_shared, "X25519 valid tcId={}", t["tcId"]);
                }
                "invalid" => assert!(res.is_err(), "X25519 invalid tcId={} accepted", t["tcId"]),
                _ => continue,
            }
            checked += 1;
        }
    }
    assert!(
        checked >= 50,
        "expected >= 50 X25519 vectors, got {checked}"
    );
    Ok(())
}

#[test]
fn wycheproof_ecdh_p256_and_p384_agreement() -> Result<(), Box<dyn std::error::Error>> {
    for (file, alg, key_len) in [
        ("wycheproof/ecdh_secp256r1_test.json", &ECDH_P256, 32usize),
        ("wycheproof/ecdh_secp384r1_test.json", &ECDH_P384, 48usize),
    ] {
        let doc = load_json(file)?;
        let mut checked = 0usize;
        for g in doc["testGroups"].as_array().ok_or("missing testGroups")? {
            for t in g["tests"].as_array().ok_or("missing tests")? {
                let spki = dec_hex(t, "public")?;
                let mut priv_bytes = dec_hex(t, "private")?;
                let expected_shared = dec_hex(t, "shared")?;
                let result = t["result"].as_str().unwrap_or("");

                // Wycheproof encodes positive ASN.1 integers with optional leading 0x00 or fewer bytes.
                if priv_bytes.len() == key_len + 1 && priv_bytes[0] == 0 {
                    priv_bytes.remove(0);
                } else if priv_bytes.len() < key_len {
                    let mut padded = vec![0u8; key_len - priv_bytes.len()];
                    padded.extend_from_slice(&priv_bytes);
                    priv_bytes = padded;
                }
                let is_p384 = key_len == 48;
                let res = match spki_named_curve_ec_point(&spki, is_p384) {
                    None => Err(()),
                    Some(pt) => PrivateKey::from_private_key(alg, &priv_bytes)
                        .map_err(|_| ())
                        .and_then(|sk| {
                            let peer = UnparsedPublicKey::new(alg, pt);
                            agreement::agree(&sk, peer, (), |ss| Ok(ss.to_vec()))
                        }),
                };
                match result {
                    "valid" => {
                        let got =
                            res.map_err(|_| format!("{file} valid tcId={} rejected", t["tcId"]))?;
                        assert_eq!(got, expected_shared, "{file} tcId={}", t["tcId"]);
                    }
                    "invalid" => {
                        assert!(res.is_err(), "{file} invalid tcId={} accepted", t["tcId"])
                    }
                    _ => continue,
                }
                checked += 1;
            }
        }
        assert!(
            checked >= 50,
            "expected >= 50 vectors in {file}, got {checked}"
        );
    }
    Ok(())
}

#[test]
fn nist_acvp_fips203_ml_kem_decapsulation() -> Result<(), Box<dyn std::error::Error>> {
    let doc = load_json("acvp/ml_kem_encapdecap_fips203.json")?;
    let mut checked = 0usize;
    for g in doc["testGroups"].as_array().ok_or("missing testGroups")? {
        if g["function"].as_str() != Some("decapsulation") {
            continue;
        }
        let alg = match g["parameterSet"].as_str() {
            Some("ML-KEM-768") => &ML_KEM_768,
            Some("ML-KEM-1024") => &ML_KEM_1024,
            _ => continue,
        };
        for t in g["tests"].as_array().ok_or("missing tests")? {
            let dk_bytes = dec_hex(t, "dk")?;
            let ct_bytes = dec_hex(t, "c")?;
            let expected_k = dec_hex(t, "k")?;
            let dk = DecapsulationKey::new(alg, &dk_bytes)?;
            let ss = dk.decapsulate(Ciphertext::from(ct_bytes.as_slice()))?;
            assert_eq!(
                ss.as_ref(),
                expected_k.as_slice(),
                "ACVP FIPS 203 {:?} tg={} tc={} mismatch",
                g["parameterSet"],
                g["tgId"],
                t["tcId"]
            );
            checked += 1;
        }
    }
    assert_eq!(
        checked, 20,
        "expected all 20 ML-KEM-768/1024 VAL decapsulation vectors, got {checked}"
    );
    Ok(())
}

#[test]
fn rfc9180_hpke_aes256gcm_encryptions() -> Result<(), Box<dyn std::error::Error>> {
    // Note: official RFC 9180 test-vectors.json ships kdf_id in {1 (SHA-256), 3 (SHA-512)}
    // and omits kdf_id=2 (SHA-384); verify all aead_id=2 (AES-256-GCM) encryption records here.
    let doc = load_json("rfc9180_hpke.json")?;
    let mut checked = 0usize;
    for v in doc.as_array().ok_or("expected JSON array")? {
        if v["aead_id"].as_u64() != Some(2) {
            continue;
        }
        let key: [u8; 32] = dec_hex(v, "key")?.try_into().map_err(|_| "bad key")?;
        let base_nonce: [u8; 12] = dec_hex(v, "base_nonce")?
            .try_into()
            .map_err(|_| "bad base_nonce")?;
        for (seq, enc) in v["encryptions"]
            .as_array()
            .ok_or("missing encryptions")?
            .iter()
            .enumerate()
        {
            let mut nonce = base_nonce;
            let seq_be = (seq as u64).to_be_bytes();
            for i in 0..8 {
                nonce[4 + i] ^= seq_be[i];
            }
            let aad = dec_hex(enc, "aad")?;
            let ct = dec_hex(enc, "ct")?;
            let pt = dec_hex(enc, "pt")?;
            let opened = aes256_gcm_open_raw(&key, &nonce, &aad, &ct)?;
            assert_eq!(opened.as_slice(), pt.as_slice());
            checked += 1;
        }
    }
    assert!(
        checked >= 50,
        "expected >= 50 RFC 9180 AES-256-GCM vectors, got {checked}"
    );
    Ok(())
}

#[test]
fn independent_rkme_hpke_wire_format() -> Result<(), Box<dyn std::error::Error>> {
    let vectors = load_json("rkme_hpke_v1.json")?;
    let acvp = load_json("acvp/ml_kem_encapdecap_fips203.json")?;
    let plaintext = dec_hex(&vectors, "plaintext")?;
    let context: EncryptionContext = serde_json::from_value(vectors["context"].clone())?;
    let psk = dec_hex(&vectors, "psk")?;
    let psk_id = dec_hex(&vectors, "psk_id")?;
    let exporter_context = dec_hex(&vectors, "export_context")?;
    let mut suites = Vec::new();
    for suite in vectors["suites"].as_array().ok_or("missing suites")? {
        let raw_id = u16::try_from(suite["alg_id"].as_u64().ok_or("missing algorithm ID")?)?;
        let alg = AlgId::from_u16(raw_id).ok_or("unrecognized fixture algorithm ID")?;
        suites.push(alg);
        let acvp_case = acvp["testGroups"]
            .as_array()
            .ok_or("missing ACVP groups")?
            .iter()
            .filter_map(|group| group["tests"].as_array())
            .flatten()
            .find(|case| case["tcId"] == suite["acvp_tc_id"])
            .ok_or("missing pinned ACVP case")?;
        assert_eq!(acvp_case["reason"], "valid decapsulation");
        let secret = StoredKemSecret {
            alg_id: alg,
            pq_secret: Zeroizing::new(dec_hex(acvp_case, "dk")?),
            pq_public: dec_hex(acvp_case, "ek")?,
            classical_raw_secret: suite
                .get("classical_secret")
                .map(|_| dec_hex(suite, "classical_secret").map(Zeroizing::new))
                .transpose()?,
            classical_public: suite
                .get("classical_public")
                .map(|_| dec_hex(suite, "classical_public"))
                .transpose()?,
        };
        let mut modes = Vec::new();
        for case in suite["cases"].as_array().ok_or("missing HPKE cases")? {
            let (mode, psk_input) = match case["mode"].as_u64() {
                Some(0) => (EnvelopeMode::HpkeBase, None),
                Some(1) => (
                    EnvelopeMode::HpkePsk,
                    Some((psk.as_slice(), psk_id.as_slice())),
                ),
                _ => return Err("unknown fixture mode".into()),
            };
            modes.push(mode);
            let encoded = dec_hex(case, "envelope")?;
            let envelope = KmsEnvelopeV1::decode(&encoded)?;
            assert_eq!(envelope.alg_id, alg);
            assert_eq!(envelope.mode, mode);
            assert_eq!(envelope.encode()?, encoded);
            assert_eq!(
                hpke_open_secret(&secret, &envelope, &context, psk_input)?.as_slice(),
                plaintext
            );
            let mut exported = [0; 32];
            hpke_export_secret(
                &secret,
                &envelope,
                &context,
                psk_input,
                &exporter_context,
                &mut exported,
            )?;
            assert_eq!(exported.as_slice(), dec_hex(case, "exported")?);

            let mut wrong_version = envelope.clone();
            wrong_version.key_version += 1;
            assert!(matches!(
                hpke_open_secret(&secret, &wrong_version, &context, psk_input),
                Err(CoreError::AuthTagMismatch)
            ));
            let wrong_context = context.clone().insert("tenant", "other");
            assert!(matches!(
                hpke_open_secret(&secret, &envelope, &wrong_context, psk_input),
                Err(CoreError::AuthTagMismatch)
            ));
            if psk_input.is_some() {
                assert!(matches!(
                    hpke_open_secret(&secret, &envelope, &context, Some((&psk, b"other"))),
                    Err(CoreError::AuthTagMismatch)
                ));
            }
        }
        assert_eq!(modes, [EnvelopeMode::HpkeBase, EnvelopeMode::HpkePsk]);
    }
    assert_eq!(
        suites,
        [
            AlgId::MlKem768,
            AlgId::MlKem1024,
            AlgId::MlKem768P256,
            AlgId::MlKem1024P384,
            AlgId::HybridX25519MlKem768,
        ]
    );
    Ok(())
}

#[test]
fn independent_classical_signature_encodings() -> Result<(), Box<dyn std::error::Error>> {
    let vectors = load_json("classical_signature_encodings.json")?;
    let message = dec_hex(&vectors, "message")?;
    for (alg, vector) in [
        (AlgId::EcdsaP384Sha384, &vectors["ecdsa_p384_sha384"]),
        (AlgId::Ed25519, &vectors["ed25519"]),
    ] {
        let public = dec_hex(vector, "public")?;
        let signature = dec_hex(vector, "signature")?;
        assert!(verify_signature(alg, &public, &message, &signature)?);
        assert!(verify_signature(
            alg,
            &dec_hex(vector, "spki")?,
            &message,
            &signature
        )?);
        assert!(!verify_signature(
            alg,
            &public,
            b"other message",
            &signature
        )?);
        let alternate = if alg == AlgId::EcdsaP384Sha384 {
            dec_hex(vector, "raw_signature")?
        } else {
            let mut extended = signature;
            extended.push(0);
            extended
        };
        assert!(!verify_signature(alg, &public, &message, &alternate)?);
    }
    Ok(())
}

#[test]
fn active_provider_matches_build_profile() {
    assert_eq!(kms_core::is_fips_mode(), cfg!(feature = "fips"));
}

#[test]
fn kat_provenance_sha256_pins_match_disk() -> Result<(), Box<dyn std::error::Error>> {
    let prov_path = kat_path("PROVENANCE.md");
    let prov = std::fs::read_to_string(prov_path)?;
    let mut verified = 0usize;
    for line in prov.lines() {
        let cols: Vec<&str> = line.split('|').map(str::trim).collect();
        if cols.len() >= 4 && cols[1].starts_with('`') && cols[3].starts_with('`') {
            let rel = cols[1].trim_matches('`');
            let expected = cols[3].trim_matches('`');
            if expected.len() == 64 && expected.bytes().all(|b| b.is_ascii_hexdigit()) {
                let data = std::fs::read(kat_path(rel))?;
                let actual = hex::encode(sha256(&data));
                assert_eq!(actual, expected, "KAT SHA-256 pin mismatch for {rel}");
                verified += 1;
            }
        }
    }
    assert_eq!(
        verified, 13,
        "expected 13 pinned KAT files, verified {verified}"
    );
    Ok(())
}
