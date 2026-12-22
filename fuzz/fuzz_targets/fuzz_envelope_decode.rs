#![no_main]
use libfuzzer_sys::fuzz_target;
use uuid::Uuid;

fuzz_target!(|data: &[u8]| {
    // 1. Envelope decode -> encode -> decode roundtrip stability + AAD computation
    if let Ok(env) = kms_core::KmsEnvelopeV1::decode(data) {
        if let Ok(encoded) = env.encode() {
            match kms_core::KmsEnvelopeV1::decode(&encoded) {
                Ok(redecoded) => assert_eq!(redecoded, env),
                Err(e) => panic!("re-decode of encoded KmsEnvelopeV1 failed: {e}"),
            }
        }
        let ctx = kms_core::EncryptionContext::new().insert("fuzz", "1");
        let _ = env.compute_aad(&ctx);
    }

    // 2. EncryptedRecordBlob open (never panics/OOMs on arbitrary length/version)
    let key = [0x42u8; 32];
    let _ = kms_store::open_record(&key, Uuid::nil().as_bytes(), "keys", b"k", data);

    // 3. SealedMekFile JSON deserialization + header validation
    if let Ok(sealed) = serde_json::from_slice::<kms_seal::SealedMekFile>(data) {
        let _ = sealed.validate_header();
        let _ = sealed.try_canonical_aad();
    }
});
