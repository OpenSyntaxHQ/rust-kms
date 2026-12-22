#![no_main]
use kms_seal::{
    PROVIDER_SHAMIR_V1, SEAL_FORMAT_VERSION, SEAL_MAGIC, SealProvider, SealedMekFile,
    ShamirMetadata, ShamirSealProvider, UnsealInput,
};
use libfuzzer_sys::fuzz_target;
use uuid::Uuid;

fuzz_target!(|data: &[u8]| {
    if data.len() < 2 {
        return;
    }
    let threshold_m = (data[0] % 9).saturating_add(2); // 2..=10
    let extra_n = data[1] % 7; // 0..=6
    let total_n = threshold_m.saturating_add(extra_n);
    let body = &data[2..];

    // 1. Arbitrary SealedMekFile JSON deserialization + unseal with fuzzed provider quorum
    if let Ok(sealed_json) = serde_json::from_slice::<SealedMekFile>(body) {
        let _ = sealed_json.validate_header();
        if let Ok(prov) = ShamirSealProvider::new(threshold_m, total_n) {
            let empty: Vec<String> = Vec::new();
            let _ = prov.unseal_mek(&sealed_json, UnsealInput::ShamirShares(&empty));
        }
    }

    // 2. Share envelope parsing and Shamir reconstruction across varied (m, n) thresholds
    if let Ok(s) = std::str::from_utf8(body) {
        let _ = ShamirSealProvider::decode_share_envelope(s, Uuid::nil(), threshold_m);
        let _ = ShamirSealProvider::decode_share_envelope_with_total(
            s,
            Uuid::nil(),
            threshold_m,
            total_n,
        );
        let shares: Vec<String> = s.lines().map(ToString::to_string).collect();
        if let Ok(prov) = ShamirSealProvider::new(threshold_m, total_n)
            && let Ok(meta) = serde_json::to_vec(&ShamirMetadata {
                threshold_m,
                total_n,
            })
        {
            let sealed = SealedMekFile {
                magic: SEAL_MAGIC,
                format_version: SEAL_FORMAT_VERSION,
                instance_uuid: Uuid::nil(),
                provider_id: PROVIDER_SHAMIR_V1.to_string(),
                created_at_unix: 0,
                provider_metadata: meta,
                ciphertext: body.to_vec(),
                mek_check: [data[0]; 48],
                header_mac: [data[1]; 48],
            };
            let _ = prov.unseal_mek(&sealed, UnsealInput::ShamirShares(&shares));
        }
    }
});
