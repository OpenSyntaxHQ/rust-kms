#![no_main]
use libfuzzer_sys::fuzz_target;

// Note: full raw HTTP/1.1 framing fuzzing through kms_transport::build_router requires
// adding tokio/hyper/http-body-util to fuzz/Cargo.toml, and most internal *Req DTOs in
// crates/kms-transport/src/router.rs are currently crate-private.
fuzz_target!(|data: &[u8]| {
    // Exercise all public transport request-header sanitizers, DTO parsers, auth binding
    // resolution, and X.509 certificate CN/SPKI extraction.
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = kms_transport::sanitize_trace_id(text);
        let _ = kms_transport::sanitize_scope(text);
        let _ = serde_json::from_str::<kms_transport::UnsealReq>(text);
        let _ = serde_json::from_str::<kms_transport::LoginReq>(text);
        let _ = serde_json::from_str::<kms_transport::EncryptReq>(text);
        let _ = serde_json::from_str::<kms_transport::DecryptReq>(text);
        let _ = serde_json::from_str::<kms_transport::ReEncryptReq>(text);
        let _ = serde_json::from_str::<kms_transport::SignReq>(text);
        let _ = serde_json::from_str::<kms_transport::KeyStateReq>(text);
        if let Ok(bindings) = serde_json::from_str::<kms_transport::AuthBindings>(text) {
            let _ = bindings.resolve(&kms_transport::PeerIdentity::Unix {
                uid: 1000,
                gid: 1000,
                pid: Some(1),
            });
            let _ = bindings.resolve(&kms_transport::PeerIdentity::Windows {
                sid: text.to_string(),
                pid: 1,
            });
            let _ = bindings.resolve(&kms_transport::PeerIdentity::MtlsCert {
                subject_cn: text.to_string(),
                spki_sha384: text.to_string(),
            });
        }
    }
    let _ = kms_transport::parse_peer_cert_cn_and_spki(data);
});
