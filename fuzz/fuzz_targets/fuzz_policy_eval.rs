#![no_main]
use libfuzzer_sys::fuzz_target;
use std::collections::BTreeMap;

fuzz_target!(|data: &[u8]| {
    // Split arbitrary input into TOML policy text + resource + principal + action + flags + extra policy
    let parts: Vec<&[u8]> = data.splitn(6, |b| *b == 0x00).collect();
    let policy_txt = std::str::from_utf8(parts[0]).unwrap_or("");
    let resource = parts
        .get(1)
        .and_then(|s| std::str::from_utf8(s).ok())
        .unwrap_or("");
    let principal = parts
        .get(2)
        .and_then(|s| std::str::from_utf8(s).ok())
        .unwrap_or("svc:fuzz");
    let action = parts
        .get(3)
        .and_then(|s| std::str::from_utf8(s).ok())
        .unwrap_or("kms:Decrypt");
    let flag = parts.get(4).and_then(|s| s.first()).copied().unwrap_or(0);
    let extra_policy_txt = parts
        .get(5)
        .and_then(|s| std::str::from_utf8(s).ok())
        .unwrap_or("");

    let preset = match flag & 0x03 {
        0 => kms_policy::PqcPreset::PqStrict,
        1 => kms_policy::PqcPreset::PqHybrid,
        2 => kms_policy::PqcPreset::Cnsa2,
        _ => kms_policy::PqcPreset::AuditWarn,
    };
    let op = match (flag >> 2) & 0x03 {
        0 => kms_policy::CryptoOpKind::CreateKey,
        1 => kms_policy::CryptoOpKind::EncryptOrSign,
        _ => kms_policy::CryptoOpKind::DecryptOrVerify,
    };

    let _ = kms_policy::validate_resource_path(resource);
    let _ = kms_policy::validate_resource_pattern(resource);
    let _ = kms_policy::resource_matches(resource, action);
    let _ = kms_policy::resource_matches(action, resource);
    if let Some(algorithm) = kms_core::AlgId::parse_name(action) {
        let _ = kms_policy::evaluate_algorithm(preset, algorithm, op);
    }

    if let Ok(doc) = kms_policy::PolicyDoc::from_toml_str(policy_txt) {
        let mut docs = vec![doc];
        if !extra_policy_txt.is_empty()
            && let Ok(doc2) = kms_policy::PolicyDoc::from_toml_str(extra_policy_txt)
        {
            docs.push(doc2);
        }
        let _ = kms_policy::validate_policy_set(&docs);

        let mut ctx = BTreeMap::new();
        if flag & 0x10 != 0 {
            ctx.insert("tenant_id".to_string(), action.to_string());
        }
        if flag & 0x20 != 0 {
            ctx.insert(principal.to_string(), resource.to_string());
        }
        let transport = if flag & 0x40 != 0 { "mtls" } else { "ipc" };
        let _ = kms_policy::evaluate_policies(
            &docs,
            &kms_policy::EvalRequest {
                principal,
                transport,
                action,
                resource,
                encryption_context: &ctx,
                has_step_up: flag & 0x80 != 0,
            },
        );
    }
});
