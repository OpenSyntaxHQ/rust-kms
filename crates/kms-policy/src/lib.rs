//! Pure-logic path schema validation, RBAC/ABAC evaluation, and PQC algorithm presets.

pub mod engine;
pub mod path;
pub mod pqc_preset;

pub use engine::{
    EvalDecision, EvalRequest, PolicyDoc, PolicyError, PolicyRule, RuleConditions, RuleEffect,
    evaluate_policies, has_collection_grant, validate_policy_set,
};
pub use path::{
    PathError, RESOURCE_PATH_PATTERN, resource_matches, validate_resource_path,
    validate_resource_pattern,
};
pub use pqc_preset::{
    AlgCheck, CryptoOpKind, PqcPreset, evaluate_algorithm, normalize_algorithm_name,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn validates_canonical_paths() {
        assert!(validate_resource_path("prod/payments/db-kek").is_ok());
        assert!(validate_resource_path("staging/ca/root-signing").is_ok());
        assert!(validate_resource_path("dev/api/session-hmac").is_ok());
        assert!(validate_resource_path("prod/payments").is_err());
        assert!(validate_resource_path("custom/payments/db-kek").is_err());
        assert!(validate_resource_path("prod/UPPER/key").is_err());
        assert!(validate_resource_path("prod/../evil").is_err());
    }

    #[test]
    fn explicit_deny_overrides_allow_and_checks_conditions() -> Result<(), PolicyError> {
        let toml = r#"
policy_version = 1
name = "app-backend-payments"
principals = ["svc:app-backend"]

[[rules]]
effect = "allow"
resources = ["prod/payments/*"]
actions = ["kms:Decrypt", "kms:GenerateDataKey"]
[rules.conditions]
transport = "ipc-only"
require_encryption_context_keys = ["tenant_id"]

[[rules]]
effect = "deny"
resources = ["prod/payments/forbidden-key"]
actions = ["*"]
"#;
        let doc = PolicyDoc::from_toml_str(toml)?;
        let mut ctx = BTreeMap::new();
        ctx.insert("tenant_id".to_string(), "acme".to_string());

        let ok = evaluate_policies(
            std::slice::from_ref(&doc),
            &EvalRequest {
                principal: "svc:app-backend",
                transport: "ipc",
                action: "kms:Decrypt",
                resource: "prod/payments/db-kek",
                encryption_context: &ctx,
                has_step_up: false,
            },
        );
        assert!(ok.allowed);

        // TCP transport blocked by ipc-only
        let tcp = evaluate_policies(
            std::slice::from_ref(&doc),
            &EvalRequest {
                principal: "svc:app-backend",
                transport: "mtls",
                action: "kms:Decrypt",
                resource: "prod/payments/db-kek",
                encryption_context: &ctx,
                has_step_up: false,
            },
        );
        assert!(!tcp.allowed);

        // Missing required encryption context key
        let empty = BTreeMap::new();
        let no_ctx = evaluate_policies(
            std::slice::from_ref(&doc),
            &EvalRequest {
                principal: "svc:app-backend",
                transport: "ipc",
                action: "kms:Decrypt",
                resource: "prod/payments/db-kek",
                encryption_context: &empty,
                has_step_up: false,
            },
        );
        assert!(!no_ctx.allowed);

        // Explicit deny wins
        let denied = evaluate_policies(
            &[doc],
            &EvalRequest {
                principal: "svc:app-backend",
                transport: "ipc",
                action: "kms:Decrypt",
                resource: "prod/payments/forbidden-key",
                encryption_context: &ctx,
                has_step_up: false,
            },
        );
        assert!(!denied.allowed);
        Ok(())
    }

    #[test]
    fn pqc_presets_enforce_stored_legacy_keys() {
        assert!(matches!(
            evaluate_algorithm(
                PqcPreset::PqStrict,
                "Ed25519",
                CryptoOpKind::DecryptOrVerify
            ),
            AlgCheck::Deny(_)
        ));
        assert!(matches!(
            evaluate_algorithm(
                PqcPreset::PqHybrid,
                "Ed25519",
                CryptoOpKind::DecryptOrVerify
            ),
            AlgCheck::AllowWithWarning(_)
        ));
        assert!(matches!(
            evaluate_algorithm(PqcPreset::PqHybrid, "Ed25519", CryptoOpKind::EncryptOrSign),
            AlgCheck::Deny(_)
        ));
        assert!(matches!(
            evaluate_algorithm(PqcPreset::Cnsa2, "ML-DSA-65", CryptoOpKind::CreateKey),
            AlgCheck::Deny(_)
        ));
        assert_eq!(
            evaluate_algorithm(PqcPreset::Cnsa2, "ML-DSA-87", CryptoOpKind::CreateKey),
            AlgCheck::Allow
        );
        assert!(matches!(
            evaluate_algorithm(
                PqcPreset::AuditWarn,
                "AES-128-GCM",
                CryptoOpKind::EncryptOrSign
            ),
            AlgCheck::AllowWithWarning("NON_PQC_KEY_USED")
        ));
    }

    #[test]
    fn rejects_unknown_toml_fields() {
        let bad_doc = r#"
policy_version = 1
name = "typo-doc"
principals = ["svc:app"]
unknown_top = true

[[rules]]
effect = "allow"
resources = ["prod/app/*"]
actions = ["kms:Decrypt"]
"#;
        assert!(PolicyDoc::from_toml_str(bad_doc).is_err());

        let bad_rule = r#"
policy_version = 1
name = "typo-rule"
principals = ["svc:app"]

[[rules]]
effect = "allow"
resources = ["prod/app/*"]
actions = ["kms:Decrypt"]
efects = "deny"
"#;
        assert!(PolicyDoc::from_toml_str(bad_rule).is_err());

        let bad_cond = r#"
policy_version = 1
name = "typo-cond"
principals = ["svc:app"]

[[rules]]
effect = "allow"
resources = ["prod/app/*"]
actions = ["kms:Decrypt"]
[rules.conditions]
step_up_mfaa = true
"#;
        assert!(PolicyDoc::from_toml_str(bad_cond).is_err());
    }

    #[test]
    fn rejects_invalid_transport_and_empty_fields() {
        let bad_transport = r#"
policy_version = 1
name = "bad-transport"
principals = ["svc:app"]

[[rules]]
effect = "allow"
resources = ["prod/app/*"]
actions = ["kms:Decrypt"]
[rules.conditions]
transport = "grpc-only"
"#;
        assert!(matches!(
            PolicyDoc::from_toml_str(bad_transport),
            Err(PolicyError::InvalidTransport(_))
        ));

        for valid in ["ipc-only", "mtls-only", "any"] {
            let ok = format!(
                r#"
policy_version = 1
name = "ok-transport"
principals = ["svc:app"]

[[rules]]
effect = "allow"
resources = ["prod/app/*"]
actions = ["kms:Decrypt"]
[rules.conditions]
transport = "{valid}"
"#
            );
            assert!(PolicyDoc::from_toml_str(&ok).is_ok());
        }

        let empty_rules = r#"
policy_version = 1
name = "no-rules"
principals = ["svc:app"]
rules = []
"#;
        assert!(PolicyDoc::from_toml_str(empty_rules).is_err());

        let empty_principal = r#"
policy_version = 1
name = "empty-prin"
principals = ["   "]

[[rules]]
effect = "allow"
resources = ["prod/app/*"]
actions = ["kms:Decrypt"]
"#;
        assert!(PolicyDoc::from_toml_str(empty_principal).is_err());

        let empty_action = r#"
policy_version = 1
name = "empty-act"
principals = ["svc:app"]

[[rules]]
effect = "allow"
resources = ["prod/app/*"]
actions = [""]
"#;
        assert!(PolicyDoc::from_toml_str(empty_action).is_err());
    }

    #[test]
    fn step_up_mfa_is_order_independent() -> Result<(), PolicyError> {
        let step_up_first = PolicyDoc::from_toml_str(
            r#"
policy_version = 1
name = "order-a"
principals = ["svc:admin"]

[[rules]]
effect = "allow"
resources = ["prod/ca/*"]
actions = ["kms:Sign"]
[rules.conditions]
step_up_mfa = true

[[rules]]
effect = "allow"
resources = ["prod/ca/*"]
actions = ["*"]
"#,
        )?;
        let plain_first = PolicyDoc::from_toml_str(
            r#"
policy_version = 1
name = "order-b"
principals = ["svc:admin"]

[[rules]]
effect = "allow"
resources = ["prod/ca/*"]
actions = ["*"]

[[rules]]
effect = "allow"
resources = ["prod/ca/*"]
actions = ["kms:Sign"]
[rules.conditions]
step_up_mfa = true
"#,
        )?;
        let empty = BTreeMap::new();
        for doc in [&step_up_first, &plain_first] {
            let no_su = evaluate_policies(
                std::slice::from_ref(doc),
                &EvalRequest {
                    principal: "svc:admin",
                    transport: "ipc",
                    action: "kms:Sign",
                    resource: "prod/ca/root-signing",
                    encryption_context: &empty,
                    has_step_up: false,
                },
            );
            assert!(!no_su.allowed);
            assert!(no_su.step_up_required);

            let with_su = evaluate_policies(
                std::slice::from_ref(doc),
                &EvalRequest {
                    principal: "svc:admin",
                    transport: "ipc",
                    action: "kms:Sign",
                    resource: "prod/ca/root-signing",
                    encryption_context: &empty,
                    has_step_up: true,
                },
            );
            assert!(with_su.allowed);
            assert!(!with_su.step_up_required);
        }
        Ok(())
    }

    #[test]
    fn requires_non_empty_encryption_context_values() -> Result<(), PolicyError> {
        let doc = PolicyDoc::from_toml_str(
            r#"
policy_version = 1
name = "ctx-non-empty"
principals = ["svc:app"]

[[rules]]
effect = "allow"
resources = ["prod/payments/*"]
actions = ["kms:Decrypt"]
[rules.conditions]
require_encryption_context_keys = ["tenant_id"]
"#,
        )?;
        for bad_val in ["", "   ", "\t\n"] {
            let mut ctx = BTreeMap::new();
            ctx.insert("tenant_id".to_string(), bad_val.to_string());
            let decision = evaluate_policies(
                std::slice::from_ref(&doc),
                &EvalRequest {
                    principal: "svc:app",
                    transport: "ipc",
                    action: "kms:Decrypt",
                    resource: "prod/payments/db-kek",
                    encryption_context: &ctx,
                    has_step_up: false,
                },
            );
            assert!(!decision.allowed);
        }
        let mut ctx = BTreeMap::new();
        ctx.insert("tenant_id".to_string(), "acme".to_string());
        assert!(
            evaluate_policies(
                &[doc],
                &EvalRequest {
                    principal: "svc:app",
                    transport: "ipc",
                    action: "kms:Decrypt",
                    resource: "prod/payments/db-kek",
                    encryption_context: &ctx,
                    has_step_up: false,
                },
            )
            .allowed
        );
        Ok(())
    }

    #[test]
    fn resource_pattern_enforces_segment_boundary_and_no_internal_wildcards() {
        assert!(resource_matches("*", "prod/app/k"));
        assert!(resource_matches("prod/app/*", "prod/app/k"));
        assert!(!resource_matches("prod/app/*", "prod/application/k"));
        assert!(!resource_matches("prod/app*", "prod/application/k"));
        assert!(!resource_matches("prod/app*", "prod/app/k"));
        assert!(resource_matches("prod/app/k", "prod/app/k"));
        assert!(!resource_matches("prod/*/k", "prod/app/k"));

        assert!(validate_resource_pattern("*").is_ok());
        assert!(validate_resource_pattern("prod/app/*").is_ok());
        assert!(validate_resource_pattern("prod/app/k").is_ok());
        assert!(validate_resource_pattern("prod/app*").is_err());
        assert!(validate_resource_pattern("prod/*/k").is_err());
        assert!(validate_resource_pattern("prod/*/*").is_err());
        assert!(validate_resource_pattern("prod/../k").is_err());
        assert!(validate_resource_pattern("prod//app/*").is_err());

        let bad_toml = r#"
policy_version = 1
name = "internal-wildcard"
principals = ["svc:app"]

[[rules]]
effect = "allow"
resources = ["prod/*/k"]
actions = ["kms:Decrypt"]
"#;
        assert!(matches!(
            PolicyDoc::from_toml_str(bad_toml),
            Err(PolicyError::InvalidPattern(_))
        ));
    }

    #[test]
    fn duplicate_policy_name_rejected() -> Result<(), PolicyError> {
        let a = PolicyDoc::from_toml_str(
            r#"
policy_version = 1
name = "dup-name"
principals = ["svc:a"]

[[rules]]
effect = "allow"
resources = ["prod/app/*"]
actions = ["kms:Decrypt"]
"#,
        )?;
        let b = PolicyDoc::from_toml_str(
            r#"
policy_version = 1
name = "dup-name"
principals = ["svc:b"]

[[rules]]
effect = "allow"
resources = ["prod/app/*"]
actions = ["kms:Encrypt"]
"#,
        )?;
        assert!(matches!(
            validate_policy_set(&[a, b]),
            Err(PolicyError::DuplicatePolicy(_))
        ));
        Ok(())
    }

    #[test]
    fn slh_dsa_and_alias_normalization_and_no_xwing_alias() {
        assert_eq!(normalize_algorithm_name("AES256GCM"), "AES-256-GCM");
        assert_eq!(normalize_algorithm_name("AES_256_GCM"), "AES-256-GCM");
        assert_eq!(
            normalize_algorithm_name("ECDSA_P384_SHA384"),
            "ECDSA-P384-SHA384"
        );
        assert_eq!(
            evaluate_algorithm(PqcPreset::Cnsa2, "AES256GCM", CryptoOpKind::CreateKey),
            AlgCheck::Allow
        );
        assert_eq!(
            evaluate_algorithm(PqcPreset::Cnsa2, "AES_256_GCM", CryptoOpKind::CreateKey),
            AlgCheck::Allow
        );
        assert!(matches!(
            evaluate_algorithm(
                PqcPreset::PqHybrid,
                "ECDSA_P384_SHA384",
                CryptoOpKind::CreateKey
            ),
            AlgCheck::Deny(_)
        ));
        assert!(matches!(
            evaluate_algorithm(
                PqcPreset::PqHybrid,
                "ECDSA-P384-SHA384",
                CryptoOpKind::DecryptOrVerify
            ),
            AlgCheck::AllowWithWarning(_)
        ));
        for alg in [
            "SLH-DSA-128S",
            "SLH-DSA-128F",
            "SLH-DSA-256S",
            "SLH-DSA-256F",
        ] {
            assert_eq!(
                evaluate_algorithm(PqcPreset::PqStrict, alg, CryptoOpKind::CreateKey),
                AlgCheck::Allow
            );
        }
        assert!(matches!(
            evaluate_algorithm(PqcPreset::Cnsa2, "SLH-DSA-128S", CryptoOpKind::CreateKey),
            AlgCheck::Deny(_)
        ));
        assert!(matches!(
            evaluate_algorithm(PqcPreset::Cnsa2, "SLH-DSA-128F", CryptoOpKind::CreateKey),
            AlgCheck::Deny(_)
        ));
        assert_eq!(
            evaluate_algorithm(PqcPreset::Cnsa2, "SLH-DSA-256S", CryptoOpKind::CreateKey),
            AlgCheck::Allow
        );
        assert_eq!(
            evaluate_algorithm(PqcPreset::Cnsa2, "SLH-DSA-256F", CryptoOpKind::CreateKey),
            AlgCheck::Allow
        );
        // X-WING phantom alias is removed (not accepted as PQC).
        assert!(matches!(
            evaluate_algorithm(PqcPreset::PqStrict, "X-WING", CryptoOpKind::CreateKey),
            AlgCheck::Deny(_)
        ));
        assert_eq!(
            evaluate_algorithm(
                PqcPreset::PqStrict,
                "HYBRID-X25519-MLKEM768",
                CryptoOpKind::CreateKey
            ),
            AlgCheck::Allow
        );
    }
}
