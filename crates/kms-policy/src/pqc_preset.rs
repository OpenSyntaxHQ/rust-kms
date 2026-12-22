use std::borrow::Cow;

use serde::{Deserialize, Serialize};

/// Global cryptographic policy presets enforced at BOTH key creation and runtime use
/// (including already-stored legacy keys).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PqcPreset {
    /// Refuses classical RSA/ECC, AES < 256, and SHA-256 even on existing stored keys.
    PqStrict,
    /// Default: requires PQC for new keys; allows existing classical keys for Decrypt/Verify only.
    #[default]
    PqHybrid,
    /// Refuses anything below NIST Category 5 (`ML-KEM-1024`, `ML-DSA-87`, `SLH-DSA-256*`, `AES-256`, `SHA-384+`).
    Cnsa2,
    /// Executes all calls but attaches `"policy_warning": "NON_PQC_KEY_USED"` to audit logs.
    AuditWarn,
}

/// Whether a cryptographic call creates/uses a key for new protection vs. legacy read-only migration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoOpKind {
    CreateKey,
    EncryptOrSign,
    DecryptOrVerify,
}

/// Outcome of evaluating an algorithm ID against the active [`PqcPreset`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AlgCheck {
    Allow,
    AllowWithWarning(&'static str),
    Deny(String),
}

/// Normalizes algorithm aliases to canonical uppercase hyphenated names.
///
/// Note: `"X-WING"` is intentionally NOT aliased to `HYBRID-X25519-MLKEM768`, because the
/// workspace hybrid uses an HKDF-SHA-384 combiner rather than draft-connolly-cfrg-xwing-kem
/// (`0x647A` / SHAKE256).
pub fn normalize_algorithm_name(alg_name: &str) -> Cow<'static, str> {
    let normalized = alg_name.trim().to_ascii_uppercase().replace('_', "-");
    let canonical = match normalized.as_str() {
        "AES-256-GCM" | "AES256GCM" => "AES-256-GCM",
        "AES-128-GCM" | "AES128GCM" | "AES-128-GCM-LEGACY" => "AES-128-GCM",
        "ML-KEM-768" | "MLKEM768" => "ML-KEM-768",
        "ML-KEM-1024" | "MLKEM1024" => "ML-KEM-1024",
        "MLKEM768-P256" | "ML-KEM-768-P256" => "MLKEM768-P256",
        "MLKEM1024-P384" | "ML-KEM-1024-P384" => "MLKEM1024-P384",
        "HYBRID-X25519-MLKEM768" | "X25519-MLKEM768" | "X25519MLKEM768" => "HYBRID-X25519-MLKEM768",
        "ML-DSA-44" | "MLDSA44" => "ML-DSA-44",
        "ML-DSA-65" | "MLDSA65" => "ML-DSA-65",
        "ML-DSA-87" | "MLDSA87" => "ML-DSA-87",
        "SLH-DSA-128S" | "SLHDSA128S" => "SLH-DSA-128S",
        "SLH-DSA-128F" | "SLHDSA128F" => "SLH-DSA-128F",
        "SLH-DSA-256S" | "SLHDSA256S" => "SLH-DSA-256S",
        "SLH-DSA-256F" | "SLHDSA256F" => "SLH-DSA-256F",
        "ECDSA-P384-SHA384" | "ECDSA-P384" => "ECDSA-P384-SHA384",
        "HMAC-SHA-384" | "HMAC-SHA384" => "HMAC-SHA-384",
        "HMAC-SHA-512" | "HMAC-SHA512" => "HMAC-SHA-512",
        "SHA-384" | "SHA384" => "SHA-384",
        "SHA-512" | "SHA512" => "SHA-512",
        _ => return Cow::Owned(normalized),
    };
    Cow::Borrowed(canonical)
}

/// Pure-logic evaluation using canonical algorithm names (keeps `kms-policy` free of crypto deps).
pub fn evaluate_algorithm(preset: PqcPreset, alg_name: &str, op: CryptoOpKind) -> AlgCheck {
    let canonical = normalize_algorithm_name(alg_name);
    let is_cnsa2 = matches!(
        canonical.as_ref(),
        "AES-256-GCM"
            | "ML-KEM-1024"
            | "MLKEM1024-P384"
            | "ML-DSA-87"
            | "SLH-DSA-256S"
            | "SLH-DSA-256F"
            | "HMAC-SHA-384"
            | "HMAC-SHA-512"
            | "SHA-384"
            | "SHA-512"
    );
    let is_pqc = is_cnsa2
        || matches!(
            canonical.as_ref(),
            "ML-KEM-768"
                | "MLKEM768-P256"
                | "HYBRID-X25519-MLKEM768"
                | "ML-DSA-44"
                | "ML-DSA-65"
                | "SLH-DSA-128S"
                | "SLH-DSA-128F"
                | "SHA3-256"
                | "SHA3-384"
                | "SHA3-512"
        );
    let is_classical_or_weak = !is_pqc;

    match preset {
        PqcPreset::PqStrict => {
            if is_classical_or_weak {
                AlgCheck::Deny(format!(
                    "preset `pq-strict` refuses non-PQC/legacy algorithm `{alg_name}`"
                ))
            } else {
                AlgCheck::Allow
            }
        }
        PqcPreset::Cnsa2 => {
            if !is_cnsa2 {
                AlgCheck::Deny(format!(
                    "preset `cnsa-2.0` requires NIST Category 5 algorithm; refused `{alg_name}`"
                ))
            } else {
                AlgCheck::Allow
            }
        }
        PqcPreset::PqHybrid => {
            if !is_classical_or_weak {
                AlgCheck::Allow
            } else if op == CryptoOpKind::DecryptOrVerify {
                AlgCheck::AllowWithWarning("LEGACY_CLASSICAL_READ_ONLY")
            } else {
                AlgCheck::Deny(format!(
                    "preset `pq-hybrid` forbids `{alg_name}` for {op:?}; only Decrypt/Verify allowed for migration"
                ))
            }
        }
        PqcPreset::AuditWarn => {
            if is_classical_or_weak {
                AlgCheck::AllowWithWarning("NON_PQC_KEY_USED")
            } else {
                AlgCheck::Allow
            }
        }
    }
}
