use kms_core::AlgId;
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
    /// Requires the CNSA 2.0 preset's algorithm floor.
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

/// Evaluates a managed algorithm against the active preset.
pub fn evaluate_algorithm(preset: PqcPreset, algorithm: AlgId, op: CryptoOpKind) -> AlgCheck {
    let alg_name = algorithm.as_str();
    let is_classical_or_weak = !algorithm.is_pqc_compliant();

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
            if !algorithm.is_cnsa2_compliant() {
                AlgCheck::Deny(format!(
                    "preset `cnsa2` requires NIST Category 5 algorithm; refused `{alg_name}`"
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
