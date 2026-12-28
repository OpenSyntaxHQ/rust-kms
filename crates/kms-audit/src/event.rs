use kms_core::sha384;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Principal label used for internal daemon operational/recovery audit events.
pub const SERVER_AUDIT_PRINCIPAL: &str = "server";

/// Terminal authorization to publish an unsealed generation after acknowledgement.
pub const UNSEAL_READY: &str = "READY";

pub const PURGE_EXPIRED_KEY_VERSION: &str = "kms:PurgeExpiredKeyVersion";

/// Verified approval attribution, included in the canonical audit hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalEvidence {
    pub action: String,
    pub approval_id: Uuid,
    pub approver_principal: String,
    pub resource: String,
}

/// Event input submitted by API handlers or internal daemon lifecycle routines.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditEventInput {
    pub trace_id: String,
    pub user: String,
    pub peer: String,
    pub action: String,
    pub resource: String,
    pub key_uuid: Option<String>,
    pub key_version: Option<u32>,
    pub alg_id: Option<String>,
    pub outcome: String,
    pub error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_warning: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval: Option<ApprovalEvidence>,
}

/// Persisted chained audit record written as one NDJSON line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditRecord {
    pub seq: u64,
    pub ts_utc_secs: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ts_utc: String,
    pub instance_uuid: String,
    pub trace_id: String,
    pub user: String,
    pub peer: String,
    pub action: String,
    pub resource: String,
    pub key_uuid: Option<String>,
    pub key_version: Option<u32>,
    pub alg_id: Option<String>,
    pub outcome: String,
    pub error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_warning: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval: Option<ApprovalEvidence>,
    pub prev_hash: String,
    pub entry_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint_mac: Option<String>,
}

pub(crate) fn validate_approval_attribution(
    action: &str,
    outcome: &str,
    user: &str,
    resource: &str,
    approval: Option<&ApprovalEvidence>,
) -> Result<(), &'static str> {
    let requires_approval = matches!(
        outcome,
        "CREDENTIAL_ATTEMPT"
            | "CREDENTIAL_CONSUMED"
            | "CREDENTIAL_UNKNOWN"
            | "APPROVAL_CONSUMED"
            | "APPROVAL_UNKNOWN"
            | "ISSUANCE_UNKNOWN"
    ) || (action == "kms:IssueStepUp"
        && matches!(outcome, "ATTEMPT" | "APPLIED" | "PARTIAL" | "UNKNOWN"));
    let valid = match approval {
        None => !requires_approval,
        Some(approval) => {
            !approval.approval_id.is_nil()
                && !approval.approver_principal.is_empty()
                && approval.approver_principal != user
                && approval.resource == resource
                && (action == "kms:IssueStepUp" || approval.action == action)
        }
    };
    if valid {
        Ok(())
    } else {
        Err("missing or invalid verified approval attribution")
    }
}

/// Computes the deterministic genesis hash (`SHA-384("rust-kms-audit-genesis-v1:" || uuid)`).
pub fn genesis_hash(instance_uuid: Uuid) -> [u8; 48] {
    let mut buf = Vec::with_capacity(26 + 16);
    buf.extend_from_slice(b"rust-kms-audit-genesis-v1:");
    buf.extend_from_slice(instance_uuid.as_bytes());
    sha384(&buf)
}

/// Canonical alphabetical view excluding `entry_hash` and `checkpoint_mac` so hashing avoids
/// constructing a `serde_json::Map` and cloning every string field.
#[derive(Serialize)]
struct CanonicalAuditView<'a> {
    action: &'a str,
    alg_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    approval: Option<&'a ApprovalEvidence>,
    error_code: Option<&'a str>,
    instance_uuid: &'a str,
    key_uuid: Option<&'a str>,
    key_version: Option<u32>,
    outcome: &'a str,
    peer: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    policy_warning: Option<&'a str>,
    prev_hash: &'a str,
    resource: &'a str,
    seq: u64,
    trace_id: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    ts_utc: &'a str,
    ts_utc_secs: u64,
    user: &'a str,
}

/// Computes canonical JSON bytes excluding `entry_hash` for deterministic hashing.
pub fn canonical_event_json(rec: &AuditRecord) -> Result<String, serde_json::Error> {
    let view = CanonicalAuditView {
        action: &rec.action,
        alg_id: rec.alg_id.as_deref(),
        approval: rec.approval.as_ref(),
        error_code: rec.error_code.as_deref(),
        instance_uuid: &rec.instance_uuid,
        key_uuid: rec.key_uuid.as_deref(),
        key_version: rec.key_version,
        outcome: &rec.outcome,
        peer: &rec.peer,
        policy_warning: rec.policy_warning.as_deref(),
        prev_hash: &rec.prev_hash,
        resource: &rec.resource,
        seq: rec.seq,
        trace_id: &rec.trace_id,
        ts_utc: &rec.ts_utc,
        ts_utc_secs: rec.ts_utc_secs,
        user: &rec.user,
    };
    serde_json::to_string(&view)
}

/// Computes `hex(SHA384(prev_hash_bytes[48] || "\n" || canonical_event_json_utf8))`.
pub fn compute_entry_hash(prev_hash: &[u8; 48], canonical_json: &str) -> [u8; 48] {
    let mut input = Vec::with_capacity(48 + 1 + canonical_json.len());
    input.extend_from_slice(prev_hash);
    input.push(b'\n');
    input.extend_from_slice(canonical_json.as_bytes());
    sha384(&input)
}
