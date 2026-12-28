use std::collections::HashMap;
use std::io::{BufRead, BufReader};
use std::path::Path;

use kms_core::hmac_sha384_verify;
use uuid::Uuid;

use crate::event::{
    AuditEventInput, AuditRecord, canonical_event_json, compute_entry_hash, genesis_hash,
    validate_approval_attribution,
};
use crate::writer::{AuditError, MAX_AUDIT_LINE_BYTES, list_segments};

#[derive(Clone, Copy)]
enum CheckpointMacVerification<'a> {
    Inspect,
    RequireUnkeyed,
    Keyed(&'a [u8; 48]),
}

impl<'a> CheckpointMacVerification<'a> {
    fn for_inspection(key: Option<&'a [u8; 48]>) -> Self {
        key.map_or(Self::Inspect, Self::Keyed)
    }
}

/// Verified chain tip summary returned by [`verify_audit_dir`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditTip {
    pub total_records: u64,
    pub tip_seq: u64,
    pub tip_hash: String,
    pub segment_count: usize,
}

/// Cryptographically verifies every record across all rotated audit segments in `dir` using
/// constant-memory streaming I/O.
///
/// Detects single-byte mutation, deleted lines, blank lines, `\r\n` tampering, truncated lines,
/// reordered sequence numbers, missing segments, mid-segment `SegmentClose`, segment transitions
/// lacking `SegmentClose`/`SegmentOpen` linkage, unknown JSON fields, and mismatch against an
/// optional off-host expected tip. Reports any unauthenticated `checkpoint_mac` tags as a warning.
pub fn verify_audit_dir(
    dir: &Path,
    instance_uuid: Uuid,
    expected_tip_hash: Option<&str>,
) -> Result<AuditTip, AuditError> {
    let (tip, _) = verify_audit_dir_internal(
        dir,
        instance_uuid,
        expected_tip_hash,
        CheckpointMacVerification::Inspect,
    )?;
    Ok(tip)
}

/// Same as [`verify_audit_dir`], additionally verifying keyed HMAC-SHA-384 `checkpoint_mac`
/// tags on every record.
pub fn verify_audit_dir_with_hmac_key(
    dir: &Path,
    instance_uuid: Uuid,
    expected_tip_hash: Option<&str>,
    audit_hmac_key: &[u8; 48],
) -> Result<AuditTip, AuditError> {
    let (tip, _) = verify_audit_dir_internal(
        dir,
        instance_uuid,
        expected_tip_hash,
        CheckpointMacVerification::Keyed(audit_hmac_key),
    )?;
    Ok(tip)
}

/// Verifies the full audit chain in `dir` AND proves that the historical record at
/// `checkpoint_seq` matches `checkpoint_hash` (allowing newer unbroken records appended after a
/// backup snapshot was taken).
pub fn verify_audit_dir_with_checkpoint(
    dir: &Path,
    instance_uuid: Uuid,
    checkpoint_seq: u64,
    checkpoint_hash: &str,
) -> Result<AuditTip, AuditError> {
    let (tip, _) = verify_audit_dir_internal_with_cp(
        dir,
        instance_uuid,
        None,
        Some((checkpoint_seq, checkpoint_hash)),
        CheckpointMacVerification::Inspect,
        false,
        |_| {},
    )?;
    Ok(tip)
}

/// Same as [`verify_audit_dir_with_checkpoint`], additionally verifying keyed HMAC-SHA-384
/// `checkpoint_mac` on every record.
pub fn verify_audit_dir_with_checkpoint_and_hmac_key(
    dir: &Path,
    instance_uuid: Uuid,
    checkpoint_seq: u64,
    checkpoint_hash: &str,
    audit_hmac_key: &[u8; 48],
) -> Result<AuditTip, AuditError> {
    let (tip, _) = verify_audit_dir_internal_with_cp(
        dir,
        instance_uuid,
        None,
        Some((checkpoint_seq, checkpoint_hash)),
        CheckpointMacVerification::Keyed(audit_hmac_key),
        false,
        |_| {},
    )?;
    Ok(tip)
}

pub(crate) fn verify_audit_dir_for_append(
    dir: &Path,
    instance_uuid: Uuid,
    audit_hmac_key: Option<&[u8; 48]>,
) -> Result<(AuditTip, String), AuditError> {
    verify_audit_dir_internal(
        dir,
        instance_uuid,
        None,
        audit_hmac_key.map_or(
            CheckpointMacVerification::RequireUnkeyed,
            CheckpointMacVerification::Keyed,
        ),
    )
}

fn verify_audit_dir_internal(
    dir: &Path,
    instance_uuid: Uuid,
    expected_tip_hash: Option<&str>,
    checkpoint_macs: CheckpointMacVerification<'_>,
) -> Result<(AuditTip, String), AuditError> {
    verify_audit_dir_internal_with_cp(
        dir,
        instance_uuid,
        expected_tip_hash,
        None,
        checkpoint_macs,
        false,
        |_| {},
    )
}

/// Verify the full chain and locate a single correlated server outcome.
pub fn verify_operation_event(
    dir: &Path,
    instance: Uuid,
    key: Option<&[u8; 48]>,
    checkpoint: Option<(u64, &str)>,
    operation: Uuid,
    action: &str,
) -> Result<bool, AuditError> {
    let trace = operation.to_string();
    let resource = instance.to_string();
    let mut count = 0usize;
    verify_audit_dir_internal_with_cp(
        dir,
        instance,
        None,
        checkpoint,
        CheckpointMacVerification::for_inspection(key),
        false,
        |rec| {
            if rec.trace_id == trace
                && rec.user == crate::SERVER_AUDIT_PRINCIPAL
                && rec.peer == "internal:daemon"
                && rec.action == action
                && rec.resource == resource
                && checkpoint.is_none_or(|(seq, _)| rec.seq > seq)
                && rec.outcome == "ALLOW"
            {
                count = count.saturating_add(1);
            }
        },
    )?;
    if count > 1 {
        return Err(AuditError::IntegrityViolation {
            file: dir.display().to_string(),
            seq: None,
            reason: "duplicate offline operation audit event".into(),
        });
    }
    Ok(count == 1)
}

/// Finds exact prior events in a prefix pinned by a durable writer acknowledgement.
/// Concurrent appends after the pinned record are outside this lookup.
pub fn verify_events_in_acknowledged_prefix(
    dir: &Path,
    instance: Uuid,
    checkpoint: (u64, &str),
    key: Option<&[u8; 48]>,
    expected: &[AuditEventInput],
) -> Result<Vec<bool>, AuditError> {
    let by_trace: HashMap<_, _> = expected
        .iter()
        .enumerate()
        .map(|(index, event)| (event.trace_id.as_str(), (index, event)))
        .collect();
    if by_trace.len() != expected.len() {
        return Err(AuditError::IntegrityViolation {
            file: dir.display().to_string(),
            seq: None,
            reason: "duplicate expected audit trace".into(),
        });
    }
    let mut found = vec![false; expected.len()];
    let mut conflict = None;
    verify_audit_dir_internal_with_cp(
        dir,
        instance,
        None,
        Some(checkpoint),
        CheckpointMacVerification::for_inspection(key),
        true,
        |record| {
            if let Some(&(index, event)) = by_trace.get(record.trace_id.as_str()) {
                if found[index]
                    || event.user != record.user
                    || event.peer != record.peer
                    || event.action != record.action
                    || event.resource != record.resource
                    || event.key_uuid != record.key_uuid
                    || event.key_version != record.key_version
                    || event.alg_id != record.alg_id
                    || event.outcome != record.outcome
                    || event.error_code != record.error_code
                    || event.policy_warning != record.policy_warning
                    || event.approval != record.approval
                {
                    conflict = Some(record.seq);
                }
                found[index] = true;
            }
        },
    )?;
    if let Some(seq) = conflict {
        return Err(AuditError::IntegrityViolation {
            file: dir.display().to_string(),
            seq: Some(seq),
            reason: "duplicate or conflicting event for a retained audit trace".into(),
        });
    }
    Ok(found)
}

/// Exact correlation fields for an online operation in a verified audit chain.
#[derive(Debug)]
pub struct TraceQuery<'a> {
    pub trace_id: &'a str,
    pub principal: &'a str,
    pub peer: &'a str,
    pub action: &'a str,
    pub resource: &'a str,
}

#[derive(Debug, serde::Serialize)]
pub struct TraceEvidence {
    pub tip_seq: u64,
    pub tip_hash: String,
    pub status: &'static str,
    pub attempt_seq: Option<u64>,
    pub terminal_seq: Option<u64>,
    pub credential: &'static str,
    pub approval_id: Option<Uuid>,
    pub key_uuid: Option<String>,
    pub key_version: Option<u32>,
}

/// Verify before returning evidence. Missing or competing records cannot establish a result.
pub fn reconcile_trace(
    dir: &Path,
    instance: Uuid,
    key: Option<&[u8; 48]>,
    expected_tip: Option<&str>,
    checkpoint: Option<(u64, &str)>,
    query: TraceQuery<'_>,
) -> Result<TraceEvidence, AuditError> {
    let mut attempt = None;
    let mut approval_attempt = None;
    let mut terminal = None;
    let mut denial = None;
    let mut credential_attempt = None;
    let mut credential_end = None;
    let mut consumed_approval = None;
    let mut unknown_approval = None;
    let mut ambiguous = false;
    let (tip, _) = verify_audit_dir_internal_with_cp(
        dir,
        instance,
        expected_tip,
        checkpoint,
        CheckpointMacVerification::for_inspection(key),
        false,
        |record| {
            if record.trace_id != query.trace_id
                || record.user != query.principal
                || record.peer != query.peer
                || record.action != query.action
                || record.resource != query.resource
            {
                return;
            }
            ambiguous |= match record.outcome.as_str() {
                "ATTEMPT" => {
                    approval_attempt.clone_from(&record.approval);
                    attempt.replace(record.seq).is_some()
                }
                "APPLIED" | "FAILED" | "PARTIAL" | "UNKNOWN" => {
                    terminal.replace(record.clone()).is_some()
                }
                crate::event::UNSEAL_READY if record.action == "kms:Unseal" => {
                    terminal.replace(record.clone()).is_some()
                }
                "DENY" => denial.replace(record.seq).is_some(),
                "CREDENTIAL_ATTEMPT" => credential_attempt
                    .replace((record.seq, record.approval.clone()))
                    .is_some(),
                "APPROVAL_CONSUMED" => consumed_approval
                    .replace((record.seq, record.approval.clone()))
                    .is_some(),
                "APPROVAL_UNKNOWN" => unknown_approval.replace(record.seq).is_some(),
                "CREDENTIAL_CONSUMED" | "CREDENTIAL_UNKNOWN" | "CREDENTIAL_FAILED" => {
                    credential_end
                        .replace((record.seq, record.outcome.clone(), record.approval.clone()))
                        .is_some()
                }
                _ => false,
            };
        },
    )?;
    let (credential, approval_id) = match (credential_attempt, credential_end) {
        (Some((start, Some(approved))), Some((end, outcome, Some(used))))
            if start < end && approved == used && !ambiguous =>
        {
            let state = match outcome.as_str() {
                "CREDENTIAL_CONSUMED" => "consumed",
                "CREDENTIAL_FAILED" => "unused",
                _ => "inconclusive",
            };
            (state, Some(approved.approval_id))
        }
        (Some((_, Some(approved))), None) if !ambiguous => {
            ("inconclusive", Some(approved.approval_id))
        }
        (None, None) => match (attempt, approval_attempt.as_ref(), consumed_approval) {
            (Some(start), Some(approved), Some((end, Some(used))))
                if start < end && *approved == used && !ambiguous =>
            {
                ("consumed", Some(approved.approval_id))
            }
            (_, approved, _) if unknown_approval.is_some() => (
                "inconclusive",
                approved.filter(|_| !ambiguous).map(|a| a.approval_id),
            ),
            (_, _, None) => ("unrecorded", None),
            _ => ("inconclusive", None),
        },
        _ => ("inconclusive", None),
    };
    let (status, terminal_seq, key_uuid, key_version) = match (attempt, terminal) {
        (Some(start), Some(end)) if !ambiguous && start < end.seq => {
            let status = match end.outcome.as_str() {
                "APPLIED"
                    if query.action == "kms:RotateKey"
                        && (end.key_version.is_none_or(|version| version == 0)
                            || !end
                                .key_uuid
                                .as_deref()
                                .is_some_and(|id| Uuid::parse_str(id).is_ok())) =>
                {
                    "inconclusive"
                }
                "APPLIED" => "applied",
                "FAILED" => "not_applied",
                "PARTIAL" => "partial",
                crate::event::UNSEAL_READY => "ready",
                _ => "inconclusive",
            };
            (status, Some(end.seq), end.key_uuid, end.key_version)
        }
        (None, Some(end))
            if !ambiguous
                && query.action == crate::event::PURGE_EXPIRED_KEY_VERSION
                && end.user == crate::event::SERVER_AUDIT_PRINCIPAL
                && end.peer == "internal:daemon"
                && end.outcome == "APPLIED"
                && end.key_version.is_some_and(|version| version != 0)
                && end
                    .key_uuid
                    .as_deref()
                    .is_some_and(|uuid| Uuid::parse_str(uuid).is_ok()) =>
        {
            ("applied", Some(end.seq), end.key_uuid, end.key_version)
        }
        (None, None) if denial.is_some() && !ambiguous => ("denied", denial, None, None),
        _ => ("inconclusive", None, None, None),
    };
    Ok(TraceEvidence {
        tip_seq: tip.tip_seq,
        tip_hash: tip.tip_hash,
        status,
        attempt_seq: attempt.filter(|_| !ambiguous),
        terminal_seq,
        credential,
        approval_id,
        key_uuid,
        key_version,
    })
}

fn verify_audit_dir_internal_with_cp(
    dir: &Path,
    instance_uuid: Uuid,
    expected_tip_hash: Option<&str>,
    checkpoint: Option<(u64, &str)>,
    checkpoint_macs: CheckpointMacVerification<'_>,
    stop_at_checkpoint: bool,
    mut visit: impl FnMut(&crate::AuditRecord),
) -> Result<(AuditTip, String), AuditError> {
    let dir_meta = std::fs::symlink_metadata(dir)?;
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return Err(AuditError::IntegrityViolation {
            file: dir.display().to_string(),
            seq: None,
            reason: "audit path must be a non-symlink directory".into(),
        });
    }
    let segments = list_segments(dir)?;
    if segments.is_empty() {
        return Err(AuditError::IntegrityViolation {
            file: dir.display().to_string(),
            seq: None,
            reason: "no audit segments found".into(),
        });
    }

    let mut expected_prev = genesis_hash(instance_uuid);
    let mut expected_seq: u64 = 0;
    let base_seg_id: u64 = segments[0].0;
    if base_seg_id != 1 {
        return Err(AuditError::IntegrityViolation {
            file: segments[0].1.display().to_string(),
            seq: Some(0),
            reason: format!(
                "audit chain must start at segment 00000001, found {base_seg_id:08} (missing initial segment)"
            ),
        });
    }
    let mut total_records: u64 = 0;
    let mut last_hash_hex = hex::encode(expected_prev);
    let mut last_seq: u64 = 0;
    let mut last_action = String::new();
    let mut saw_checkpoint = false;
    let mut saw_unverified_checkpoint_mac = false;
    let uuid_str = instance_uuid.to_string();

    'segments: for (seg_idx, (seg_id, path)) in segments.iter().enumerate() {
        let expected_seg_id = base_seg_id + seg_idx as u64;
        if *seg_id != expected_seg_id {
            return Err(AuditError::IntegrityViolation {
                file: path.display().to_string(),
                seq: Some(expected_seq),
                reason: format!("missing segment {expected_seg_id:08} before {seg_id:08}"),
            });
        }

        let meta = std::fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(AuditError::IntegrityViolation {
                file: path.display().to_string(),
                seq: Some(expected_seq),
                reason: "audit segment must be a regular non-symlink file".into(),
            });
        }

        #[cfg(unix)]
        let file = kms_os::open_file_nofollow(path, std::fs::OpenOptions::new().read(true))
            .map_err(|e| AuditError::Io(std::io::Error::other(e.to_string())))?;
        #[cfg(not(unix))]
        let file = std::fs::File::open(path)?;

        use std::io::Read;

        let mut reader = BufReader::new(file);
        let mut line_buf: Vec<u8> = Vec::new();
        let mut line_no = 0usize;
        let mut first_in_seg = true;
        let mut saw_segment_close_in_seg = false;
        let max_line = MAX_AUDIT_LINE_BYTES as u64;

        loop {
            line_buf.clear();
            let n = reader
                .by_ref()
                .take(max_line + 1)
                .read_until(b'\n', &mut line_buf)?;
            if n == 0 {
                if seg_idx + 1 < segments.len() && line_no == 0 {
                    return Err(AuditError::IntegrityViolation {
                        file: path.display().to_string(),
                        seq: Some(expected_seq),
                        reason: "empty intermediate audit segment".into(),
                    });
                }
                break;
            }
            if (n as u64) > max_line {
                return Err(AuditError::IntegrityViolation {
                    file: path.display().to_string(),
                    seq: Some(expected_seq),
                    reason: "audit record exceeds 1 MiB line cap".into(),
                });
            }
            line_no += 1;

            if saw_segment_close_in_seg {
                return Err(AuditError::IntegrityViolation {
                    file: path.display().to_string(),
                    seq: Some(expected_seq),
                    reason: format!("unexpected record after SegmentClose at line {line_no}"),
                });
            }
            if !line_buf.ends_with(b"\n") {
                return Err(AuditError::IntegrityViolation {
                    file: path.display().to_string(),
                    seq: Some(expected_seq),
                    reason: format!("truncated line {line_no} (missing trailing LF)"),
                });
            }
            line_buf.pop(); // strip trailing '\n'
            if line_buf.contains(&b'\r') {
                return Err(AuditError::IntegrityViolation {
                    file: path.display().to_string(),
                    seq: Some(expected_seq),
                    reason: format!("CR/CRLF tampering detected at line {line_no}"),
                });
            }
            let line =
                std::str::from_utf8(&line_buf).map_err(|_| AuditError::IntegrityViolation {
                    file: path.display().to_string(),
                    seq: Some(expected_seq),
                    reason: format!("invalid UTF-8 at line {line_no}"),
                })?;
            if line.trim().is_empty() {
                return Err(AuditError::IntegrityViolation {
                    file: path.display().to_string(),
                    seq: Some(expected_seq),
                    reason: format!("blank line tampering detected at line {line_no}"),
                });
            }

            let rec: AuditRecord =
                serde_json::from_str(line).map_err(|e| AuditError::IntegrityViolation {
                    file: path.display().to_string(),
                    seq: Some(expected_seq),
                    reason: format!("malformed or unknown-field JSON at line {line_no}: {e}"),
                })?;

            if rec.instance_uuid != uuid_str {
                return Err(AuditError::IntegrityViolation {
                    file: path.display().to_string(),
                    seq: Some(rec.seq),
                    reason: "instance_uuid mismatch".into(),
                });
            }
            if rec.seq != expected_seq {
                return Err(AuditError::IntegrityViolation {
                    file: path.display().to_string(),
                    seq: Some(rec.seq),
                    reason: format!(
                        "sequence gap/reorder: expected {expected_seq}, got {}",
                        rec.seq
                    ),
                });
            }
            let prev_hex = hex::encode(expected_prev);
            if rec.prev_hash != prev_hex {
                return Err(AuditError::IntegrityViolation {
                    file: path.display().to_string(),
                    seq: Some(rec.seq),
                    reason: "prev_hash chain mismatch".into(),
                });
            }
            if seg_idx > 0 && first_in_seg {
                if last_action != "audit:SegmentClose" {
                    return Err(AuditError::IntegrityViolation {
                        file: path.display().to_string(),
                        seq: Some(rec.seq),
                        reason: "segment transition missing preceding SegmentClose".into(),
                    });
                }
                if rec.action != "audit:SegmentOpen" {
                    return Err(AuditError::IntegrityViolation {
                        file: path.display().to_string(),
                        seq: Some(rec.seq),
                        reason: "segment open linkage missing after SegmentClose".into(),
                    });
                }
                let expected_name = format!("audit-{seg_id:08}.ndjson");
                if rec.resource != expected_name {
                    return Err(AuditError::IntegrityViolation {
                        file: path.display().to_string(),
                        seq: Some(rec.seq),
                        reason: format!(
                            "SegmentOpen resource `{}` does not match segment file `{expected_name}`",
                            rec.resource
                        ),
                    });
                }
            }
            validate_approval_attribution(
                &rec.action,
                &rec.outcome,
                &rec.user,
                &rec.resource,
                rec.approval.as_ref(),
            )
            .map_err(|reason| AuditError::IntegrityViolation {
                file: path.display().to_string(),
                seq: Some(rec.seq),
                reason: reason.into(),
            })?;
            let canonical = canonical_event_json(&rec)?;
            let computed = compute_entry_hash(&expected_prev, &canonical);
            let computed_hex = hex::encode(computed);
            if rec.entry_hash != computed_hex {
                return Err(AuditError::IntegrityViolation {
                    file: path.display().to_string(),
                    seq: Some(rec.seq),
                    reason: "entry_hash mismatch (tampered record)".into(),
                });
            }
            match (checkpoint_macs, rec.checkpoint_mac.as_deref()) {
                (CheckpointMacVerification::Keyed(mac_key), Some(mac_hex)) => {
                    let mac_bytes =
                        hex::decode(mac_hex).map_err(|_| AuditError::IntegrityViolation {
                            file: path.display().to_string(),
                            seq: Some(rec.seq),
                            reason: "invalid checkpoint_mac hex".into(),
                        })?;
                    hmac_sha384_verify(mac_key, &computed, &mac_bytes).map_err(|_| {
                        AuditError::IntegrityViolation {
                            file: path.display().to_string(),
                            seq: Some(rec.seq),
                            reason: "checkpoint_mac verification failed".into(),
                        }
                    })?;
                }
                (CheckpointMacVerification::Keyed(_), None) => {
                    return Err(AuditError::IntegrityViolation {
                        file: path.display().to_string(),
                        seq: Some(rec.seq),
                        reason: "missing checkpoint_mac".into(),
                    });
                }
                (CheckpointMacVerification::RequireUnkeyed, Some(_)) => {
                    return Err(AuditError::IntegrityViolation {
                        file: path.display().to_string(),
                        seq: Some(rec.seq),
                        reason: "checkpoint_mac present in existing history; its audit HMAC key is required for append".into(),
                    });
                }
                (CheckpointMacVerification::Inspect, Some(_)) => {
                    saw_unverified_checkpoint_mac = true;
                }
                (_, None) => {}
            }

            if let Some((cp_seq, cp_hash)) = checkpoint
                && rec.seq == cp_seq
            {
                if computed_hex != cp_hash {
                    return Err(AuditError::IntegrityViolation {
                        file: path.display().to_string(),
                        seq: Some(rec.seq),
                        reason: format!(
                            "checkpoint hash at seq {cp_seq} mismatch: {computed_hex} != expected {cp_hash}"
                        ),
                    });
                }
                saw_checkpoint = true;
            }
            if rec.action == "audit:SegmentClose" {
                saw_segment_close_in_seg = true;
            }
            expected_prev = computed;
            last_hash_hex = computed_hex;
            last_seq = rec.seq;
            visit(&rec);
            last_action = rec.action;
            expected_seq += 1;
            total_records += 1;
            first_in_seg = false;
            if stop_at_checkpoint && saw_checkpoint {
                break 'segments;
            }
        }
    }

    if total_records > 0
        && let Some(exp) = expected_tip_hash
        && last_hash_hex != exp
    {
        return Err(AuditError::IntegrityViolation {
            file: dir.display().to_string(),
            seq: Some(last_seq),
            reason: format!("tip hash {last_hash_hex} != expected {exp}"),
        });
    }
    if total_records == 0 && expected_tip_hash.is_some() {
        return Err(AuditError::IntegrityViolation {
            file: dir.display().to_string(),
            seq: None,
            reason: "audit segments contain zero records but expected tip hash was provided".into(),
        });
    }

    if let Some((cp_seq, _)) = checkpoint
        && !saw_checkpoint
    {
        return Err(AuditError::IntegrityViolation {
            file: dir.display().to_string(),
            seq: Some(cp_seq),
            reason: format!(
                "audit log ended before backup checkpoint seq {cp_seq} (truncated or wrong dir)"
            ),
        });
    }

    if saw_unverified_checkpoint_mac {
        tracing::warn!(
            dir = %dir.display(),
            "audit records contain checkpoint_mac tags, but no audit_hmac_key was supplied to verify them"
        );
    }

    Ok((
        AuditTip {
            total_records,
            tip_seq: last_seq,
            tip_hash: last_hash_hex,
            segment_count: segments.len(),
        },
        last_action,
    ))
}
