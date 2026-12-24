use std::io::{BufRead, BufReader};
use std::path::Path;

use kms_core::hmac_sha384_verify;
use uuid::Uuid;

use crate::event::{AuditRecord, canonical_event_json, compute_entry_hash, genesis_hash};
use crate::writer::{AuditError, MAX_AUDIT_LINE_BYTES, list_segments};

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
/// optional off-host expected tip.
pub fn verify_audit_dir(
    dir: &Path,
    instance_uuid: Uuid,
    expected_tip_hash: Option<&str>,
) -> Result<AuditTip, AuditError> {
    let (tip, _) = verify_audit_dir_internal(dir, instance_uuid, expected_tip_hash, None)?;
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
    let (tip, _) =
        verify_audit_dir_internal(dir, instance_uuid, expected_tip_hash, Some(audit_hmac_key))?;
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
        None,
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
        Some(audit_hmac_key),
        |_| {},
    )?;
    Ok(tip)
}

pub(crate) fn verify_audit_dir_internal(
    dir: &Path,
    instance_uuid: Uuid,
    expected_tip_hash: Option<&str>,
    audit_hmac_key: Option<&[u8; 48]>,
) -> Result<(AuditTip, String), AuditError> {
    verify_audit_dir_internal_with_cp(
        dir,
        instance_uuid,
        expected_tip_hash,
        None,
        audit_hmac_key,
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
    verify_audit_dir_internal_with_cp(dir, instance, None, checkpoint, key, |rec| {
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
    })?;
    if count > 1 {
        return Err(AuditError::IntegrityViolation {
            file: dir.display().to_string(),
            seq: None,
            reason: "duplicate offline operation audit event".into(),
        });
    }
    Ok(count == 1)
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
    let mut terminal = None;
    let mut denial = None;
    let mut credential_attempt = None;
    let mut credential_end = None;
    let mut consumed_approval = None;
    let mut ambiguous = false;
    let (tip, _) = verify_audit_dir_internal_with_cp(
        dir,
        instance,
        expected_tip,
        checkpoint,
        key,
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
                "ATTEMPT" => attempt.replace(record.seq).is_some(),
                "APPLIED" | "FAILED" | "PARTIAL" | "UNKNOWN" => {
                    terminal.replace(record.clone()).is_some()
                }
                "DENY" => denial.replace(record.seq).is_some(),
                "CREDENTIAL_ATTEMPT" => credential_attempt.replace(record.seq).is_some(),
                "APPROVAL_CONSUMED" => consumed_approval.replace(record.seq).is_some(),
                "CREDENTIAL_CONSUMED" | "CREDENTIAL_UNKNOWN" | "CREDENTIAL_FAILED" => {
                    credential_end
                        .replace((record.seq, record.outcome.clone()))
                        .is_some()
                }
                _ => false,
            };
        },
    )?;
    let credential = match (credential_attempt, credential_end) {
        (Some(start), Some((end, outcome))) if start < end && !ambiguous => {
            match outcome.as_str() {
                "CREDENTIAL_CONSUMED" => "consumed",
                "CREDENTIAL_FAILED" => "unused",
                _ => "inconclusive",
            }
        }
        (None, None)
            if !ambiguous
                && attempt
                    .zip(consumed_approval)
                    .is_some_and(|(start, end)| start < end) =>
        {
            "consumed"
        }
        (None, None) => "unrecorded",
        _ => "inconclusive",
    };
    let (status, terminal_seq, key_uuid, key_version) = match (attempt, terminal) {
        (Some(start), Some(end)) if !ambiguous && start < end.seq => {
            let status = match end.outcome.as_str() {
                "APPLIED" => "applied",
                "FAILED" => "not_applied",
                "PARTIAL" => "partial",
                _ => "inconclusive",
            };
            (status, Some(end.seq), end.key_uuid, end.key_version)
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
        key_uuid,
        key_version,
    })
}

fn verify_audit_dir_internal_with_cp(
    dir: &Path,
    instance_uuid: Uuid,
    expected_tip_hash: Option<&str>,
    checkpoint: Option<(u64, &str)>,
    audit_hmac_key: Option<&[u8; 48]>,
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

    for (seg_idx, (seg_id, path)) in segments.iter().enumerate() {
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
            if let Some(mac_key) = audit_hmac_key {
                let mac_hex = rec.checkpoint_mac.as_deref().ok_or_else(|| {
                    AuditError::IntegrityViolation {
                        file: path.display().to_string(),
                        seq: Some(rec.seq),
                        reason: "missing checkpoint_mac".into(),
                    }
                })?;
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
            } else if rec.checkpoint_mac.is_some() {
                saw_unverified_checkpoint_mac = true;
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
