//! Fail-closed, append-only SHA-384 hash-chained audit logging.

pub mod event;
pub mod verify;
pub mod writer;

pub use event::{
    ApprovalEvidence, AuditEventInput, AuditRecord, SERVER_AUDIT_PRINCIPAL, canonical_event_json,
    compute_entry_hash, genesis_hash,
};
pub use verify::{
    AuditTip, verify_audit_dir, verify_audit_dir_with_checkpoint,
    verify_audit_dir_with_checkpoint_and_hmac_key, verify_audit_dir_with_hmac_key,
};
pub use writer::{AuditError, AuditWriter, DEFAULT_SEGMENT_MAX_BYTES, prepare_audit_directory};

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;
    use uuid::Uuid;

    #[tokio::test]
    async fn acknowledged_prefix_reconciles_only_matching_durable_events()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempdir()?;
        let audit_dir = dir.path().join("audit");
        let instance_uuid = Uuid::new_v4();
        let key = [29; 48];
        let writer = AuditWriter::open_with_hmac_key(
            audit_dir.clone(),
            instance_uuid,
            DEFAULT_SEGMENT_MAX_BYTES,
            &key,
        )?;
        let first = AuditEventInput {
            trace_id: Uuid::new_v4().to_string(),
            user: SERVER_AUDIT_PRINCIPAL.into(),
            peer: "internal:daemon".into(),
            action: "kms:PurgeExpiredKeyVersion".into(),
            resource: "test/purge".into(),
            key_uuid: Some(Uuid::new_v4().to_string()),
            key_version: Some(1),
            alg_id: Some("AES-256-GCM".into()),
            outcome: "APPLIED".into(),
            error_code: None,
            policy_warning: None,
            approval: None,
        };
        writer.append(first.clone()).await?;
        let (seq, hash) = writer
            .append_server("kms:ReconcilePurgeEvidence", "*", "ALLOW", None)
            .await?;
        let mut later = first.clone();
        later.trace_id = Uuid::new_v4().to_string();
        writer.append(later.clone()).await?;
        assert_eq!(
            verify::verify_events_in_acknowledged_prefix(
                &audit_dir,
                instance_uuid,
                (seq, &hash),
                Some(&key),
                &[first.clone(), later],
            )?,
            [true, false]
        );
        let mut different = first.clone();
        different.key_version = Some(2);
        assert!(
            verify::verify_events_in_acknowledged_prefix(
                &audit_dir,
                instance_uuid,
                (seq, &hash),
                Some(&key),
                &[different],
            )
            .is_err()
        );
        let (duplicate_seq, duplicate_hash) = writer.append(first.clone()).await?;
        assert!(
            verify::verify_events_in_acknowledged_prefix(
                &audit_dir,
                instance_uuid,
                (duplicate_seq, &duplicate_hash),
                Some(&key),
                &[first],
            )
            .is_err()
        );
        Ok(())
    }

    fn copy_dir_files(src: &std::path::Path, dst: &std::path::Path) -> std::io::Result<()> {
        for e in std::fs::read_dir(src)? {
            let e = e?;
            if e.file_type()?.is_file() {
                std::fs::copy(e.path(), dst.join(e.file_name()))?;
            }
        }
        Ok(())
    }

    fn audit_directory_image(
        dir: &std::path::Path,
    ) -> std::io::Result<std::collections::BTreeMap<std::ffi::OsString, Vec<u8>>> {
        std::fs::read_dir(dir)?
            .map(|entry| {
                let entry = entry?;
                Ok((entry.file_name(), std::fs::read(entry.path())?))
            })
            .collect()
    }

    #[tokio::test]
    async fn writer_reopen_requires_a_matching_key_across_rotated_segments()
    -> Result<(), Box<dyn std::error::Error>> {
        let base = tempdir()?;
        let dir = base.path().join("audit");
        let uuid = Uuid::new_v4();
        let key = [42; 48];
        let open = |key| AuditWriter::open_with_options(dir.clone(), uuid, 1024, false, key);
        let writer = open(Some(&key))?;
        let (seq, hash) = writer
            .append_server("kms:Test", &"x".repeat(1024), "ALLOW", None)
            .await?;
        let (tip_seq, tip_hash) = writer
            .append_server("kms:Test", "after rollover", "ALLOW", None)
            .await?;
        drop(writer);

        let inspected = verify_audit_dir(&dir, uuid, Some(&tip_hash))?;
        assert_eq!(inspected.segment_count, 2);
        assert_eq!(inspected.tip_seq, tip_seq);
        let before = audit_directory_image(&dir)?;
        let wrong_key = [43; 48];
        for rejected_key in [Some(&wrong_key), None] {
            assert!(matches!(
                open(rejected_key),
                Err(AuditError::IntegrityViolation { seq: Some(0), .. })
            ));
            assert_eq!(audit_directory_image(&dir)?, before);
        }

        let copy = base.path().join("retained");
        prepare_audit_directory(&copy)?;
        copy_dir_files(&dir, &copy)?;
        std::fs::remove_file(copy.join("audit.lock"))?;
        let retained = audit_directory_image(&copy)?;
        assert!(matches!(
            AuditWriter::open(copy.clone(), uuid, 1024),
            Err(AuditError::IntegrityViolation { seq: Some(0), .. })
        ));
        assert_eq!(audit_directory_image(&copy)?, retained);

        let writer = open(Some(&key))?;
        let (new_seq, new_hash) = writer
            .append_server("kms:Test", "after reopen", "ALLOW", None)
            .await?;
        drop(writer);
        let verified = verify_audit_dir_with_checkpoint_and_hmac_key(&dir, uuid, seq, &hash, &key)?;
        assert!(new_seq > tip_seq);
        assert_eq!(verified.tip_seq, new_seq);
        assert_eq!(verified.tip_hash, new_hash);
        Ok(())
    }

    #[tokio::test]
    async fn writer_reopen_rejects_mixed_checkpoint_tags() -> Result<(), Box<dyn std::error::Error>>
    {
        let base = tempdir()?;
        let dir = base.path().join("audit");
        let uuid = Uuid::new_v4();
        let key = [13; 48];
        let open = |key| AuditWriter::open_with_options(dir.clone(), uuid, 4096, false, key);
        let writer = open(Some(&key))?;
        writer
            .append_server("kms:Test", "first", "ALLOW", None)
            .await?;
        let (seq, hash) = writer
            .append_server("kms:Test", "second", "ALLOW", None)
            .await?;
        drop(writer);

        let path = dir.join("audit-00000001.ndjson");
        let contents = std::fs::read_to_string(&path)?;
        let (first, second) = contents.split_once('\n').ok_or("missing first record")?;
        let keyed: [AuditRecord; 2] = [serde_json::from_str(first)?, serde_json::from_str(second)?];
        for missing in 0..2 {
            let mut records = keyed.clone();
            records[missing].checkpoint_mac = None;
            std::fs::write(
                &path,
                format!(
                    "{}\n{}\n",
                    serde_json::to_string(&records[0])?,
                    serde_json::to_string(&records[1])?,
                ),
            )?;
            let inspected = verify_audit_dir(&dir, uuid, Some(&hash))?;
            assert_eq!(inspected.total_records, 2);
            assert_eq!(inspected.tip_seq, seq);
            let before = audit_directory_image(&dir)?;
            assert!(matches!(
                open(Some(&key)),
                Err(AuditError::IntegrityViolation { seq: Some(found), .. })
                    if found == records[missing].seq
            ));
            assert_eq!(audit_directory_image(&dir)?, before);
            assert!(matches!(
                open(None),
                Err(AuditError::IntegrityViolation { seq: Some(found), .. })
                    if found == records[1 - missing].seq
            ));
            assert_eq!(audit_directory_image(&dir)?, before);
        }
        Ok(())
    }

    #[tokio::test]
    async fn writer_rejects_invalid_approval_attribution_before_append()
    -> Result<(), Box<dyn std::error::Error>> {
        let base = tempdir()?;
        let dir = base.path().join("audit");
        let uuid = Uuid::new_v4();
        let writer = AuditWriter::open(dir.clone(), uuid, 1024)?;
        let event = AuditEventInput {
            trace_id: Uuid::new_v4().to_string(),
            user: "requester".into(),
            peer: "synthetic:peer".into(),
            action: "kms:RotateKey".into(),
            resource: "test/key".into(),
            key_uuid: None,
            key_version: None,
            alg_id: None,
            outcome: "APPROVAL_CONSUMED".into(),
            error_code: None,
            policy_warning: None,
            approval: Some(ApprovalEvidence {
                action: "kms:RotateKey".into(),
                approval_id: Uuid::new_v4(),
                approver_principal: "approver".into(),
                resource: "test/key".into(),
            }),
        };
        // The active writer holds audit.lock. On Windows that lock also excludes
        // reads through other handles, so compare the audit segments directly.
        let segment_image = || -> Result<_, AuditError> {
            crate::writer::list_segments(&dir)?
                .into_iter()
                .map(|(id, path)| Ok((id, std::fs::read(path)?)))
                .collect::<Result<Vec<_>, _>>()
        };
        let before = segment_image()?;
        let mut missing = event.clone();
        missing.approval = None;
        let mut mismatched = event.clone();
        mismatched.resource = "test/other-key".into();
        for rejected in [missing, mismatched] {
            assert!(matches!(
                writer.append(rejected).await,
                Err(AuditError::IntegrityViolation { .. })
            ));
            assert_eq!(segment_image()?, before);
        }
        let (first_seq, hash) = writer.append(event).await?;
        assert_eq!(first_seq, 0);
        drop(writer);

        let before = audit_directory_image(&dir)?;
        let wrong_mode = AuditWriter::open_with_hmac_key(dir.clone(), uuid, 1024, &[5; 48]);
        assert!(matches!(
            wrong_mode,
            Err(AuditError::IntegrityViolation { .. })
        ));
        assert_eq!(audit_directory_image(&dir)?, before);
        let writer = AuditWriter::open(dir.clone(), uuid, 1024)?;
        let (seq, _) = writer
            .append_server("kms:Test", "reopened", "ALLOW", None)
            .await?;
        drop(writer);
        let tip = verify_audit_dir_with_checkpoint(&dir, uuid, first_seq, &hash)?;
        assert_eq!(tip.tip_seq, seq);
        assert_eq!(tip.total_records, 2);
        Ok(())
    }

    #[tokio::test]
    async fn trace_reconciliation_checks_chain_and_rejects_duplicate_evidence()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempdir()?;
        let audit_dir = dir.path().join("audit");
        let instance = Uuid::new_v4();
        let key = [42; 48];
        let trace = Uuid::new_v4().to_string();
        let rotated_key = Uuid::new_v4().to_string();
        let writer =
            AuditWriter::open_with_hmac_key(audit_dir.clone(), instance, 1024 * 1024, &key)?;
        let event = |outcome: &str| AuditEventInput {
            trace_id: trace.clone(),
            user: "alice".into(),
            peer: "synthetic:peer".into(),
            action: "kms:RotateKey".into(),
            resource: "test/key".into(),
            key_uuid: Some(rotated_key.clone()),
            key_version: Some(2),
            alg_id: None,
            outcome: outcome.into(),
            error_code: None,
            policy_warning: None,
            approval: None,
        };
        let lookup = || {
            verify::reconcile_trace(
                &audit_dir,
                instance,
                Some(&key),
                None,
                None,
                verify::TraceQuery {
                    trace_id: &trace,
                    principal: "alice",
                    peer: "synthetic:peer",
                    action: "kms:RotateKey",
                    resource: "test/key",
                },
            )
        };
        writer.append(event("ATTEMPT")).await?;
        assert_eq!(lookup()?.status, "inconclusive");
        writer.append(event("APPLIED")).await?;
        let result = lookup()?;
        assert_eq!(result.status, "applied");
        assert_eq!(result.key_uuid.as_deref(), Some(rotated_key.as_str()));
        assert_eq!(result.key_version, Some(2));
        writer.append(event("APPLIED")).await?;
        assert_eq!(lookup()?.status, "inconclusive");
        let mut generic = event("ATTEMPT");
        generic.trace_id = Uuid::new_v4().to_string();
        generic.key_uuid = None;
        generic.key_version = None;
        writer.append(generic.clone()).await?;
        generic.outcome = "APPLIED".into();
        writer.append(generic.clone()).await?;
        let generic_evidence = verify::reconcile_trace(
            &audit_dir,
            instance,
            Some(&key),
            None,
            None,
            verify::TraceQuery {
                trace_id: &generic.trace_id,
                principal: &generic.user,
                peer: &generic.peer,
                action: &generic.action,
                resource: &generic.resource,
            },
        )?;
        assert_eq!(generic_evidence.status, "inconclusive");
        drop(writer);
        let file = audit_dir.join("audit-00000001.ndjson");
        let content = std::fs::read_to_string(&file)?.replacen("alice", "other", 1);
        std::fs::write(file, content)?;
        assert!(lookup().is_err());
        Ok(())
    }

    #[tokio::test]
    async fn audit_chain_three_segments_tamper_matrix() -> Result<(), Box<dyn std::error::Error>> {
        let base = tempdir()?;
        let dir = base.path().join("audit");
        let uuid = Uuid::new_v4();
        let hmac_key = [0x42u8; 48];
        let writer = AuditWriter::open_with_hmac_key(dir.clone(), uuid, 1024, &hmac_key)?;

        // Duplicate writer lock must fail closed
        assert!(matches!(
            AuditWriter::open(dir.clone(), uuid, 1024),
            Err(AuditError::AlreadyLocked(_))
        ));

        let mut last_tip = String::new();
        for i in 0..15 {
            let (_, tip) = writer
                .append_server("kms:TestOp", &format!("prod/app/key-{i}"), "ALLOW", None)
                .await?;
            last_tip = tip;
        }
        drop(writer);

        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let mode = std::fs::metadata(dir.join("audit-00000001.ndjson"))?.mode() & 0o777;
            assert_eq!(mode, 0o640);
        }

        let verified = verify_audit_dir_with_hmac_key(&dir, uuid, Some(&last_tip), &hmac_key)?;
        assert!(
            verified.segment_count >= 3,
            "expected >=3 segments, got {}",
            verified.segment_count
        );
        assert!(verified.total_records >= 15);

        // Wrong HMAC key must fail
        assert!(
            verify_audit_dir_with_hmac_key(&dir, uuid, Some(&last_tip), &[0x99u8; 48]).is_err()
        );

        // 1. 1-byte mutation in segment 1
        let d1 = tempdir()?;
        copy_dir_files(&dir, d1.path())?;
        let s1 = d1.path().join("audit-00000001.ndjson");
        let c1 = std::fs::read_to_string(&s1)?.replacen("ALLOW", "DENY!", 1);
        std::fs::write(&s1, c1)?;
        assert!(verify_audit_dir(&dir, uuid, Some(&last_tip)).is_ok());
        assert!(verify_audit_dir(d1.path(), uuid, None).is_err());

        // 2. Deleted line in segment 2
        let d2 = tempdir()?;
        copy_dir_files(&dir, d2.path())?;
        let s2 = d2.path().join("audit-00000002.ndjson");
        let lines: Vec<String> = std::fs::read_to_string(&s2)?
            .lines()
            .map(ToOwned::to_owned)
            .collect();
        assert!(lines.len() >= 2);
        let mut kept = lines[1..].join("\n");
        kept.push('\n');
        std::fs::write(&s2, kept)?;
        assert!(verify_audit_dir(d2.path(), uuid, None).is_err());

        // 3. Missing middle segment
        let d3 = tempdir()?;
        copy_dir_files(&dir, d3.path())?;
        std::fs::remove_file(d3.path().join("audit-00000002.ndjson"))?;
        assert!(verify_audit_dir(d3.path(), uuid, None).is_err());

        // 4. Blank line tampering
        let d4 = tempdir()?;
        copy_dir_files(&dir, d4.path())?;
        let s1 = d4.path().join("audit-00000001.ndjson");
        let mut c4 = std::fs::read_to_string(&s1)?;
        c4.push('\n');
        std::fs::write(&s1, c4)?;
        assert!(verify_audit_dir(d4.path(), uuid, None).is_err());

        // 5. CRLF tampering
        let d5 = tempdir()?;
        copy_dir_files(&dir, d5.path())?;
        let s1 = d5.path().join("audit-00000001.ndjson");
        let c5 = std::fs::read_to_string(&s1)?.replace('\n', "\r\n");
        std::fs::write(&s1, c5)?;
        assert!(verify_audit_dir(d5.path(), uuid, None).is_err());

        // 6. Unknown JSON field rejected
        let d6 = tempdir()?;
        copy_dir_files(&dir, d6.path())?;
        let s1 = d6.path().join("audit-00000001.ndjson");
        let c6 = std::fs::read_to_string(&s1)?.replacen(
            "\"outcome\":\"ALLOW\"",
            "\"outcome\":\"ALLOW\",\"injected\":true",
            1,
        );
        std::fs::write(&s1, c6)?;
        assert!(verify_audit_dir(d6.path(), uuid, None).is_err());

        // 7. Non-canonical segment filename rejected
        let d7 = tempdir()?;
        copy_dir_files(&dir, d7.path())?;
        std::fs::write(d7.path().join("audit-1.ndjson"), b"")?;
        assert!(verify_audit_dir(d7.path(), uuid, None).is_err());

        // 8. Mid-segment SegmentClose rejected (append an extra valid-looking line after close)
        let d8 = tempdir()?;
        copy_dir_files(&dir, d8.path())?;
        let s1 = d8.path().join("audit-00000001.ndjson");
        let mut c8 = std::fs::read_to_string(&s1)?;
        let s2_first = std::fs::read_to_string(d8.path().join("audit-00000002.ndjson"))?
            .lines()
            .next()
            .ok_or("missing line")?
            .to_string();
        c8.push_str(&s2_first);
        c8.push('\n');
        std::fs::write(&s1, c8)?;
        assert!(verify_audit_dir(d8.path(), uuid, None).is_err());

        // 9. Broken SegmentOpen linkage (drop first line of segment 2 without dropping close)
        let d9 = tempdir()?;
        copy_dir_files(&dir, d9.path())?;
        let s2 = d9.path().join("audit-00000002.ndjson");
        let mut s2_lines: Vec<String> = std::fs::read_to_string(&s2)?
            .lines()
            .map(ToOwned::to_owned)
            .collect();
        s2_lines.remove(0);
        let mut s2_rebuilt = s2_lines.join("\n");
        if !s2_rebuilt.is_empty() {
            s2_rebuilt.push('\n');
        }
        std::fs::write(&s2, s2_rebuilt)?;
        assert!(verify_audit_dir(d9.path(), uuid, None).is_err());

        Ok(())
    }

    #[tokio::test]
    async fn empty_segment_resumes_at_seq_zero() -> Result<(), Box<dyn std::error::Error>> {
        let key = [17; 48];
        for configured_key in [None, Some(&key)] {
            let base = tempdir()?;
            let dir = base.path().join("audit");
            prepare_audit_directory(&dir)?;
            kms_os::offline::create_private(&dir.join("audit-00000001.ndjson"), b"")?;
            let uuid = Uuid::new_v4();
            let writer =
                AuditWriter::open_with_options(dir.clone(), uuid, 4096, false, configured_key)?;
            let (seq, tip) = writer
                .append_server("kms:Init", "system", "OK", None)
                .await?;
            assert_eq!(seq, 0);
            drop(writer);
            let verified = match configured_key {
                Some(key) => verify_audit_dir_with_hmac_key(&dir, uuid, Some(&tip), key)?,
                None => verify_audit_dir(&dir, uuid, Some(&tip))?,
            };
            assert_eq!(verified.total_records, 1);
            assert_eq!(verified.tip_seq, 0);
        }
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn read_only_dir_fails_closed() -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::PermissionsExt;
        // Skip only if running as root where DAC permissions are bypassed.
        // SAFETY: `geteuid()` cannot fail.
        if unsafe { libc::geteuid() } == 0 {
            return Ok(());
        }
        let dir = tempdir()?;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o555))?;
        let res = AuditWriter::open(dir.path().to_path_buf(), Uuid::new_v4(), 4096);
        // Restore perms so tempdir cleanup succeeds
        let _ = std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700));
        assert!(res.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn checkpoint_verification_allows_later_records_and_rejects_tamper()
    -> Result<(), Box<dyn std::error::Error>> {
        let base = tempdir()?;
        let dir = base.path().join("audit");
        let uuid = Uuid::new_v4();
        let writer = AuditWriter::open(dir.clone(), uuid, 4096)?;
        let (seq0, hash0) = writer
            .append_server("kms:Init", "system", "ALLOW", None)
            .await?;
        let (seq1, hash1) = writer
            .append_server("kms:Backup", "bak", "ALLOW", None)
            .await?;
        let _ = writer
            .append_server("kms:DaemonShutdown", "sealed", "OK", None)
            .await?;
        drop(writer);

        // Newer records after seq0/seq1 remain valid when checkpoint matches!
        let tip = verify_audit_dir_with_checkpoint(&dir, uuid, seq1, &hash1)?;
        assert_eq!(tip.total_records, 3);
        assert_eq!(tip.tip_seq, 2);
        assert!(verify_audit_dir_with_checkpoint(&dir, uuid, seq0, &hash0).is_ok());
        // Wrong hash at checkpoint MUST fail!
        assert!(verify_audit_dir_with_checkpoint(&dir, uuid, seq1, &"00".repeat(48)).is_err());
        // Checkpoint past end of audit log MUST fail!
        assert!(verify_audit_dir_with_checkpoint(&dir, uuid, 99, &hash1).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn rejects_reserved_actions_oversized_lines_and_heals_empty_trailing_segment()
    -> Result<(), Box<dyn std::error::Error>> {
        let base = tempdir()?;
        let dir = base.path().join("audit");
        let uuid = Uuid::new_v4();
        let writer = AuditWriter::open(dir.clone(), uuid, 1024)?;

        // Reserved audit:* actions must be rejected on public append()
        assert!(
            writer
                .append_server("audit:SegmentClose", "fake", "OK", None)
                .await
                .is_err()
        );
        // Oversized (> 1 MiB) record must be rejected before hitting disk
        let huge = "x".repeat(crate::writer::MAX_AUDIT_LINE_BYTES + 16);
        assert!(
            writer
                .append_server("kms:Big", &huge, "OK", None)
                .await
                .is_err()
        );

        for i in 0..8 {
            let _ = writer
                .append_server("kms:Op", &format!("prod/k/{i}"), "ALLOW", None)
                .await?;
        }
        drop(writer);

        // Simulate crash creating an empty trailing segment right after SegmentClose.
        let segs = crate::writer::list_segments(&dir)?;
        let (last_id, last_path) = segs.last().ok_or("no segments")?.clone();
        // Truncate the newly opened segment back to 0 bytes (exact crash window between open and SegmentOpen).
        assert!(last_id >= 2, "expected rotation into segment >= 2");
        let lines = std::fs::read_to_string(&last_path)?;
        if lines.lines().count() == 1 && lines.contains("audit:SegmentOpen") {
            std::fs::write(&last_path, b"")?;
        }
        let writer2 = AuditWriter::open(dir.clone(), uuid, 1024)?;
        let _ = writer2
            .append_server("kms:After", "prod/k/ok", "ALLOW", None)
            .await?;
        drop(writer2);
        let _ = verify_audit_dir(&dir, uuid, None)?;
        Ok(())
    }
}
