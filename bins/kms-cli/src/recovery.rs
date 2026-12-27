//! Offline state publication and audit reconciliation.
use kms_audit::{
    AuditEventInput, AuditWriter, SERVER_AUDIT_PRINCIPAL, verify::verify_operation_event,
};
use kms_core::{DerivedSubkeys, derive_mek_subkeys};
use kms_os::offline::{InstanceLock, create_private};
use kms_seal::SealedMekFile;
use kms_store::{
    BackupIdentity, KmsStore, MAX_RECOVERY_EVIDENCE_BYTES,
    install::{Install, Kind, Phase},
};
use std::io;
use std::path::Path;
use std::path::PathBuf;
use uuid::Uuid;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

pub(super) fn read_backup_identity(path: &Path) -> Result<BackupIdentity> {
    let bytes = super::read_capped_bytes(
        kms_os::open_verified_private_file(path)?,
        MAX_RECOVERY_EVIDENCE_BYTES as u64,
        "backup identity",
    )?;
    Ok(serde_json::from_slice(&bytes).map_err(|_| "invalid retained backup identity")?)
}

pub(super) fn read_seal(path: &Path) -> Result<SealedMekFile> {
    let bytes = super::read_capped_bytes(
        kms_os::open_verified_private_file(path)?,
        1024 * 1024,
        "sealed MEK",
    )?;
    let sealed: SealedMekFile = serde_json::from_slice(&bytes)?;
    sealed.validate_header()?;
    Ok(sealed)
}

pub(super) fn lock_target(path: &Path) -> Result<InstanceLock> {
    if !matches!(
        path.components().next_back(),
        Some(std::path::Component::Normal(_))
    ) {
        return Err("data directory path must end in a normal directory name".into());
    }
    match std::fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            super::ensure_non_symlink_dir(path, 0o700)?
        }
        Err(error) => return Err(error.into()),
    }
    Ok(InstanceLock::acquire(path)?)
}

pub(super) fn shares_output_path(path: &Path, target: &Path, audit: &Path) -> Result<PathBuf> {
    let Some(std::path::Component::Normal(name)) = path.components().next_back() else {
        return Err("shares output must name a new file".into());
    };
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    kms_os::verify_private_directory(parent)?;
    let parent = parent.canonicalize()?;
    if parent.starts_with(target) || parent.starts_with(audit.canonicalize()?) {
        return Err("store recovery shares outside the data and audit directories".into());
    }
    let output = parent.join(name);
    match std::fs::symlink_metadata(&output) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(output),
        Err(e) => Err(e.into()),
        Ok(_) => Err("shares output file already exists".into()),
    }
}

pub(super) fn verify_target(
    target: &Path,
    keys: DerivedSubkeys,
    uuid: Uuid,
    restore_generation: Option<Uuid>,
) -> io::Result<()> {
    let seal =
        read_seal(&target.join("sealed.mek")).map_err(|e| io::Error::other(e.to_string()))?;
    let db = target.join("state.redb");
    let store_uuid = match restore_generation {
        Some(generation) => KmsStore::verify_restored_offline(&db, &keys, generation),
        None => KmsStore::verify_offline(&db, &keys),
    }
    .map_err(io::Error::other)?;
    if seal.instance_uuid != uuid || store_uuid != uuid {
        return Err(io::Error::other("installed state verification failed"));
    }
    Ok(())
}

pub(super) fn open_audit(dir: &Path, uuid: Uuid, key: Option<&[u8; 48]>) -> Result<AuditWriter> {
    Ok(AuditWriter::open_with_options(
        dir.to_path_buf(),
        uuid,
        kms_audit::DEFAULT_SEGMENT_MAX_BYTES,
        false,
        key,
    )?)
}

// Caller holds the instance and audit writer locks.
pub(super) fn audit_check(op: &Install, key: Option<&[u8; 48]>) -> Result<bool> {
    let j = op.journal();
    if j.keyed && key.is_none() {
        return Err("operation requires its audit HMAC key".into());
    }
    let dir = j
        .audit_dir
        .as_deref()
        .ok_or("operation has no audit directory")?;
    let (action, cp) = match &j.kind {
        Kind::Init => ("kms:Init", None),
        Kind::Restore { backup } => (
            "kms:RestoreVerified",
            Some((backup.audit_seq, backup.audit_tip_hash.as_str())),
        ),
        Kind::Extract { .. } => {
            return Err("library extraction does not have a CLI audit event".into());
        }
    };
    Ok(verify_operation_event(
        dir, j.instance, key, cp, j.id, action,
    )?)
}

pub(super) async fn finish_audited(
    op: Install,
    audit: &AuditWriter,
    key: Option<&[u8; 48]>,
) -> Result<()> {
    op.check_published()?;
    let j = op.journal();
    let action = match j.kind {
        Kind::Init => "kms:Init",
        Kind::Restore { .. } => "kms:RestoreVerified",
        Kind::Extract { .. } => return Err("unexpected extraction journal".into()),
    };
    let found = audit_check(&op, key)?;
    if !found {
        if j.phase == Phase::Audited {
            return Err("durable audit record missing".into());
        }
        audit
            .append(AuditEventInput {
                trace_id: j.id.to_string(),
                user: SERVER_AUDIT_PRINCIPAL.into(),
                peer: "internal:daemon".into(),
                action: action.into(),
                resource: j.instance.to_string(),
                key_uuid: None,
                key_version: None,
                alg_id: None,
                outcome: "ALLOW".into(),
                error_code: None,
                policy_warning: None,
                approval: None,
            })
            .await?;
    }
    op.finish()?;
    Ok(())
}

pub(super) fn stage_init(
    op: &Install,
    mek: &kms_os::LockedBuf<32>,
    primary: &SealedMekFile,
    escrow: &SealedMekFile,
    preset: &str,
) -> Result<()> {
    let stage = op.stage();
    create_private(&stage.join("sealed.mek"), &serde_json::to_vec(primary)?)?;
    if primary.provider_id != escrow.provider_id {
        create_private(
            &stage.join("sealed.mek.shamir-escrow"),
            &serde_json::to_vec(escrow)?,
        )?;
    }
    let uuid = op.journal().instance;
    let keys = derive_mek_subkeys(mek, uuid.as_bytes())?;
    drop(KmsStore::create(
        &stage.join("state.redb"),
        uuid,
        keys,
        preset,
    )?);
    verify_target(
        &stage,
        derive_mek_subkeys(mek, uuid.as_bytes())?,
        uuid,
        None,
    )?;
    Ok(())
}

pub(super) fn keep_original(
    primary: &SealedMekFile,
    escrow: &SealedMekFile,
    stage: &Path,
) -> Result<()> {
    create_private(
        &stage.join("sealed.mek.original"),
        &serde_json::to_vec(primary)?,
    )?;
    super::write_file_0600_atomic(&stage.join("sealed.mek"), &serde_json::to_vec(escrow)?)?;
    Ok(())
}

pub(super) fn rollback_error(
    op: Install,
    original: Box<dyn std::error::Error>,
) -> Box<dyn std::error::Error> {
    match op.rollback() {
        Ok(()) => original,
        Err(error) => format!("{original}. Rollback incomplete: {error}. Use recover-operation status to inspect retained artifacts").into(),
    }
}
