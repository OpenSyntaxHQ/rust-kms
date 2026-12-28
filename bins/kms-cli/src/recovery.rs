//! Offline state publication and audit reconciliation.
use kms_audit::{
    AuditEventInput, AuditWriter, SERVER_AUDIT_PRINCIPAL, verify::verify_operation_event,
};
use kms_core::{DerivedSubkeys, derive_mek_subkeys};
use kms_os::offline::{InstanceLock, create_private};
use kms_seal::SealedMekFile;
use kms_store::{
    BackupIdentity, InvocationLedger, KmsStore, MAX_RECOVERY_EVIDENCE_BYTES,
    install::{Install, Kind, Phase},
};
use std::io;
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;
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
    read_seal_with_bytes(path).map(|(seal, _)| seal)
}

fn read_seal_with_bytes(path: &Path) -> Result<(SealedMekFile, zeroize::Zeroizing<Vec<u8>>)> {
    let bytes = super::read_capped_bytes(
        kms_os::open_verified_private_file(path)?,
        1024 * 1024,
        "sealed MEK",
    )?;
    let sealed: SealedMekFile = serde_json::from_slice(&bytes)?;
    sealed.validate_header()?;
    Ok((sealed, bytes))
}

#[cfg(all(target_os = "linux", feature = "tpm2"))]
pub(super) fn rekey_tpm(
    lock: &InstanceLock,
    shares: &str,
    provider: &impl kms_seal::SealProvider,
    sync_escrow_namespace: impl FnOnce(&Path) -> io::Result<()>,
) -> Result<Uuid> {
    use std::fs;
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    lock.require_clean()?;
    let dir = lock.dir();
    let primary_path = dir.join("sealed.mek");
    let (primary, primary_bytes) = read_seal_with_bytes(&primary_path)?;
    let escrow_path = dir.join("sealed.mek.shamir-escrow");
    let escrow = match escrow_path.symlink_metadata() {
        Ok(_) => Some(read_seal(&escrow_path)?),
        Err(err) if err.kind() == io::ErrorKind::NotFound => None,
        Err(err) => return Err(err.into()),
    };
    let source = escrow.as_ref().unwrap_or(&primary);
    if source.instance_uuid != primary.instance_uuid {
        return Err("escrow instance mismatch".into());
    }
    let mek = super::unseal_sealed_file(source, Some(shares), None, false, None)?;
    primary.verify_mek(&mek)?;
    let uuid = primary.instance_uuid;
    let keys = derive_mek_subkeys(&mek, uuid.as_bytes())?;
    if KmsStore::verify_offline(&dir.join("state.redb"), &keys)? != uuid {
        return Err("sealed MEK and authenticated store instance mismatch".into());
    }
    let replacement = serde_json::to_vec_pretty(&provider.seal_mek(uuid, &mek)?)?;

    if escrow.is_none() {
        let temp = dir.join(format!(".shamir-escrow-{}.tmp", Uuid::new_v4()));
        let mut staged = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)?;
        let flushed = staged
            .write_all(&primary_bytes)
            .and_then(|()| staged.sync_all());
        drop(staged);
        let published = flushed.and_then(|()| fs::hard_link(&temp, &escrow_path));
        let removed = fs::remove_file(&temp);
        published?;
        removed?;
    } else {
        // An earlier attempt may have stopped before the file or namespace barrier.
        kms_os::open_verified_private_file(&escrow_path)?.sync_all()?;
    }
    sync_escrow_namespace(dir)?;
    super::write_file_0600_atomic(&primary_path, &replacement)?;
    Ok(uuid)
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
    ledger: &InvocationLedger,
) -> io::Result<()> {
    let seal =
        read_seal(&target.join("sealed.mek")).map_err(|e| io::Error::other(e.to_string()))?;
    let db = target.join("state.redb");
    let store_uuid = match restore_generation {
        Some(generation) => KmsStore::verify_restored_offline(&db, &keys, generation, ledger),
        None => KmsStore::verify_offline_with_ledger(&db, &keys, ledger),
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
    ledger_path: &Path,
    mek: &kms_os::LockedBuf<32>,
    primary: &SealedMekFile,
    escrow: &SealedMekFile,
    preset: &str,
) -> Result<Arc<InvocationLedger>> {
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
        ledger_path,
        uuid,
        keys,
        preset,
    )?);
    let keys = derive_mek_subkeys(mek, uuid.as_bytes())?;
    let ledger = InvocationLedger::open(ledger_path, uuid, &keys)?;
    verify_target(&stage, keys, uuid, None, &ledger)?;
    Ok(ledger)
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

#[cfg(all(test, target_os = "linux", feature = "tpm2"))]
mod tests {
    use super::*;
    use kms_os::offline::private_dir;
    use kms_seal::{SealProvider, ShamirSealProvider, UnsealInput};
    use std::fs;
    use zeroize::Zeroizing;

    #[test]
    fn tpm_rekey_requires_verified_store_and_durable_escrow() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("kms-cli-rekey-{}", Uuid::new_v4()));
        private_dir(&dir)?;
        let result = (|| {
            let lock = InstanceLock::acquire(&dir)?;
            let uuid = Uuid::new_v4();
            let mek = kms_core::random_locked::<32>(true)?;
            let provider = ShamirSealProvider::new(2, 3)?;
            let (primary, shares) = provider.seal_and_split(uuid, &mek)?;
            let mut input = Zeroizing::new(String::new());
            for share in &shares[..2] {
                if !input.is_empty() {
                    input.push(',');
                }
                input.push_str(share);
            }
            let primary_path = dir.join("sealed.mek");
            let primary_bytes = serde_json::to_vec(&primary)?;
            create_private(&primary_path, &primary_bytes)?;
            let escrow_path = dir.join("sealed.mek.shamir-escrow");
            let db = dir.join("state.redb");
            let derive = || derive_mek_subkeys(&mek, uuid.as_bytes());
            let wrong = kms_core::random_locked::<32>(true)?;
            drop(KmsStore::create(
                &db,
                &dir.join("foreign.invocations.redb"),
                uuid,
                derive_mek_subkeys(&wrong, uuid.as_bytes())?,
                "pq-hybrid",
            )?);
            let reached_escrow = std::cell::Cell::new(false);
            assert!(
                rekey_tpm(&lock, &input, &provider, |_| {
                    reached_escrow.set(true);
                    Ok(())
                })
                .is_err()
            );
            assert!(!reached_escrow.get());
            assert_eq!(fs::read(&primary_path)?, primary_bytes);
            assert!(!escrow_path.exists());

            fs::remove_file(&db)?;
            drop(KmsStore::create(
                &db,
                &dir.join("invocations.redb"),
                uuid,
                derive()?,
                "pq-hybrid",
            )?);
            let err = rekey_tpm(&lock, &input, &provider, |_| {
                Err(io::Error::other("injected escrow directory sync failure"))
            })
            .err()
            .ok_or("escrow sync failure did not stop rekey")?;
            assert_eq!(err.to_string(), "injected escrow directory sync failure");
            assert_eq!(fs::read(&primary_path)?, primary_bytes);
            assert_eq!(fs::read(escrow_path)?, primary_bytes);
            let retained = read_seal(&primary_path)?;
            let retained_mek = provider.unseal_mek(
                &retained,
                UnsealInput::ShamirShares(&[shares[0].as_str(), shares[1].as_str()]),
            )?;
            assert_eq!(retained_mek.as_bytes(), mek.as_bytes());
            assert_eq!(KmsStore::verify_offline(&db, &derive()?)?, uuid);
            Ok(())
        })();
        let cleanup = fs::remove_dir_all(dir);
        result.and(cleanup.map_err(Into::into))
    }
}
