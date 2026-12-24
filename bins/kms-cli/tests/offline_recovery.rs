#![cfg(unix)]

use base64::{Engine, engine::general_purpose::STANDARD};
use kms_audit::verify_audit_dir_with_hmac_key;
use kms_core::{AlgId, derive_mek_subkeys, generate_signing_keypair};
use kms_os::offline::{create_private, private_dir};
use kms_seal::{SealProvider, SealedMekFile, ShamirMetadata, ShamirSealProvider, UnsealInput};
use kms_store::{BackupOptions, KmsStore, T_POLICIES, create_encrypted_backup_with_options};
use std::error::Error;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use uuid::Uuid;

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Result<Self, Box<dyn Error>> {
        let path = std::env::temp_dir().join(format!("kms-offline-{}", Uuid::new_v4()));
        private_dir(&path)?;
        Ok(Self(path))
    }
    fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn cli() -> Command {
    Command::new(env!("CARGO_BIN_EXE_kms-cli"))
}

fn ok(output: Output) -> Result<Output, Box<dyn Error>> {
    if output.status.success() {
        Ok(output)
    } else {
        Err(format!("CLI failed: {}", String::from_utf8_lossy(&output.stderr)).into())
    }
}

#[test]
fn initialization_requires_protected_share_output() -> Result<(), Box<dyn Error>> {
    let work = Scratch::new()?;
    let data = work.join("data");
    let audit = work.join("audit");
    let shares_path = work.join("shares");
    let init = |shares_path: &Path| {
        let mut cmd = cli();
        cmd.arg("init")
            .arg("--data-dir")
            .arg(&data)
            .arg("--audit-dir")
            .arg(&audit)
            .arg("--shares-output-file")
            .arg(shares_path)
            .args(["--threshold", "2", "--shares", "3"]);
        cmd
    };
    let occupied = work.join("existing");
    create_private(&occupied, b"retain existing file")?;
    assert!(!init(&occupied).output()?.status.success());
    assert_eq!(fs::read(&occupied)?, b"retain existing file");
    assert!(!init(&data.join("shares")).output()?.status.success());
    assert!(!data.join("sealed.mek").exists());
    assert!(!data.join("state.redb").exists());
    assert!(!data.join(kms_os::offline::JOURNAL).exists());

    let output = ok(init(&shares_path).output()?)?;
    let shares = zeroize::Zeroizing::new(fs::read_to_string(&shares_path)?);
    kms_os::open_verified_private_file(&shares_path)?;
    assert_eq!(shares.lines().count(), 3);
    let stdout = String::from_utf8(output.stdout)?;
    assert!(stdout.starts_with("Initialized instance_uuid="));
    assert!(shares.lines().all(|share| !stdout.contains(share)));
    Ok(())
}

#[test]
fn removed_secret_arguments_are_rejected() -> Result<(), Box<dyn Error>> {
    for args in [
        ["unseal", "--shamir-shares", "synthetic-argv"],
        ["sign-artifact", "--step-up-token", "synthetic-argv"],
        ["exec", "--clean-env", "synthetic-argv"],
    ] {
        let output = cli().args(args).output()?;
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
    }
    Ok(())
}

#[tokio::test]
async fn restore_atomicity_verified_recipient_and_escrow() -> Result<(), Box<dyn Error>> {
    let work = Scratch::new()?;
    let source = work.join("source");
    let audit = work.join("audit");
    let pass = work.join("pass");
    let audit_key = work.join("audit-key");
    let shares_output = work.join("initial-shares");
    create_private(&pass, b"synthetic offline recipient passphrase")?;
    let key = [37; 48];
    create_private(&audit_key, hex::encode(key).as_bytes())?;
    let mut init = cli();
    init.arg("init")
        .arg("--data-dir")
        .arg(&source)
        .arg("--audit-dir")
        .arg(&audit)
        .arg("--audit-hmac-key-file")
        .arg(&audit_key)
        .arg("--shares-output-file")
        .arg(&shares_output)
        .args(["--threshold", "2", "--shares", "3"]);
    #[cfg(all(target_os = "linux", feature = "tpm2"))]
    let simulator = std::env::var("KMS_TEST_RECOVERY_SWTPM").ok();
    #[cfg(not(all(target_os = "linux", feature = "tpm2")))]
    let simulator: Option<String> = None;
    if let Some(tcti) = simulator {
        assert!(tcti.starts_with("swtpm:host=127.0.0.1,port="));
        init.args(["--tpm", "--tpm-tcti", &tcti]);
    } else {
        init.arg("--passphrase-file").arg(&pass);
    }
    ok(init.output()?)?;
    let text = zeroize::Zeroizing::new(fs::read_to_string(&shares_output)?);
    let shares =
        zeroize::Zeroizing::new(text.lines().take(2).map(str::to_owned).collect::<Vec<_>>());
    assert_eq!(shares.len(), 2);
    let escrow = source.join("sealed.mek.shamir-escrow");
    let sealed: SealedMekFile = serde_json::from_slice(&fs::read(&escrow)?)?;
    let shamir: ShamirMetadata = serde_json::from_slice(&sealed.provider_metadata)?;
    let mek = ShamirSealProvider::new(shamir.threshold_m, shamir.total_n)?
        .unseal_mek(&sealed, UnsealInput::ShamirShares(&shares))?;
    let uuid = sealed.instance_uuid;
    let derive = || derive_mek_subkeys(&mek, uuid.as_bytes());
    let db = source.join("state.redb");
    let store = KmsStore::open(&db, derive()?)?;
    store.put_str_encrypted(T_POLICIES, "policies", "fixture", b"retained policy")?;
    let signing = generate_signing_keypair(AlgId::MlDsa65)?;
    let pin = work.join("pin");
    let wrong_pin = work.join("wrong-pin");
    create_private(&pin, STANDARD.encode(&signing.public_key).as_bytes())?;
    create_private(
        &wrong_pin,
        STANDARD
            .encode(generate_signing_keypair(AlgId::MlDsa65)?.public_key)
            .as_bytes(),
    )?;
    let recipient = work.join("recipient");
    let public = work.join("public");
    let wrong_recipient = work.join("wrong-recipient");
    let wrong_public = work.join("wrong-public");
    for (secret, public) in [(&recipient, &public), (&wrong_recipient, &wrong_public)] {
        ok(cli()
            .args(["backup-recipient", "generate", "--alg", "ML-KEM-768"])
            .arg("--key-file")
            .arg(secret)
            .arg("--public-key-file")
            .arg(public)
            .arg("--passphrase-file")
            .arg(&pass)
            .output()?)?;
    }
    let audit_tip = verify_audit_dir_with_hmac_key(&audit, uuid, None, &key)?;
    let archive = work.join("recipient.rkmsbak");
    let pk = STANDARD.decode(fs::read(&public)?)?;
    let make_archive = |path: &Path, hash: String| {
        create_encrypted_backup_with_options(
            &store,
            &db,
            &source.join("sealed.mek"),
            path,
            audit_tip.tip_seq,
            hash,
            BackupOptions {
                recipient_kem: Some((AlgId::MlKem768, &pk)),
                signing_key: Some(&signing),
                header_signer: None,
                audit_hmac_enabled: true,
            },
        )
    };
    make_archive(&archive, audit_tip.tip_hash.clone())?;
    let seed_archive = work.join("seed.rkmsbak");
    create_encrypted_backup_with_options(
        &store,
        &db,
        &source.join("sealed.mek"),
        &seed_archive,
        audit_tip.tip_seq,
        audit_tip.tip_hash.clone(),
        BackupOptions {
            signing_key: Some(&signing),
            audit_hmac_enabled: true,
            ..BackupOptions::default()
        },
    )?;
    let source_generation = store.approval_generation();
    let wrong_checkpoint = work.join("wrong-checkpoint.rkmsbak");
    make_archive(&wrong_checkpoint, "00".repeat(48))?;
    drop(store);
    let restore = |target: &Path,
                   archive: &Path,
                   pin: &Path,
                   recipient: &Path,
                   force: bool|
     -> Result<Output, Box<dyn Error>> {
        let mut cmd = cli();
        cmd.arg("restore")
            .arg("--input")
            .arg(archive)
            .arg("--target-dir")
            .arg(target)
            .arg("--audit-dir")
            .arg(&audit)
            .arg("--audit-hmac-key-file")
            .arg(&audit_key)
            .arg("--verify-signing-pubkey")
            .arg(pin)
            .arg("--recipient-key-file")
            .arg(recipient)
            .arg("--recipient-passphrase-file")
            .arg(&pass)
            .arg("--shamir-escrow-file")
            .arg(&escrow)
            .arg("--shamir-shares-stdin");
        if force {
            cmd.arg("--force");
        }
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let write = child
            .stdin
            .take()
            .ok_or("missing stdin")?
            .write_all(shares.join("\n").as_bytes());
        let output = child.wait_with_output()?;
        if output.status.success() {
            write?;
        }
        Ok(output)
    };
    let target = work.join("restored");
    ok(restore(&target, &archive, &pin, &recipient, false)?)?;
    assert!(target.join("sealed.mek.original").exists());
    let restored_seal: SealedMekFile =
        serde_json::from_slice(&fs::read(target.join("sealed.mek"))?)?;
    let recovered = ShamirSealProvider::new(shamir.threshold_m, shamir.total_n)?
        .unseal_mek(&restored_seal, UnsealInput::ShamirShares(&shares))?;
    assert_eq!(recovered.as_bytes(), mek.as_bytes());
    let first = KmsStore::open(&target.join("state.redb"), derive()?)?;
    let first_generation = first.approval_generation();
    assert_ne!(first_generation, source_generation);
    drop(first);
    let before = fs::read(target.join("state.redb"))?;
    for (input, pin, key_file) in [
        (&archive, &wrong_pin, &recipient),
        (&archive, &pin, &wrong_recipient),
        (&wrong_checkpoint, &pin, &recipient),
    ] {
        assert!(
            !restore(&target, input, pin, key_file, true)?
                .status
                .success()
        );
        assert_eq!(fs::read(target.join("state.redb"))?, before);
        assert!(!target.join(kms_os::offline::JOURNAL).exists());
    }
    ok(restore(&target, &archive, &pin, &recipient, true)?)?;
    assert_ne!(
        KmsStore::open(&target.join("state.redb"), derive()?)?.approval_generation(),
        first_generation,
    );
    // Simulate losing the CLI after the correlated event was durable and before journal cleanup.
    let interrupted = work.join("interrupted");
    private_dir(&interrupted)?;
    let mut op = kms_store::install::Install::begin(
        kms_os::offline::InstanceLock::acquire(&interrupted)?,
        uuid,
        kms_store::install::Kind::Restore {
            seq: audit_tip.tip_seq,
            tip: audit_tip.tip_hash.clone(),
        },
        Some(&audit),
        true,
        false,
    )?;
    let reader = kms_store::backup::BackupReader::open(
        &seed_archive,
        Some((signing.alg_id, &signing.public_key)),
    )?;
    let staged = reader.stage_verified(&op, derive()?, None)?;
    assert_eq!(staged.approval_generation(), op.journal().id);
    drop(staged);
    // Install the independently verified escrow as the primary seal, as the CLI does.
    fs::copy(target.join("sealed.mek"), op.stage().join("sealed.mek"))?;
    op.prepare()?;
    op.publish(|_| Ok(()))?;
    let event = kms_audit::AuditWriter::open_with_hmac_key(
        audit.clone(),
        uuid,
        kms_audit::DEFAULT_SEGMENT_MAX_BYTES,
        key,
    )?;
    event
        .append(kms_audit::AuditEventInput {
            trace_id: op.journal().id.to_string(),
            user: "server".into(),
            peer: "internal:daemon".into(),
            action: "kms:RestoreVerified".into(),
            resource: uuid.to_string(),
            key_uuid: None,
            key_version: None,
            alg_id: None,
            outcome: "ALLOW".into(),
            error_code: None,
            policy_warning: None,
        })
        .await?;
    drop(event);
    drop(op);
    let share_file = work.join("shares");
    create_private(&share_file, shares.join("\n").as_bytes())?;
    ok(cli()
        .arg("recover-operation")
        .arg("--data-dir")
        .arg(&interrupted)
        .arg("resume")
        .arg("--audit-hmac-key-file")
        .arg(&audit_key)
        .arg("--shamir-shares-file")
        .arg(&share_file)
        .output()?)?;
    assert!(!interrupted.join(kms_os::offline::JOURNAL).exists());
    let reopened = KmsStore::open(&target.join("state.redb"), derive()?)?;
    assert_eq!(
        reopened
            .get_str_encrypted(T_POLICIES, "policies", "fixture")?
            .ok_or("missing policy")?
            .as_slice(),
        b"retained policy"
    );
    assert_eq!(
        verify_audit_dir_with_hmac_key(&audit, uuid, None, &key)?.total_records,
        4
    );
    Ok(())
}
