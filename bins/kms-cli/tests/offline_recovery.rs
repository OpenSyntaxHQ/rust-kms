#![cfg(unix)]

use base64::{Engine, engine::general_purpose::STANDARD};
use kms_audit::verify_audit_dir_with_hmac_key;
use kms_core::{AlgId, derive_mek_subkeys, generate_signing_keypair};
use kms_os::offline::{create_private, private_dir};
use kms_seal::{SealProvider, SealedMekFile, ShamirMetadata, ShamirSealProvider, UnsealInput};
use kms_store::{
    BackupOptions, InvocationLedger, KmsStore, T_POLICIES, create_encrypted_backup_with_options,
};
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
    let ledger = work.join("invocations.redb");
    let init = |shares_path: &Path, ledger_path: &Path| {
        let mut cmd = cli();
        cmd.arg("init")
            .arg("--data-dir")
            .arg(&data)
            .arg("--audit-dir")
            .arg(&audit)
            .arg("--invocation-ledger-path")
            .arg(ledger_path)
            .arg("--shares-output-file")
            .arg(shares_path)
            .args(["--threshold", "2", "--shares", "3"]);
        cmd
    };
    let occupied = work.join("existing");
    create_private(&occupied, b"retain existing file")?;
    assert!(!init(&occupied, &ledger).output()?.status.success());
    assert_eq!(fs::read(&occupied)?, b"retain existing file");
    assert!(
        !init(&data.join("shares"), &ledger)
            .output()?
            .status
            .success()
    );
    assert!(
        !init(&shares_path, &data.join("ledger"))
            .output()?
            .status
            .success()
    );
    assert!(!init(&shares_path, &occupied).output()?.status.success());
    assert_eq!(fs::read(&occupied)?, b"retain existing file");
    assert!(!data.join("sealed.mek").exists());
    assert!(!data.join("state.redb").exists());
    assert!(!data.join(kms_os::offline::JOURNAL).exists());

    let output = ok(init(&shares_path, &ledger).output()?)?;
    kms_os::open_verified_private_file(&ledger)?;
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
async fn generate_data_key_accepts_maximum_escaped_context() -> Result<(), Box<dyn Error>> {
    use kms_core::envelope::MAX_ENCRYPTION_CONTEXT_BYTES;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::time::{Duration, timeout};

    let work = Scratch::new()?;
    let socket = work.join("kms.sock");
    let listener = tokio::net::UnixListener::bind(&socket)?;
    let label = "\u{1}".repeat(MAX_ENCRYPTION_CONTEXT_BYTES - 12 - "label".len());
    let input = format!("label={label}");
    let server = tokio::spawn(async move {
        for (expected, reply) in [
            (
                "POST /v1/auth/ipc-login HTTP/1.1\r\n",
                r#"{"lease_token":"synthetic","expires_at_unix":4102444800}"#,
            ),
            (
                "POST /v1/generate-data-key HTTP/1.1\r\n",
                r#"{"plaintext_dek_b64":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","wrapped_dek_b64":"AA=="}"#,
            ),
        ] {
            let mut stream = BufReader::new(listener.accept().await?.0);
            let mut line = String::new();
            stream.read_line(&mut line).await?;
            assert_eq!(line, expected);
            let mut content_length = None;
            loop {
                line.clear();
                if stream.read_line(&mut line).await? == 0 {
                    return Err(std::io::ErrorKind::UnexpectedEof.into());
                }
                if line == "\r\n" {
                    break;
                }
                if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    content_length = Some(value.trim().parse().map_err(std::io::Error::other)?);
                }
            }
            let mut body = vec![0; content_length.ok_or(std::io::ErrorKind::InvalidData)?];
            stream.read_exact(&mut body).await?;
            if expected.contains("generate-data-key") {
                let body: serde_json::Value = serde_json::from_slice(&body)?;
                assert_eq!(
                    body["encryption_context"]["label"].as_str(),
                    Some(label.as_str())
                );
            }
            stream
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{reply}",
                        reply.len()
                    )
                    .as_bytes(),
                )
                .await?;
        }
        Ok::<(), std::io::Error>(())
    });

    let run = |context: String| {
        let mut command = cli();
        command.arg("--socket").arg(&socket).args([
            "key",
            "gen-dek",
            "prod/test/key",
            "--ctx",
            &context,
        ]);
        tokio::task::spawn_blocking(move || command.output())
    };
    let reply = timeout(Duration::from_secs(10), run(input.clone())).await???;
    let reply: serde_json::Value = serde_json::from_slice(&ok(reply)?.stdout)?;
    assert_eq!(reply["wrapped_dek_b64"], "AA==");
    timeout(Duration::from_secs(2), server).await???;
    let oversized = timeout(Duration::from_secs(5), run(format!("{input}\u{1}"))).await???;
    assert!(!oversized.status.success());
    assert!(String::from_utf8_lossy(&oversized.stderr).contains("encryption context exceeds"));
    Ok(())
}

#[tokio::test]
async fn restore_atomicity_verified_recipient_and_escrow() -> Result<(), Box<dyn Error>> {
    verify_restore_atomicity(None).await
}

#[cfg(all(target_os = "linux", feature = "tpm2"))]
#[tokio::test]
#[ignore = "requires a disposable loopback swtpm, tpm2_pcrextend, and matching daemon binary"]
async fn swtpm_direct_and_escrow_restore() -> Result<(), Box<dyn Error>> {
    let tcti = std::env::var("KMS_TEST_RECOVERY_SWTPM")?;
    let port: u16 = tcti
        .strip_prefix("swtpm:host=127.0.0.1,port=")
        .ok_or("expected a disposable IPv4 loopback simulator")?
        .parse()?;
    assert!((1024..u16::MAX).contains(&port));
    verify_restore_atomicity(Some(&tcti)).await
}

async fn verify_restore_atomicity(simulator: Option<&str>) -> Result<(), Box<dyn Error>> {
    const POLICY: &[u8] = br#"
policy_version = 1
name = "fixture"
principals = ["svc:fixture"]
[[rules]]
effect = "allow"
resources = ["*"]
actions = ["kms:Unseal"]
"#;
    let work = Scratch::new()?;
    let source = work.join("source");
    let audit = work.join("audit");
    let ledger_path = work.join("invocations.redb");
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
        .arg("--invocation-ledger-path")
        .arg(&ledger_path)
        .arg("--audit-hmac-key-file")
        .arg(&audit_key)
        .arg("--shares-output-file")
        .arg(&shares_output)
        .args(["--threshold", "2", "--shares", "3"]);
    if let Some(tcti) = simulator {
        init.args(["--tpm", "--tpm-tcti", tcti]);
    } else {
        init.arg("--passphrase-file").arg(&pass);
    }
    ok(init.output()?)?;
    let text = zeroize::Zeroizing::new(fs::read_to_string(&shares_output)?);
    let shares: Vec<&str> = text.lines().take(2).collect();
    assert_eq!(shares.len(), 2);
    let escrow = work.join("custody-escrow");
    fs::rename(source.join("sealed.mek.shamir-escrow"), &escrow)?;
    let sealed: SealedMekFile = serde_json::from_slice(&fs::read(&escrow)?)?;
    let shamir: ShamirMetadata = serde_json::from_slice(&sealed.provider_metadata)?;
    let mek = ShamirSealProvider::new(shamir.threshold_m, shamir.total_n)?
        .unseal_mek(&sealed, UnsealInput::ShamirShares(&shares))?;
    let uuid = sealed.instance_uuid;
    let derive = || derive_mek_subkeys(&mek, uuid.as_bytes());
    let db = source.join("state.redb");
    let store = KmsStore::open(&db, &ledger_path, derive()?)?;
    store.put_str_encrypted(T_POLICIES, "policies", "fixture", POLICY)?;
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
    let make_archive = |path: &Path, hash: String, audit_hmac_enabled: bool| {
        create_encrypted_backup_with_options(
            &store,
            &db,
            &source.join("sealed.mek"),
            path,
            audit_tip.tip_seq,
            hash,
            BackupOptions {
                identity_dir: None,
                recipient_kem: Some((AlgId::MlKem768, &pk)),
                signing_key: Some(&signing),
                header_signer: None,
                audit_hmac_enabled,
            },
        )
    };
    let created = make_archive(&archive, audit_tip.tip_hash.clone(), true)?;
    let identity_file = work.join("backup.identity");
    create_private(&identity_file, &serde_json::to_vec(&created.identity)?)?;
    let seed_archive = work.join("seed.rkmsbak");
    let seed = create_encrypted_backup_with_options(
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
    let seed_identity_file = work.join("seed.identity");
    create_private(&seed_identity_file, &serde_json::to_vec(&seed.identity)?)?;
    let source_generation = store.approval_generation();
    let wrong_checkpoint = work.join("wrong-checkpoint.rkmsbak");
    let wrong_checkpoint_backup = make_archive(&wrong_checkpoint, "00".repeat(48), true)?;
    let wrong_checkpoint_identity = work.join("wrong-checkpoint.identity");
    create_private(
        &wrong_checkpoint_identity,
        &serde_json::to_vec(&wrong_checkpoint_backup.identity)?,
    )?;
    let unkeyed_archive = work.join("claims-unkeyed.rkmsbak");
    let unkeyed = make_archive(&unkeyed_archive, audit_tip.tip_hash.clone(), false)?;
    let unkeyed_identity = work.join("claims-unkeyed.identity");
    create_private(&unkeyed_identity, &serde_json::to_vec(&unkeyed.identity)?)?;
    drop(store);
    let restore = |target: &Path,
                   archive: &Path,
                   identity: &Path,
                   pin: &Path,
                   recipient: &Path,
                   audit_key: Option<&Path>,
                   force: bool|
     -> Result<Output, Box<dyn Error>> {
        let mut cmd = cli();
        cmd.arg("restore")
            .arg("--invocation-ledger-path")
            .arg(&ledger_path)
            .arg("--input")
            .arg(archive)
            .arg("--backup-identity-file")
            .arg(identity)
            .arg("--target-dir")
            .arg(target)
            .arg("--audit-dir")
            .arg(&audit)
            .arg("--verify-signing-pubkey")
            .arg(pin)
            .arg("--recipient-key-file")
            .arg(recipient)
            .arg("--recipient-passphrase-file")
            .arg(&pass)
            .arg("--shamir-escrow-file")
            .arg(&escrow)
            .arg("--shamir-shares-stdin");
        if let Some(key) = audit_key {
            cmd.arg("--audit-hmac-key-file").arg(key);
        }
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
    // Even when the retained backup metadata claims unkeyed audit, restore still has
    // to preserve the signing mode of the existing keyed chain before it can append.
    let segment = audit.join("audit-00000001.ndjson");
    let before_audit = fs::read(&segment)?;
    let rejected = restore(
        &target,
        &unkeyed_archive,
        &unkeyed_identity,
        &pin,
        &recipient,
        None,
        false,
    )?;
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("checkpoint_mac"));
    assert_eq!(fs::read(&segment)?, before_audit);
    assert!(!target.join("state.redb").exists());
    assert!(!target.join(kms_os::offline::JOURNAL).exists());
    ok(restore(
        &target,
        &archive,
        &identity_file,
        &pin,
        &recipient,
        Some(&audit_key),
        false,
    )?)?;
    assert!(target.join("sealed.mek.original").exists());
    let restored_seal: SealedMekFile =
        serde_json::from_slice(&fs::read(target.join("sealed.mek"))?)?;
    let recovered = ShamirSealProvider::new(shamir.threshold_m, shamir.total_n)?
        .unseal_mek(&restored_seal, UnsealInput::ShamirShares(&shares))?;
    assert_eq!(recovered.as_bytes(), mek.as_bytes());
    let first = KmsStore::open(&target.join("state.redb"), &ledger_path, derive()?)?;
    let first_generation = first.approval_generation();
    assert_ne!(first_generation, source_generation);
    drop(first);
    let before = fs::read(target.join("state.redb"))?;
    for (input, identity, pin, key_file) in [
        (&archive, &identity_file, &wrong_pin, &recipient),
        (&archive, &identity_file, &pin, &wrong_recipient),
        (&archive, &seed_identity_file, &pin, &recipient),
        (
            &wrong_checkpoint,
            &wrong_checkpoint_identity,
            &pin,
            &recipient,
        ),
    ] {
        assert!(
            !restore(
                &target,
                input,
                identity,
                pin,
                key_file,
                Some(&audit_key),
                true
            )?
            .status
            .success()
        );
        assert_eq!(fs::read(target.join("state.redb"))?, before);
        assert!(!target.join(kms_os::offline::JOURNAL).exists());
    }
    ok(restore(
        &target,
        &archive,
        &identity_file,
        &pin,
        &recipient,
        Some(&audit_key),
        true,
    )?)?;
    assert_ne!(
        KmsStore::open(&target.join("state.redb"), &ledger_path, derive()?)?.approval_generation(),
        first_generation,
    );
    // Simulate losing the CLI after the correlated event was durable and before journal cleanup.
    let interrupted = work.join("interrupted");
    private_dir(&interrupted)?;
    let mut op = kms_store::install::Install::begin(
        kms_os::offline::InstanceLock::acquire(&interrupted)?,
        uuid,
        kms_store::install::Kind::Restore {
            backup: seed.identity,
        },
        Some(&audit),
        true,
        false,
    )?;
    let reader = kms_store::backup::BackupReader::open(
        &seed_archive,
        Some((signing.alg_id, &signing.public_key)),
    )?;
    let ledger = InvocationLedger::open(&ledger_path, uuid, &derive()?)?;
    let staged = reader.stage_verified(&op, derive()?, None, ledger.clone())?;
    let generation = op.journal().id;
    assert_eq!(staged.approval_generation(), generation);
    drop(staged);
    // Install the independently verified escrow as the primary seal, as the CLI does.
    fs::copy(target.join("sealed.mek"), op.stage().join("sealed.mek"))?;
    op.prepare()?;
    op.publish(|target| {
        KmsStore::verify_restored_offline(
            &target.join("state.redb"),
            &derive().map_err(std::io::Error::other)?,
            generation,
            &ledger,
        )
        .map(|_| ())
        .map_err(std::io::Error::other)
    })?;
    let event = kms_audit::AuditWriter::open_with_hmac_key(
        audit.clone(),
        uuid,
        kms_audit::DEFAULT_SEGMENT_MAX_BYTES,
        &key,
    )?;
    let (expected_seq, expected_hash) = event
        .append(kms_audit::AuditEventInput {
            trace_id: generation.to_string(),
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
            approval: None,
        })
        .await?;
    drop(event);
    drop(op);
    drop(ledger);
    let share_file = work.join("shares");
    create_private(&share_file, shares.join("\n").as_bytes())?;
    let resume = |identity: Option<&Path>| {
        let mut cmd = cli();
        cmd.arg("recover-operation")
            .arg("--data-dir")
            .arg(&interrupted)
            .arg("resume")
            .arg("--invocation-ledger-path")
            .arg(&ledger_path)
            .arg("--audit-hmac-key-file")
            .arg(&audit_key)
            .arg("--shamir-shares-file")
            .arg(&share_file);
        if let Some(path) = identity {
            cmd.arg("--backup-identity-file").arg(path);
        }
        cmd.output()
    };
    for identity in [None, Some(identity_file.as_path())] {
        assert!(!resume(identity)?.status.success());
        assert!(interrupted.join(kms_os::offline::JOURNAL).exists());
    }
    ok(resume(Some(&seed_identity_file))?)?;
    assert!(!interrupted.join(kms_os::offline::JOURNAL).exists());
    let resumed_seal: SealedMekFile =
        serde_json::from_slice(&fs::read(interrupted.join("sealed.mek"))?)?;
    let resumed_mek = ShamirSealProvider::new(shamir.threshold_m, shamir.total_n)?
        .unseal_mek(&resumed_seal, UnsealInput::ShamirShares(&shares))?;
    assert_eq!(resumed_mek.as_bytes(), mek.as_bytes());
    let resumed_keys = || derive_mek_subkeys(&resumed_mek, uuid.as_bytes());
    let resumed_db = interrupted.join("state.redb");
    let ledger = InvocationLedger::open(&ledger_path, uuid, &resumed_keys()?)?;
    assert_eq!(
        KmsStore::verify_restored_offline(&resumed_db, &resumed_keys()?, generation, &ledger)?,
        uuid
    );
    let reopened = KmsStore::open_with_ledger(&resumed_db, resumed_keys()?, ledger)?;
    assert_eq!(
        reopened
            .get_str_encrypted(T_POLICIES, "policies", "fixture")?
            .ok_or("missing policy")?
            .as_slice(),
        POLICY
    );
    let verified = verify_audit_dir_with_hmac_key(&audit, uuid, Some(&expected_hash), &key)?;
    assert_eq!(verified.tip_seq, expected_seq);
    assert_eq!(verified.total_records, 4);
    drop(reopened);

    #[cfg(all(target_os = "linux", feature = "tpm2"))]
    if let Some(tcti) = simulator {
        use kms_seal::linux_tpm2::{Tpm2SealProvider, TpmPcrPolicyMode};

        let restore_seed = |target: &Path| {
            let mut cmd = cli();
            cmd.arg("restore")
                .arg("--invocation-ledger-path")
                .arg(&ledger_path)
                .arg("--input")
                .arg(&seed_archive)
                .arg("--backup-identity-file")
                .arg(&seed_identity_file)
                .arg("--target-dir")
                .arg(target)
                .arg("--audit-dir")
                .arg(&audit)
                .arg("--audit-hmac-key-file")
                .arg(&audit_key)
                .arg("--verify-signing-pubkey")
                .arg(&pin);
            cmd
        };
        let direct = work.join("tpm-primary");
        let restore_direct = || {
            let mut cmd = restore_seed(&direct);
            cmd.args(["--tpm", "--tpm-tcti", tcti]);
            cmd
        };
        ok(restore_direct().output()?)?;
        assert!(!direct.join("sealed.mek.original").exists());
        assert_eq!(
            fs::read(direct.join("sealed.mek"))?,
            fs::read(source.join("sealed.mek"))?,
        );
        let direct_seal: SealedMekFile =
            serde_json::from_slice(&fs::read(direct.join("sealed.mek"))?)?;
        let tpm_provider = Tpm2SealProvider::new(Some(tcti.into()), TpmPcrPolicyMode::default());
        let direct_mek = tpm_provider.unseal_mek(&direct_seal, UnsealInput::Hardware)?;
        let store = KmsStore::open(
            &direct.join("state.redb"),
            &ledger_path,
            derive_mek_subkeys(&direct_mek, uuid.as_bytes())?,
        )?;
        assert_ne!(store.approval_generation(), source_generation);
        assert_eq!(
            store
                .get_str_encrypted(T_POLICIES, "policies", "fixture")?
                .ok_or("missing policy in TPM restore")?
                .as_slice(),
            POLICY,
        );
        drop(store);
        assert_eq!(
            verify_audit_dir_with_hmac_key(&audit, uuid, None, &key)?.total_records,
            5
        );
        verify_tpm_daemon_start(&work, &direct, &ledger_path, &audit, &audit_key, uuid, tcti)
            .await?;
        let ready = verify_audit_dir_with_hmac_key(&audit, uuid, None, &key)?;
        assert_eq!(
            ready.total_records, 7,
            "startup must durably record intent and result"
        );

        let rekey = |share_path: &Path| {
            let mut cmd = cli();
            cmd.args(["tpm", "rekey-tpm", "--tcti", tcti])
                .arg("--data-dir")
                .arg(&direct)
                .arg("--shamir-shares-file")
                .arg(share_path);
            cmd
        };
        let escrow_provider = ShamirSealProvider::new(shamir.threshold_m, shamir.total_n)?;
        let foreign_instance = work.join("foreign-instance");
        private_dir(&foreign_instance)?;
        let foreign_uuid = Uuid::new_v4();
        let foreign_mek = kms_core::random_locked::<32>(true)?;
        drop(KmsStore::create(
            &foreign_instance.join("state.redb"),
            &work.join("foreign.invocations.redb"),
            foreign_uuid,
            derive_mek_subkeys(&foreign_mek, foreign_uuid.as_bytes())?,
            "pq-hybrid",
        )?);
        let original_tpm_seal = fs::read(direct.join("sealed.mek"))?;
        let direct_escrow = direct.join("sealed.mek.shamir-escrow");
        for (name, candidate_uuid, expected) in [
            ("foreign", foreign_uuid, "escrow instance mismatch"),
            ("same-uuid", uuid, "MEK commitment mismatch"),
        ] {
            let (candidate, candidate_shares) =
                escrow_provider.seal_and_split(candidate_uuid, &foreign_mek)?;
            create_private(&direct_escrow, &serde_json::to_vec(&candidate)?)?;
            let proof = work.join(name);
            let mut share_lines = zeroize::Zeroizing::new(String::new());
            for share in &candidate_shares {
                share_lines.push_str(share);
                share_lines.push('\n');
            }
            create_private(&proof, share_lines.as_bytes())?;
            let rejected = rekey(&proof).output()?;
            assert!(!rejected.status.success(), "mismatched escrow was accepted");
            assert!(String::from_utf8_lossy(&rejected.stderr).contains(expected));
            let retained = fs::read(direct.join("sealed.mek"))?;
            assert_eq!(retained, original_tpm_seal);
            let retained: SealedMekFile = serde_json::from_slice(&retained)?;
            let retained_mek = tpm_provider.unseal_mek(&retained, UnsealInput::Hardware)?;
            assert_eq!(retained_mek.as_bytes(), mek.as_bytes());
            fs::remove_file(&direct_escrow)?;
        }

        let digest = "ab".repeat(32);
        ok(Command::new("tpm2_pcrextend")
            .args(["-T", tcti, &format!("7:sha256={digest}")])
            .output()?)?;
        let before_db = fs::read(direct.join("state.redb"))?;
        let before_seal = fs::read(direct.join("sealed.mek"))?;
        let failed = restore_direct().arg("--force").output()?;
        assert!(!failed.status.success());
        assert!(String::from_utf8_lossy(&failed.stderr).contains("TPM2_Unseal failed"));
        assert_eq!(fs::read(direct.join("state.redb"))?, before_db);
        assert_eq!(fs::read(direct.join("sealed.mek"))?, before_seal);
        assert!(!direct.join(kms_os::offline::JOURNAL).exists());

        let recover_escrow = |seal: &Path, share_path: &Path| {
            let mut cmd = restore_seed(&direct);
            cmd.arg("--force")
                .arg("--shamir-escrow-file")
                .arg(seal)
                .arg("--shamir-shares-file")
                .arg(share_path);
            cmd
        };
        let (foreign_seal, foreign_shares) = escrow_provider
            .seal_and_split(Uuid::new_v4(), &kms_core::random_locked::<32>(true)?)?;
        let wrong_escrow = work.join("wrong-escrow");
        create_private(&wrong_escrow, &serde_json::to_vec(&foreign_seal)?)?;
        let wrong_proof = work.join("wrong-shares");
        create_private(
            &wrong_proof,
            foreign_shares
                .iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join("\n")
                .as_bytes(),
        )?;
        for (seal, proof) in [(&wrong_escrow, &share_file), (&escrow, &wrong_proof)] {
            assert!(!recover_escrow(seal, proof).output()?.status.success());
            assert_eq!(fs::read(direct.join("state.redb"))?, before_db);
            assert_eq!(fs::read(direct.join("sealed.mek"))?, before_seal);
            assert!(!direct.join(kms_os::offline::JOURNAL).exists());
        }
        verify_audit_dir_with_hmac_key(&audit, uuid, Some(&ready.tip_hash), &key)?;

        ok(recover_escrow(&escrow, &share_file).output()?)?;
        assert_eq!(fs::read(direct.join("sealed.mek.original"))?, before_seal);
        assert_eq!(fs::read(direct.join("sealed.mek"))?, fs::read(escrow)?);
        let restored: SealedMekFile =
            serde_json::from_slice(&fs::read(direct.join("sealed.mek"))?)?;
        let restored_mek =
            escrow_provider.unseal_mek(&restored, UnsealInput::ShamirShares(&shares))?;
        let recovered = KmsStore::open(
            &direct.join("state.redb"),
            &ledger_path,
            derive_mek_subkeys(&restored_mek, uuid.as_bytes())?,
        )?;
        assert_eq!(
            recovered
                .get_str_encrypted(T_POLICIES, "policies", "fixture")?
                .ok_or("missing policy in recovered escrow restore")?
                .as_slice(),
            POLICY,
        );
        assert_eq!(
            verify_audit_dir_with_hmac_key(&audit, uuid, None, &key)?.total_records,
            8
        );
        drop(recovered);

        let shamir_primary = fs::read(direct.join("sealed.mek"))?;
        assert!(!direct_escrow.exists());
        ok(rekey(&share_file).output()?)?;
        assert_eq!(fs::read(&direct_escrow)?, shamir_primary);
        let rekeyed: SealedMekFile = serde_json::from_slice(&fs::read(direct.join("sealed.mek"))?)?;
        let rekeyed_mek = tpm_provider.unseal_mek(&rekeyed, UnsealInput::Hardware)?;
        assert_eq!(rekeyed_mek.as_bytes(), mek.as_bytes());
        let reopened = Scratch::new()?;
        verify_tpm_daemon_start(
            &reopened,
            &direct,
            &ledger_path,
            &audit,
            &audit_key,
            uuid,
            tcti,
        )
        .await?;
        assert_eq!(
            verify_audit_dir_with_hmac_key(&audit, uuid, None, &key)?.total_records,
            10
        );
    }
    Ok(())
}

#[cfg(all(target_os = "linux", feature = "tpm2"))]
async fn verify_tpm_daemon_start(
    work: &Scratch,
    data: &Path,
    ledger: &Path,
    audit: &Path,
    audit_key: &Path,
    uuid: Uuid,
    tcti: &str,
) -> Result<(), Box<dyn Error>> {
    struct Daemon(std::process::Child);
    impl Drop for Daemon {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let config = work.join("config.toml");
    let socket = work.join("tpm.sock");
    create_private(
        &config,
        format!(
            "data_dir = {:?}\ninvocation_ledger_path = {:?}\naudit_dir = {:?}\naudit_hmac_key_file = {:?}\nsocket_path = {:?}\n\
             unseal_mode = \"tpm2\"\ntpm_tcti = {tcti:?}\nallow_root_cli = true\n",
            data, ledger, audit, audit_key, socket,
        )
        .as_bytes(),
    )?;
    let mut daemon = Daemon(
        Command::new(std::env::var_os("KMS_TEST_RECOVERY_DAEMON").ok_or("missing daemon path")?)
            .arg("--config")
            .arg(config)
            .spawn()?,
    );
    for _ in 0..100 {
        if let Some(status) = daemon.0.try_wait()? {
            return Err(format!("daemon exited during startup: {status}").into());
        }
        if socket.exists() {
            let output = ok(cli().arg("--socket").arg(&socket).arg("status").output()?)?;
            let health: serde_json::Value = serde_json::from_slice(&output.stdout)?;
            assert_eq!(health["lifecycle"], "unsealed");
            assert_eq!(health["instance_uuid"], uuid.to_string());
            assert_eq!(health["fips_mode"], cfg!(feature = "fips"));
            return Ok(());
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    Err("daemon did not publish the TPM-restored instance within ten seconds".into())
}
