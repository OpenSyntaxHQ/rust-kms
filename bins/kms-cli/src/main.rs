mod recipient;
mod recovery;

use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use clap::{Args, Parser, Subcommand};
use kms_audit::{
    verify_audit_dir, verify_audit_dir_with_checkpoint,
    verify_audit_dir_with_checkpoint_and_hmac_key, verify_audit_dir_with_hmac_key,
};
use kms_core::envelope::{MAX_CIPHERTEXT_LEN, MAX_ENVELOPE_BASE64_BYTES, MAX_ENVELOPE_BYTES};
use kms_core::serde_zeroizing::{
    Base64Ref, MAX_RPC_REQUEST_BYTES, SecretBuffer, SecretText, b64_decode_zeroizing,
};
use kms_core::{
    AlgId, EncryptionContext, artifact_signing_digest, derive_mek_subkeys, random_locked, sha384,
    sha384_reader, verify_signature,
};
use kms_os::{
    harden_process_memory_and_dumps, open_verified_private_file, verify_private_dir_mode,
};
use kms_policy::{EvalRequest, PolicyDoc, PqcPreset, evaluate_policies, validate_policy_set};
use kms_sdk::KmsClient;
use kms_seal::{
    Argon2idSealProvider, Pbkdf2SealProvider, SealProvider, SealedMekFile, ShamirMetadata,
    ShamirSealProvider, UnsealInput,
};
use kms_store::backup::{BACKUP_MODE_PQ_HPKE, BackupReader};
use kms_store::install::{Install, Kind};
use kms_store::{
    BackupIdentity, MAX_RECOVERY_EVIDENCE_BYTES, RecoveryEvidence, RecoveryReceipt, StoreError,
};
use uuid::Uuid;
use zeroize::Zeroizing;

const MAX_SECRET_INPUT_BYTES: u64 = 64 * 1024;
const MAX_KEY_FILE_BYTES: u64 = 256;
const MAX_STEP_UP_TOKEN_BYTES: u64 = 256;
const MAX_APPROVAL_BYTES: u64 = 4096;
#[cfg(all(target_os = "linux", feature = "tpm2"))]
const MAX_SEALED_MEK_BYTES: u64 = 1024 * 1024;

fn sha384_file(path: &Path) -> Result<[u8; 48], std::io::Error> {
    let f = std::fs::File::open(path)?;
    sha384_reader(std::io::BufReader::with_capacity(64 * 1024, f))
}

#[derive(Parser)]
#[command(name = "kms-cli", about = "Operator & Developer CLI for rust-kms")]
struct Cli {
    /// Override local daemon Unix socket / pipe path.
    #[arg(long)]
    socket: Option<PathBuf>,

    /// Expected account SID for the Windows KMS service, from trusted installation configuration.
    #[cfg(target_os = "windows")]
    #[arg(long)]
    windows_server_sid: Option<String>,

    /// Expected account UID for a standalone Unix daemon running as another user.
    #[cfg(unix)]
    #[arg(long)]
    unix_server_uid: Option<u32>,

    #[command(subcommand)]
    cmd: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Show CLI and SDK version info.
    Info,
    /// Show daemon health & backup staleness (`GET /v1/health`).
    Status,
    /// Initialize encrypted redb state + Shamir M-of-N recovery shares (refuses overwrite).
    Init {
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long)]
        audit_dir: PathBuf,
        #[arg(long, default_value_t = 3)]
        threshold: u8,
        #[arg(long, default_value_t = 5)]
        shares: u8,
        /// New private file receiving one recovery share per line.
        #[arg(long)]
        shares_output_file: PathBuf,
        #[arg(long, default_value = "pq-hybrid")]
        pqc_preset: String,
        /// Seal with Argon2id/PBKDF2 passphrase read from stdin (never argv!).
        #[arg(long, default_value_t = false)]
        passphrase_stdin: bool,
        /// Read seal passphrase from a `0600` file path.
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
        /// Seal primary copy with TPM 2.0 while also outputting mandatory M-of-N Shamir escrow.
        #[arg(long, default_value_t = false)]
        tpm: bool,
        #[arg(long)]
        tpm_tcti: Option<String>,
        /// Optional `0600` file containing 96 hex chars (48-byte audit HMAC-SHA-384 key).
        #[arg(long)]
        audit_hmac_key_file: Option<PathBuf>,
    },
    /// Unseal a sealed running daemon over local IPC (`POST /v1/unseal`).
    Unseal {
        /// Read comma- or newline-separated Shamir shares from stdin (avoids argv exposure).
        #[arg(long, default_value_t = false)]
        shamir_shares_stdin: bool,
        /// Read comma- or newline-separated Shamir shares from a `0600` file.
        #[arg(long)]
        shamir_shares_file: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        passphrase_stdin: bool,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        hardware: bool,
    },
    /// Seal a running daemon in memory (`POST /v1/seal`).
    Seal(StepUpInput),
    /// Trigger an encrypted `.rkmsbak` backup on the running daemon (`POST /v1/backup`).
    Backup {
        #[arg(long)]
        output: PathBuf,
        /// Save the origin's backup identity to a new file for independent retention.
        #[arg(long)]
        identity_output_file: Option<PathBuf>,
        #[command(flatten)]
        step_up: StepUpInput,
    },
    /// Prepare or submit signed evidence from an independent recovery drill.
    BackupEvidence {
        #[command(subcommand)]
        sub: BackupEvidenceCmd,
    },
    /// Audit log verification commands.
    Audit {
        #[command(subcommand)]
        sub: AuditCmd,
    },
    /// Policy evaluation, listing, and hot-reload apply commands.
    Policy {
        #[command(subcommand)]
        sub: PolicyCmd,
    },
    /// Inspect and change the live PQC preset.
    PqcPreset {
        #[command(subcommand)]
        sub: PresetCmd,
    },
    /// Key lifecycle and crypto operations over local IPC.
    Key {
        #[command(subcommand)]
        sub: KeyCmd,
    },
    /// Versioned KV secret operations over local IPC.
    Kv {
        #[command(subcommand)]
        sub: KvCmd,
    },
    /// Lease management commands.
    Lease {
        #[command(subcommand)]
        sub: LeaseCmd,
    },
    /// Restore and verify an encrypted `.rkmsbak` bundle into a blank target directory (Drill A).
    Restore {
        #[arg(long)]
        input: PathBuf,
        /// The independently retained identity and audit checkpoint for this archive.
        #[arg(long)]
        backup_identity_file: PathBuf,
        #[arg(long)]
        audit_dir: PathBuf,
        #[arg(long)]
        target_dir: PathBuf,
        /// Read comma- or newline-separated Shamir shares from stdin (avoids argv exposure).
        #[arg(long, default_value_t = false)]
        shamir_shares_stdin: bool,
        /// Read comma- or newline-separated Shamir shares from a `0600` file.
        #[arg(long)]
        shamir_shares_file: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        passphrase_stdin: bool,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        tpm: bool,
        #[arg(long)]
        tpm_tcti: Option<String>,
        /// Optional `0600` file containing 96 hex chars (48-byte audit HMAC-SHA-384 key).
        #[arg(long)]
        audit_hmac_key_file: Option<PathBuf>,
        /// Optional pinned signing public key file (Base64) authenticating the backup manifest.
        #[arg(long)]
        verify_signing_pubkey: Option<PathBuf>,
        /// Algorithm of `--verify-signing-pubkey` (default: `ML-DSA-65`).
        #[arg(long, default_value = "ML-DSA-65")]
        verify_signing_alg: String,
        #[arg(long)]
        recipient_key_file: Option<PathBuf>,
        #[arg(long)]
        recipient_passphrase_file: Option<PathBuf>,
        #[arg(long, conflicts_with = "recipient_passphrase_file")]
        recipient_passphrase_stdin: bool,
        #[arg(long)]
        shamir_escrow_file: Option<PathBuf>,
        /// Write a recovery receipt after verified installation and durable restore audit.
        #[arg(long)]
        recovery_receipt_output_file: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        force: bool,
    },
    /// Provision an offline recipient key.
    BackupRecipient {
        #[command(subcommand)]
        sub: RecipientCmd,
    },
    /// Inspect or complete an interrupted offline operation.
    RecoverOperation {
        #[arg(long)]
        data_dir: PathBuf,
        #[command(subcommand)]
        sub: RecoveryCmd,
    },
    /// Check Linux TPM 2.0 availability and live PCR 0/7 values.
    Tpm {
        #[command(subcommand)]
        sub: TpmCmd,
    },
    /// Sign SHA-384 digest of a file inside KMS (e.g., ML-DSA-65 release artifact signing).
    SignArtifact {
        #[arg(long)]
        key: String,
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        output: PathBuf,
        /// Read the step-up token from a private file.
        #[arg(long)]
        step_up_token_file: Option<PathBuf>,
        /// Read the step-up token from stdin.
        #[arg(long, conflicts_with = "step_up_token_file")]
        step_up_token_stdin: bool,
    },
    /// Offline verification of a signed artifact using only an exported public key.
    VerifyArtifact {
        #[arg(long)]
        alg: String,
        #[arg(long)]
        pubkey: PathBuf,
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        signature: PathBuf,
    },
    /// Run a child with a JSON object of scoped KV secrets on its stdin.
    Exec {
        #[arg(long = "secret")]
        secrets: Vec<String>,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
}

#[derive(Debug, Subcommand)]
enum TpmCmd {
    SmokeCheck {
        #[arg(long)]
        tcti: Option<String>,
    },
    /// Re-seal `sealed.mek` against live TPM 2.0 PCRs using offline Shamir escrow shares.
    RekeyTpm {
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long)]
        tcti: Option<String>,
        #[arg(long)]
        shamir_shares_file: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        shamir_shares_stdin: bool,
    },
}

#[derive(Debug, Subcommand)]
enum AuditCmd {
    Verify {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        instance_uuid: Uuid,
        #[arg(long, conflicts_with = "checkpoint_seq")]
        expected_tip: Option<String>,
        /// Verify a retained checkpoint, allowing later records in the same chain.
        #[arg(long, requires = "checkpoint_hash")]
        checkpoint_seq: Option<u64>,
        #[arg(long, requires = "checkpoint_seq")]
        checkpoint_hash: Option<String>,
        /// Optional `0600` file containing 96 hex chars (48-byte audit HMAC-SHA-384 key).
        #[arg(long)]
        audit_hmac_key_file: Option<PathBuf>,
    },
    /// Verify the audit chain and report evidence for an exact request trace.
    Reconcile {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        instance_uuid: Uuid,
        #[arg(long)]
        trace_id: String,
        #[arg(long)]
        principal: String,
        #[arg(long)]
        peer: String,
        #[arg(long)]
        action: String,
        #[arg(long)]
        resource: String,
        #[arg(long)]
        expected_tip: Option<String>,
        #[arg(long, requires = "checkpoint_hash")]
        checkpoint_seq: Option<u64>,
        #[arg(long, requires = "checkpoint_seq")]
        checkpoint_hash: Option<String>,
        #[arg(long)]
        audit_hmac_key_file: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum PolicyCmd {
    List(StepUpInput),
    Apply {
        #[arg(long)]
        dir: PathBuf,
        #[command(flatten)]
        step_up: StepUpInput,
    },
    Eval {
        #[arg(long)]
        policy_dir: PathBuf,
        #[arg(long)]
        principal: String,
        #[arg(long, default_value = "ipc")]
        transport: String,
        #[arg(long)]
        action: String,
        #[arg(long)]
        resource: String,
        #[arg(long, default_value = "")]
        ctx: String,
        #[arg(long, default_value_t = false)]
        step_up: bool,
    },
}

#[derive(Debug, Subcommand)]
enum KvCmd {
    Put {
        path: String,
        #[arg(long, conflicts_with = "step_up_token_stdin")]
        value_stdin: bool,
        #[arg(long)]
        file: Option<PathBuf>,
        #[command(flatten)]
        step_up: StepUpInput,
    },
    Get {
        path: String,
        #[arg(long)]
        version: Option<u32>,
        #[command(flatten)]
        step_up: StepUpInput,
    },
    List(PageInput),
    Delete {
        path: String,
        #[command(flatten)]
        step_up: StepUpInput,
    },
}

#[derive(Subcommand)]
enum KeyCmd {
    Create {
        path: String,
        #[arg(long, default_value = "AES-256-GCM")]
        alg: String,
        #[arg(long, default_value = "encrypt-decrypt")]
        usage: String,
        #[command(flatten)]
        step_up: StepUpInput,
    },
    List {
        #[arg(long)]
        search: Option<String>,
        #[command(flatten)]
        page: PageInput,
    },
    Describe {
        alias: String,
        #[command(flatten)]
        step_up: StepUpInput,
    },
    Usage {
        alias: String,
        #[command(flatten)]
        step_up: StepUpInput,
    },
    Pubkey {
        alias: String,
        #[arg(long)]
        version: Option<u32>,
        #[arg(long)]
        out: Option<PathBuf>,
        #[command(flatten)]
        step_up: StepUpInput,
    },
    Rotate {
        alias: String,
        #[arg(long)]
        expected_active_version: u32,
        #[command(flatten)]
        step_up: StepUpInput,
    },
    Enable {
        alias: String,
        #[arg(long)]
        version: u32,
        #[command(flatten)]
        step_up: StepUpInput,
    },
    Retire {
        alias: String,
        #[arg(long)]
        version: u32,
        #[command(flatten)]
        step_up: StepUpInput,
    },
    Disable {
        alias: String,
        #[arg(long)]
        version: u32,
        #[arg(long, default_value_t = false)]
        allow_active: bool,
        /// Read the step-up token from a private file.
        #[arg(long)]
        step_up_token_file: Option<PathBuf>,
        /// Read the step-up token from stdin.
        #[arg(long, conflicts_with = "step_up_token_file")]
        step_up_token_stdin: bool,
    },
    Delete {
        alias: String,
        #[arg(long)]
        version: u32,
        #[arg(long)]
        window_secs: Option<u64>,
        #[arg(long, default_value_t = false)]
        force_with_approval: bool,
        #[arg(long, default_value_t = false)]
        allow_active: bool,
        /// Read the step-up token from a private file.
        #[arg(long)]
        step_up_token_file: Option<PathBuf>,
        /// Read the step-up token from stdin.
        #[arg(long, conflicts_with = "step_up_token_file")]
        step_up_token_stdin: bool,
    },
    Destroy {
        alias: String,
        #[arg(long)]
        version: u32,
        #[arg(long, default_value_t = false)]
        emergency_destroy: bool,
        /// Read the step-up token from a private file.
        #[arg(long)]
        step_up_token_file: Option<PathBuf>,
        /// Read the step-up token from stdin.
        #[arg(long, conflicts_with = "step_up_token_file")]
        step_up_token_stdin: bool,
    },
    Encrypt {
        alias: String,
        #[arg(long)]
        input: PathBuf,
        #[arg(long, default_value = "")]
        ctx: String,
        #[command(flatten)]
        step_up: StepUpInput,
    },
    Decrypt {
        #[command(flatten)]
        envelope: EnvelopeInput,
        #[arg(long, default_value = "")]
        ctx: String,
        #[command(flatten)]
        step_up: StepUpInput,
    },
    ReEncrypt {
        #[command(flatten)]
        envelope: EnvelopeInput,
        #[arg(long)]
        dest: String,
        #[arg(long, default_value = "")]
        source_ctx: String,
        #[arg(long, default_value = "")]
        dest_ctx: String,
        /// Read each required step-up token from its own private file, at most two.
        #[arg(long = "step-up-token-file")]
        step_up_token_files: Vec<PathBuf>,
    },
    GenDek {
        alias: String,
        #[arg(long, default_value = "")]
        ctx: String,
        #[command(flatten)]
        step_up: StepUpInput,
    },
    Sign {
        alias: String,
        #[arg(long)]
        message_b64: String,
        /// Read the step-up token from a private file.
        #[arg(long)]
        step_up_token_file: Option<PathBuf>,
        /// Read the step-up token from stdin.
        #[arg(long, conflicts_with = "step_up_token_file")]
        step_up_token_stdin: bool,
    },
    Verify {
        alias: String,
        #[arg(long)]
        version: u32,
        #[arg(long)]
        message_b64: String,
        #[arg(long)]
        signature_b64: String,
        #[command(flatten)]
        step_up: StepUpInput,
    },
    Mac {
        alias: String,
        #[arg(long)]
        message_b64: String,
        #[command(flatten)]
        step_up: StepUpInput,
    },
    Derive {
        alias: String,
        #[arg(long)]
        info_b64: String,
        #[arg(long)]
        out_len: usize,
        #[command(flatten)]
        step_up: StepUpInput,
    },
    Encap {
        alias: String,
        #[command(flatten)]
        step_up: StepUpInput,
    },
    Decap {
        alias: String,
        #[arg(long)]
        version: u32,
        #[arg(long)]
        ciphertext_b64: String,
        #[command(flatten)]
        step_up: StepUpInput,
    },
}

#[derive(Debug, Subcommand)]
enum LeaseCmd {
    List(StepUpInput),
    Revoke {
        #[arg(long)]
        principal: String,
        #[command(flatten)]
        step_up: StepUpInput,
    },
    RevokeHash {
        #[arg(long)]
        hash: String,
        #[command(flatten)]
        step_up: StepUpInput,
    },
    IssueStepUp {
        #[arg(long)]
        action: String,
        #[arg(long)]
        resource: String,
        /// Read the signed v2 approval from a private JSON file.
        #[arg(
            long,
            required_unless_present = "approval_stdin",
            conflicts_with = "approval_stdin"
        )]
        approval_file: Option<PathBuf>,
        /// Read the signed v2 approval from protected stdin.
        #[arg(long)]
        approval_stdin: bool,
        /// Save the single-use token to a new private file.
        #[arg(long)]
        token_output_file: PathBuf,
    },
}

#[derive(Debug, Args)]
struct PageInput {
    #[arg(long)]
    page_size: Option<usize>,
    #[arg(long)]
    cursor: Option<String>,
}

#[derive(Debug, Args)]
struct StepUpInput {
    /// Read the step-up token from a private file.
    #[arg(long, conflicts_with = "step_up_token_stdin")]
    step_up_token_file: Option<PathBuf>,
    /// Read the step-up token from protected stdin.
    #[arg(long)]
    step_up_token_stdin: bool,
}

impl StepUpInput {
    fn read(&self) -> Result<Option<Zeroizing<String>>, Box<dyn std::error::Error>> {
        read_step_up_token(self.step_up_token_stdin, self.step_up_token_file.as_deref())
    }
}

#[derive(Debug, Subcommand)]
enum PresetCmd {
    Get(StepUpInput),
    Set {
        #[arg(long)]
        preset: String,
        #[command(flatten)]
        step_up: StepUpInput,
    },
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovalInput {
    approver_principal: SecretText,
    approval_nonce: SecretText,
    approval_expires_at_unix: u64,
    approval_mac_hex: SecretText,
}

fn write_secret_output(
    value: &impl serde::Serialize,
    pretty: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut out = std::io::stdout().lock();
    if pretty {
        serde_json::to_writer_pretty(&mut out, value)?;
    } else {
        serde_json::to_writer(&mut out, value)?;
    }
    out.write_all(b"\n")?;
    out.flush()?;
    Ok(())
}

fn parse_ctx(raw: &str) -> Result<EncryptionContext, Box<dyn std::error::Error>> {
    let mut ctx = EncryptionContext::new();
    for pair in raw.split(',').filter(|s| !s.is_empty()) {
        let (k, v) = pair
            .split_once('=')
            .ok_or_else(|| format!("invalid context pair `{pair}` (expected k=v)"))?;
        ctx = ctx.insert(k, v);
    }
    Ok(ctx)
}

fn read_capped_bytes(
    reader: impl Read,
    max_bytes: u64,
    label: &str,
) -> Result<Zeroizing<Vec<u8>>, Box<dyn std::error::Error>> {
    match SecretBuffer::read_from(reader, usize::try_from(max_bytes)?) {
        Ok(buf) => Ok(buf.into_inner()),
        Err(err) if err.kind() == std::io::ErrorKind::InvalidData => {
            Err(format!("{label} exceeds maximum size of {max_bytes} bytes").into())
        }
        Err(err) => Err(err.into()),
    }
}

fn read_capped_string(
    reader: impl Read,
    max_bytes: u64,
    label: &str,
) -> Result<Zeroizing<String>, Box<dyn std::error::Error>> {
    let mut bytes = read_capped_bytes(reader, max_bytes, label)?;
    let raw = std::mem::take(&mut *bytes);
    match String::from_utf8(raw) {
        Ok(s) => Ok(Zeroizing::new(s)),
        Err(e) => {
            let _scrub = Zeroizing::new(e.into_bytes());
            Err(format!("{label} contains invalid UTF-8").into())
        }
    }
}

#[derive(Args, Debug)]
#[group(required = true, multiple = false)]
struct EnvelopeInput {
    /// Supply the Base64 envelope as an argument.
    #[arg(long)]
    envelope_b64: Option<String>,
    /// Read the Base64 envelope from a file.
    #[arg(long)]
    envelope_file: Option<PathBuf>,
}

impl EnvelopeInput {
    fn read(self) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let input = match (self.envelope_b64, self.envelope_file) {
            (Some(encoded), None) => Zeroizing::new(encoded),
            (None, Some(path)) => read_capped_string(
                std::fs::File::open(path)?,
                (MAX_ENVELOPE_BASE64_BYTES + 2) as u64,
                "envelope file",
            )?,
            _ => return Err("choose one envelope source".into()),
        };
        let encoded = input.trim();
        if encoded.len() > MAX_ENVELOPE_BASE64_BYTES {
            return Err("encoded envelope exceeds its size limit".into());
        }
        let envelope = B64.decode(encoded)?;
        if envelope.len() > MAX_ENVELOPE_BYTES {
            return Err("envelope exceeds its size limit".into());
        }
        Ok(envelope)
    }
}

fn load_audit_hmac_key(
    path: Option<&Path>,
) -> Result<Option<Zeroizing<[u8; 48]>>, Box<dyn std::error::Error>> {
    let Some(p) = path else {
        return Ok(None);
    };
    let file = open_verified_private_file(p)?;
    let text = read_capped_string(file, MAX_KEY_FILE_BYTES, &p.display().to_string())?;
    let mut key = Zeroizing::new([0u8; 48]);
    hex::decode_to_slice(text.trim(), key.as_mut()).map_err(
        |_| "audit_hmac_key_file must contain exactly 48 hex-encoded bytes (96 hex chars)",
    )?;
    Ok(Some(key))
}

fn read_secret_text(
    from_stdin: bool,
    from_file: Option<&Path>,
    max_bytes: u64,
    label: &str,
) -> Result<Option<Zeroizing<String>>, Box<dyn std::error::Error>> {
    let mut value = match (from_stdin, from_file) {
        (true, Some(_)) => return Err(format!("choose one source for {label}").into()),
        (true, None) => read_capped_string(std::io::stdin().lock(), max_bytes, label)?,
        (false, Some(path)) => {
            read_capped_string(open_verified_private_file(path)?, max_bytes, label)?
        }
        (false, None) => return Ok(None),
    };
    while value.ends_with(['\r', '\n']) {
        value.pop();
    }
    if value.is_empty() {
        return Err(format!("{label} is empty").into());
    }
    Ok(Some(value))
}

fn read_passphrase(
    from_stdin: bool,
    from_file: Option<&Path>,
) -> Result<Option<Zeroizing<String>>, Box<dyn std::error::Error>> {
    read_secret_text(from_stdin, from_file, MAX_SECRET_INPUT_BYTES, "passphrase")
}

fn read_step_up_token(
    from_stdin: bool,
    from_file: Option<&Path>,
) -> Result<Option<Zeroizing<String>>, Box<dyn std::error::Error>> {
    if from_stdin || from_file.is_some() {
        harden_process_memory_and_dumps()?;
    }
    let value = read_secret_text(
        from_stdin,
        from_file,
        MAX_STEP_UP_TOKEN_BYTES,
        "step-up token",
    )?;
    if value
        .as_ref()
        .is_some_and(|s| !s.bytes().all(|b| b.is_ascii_graphic()))
    {
        return Err("invalid step-up token characters".into());
    }
    Ok(value)
}

fn normalize_shamir_lines(
    raw: &Zeroizing<String>,
    source: &str,
) -> Result<Zeroizing<String>, Box<dyn std::error::Error>> {
    let mut out = Zeroizing::new(String::with_capacity(raw.len()));
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !out.is_empty() {
            out.push(',');
        }
        out.push_str(trimmed);
    }
    if out.is_empty() {
        return Err(format!("no Shamir shares read from {source}").into());
    }
    Ok(out)
}

fn read_shamir_shares(
    from_stdin: bool,
    from_file: Option<&Path>,
) -> Result<Option<Zeroizing<String>>, Box<dyn std::error::Error>> {
    read_secret_text(
        from_stdin,
        from_file,
        MAX_SECRET_INPUT_BYTES,
        "Shamir shares",
    )?
    .map(|shares| normalize_shamir_lines(&shares, "protected input"))
    .transpose()
}

fn run_with_secrets(
    program: &str,
    args: &[String],
    values: std::collections::BTreeMap<&str, Zeroizing<Vec<u8>>>,
) -> Result<std::process::ExitStatus, Box<dyn std::error::Error>> {
    let text = values
        .iter()
        .map(|(&name, value)| Ok((name, std::str::from_utf8(value)?)))
        .collect::<Result<std::collections::BTreeMap<_, _>, std::str::Utf8Error>>()?;

    let mut command = Command::new(program);
    command.args(args).env_clear().stdin(Stdio::piped());
    for name in ["PATH", "LANG", "LC_ALL", "TZ", "SystemRoot"] {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    let mut child = command.spawn()?;
    let delivery = child
        .stdin
        .take()
        .ok_or_else(|| std::io::Error::other("child stdin pipe unavailable"))
        .and_then(|input| serde_json::to_writer(input, &text).map_err(std::io::Error::other));
    drop(text);
    drop(values);
    if let Err(err) = delivery {
        let _ = child.kill();
        let _ = child.wait();
        return Err(err.into());
    }
    Ok(child.wait()?)
}

fn ensure_non_symlink_dir(dir: &Path, mode: u32) -> Result<(), Box<dyn std::error::Error>> {
    match std::fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(format!("`{}` must be a non-symlink directory", dir.display()).into());
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut builder = std::fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(mode);
            }
            builder.create(dir)?;
            #[cfg(target_os = "windows")]
            kms_os::set_private_path_permissions(dir, mode)?;
        }
        Err(e) => return Err(e.into()),
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let lmeta = std::fs::symlink_metadata(dir)?;
        if lmeta.file_type().is_symlink() || !lmeta.is_dir() {
            return Err(format!("`{}` must be a non-symlink directory", dir.display()).into());
        }
        let dir_file = std::fs::File::open(dir)?;
        let fmeta = dir_file.metadata()?;
        if !fmeta.is_dir() || fmeta.dev() != lmeta.dev() || fmeta.ino() != lmeta.ino() {
            return Err(format!(
                "directory `{}` changed concurrently during open",
                dir.display()
            )
            .into());
        }
        let euid = kms_os::effective_uid();
        if fmeta.uid() != euid {
            return Err(format!(
                "directory `{}` owned by uid {}, expected {euid}",
                dir.display(),
                fmeta.uid()
            )
            .into());
        }
        // Uses `fchmod` on the opened directory descriptor rather than path-based `chmod`.
        // Preserve setgid (0o2000) on group-readable dirs (e.g. /var/log/rust-kms 2750 kms:kms-audit)
        // so newly created audit segments inherit the reader group.
        let effective_mode = if (mode & 0o077) != 0 {
            mode | (fmeta.mode() & 0o2000)
        } else {
            mode
        };
        dir_file.set_permissions(std::fs::Permissions::from_mode(effective_mode))?;
        let forbidden = if (mode & 0o077) == 0 { 0o077 } else { 0o027 };
        verify_private_dir_mode(dir, forbidden)?;
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
        verify_private_dir_mode(dir, 0o077)?;
    }
    Ok(())
}

fn write_file_0600_atomic(path: &Path, bytes: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let tmp = parent.join(format!(
        ".tmp-{}.{}",
        Uuid::new_v4(),
        path.file_name().and_then(|s| s.to_str()).unwrap_or("file")
    ));
    let write_res = (|| -> Result<(), Box<dyn std::error::Error>> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        #[cfg(target_os = "windows")]
        kms_os::set_private_path_permissions(&tmp, 0o600)?;
        std::fs::rename(&tmp, path)?;
        #[cfg(unix)]
        if let Ok(d) = std::fs::File::open(parent) {
            let _ = d.sync_all();
        }
        Ok(())
    })();
    if write_res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    write_res
}

fn unseal_sealed_file(
    sealed: &SealedMekFile,
    shamir_shares: Option<&str>,
    passphrase: Option<&Zeroizing<String>>,
    tpm: bool,
    tpm_tcti: Option<String>,
) -> Result<kms_os::LockedBuf<32>, Box<dyn std::error::Error>> {
    if let Some(raw_shares) = shamir_shares {
        let shares: Vec<&str> = raw_shares
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        let meta: ShamirMetadata = serde_json::from_slice(&sealed.provider_metadata)?;
        let prov = ShamirSealProvider::new(meta.threshold_m, meta.total_n)?;
        return Ok(prov.unseal_mek(sealed, UnsealInput::ShamirShares(&shares))?);
    }
    if let Some(pass) = passphrase {
        let p_bytes = pass.as_bytes();
        if sealed.provider_id == kms_seal::PROVIDER_PBKDF2_V1 {
            let prov = Pbkdf2SealProvider::new(p_bytes, kms_seal::PBKDF2_MIN_ITERATIONS)?;
            return Ok(prov.unseal_mek(sealed, UnsealInput::Passphrase(p_bytes))?);
        }
        let prov = Argon2idSealProvider::new(p_bytes)?;
        return Ok(prov.unseal_mek(sealed, UnsealInput::Passphrase(p_bytes))?);
    }
    if tpm {
        #[cfg(all(target_os = "linux", feature = "tpm2"))]
        {
            let prov = kms_seal::linux_tpm2::Tpm2SealProvider::new(
                tpm_tcti,
                kms_seal::linux_tpm2::TpmPcrPolicyMode::default(),
            );
            return Ok(prov.unseal_mek(sealed, UnsealInput::Hardware)?);
        }
        #[cfg(not(all(target_os = "linux", feature = "tpm2")))]
        {
            let _ = tpm_tcti;
            return Err("TPM 2.0 support not compiled into this binary".into());
        }
    }
    Err("provide --shamir-shares-stdin/--shamir-shares-file, --passphrase-stdin/--passphrase-file, or --tpm".into())
}

#[derive(Debug, Subcommand)]
enum RecipientCmd {
    Generate {
        #[arg(long)]
        alg: String,
        #[arg(long)]
        key_file: PathBuf,
        #[arg(long)]
        public_key_file: PathBuf,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
        #[arg(long, conflicts_with = "passphrase_file")]
        passphrase_stdin: bool,
    },
    /// Import a compatible private key streamed by an external custody system.
    Import {
        #[arg(long)]
        key_file: PathBuf,
        #[arg(long)]
        public_key_file: PathBuf,
        #[arg(long)]
        passphrase_file: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum BackupEvidenceCmd {
    Prepare {
        #[arg(long)]
        receipt_file: PathBuf,
        #[arg(long)]
        output: PathBuf,
        /// Confirm that the independently restored daemon passed the recovery checks.
        #[arg(long, required = true)]
        confirm_drill_passed: bool,
    },
    Submit {
        #[arg(long)]
        evidence_file: PathBuf,
        #[arg(long)]
        signature_file: PathBuf,
        #[command(flatten)]
        step_up: StepUpInput,
    },
}

#[derive(Debug, Subcommand)]
enum RecoveryCmd {
    Status,
    Rollback,
    Resume {
        /// Required when resuming an archive restore or extraction.
        #[arg(long)]
        backup_identity_file: Option<PathBuf>,
        #[arg(long)]
        audit_hmac_key_file: Option<PathBuf>,
        #[arg(long)]
        shamir_shares_file: Option<PathBuf>,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
        #[arg(long)]
        tpm: bool,
        #[arg(long, requires = "tpm")]
        tpm_tcti: Option<String>,
    },
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    run().await.map_err(|err| {
        if let Some(sdk) = err.downcast_ref::<kms_sdk::SdkError>() {
            return match sdk {
                kms_sdk::SdkError::OutcomeUnknown { .. } => format!("{sdk}. Reconcile the trace and resource before resubmitting. Obtain a fresh approval if this request carried a proof or step-up token.").into(),
                kms_sdk::SdkError::OperationFailed { mutation, credential, .. } => {
                    let next = if *mutation == kms_sdk::MutationState::NotApplied {
                        "The primary operation did not apply."
                    } else {
                        "Reconcile the trace and current resource state before resubmitting."
                    };
                    let approval = if *credential == kms_sdk::CredentialState::Unused {
                        ""
                    } else {
                        " Obtain a fresh approval if another attempt is needed."
                    };
                    format!("{sdk}. {next}{approval}").into()
                }
                kms_sdk::SdkError::Remote { .. } => format!("request rejected: {sdk}").into(),
                kms_sdk::SdkError::Io(_) | kms_sdk::SdkError::Timeout => format!("request unsent: {sdk}").into(),
                _ => err,
            };
        }
        err
    })
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    let client_for = || {
        let client = match &cli.socket {
            Some(path) => KmsClient::with_socket(path.clone()),
            None => KmsClient::connect_local(),
        };
        #[cfg(unix)]
        let client = match cli.unix_server_uid {
            Some(uid) => client.with_unix_server_uid(uid),
            None => client,
        };
        #[cfg(target_os = "windows")]
        let client = match &cli.windows_server_sid {
            Some(sid) => client.with_windows_server_sid(sid.clone()),
            None => client,
        };
        client
    };
    let Some(cmd) = cli.cmd else {
        println!(
            "kms-cli api={}. Run with --help for options.",
            kms_sdk::SDK_API_VERSION
        );
        return Ok(());
    };

    match cmd {
        Commands::Info => {
            println!(
                "kms-cli api={} platform={} fips={}",
                kms_sdk::SDK_API_VERSION,
                kms_os::platform_name(),
                kms_core::is_fips_mode()
            );
        }
        Commands::Status => {
            let client = client_for();
            let res = client.health().await?;
            println!("{}", serde_json::to_string_pretty(&res)?);
            if res["lifecycle"] != "unsealed" {
                return Err("KMS is unavailable".into());
            }
        }
        Commands::Init {
            data_dir,
            audit_dir,
            threshold,
            shares,
            shares_output_file,
            pqc_preset,
            passphrase_stdin,
            passphrase_file,
            tpm,
            tpm_tcti,
            audit_hmac_key_file,
        } => {
            harden_process_memory_and_dumps()?;
            let quoted = format!("\"{pqc_preset}\"");
            let _: PqcPreset = serde_json::from_str(&quoted)
                .map_err(|_| format!("invalid pqc_preset `{pqc_preset}`"))?;

            if usize::from(passphrase_stdin)
                + usize::from(passphrase_file.is_some())
                + usize::from(tpm)
                > 1
                || (tpm_tcti.is_some() && !tpm)
            {
                return Err("choose one primary seal provider".into());
            }
            let audit_hmac_key = load_audit_hmac_key(audit_hmac_key_file.as_deref())?;
            let lock = recovery::lock_target(&data_dir)?;
            lock.require_clean()?;
            kms_audit::prepare_audit_directory(&audit_dir)?;

            let shares_output =
                recovery::shares_output_path(&shares_output_file, lock.dir(), &audit_dir)?;
            let uuid = Uuid::new_v4();
            let mek = random_locked::<32>(true)?;
            let shamir = ShamirSealProvider::new(threshold, shares)?;
            let (shamir_sealed, envelopes) = shamir.seal_and_split(uuid, &mek)?;

            let primary_sealed = if let Some(pass) =
                read_passphrase(passphrase_stdin, passphrase_file.as_deref())?
            {
                let p_bytes = pass.as_bytes();
                if kms_core::is_fips_mode() {
                    let prov = Pbkdf2SealProvider::new(p_bytes, kms_seal::PBKDF2_MIN_ITERATIONS)?;
                    prov.seal_mek(uuid, &mek)?
                } else {
                    let prov = Argon2idSealProvider::new(p_bytes)?;
                    prov.seal_mek(uuid, &mek)?
                }
            } else if tpm {
                #[cfg(all(target_os = "linux", feature = "tpm2"))]
                {
                    let prov = kms_seal::linux_tpm2::Tpm2SealProvider::new(
                        tpm_tcti,
                        kms_seal::linux_tpm2::TpmPcrPolicyMode::default(),
                    );
                    prov.seal_mek(uuid, &mek)?
                }
                #[cfg(not(all(target_os = "linux", feature = "tpm2")))]
                {
                    let _ = tpm_tcti;
                    return Err("TPM 2.0 support not compiled into this binary".into());
                }
            } else {
                shamir_sealed.clone()
            };

            let mut op = Install::begin(
                lock,
                uuid,
                Kind::Init,
                Some(&audit_dir),
                audit_hmac_key.is_some(),
                false,
            )?;
            let ready = (|| -> Result<_, Box<dyn std::error::Error>> {
                recovery::stage_init(&op, &mek, &primary_sealed, &shamir_sealed, &pqc_preset)?;
                let audit = recovery::open_audit(&audit_dir, uuid, audit_hmac_key.as_deref())?;
                op.prepare()?;
                let mut output = Zeroizing::new(Vec::new());
                for share in &envelopes {
                    writeln!(output, "{}", share.as_str())?;
                }
                kms_os::offline::create_private(&shares_output, output.as_slice())?;
                Ok(audit)
            })();
            let audit = match ready {
                Ok(audit) => audit,
                Err(err) => return Err(recovery::rollback_error(op, err)),
            };
            let keys = derive_mek_subkeys(&mek, uuid.as_bytes())?;
            op.publish(|target| recovery::verify_target(target, keys, uuid, None))
                .map_err(|e| format!("initialization publication requires recovery: {e}"))?;
            recovery::finish_audited(op, &audit, audit_hmac_key.as_deref())
                .await
                .map_err(|e| {
                    format!("instance published, audit or cleanup reconciliation required: {e}")
                })?;
            writeln!(
                std::io::stdout().lock(),
                "Initialized instance_uuid={uuid} provider={}",
                primary_sealed.provider_id
            )
            .map_err(|e| {
                format!("instance {uuid} initialized, could not write the confirmation: {e}")
            })?;
        }
        Commands::Unseal {
            shamir_shares_stdin,
            shamir_shares_file,
            passphrase_stdin,
            passphrase_file,
            hardware,
        } => {
            harden_process_memory_and_dumps()?;
            if usize::from(shamir_shares_stdin)
                + usize::from(shamir_shares_file.is_some())
                + usize::from(passphrase_stdin)
                + usize::from(passphrase_file.is_some())
                + usize::from(hardware)
                != 1
            {
                return Err("choose one unseal credential source".into());
            }
            let raw_shares =
                read_shamir_shares(shamir_shares_stdin, shamir_shares_file.as_deref())?;
            let shares = raw_shares.as_ref().map(|s| {
                s.split(',')
                    .map(str::trim)
                    .filter(|p| !p.is_empty())
                    .collect::<Vec<_>>()
            });
            let pass = read_passphrase(passphrase_stdin, passphrase_file.as_deref())?;
            let client = client_for();
            let res = client
                .unseal(
                    shares.as_deref(),
                    pass.as_ref().map(|password| password.as_str()),
                    hardware,
                )
                .await?;
            println!("{}", serde_json::to_string_pretty(&res)?);
        }
        Commands::Seal(step_up) => {
            let client = client_for();
            let token = step_up.read()?;
            let res = client.seal(token.as_deref().map(String::as_str)).await?;
            println!("{}", serde_json::to_string_pretty(&res)?);
        }
        Commands::Backup {
            output,
            identity_output_file,
            step_up,
        } => {
            if let Some(path) = &identity_output_file {
                match path.symlink_metadata() {
                    Ok(_) => return Err("backup identity output already exists".into()),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error.into()),
                }
            }
            let client = client_for();
            let token = step_up.read()?;
            let res = client
                .backup(
                    &output.display().to_string(),
                    token.as_deref().map(String::as_str),
                )
                .await?;
            println!("{}", serde_json::to_string_pretty(&res)?);
            if let Some(path) = identity_output_file {
                let identity: BackupIdentity = serde_json::from_value(res["identity"].clone())
                    .map_err(|_| "backup completed but returned an invalid backup identity")?;
                kms_os::offline::create_private(&path, &serde_json::to_vec(&identity)?)
                    .map_err(|error| format!("backup completed but the backup identity file was not acknowledged: {error}"))?;
            }
        }
        Commands::BackupEvidence { sub } => match sub {
            BackupEvidenceCmd::Prepare {
                receipt_file,
                output,
                confirm_drill_passed,
            } => {
                if !confirm_drill_passed {
                    return Err("confirm the independent recovery drill passed".into());
                }
                let receipt = read_capped_string(
                    open_verified_private_file(&receipt_file)?,
                    MAX_RECOVERY_EVIDENCE_BYTES as u64,
                    "recovery receipt",
                )?;
                let evidence = RecoveryEvidence {
                    receipt: serde_json::from_str(&receipt)?,
                    verified_at_unix: kms_os::unix_now_secs(),
                };
                kms_os::offline::create_private(&output, &evidence.encode()?)?;
            }
            BackupEvidenceCmd::Submit {
                evidence_file,
                signature_file,
                step_up,
            } => {
                let mut payload = Vec::new();
                open_verified_private_file(&evidence_file)?
                    .take(MAX_RECOVERY_EVIDENCE_BYTES as u64)
                    .read_to_end(&mut payload)?;
                RecoveryEvidence::decode(&payload)?;
                let signature = read_capped_string(
                    open_verified_private_file(&signature_file)?,
                    MAX_RECOVERY_EVIDENCE_BYTES as u64,
                    "recovery signature",
                )?;
                let token = step_up.read()?;
                let result = client_for()
                    .record_backup_recovery(
                        &payload,
                        &B64.decode(signature.trim())?,
                        token.as_deref().map(String::as_str),
                    )
                    .await?;
                println!("{}", serde_json::to_string_pretty(&result)?);
            }
        },
        Commands::Audit { sub } => match sub {
            AuditCmd::Verify {
                dir,
                instance_uuid,
                expected_tip,
                checkpoint_seq,
                checkpoint_hash,
                audit_hmac_key_file,
            } => {
                let hmac_key = load_audit_hmac_key(audit_hmac_key_file.as_deref())?;
                let tip = match (
                    hmac_key.as_deref(),
                    checkpoint_seq.zip(checkpoint_hash.as_deref()),
                ) {
                    (Some(key), Some((seq, hash))) => {
                        verify_audit_dir_with_checkpoint_and_hmac_key(
                            &dir,
                            instance_uuid,
                            seq,
                            hash,
                            key,
                        )?
                    }
                    (None, Some((seq, hash))) => {
                        verify_audit_dir_with_checkpoint(&dir, instance_uuid, seq, hash)?
                    }
                    (Some(key), None) => verify_audit_dir_with_hmac_key(
                        &dir,
                        instance_uuid,
                        expected_tip.as_deref(),
                        key,
                    )?,
                    (None, None) => verify_audit_dir(&dir, instance_uuid, expected_tip.as_deref())?,
                };
                println!(
                    "VERIFIED: segments={} records={} tip_seq={} tip_hash={}",
                    tip.segment_count, tip.total_records, tip.tip_seq, tip.tip_hash
                );
            }
            AuditCmd::Reconcile {
                dir,
                instance_uuid,
                trace_id,
                principal,
                peer,
                action,
                resource,
                expected_tip,
                checkpoint_seq,
                checkpoint_hash,
                audit_hmac_key_file,
            } => {
                let hmac_key = load_audit_hmac_key(audit_hmac_key_file.as_deref())?;
                let evidence = kms_audit::verify::reconcile_trace(
                    &dir,
                    instance_uuid,
                    hmac_key.as_deref(),
                    expected_tip.as_deref(),
                    checkpoint_seq.zip(checkpoint_hash.as_deref()),
                    kms_audit::verify::TraceQuery {
                        trace_id: &trace_id,
                        principal: &principal,
                        peer: &peer,
                        action: &action,
                        resource: &resource,
                    },
                )?;
                println!("{}", serde_json::to_string_pretty(&evidence)?);
            }
        },
        Commands::Policy { sub } => match sub {
            PolicyCmd::List(step_up) => {
                let client = client_for();
                let token = step_up.read()?;
                let res = client
                    .policy_list(token.as_deref().map(String::as_str))
                    .await?;
                println!("{}", serde_json::to_string_pretty(&res)?);
            }
            PolicyCmd::Apply { dir, step_up } => {
                let mut tomls = Vec::new();
                for entry in std::fs::read_dir(&dir)? {
                    let p = entry?.path();
                    if p.extension().and_then(|e| e.to_str()) == Some("toml") {
                        tomls.push(std::fs::read_to_string(&p)?);
                    }
                }
                let client = client_for();
                let token = step_up.read()?;
                let res = client
                    .policy_apply(tomls, token.as_deref().map(String::as_str))
                    .await?;
                println!("{}", serde_json::to_string_pretty(&res)?);
            }
            PolicyCmd::Eval {
                policy_dir,
                principal,
                transport,
                action,
                resource,
                ctx,
                step_up,
            } => {
                let mut docs = Vec::new();
                for entry in std::fs::read_dir(&policy_dir)? {
                    let p = entry?.path();
                    if p.extension().and_then(|e| e.to_str()) == Some("toml") {
                        docs.push(PolicyDoc::from_toml_str(&std::fs::read_to_string(&p)?)?);
                    }
                }
                if !docs.is_empty() {
                    validate_policy_set(&docs)?;
                }
                let map = parse_ctx(&ctx)?.0;
                let d = evaluate_policies(
                    &docs,
                    &EvalRequest {
                        principal: &principal,
                        transport: &transport,
                        action: &action,
                        resource: &resource,
                        encryption_context: &map,
                        has_step_up: step_up,
                    },
                );
                println!(
                    "DECISION={} matched_rule={:?} step_up_required={} reason={}",
                    if d.allowed { "ALLOW" } else { "DENY" },
                    d.matched_rule,
                    d.step_up_required,
                    d.reason
                );
                if !d.allowed {
                    std::process::exit(1);
                }
            }
        },
        Commands::Key { sub } => {
            let client = client_for();
            match sub {
                KeyCmd::Create {
                    path,
                    alg,
                    usage,
                    step_up,
                } => {
                    let token = step_up.read()?;
                    let res = client
                        .create_key(&path, &alg, &usage, token.as_deref().map(String::as_str))
                        .await?;
                    println!("{}", serde_json::to_string_pretty(&res)?);
                }
                KeyCmd::List { search, page } => {
                    let res = client
                        .list_keys(search.as_deref(), page.page_size, page.cursor.as_deref())
                        .await?;
                    println!("{}", serde_json::to_string_pretty(&res)?);
                }
                KeyCmd::Describe { alias, step_up } => {
                    let token = step_up.read()?;
                    let res = client
                        .describe_key(&alias, token.as_deref().map(String::as_str))
                        .await?;
                    println!("{}", serde_json::to_string_pretty(&res)?);
                }
                KeyCmd::Usage { alias, step_up } => {
                    let token = step_up.read()?;
                    let res = client
                        .get_usage(&alias, token.as_deref().map(String::as_str))
                        .await?;
                    println!("{}", serde_json::to_string_pretty(&res)?);
                }
                KeyCmd::Pubkey {
                    alias,
                    version,
                    out,
                    step_up,
                } => {
                    let token = step_up.read()?;
                    let res = client
                        .get_public_key(&alias, version, token.as_deref().map(String::as_str))
                        .await?;
                    if let Some(path) = out {
                        write_file_0600_atomic(
                            &path,
                            format!("{}\n", res.public_key_b64).as_bytes(),
                        )?;
                    }
                    println!("{}", serde_json::to_string_pretty(&res)?);
                }
                KeyCmd::Rotate {
                    alias,
                    expected_active_version,
                    step_up,
                } => {
                    let token = step_up.read()?;
                    let res = client
                        .rotate_key(
                            &alias,
                            expected_active_version,
                            None,
                            token.as_deref().map(String::as_str),
                        )
                        .await?;
                    println!("{}", serde_json::to_string_pretty(&res)?);
                }
                KeyCmd::Enable {
                    alias,
                    version,
                    step_up,
                } => {
                    let token = step_up.read()?;
                    let res = client
                        .update_key_state(
                            &serde_json::json!({
                                "key_ref": alias, "version": version, "state": "Enabled"
                            }),
                            token.as_deref().map(String::as_str),
                        )
                        .await?;
                    println!("{}", serde_json::to_string_pretty(&res)?);
                }
                KeyCmd::Retire {
                    alias,
                    version,
                    step_up,
                } => {
                    let token = step_up.read()?;
                    let res = client
                        .update_key_state(
                            &serde_json::json!({
                                "key_ref": alias, "version": version, "state": "RetiredDecryptOnly"
                            }),
                            token.as_deref().map(String::as_str),
                        )
                        .await?;
                    println!("{}", serde_json::to_string_pretty(&res)?);
                }
                KeyCmd::Disable {
                    alias,
                    version,
                    allow_active,
                    step_up_token_file,
                    step_up_token_stdin,
                } => {
                    let step_up_token =
                        read_step_up_token(step_up_token_stdin, step_up_token_file.as_deref())?;
                    let res = client
                        .update_key_state(
                            &serde_json::json!({
                                "key_ref": alias,
                                "version": version,
                                "state": "Disabled",
                                "allow_active": allow_active,
                            }),
                            step_up_token.as_ref().map(|token| token.as_str()),
                        )
                        .await?;
                    println!("{}", serde_json::to_string_pretty(&res)?);
                }
                KeyCmd::Delete {
                    alias,
                    version,
                    window_secs,
                    force_with_approval,
                    allow_active,
                    step_up_token_file,
                    step_up_token_stdin,
                } => {
                    let step_up_token =
                        read_step_up_token(step_up_token_stdin, step_up_token_file.as_deref())?;
                    let res = client
                        .update_key_state(
                            &serde_json::json!({
                                "key_ref": alias,
                                "version": version,
                                "state": "PendingDeletion",
                                "deletion_window_secs": window_secs,
                                "force_with_approval": force_with_approval,
                                "allow_active": allow_active,
                            }),
                            step_up_token.as_ref().map(|token| token.as_str()),
                        )
                        .await?;
                    println!("{}", serde_json::to_string_pretty(&res)?);
                }
                KeyCmd::Destroy {
                    alias,
                    version,
                    emergency_destroy,
                    step_up_token_file,
                    step_up_token_stdin,
                } => {
                    let step_up_token =
                        read_step_up_token(step_up_token_stdin, step_up_token_file.as_deref())?;
                    let res = client
                        .update_key_state(
                            &serde_json::json!({
                                "key_ref": alias,
                                "version": version,
                                "state": "Destroyed",
                                "emergency_destroy": emergency_destroy,
                            }),
                            step_up_token.as_ref().map(|token| token.as_str()),
                        )
                        .await?;
                    println!("{}", serde_json::to_string_pretty(&res)?);
                }
                KeyCmd::Encrypt {
                    alias,
                    input,
                    ctx,
                    step_up,
                } => {
                    let token = step_up.read()?;
                    let data = read_capped_bytes(
                        std::fs::File::open(input)?,
                        MAX_CIPHERTEXT_LEN as u64,
                        "plaintext file",
                    )?;
                    let env = client
                        .encrypt(
                            &alias,
                            &data,
                            &parse_ctx(&ctx)?,
                            token.as_deref().map(String::as_str),
                        )
                        .await?;
                    println!("{}", B64.encode(env));
                }
                KeyCmd::Decrypt {
                    envelope,
                    ctx,
                    step_up,
                } => {
                    let token = step_up.read()?;
                    harden_process_memory_and_dumps()?;
                    let env = envelope.read()?;
                    let pt = client
                        .decrypt(
                            &env,
                            &parse_ctx(&ctx)?,
                            token.as_deref().map(String::as_str),
                        )
                        .await?;
                    std::io::stdout().write_all(pt.as_slice())?;
                }
                KeyCmd::ReEncrypt {
                    envelope,
                    dest,
                    source_ctx,
                    dest_ctx,
                    step_up_token_files,
                } => {
                    if step_up_token_files.len() > 2 {
                        return Err("re-encryption accepts at most two step-up token files".into());
                    }
                    let tokens = step_up_token_files
                        .iter()
                        .map(|path| read_step_up_token(false, Some(path)))
                        .collect::<Result<Vec<_>, _>>()?;
                    let tokens: Vec<_> = tokens
                        .iter()
                        .flatten()
                        .map(|token| token.as_str())
                        .collect();
                    let env = envelope.read()?;
                    let re = client
                        .re_encrypt(
                            &env,
                            &parse_ctx(&source_ctx)?,
                            &dest,
                            &parse_ctx(&dest_ctx)?,
                            &tokens,
                        )
                        .await?;
                    println!("{}", B64.encode(re));
                }
                KeyCmd::GenDek {
                    alias,
                    ctx,
                    step_up,
                } => {
                    let token = step_up.read()?;
                    harden_process_memory_and_dumps()?;
                    let (dek, wrapped) = client
                        .generate_data_key(
                            &alias,
                            &parse_ctx(&ctx)?,
                            token.as_deref().map(String::as_str),
                        )
                        .await?;
                    #[derive(serde::Serialize)]
                    struct Output<'a> {
                        plaintext_dek_b64: Base64Ref<'a>,
                        wrapped_dek_b64: Base64Ref<'a>,
                    }
                    write_secret_output(
                        &Output {
                            plaintext_dek_b64: Base64Ref(dek.as_slice()),
                            wrapped_dek_b64: Base64Ref(&wrapped),
                        },
                        true,
                    )?;
                }
                KeyCmd::Sign {
                    alias,
                    message_b64,
                    step_up_token_file,
                    step_up_token_stdin,
                } => {
                    let step_up_token =
                        read_step_up_token(step_up_token_stdin, step_up_token_file.as_deref())?;
                    let message_b64 = Zeroizing::new(message_b64);
                    let msg = b64_decode_zeroizing(message_b64.trim())?;
                    let (sig, ver) = client
                        .sign(
                            &alias,
                            &msg,
                            step_up_token.as_ref().map(|token| token.as_str()),
                        )
                        .await?;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "signature_b64": B64.encode(sig),
                            "key_version": ver,
                        }))?
                    );
                }
                KeyCmd::Verify {
                    alias,
                    version,
                    message_b64,
                    signature_b64,
                    step_up,
                } => {
                    let token = step_up.read()?;
                    let message_b64 = Zeroizing::new(message_b64);
                    let msg = b64_decode_zeroizing(message_b64.trim())?;
                    let sig = B64.decode(signature_b64.trim())?;
                    let ok = client
                        .verify(
                            &alias,
                            version,
                            &msg,
                            &sig,
                            token.as_deref().map(String::as_str),
                        )
                        .await?;
                    println!("{}", serde_json::json!({ "valid": ok }));
                    if !ok {
                        std::process::exit(1);
                    }
                }
                KeyCmd::Mac {
                    alias,
                    message_b64,
                    step_up,
                } => {
                    let token = step_up.read()?;
                    let message_b64 = Zeroizing::new(message_b64);
                    let msg = b64_decode_zeroizing(message_b64.trim())?;
                    let (tag, ver) = client
                        .mac_generate(&alias, &msg, token.as_deref().map(String::as_str))
                        .await?;
                    println!(
                        "{}",
                        serde_json::json!({ "mac_b64": B64.encode(tag), "key_version": ver })
                    );
                }
                KeyCmd::Derive {
                    alias,
                    info_b64,
                    out_len,
                    step_up,
                } => {
                    let token = step_up.read()?;
                    harden_process_memory_and_dumps()?;
                    let info_b64 = Zeroizing::new(info_b64);
                    let info = b64_decode_zeroizing(info_b64.trim())?;
                    let (dk, ver) = client
                        .derive_key(&alias, &info, out_len, token.as_deref().map(String::as_str))
                        .await?;
                    #[derive(serde::Serialize)]
                    struct Output<'a> {
                        derived_key_b64: Base64Ref<'a>,
                        key_version: u32,
                    }
                    write_secret_output(
                        &Output {
                            derived_key_b64: Base64Ref(dk.as_slice()),
                            key_version: ver,
                        },
                        false,
                    )?;
                }
                KeyCmd::Encap { alias, step_up } => {
                    let token = step_up.read()?;
                    let (ct, ss, ver) = client
                        .encapsulate(&alias, token.as_deref().map(String::as_str))
                        .await?;
                    #[derive(serde::Serialize)]
                    struct Output<'a> {
                        kem_ciphertext_b64: Base64Ref<'a>,
                        shared_secret_b64: Base64Ref<'a>,
                        key_version: u32,
                    }
                    write_secret_output(
                        &Output {
                            kem_ciphertext_b64: Base64Ref(&ct),
                            shared_secret_b64: Base64Ref(ss.as_slice()),
                            key_version: ver,
                        },
                        false,
                    )?;
                }
                KeyCmd::Decap {
                    alias,
                    version,
                    ciphertext_b64,
                    step_up,
                } => {
                    let token = step_up.read()?;
                    let ct = B64.decode(ciphertext_b64.trim())?;
                    let ss = client
                        .decapsulate(&alias, version, &ct, token.as_deref().map(String::as_str))
                        .await?;
                    #[derive(serde::Serialize)]
                    struct Output<'a> {
                        shared_secret_b64: Base64Ref<'a>,
                    }
                    write_secret_output(
                        &Output {
                            shared_secret_b64: Base64Ref(ss.as_slice()),
                        },
                        false,
                    )?;
                }
            }
        }
        Commands::Kv { sub } => {
            let client = client_for();
            match sub {
                KvCmd::Put {
                    path,
                    value_stdin,
                    file,
                    step_up,
                } => {
                    let token = step_up.read()?;
                    harden_process_memory_and_dumps()?;
                    let val = if value_stdin {
                        read_capped_bytes(
                            std::io::stdin().lock(),
                            MAX_RPC_REQUEST_BYTES as u64,
                            "KV value",
                        )?
                    } else if let Some(p) = file {
                        read_capped_bytes(
                            std::fs::File::open(p)?,
                            MAX_RPC_REQUEST_BYTES as u64,
                            "KV value",
                        )?
                    } else {
                        return Err("pass --value-stdin or --file <path>".into());
                    };
                    let res = client
                        .kv_put(&path, val.as_slice(), token.as_deref().map(String::as_str))
                        .await?;
                    println!("{}", serde_json::to_string_pretty(&res)?);
                }
                KvCmd::Get {
                    path,
                    version,
                    step_up,
                } => {
                    let token = step_up.read()?;
                    harden_process_memory_and_dumps()?;
                    let val = client
                        .kv_get_version(&path, version, token.as_deref().map(String::as_str))
                        .await?;
                    std::io::stdout().write_all(val.as_slice())?;
                }
                KvCmd::List(page) => {
                    let res = client
                        .kv_list(page.page_size, page.cursor.as_deref())
                        .await?;
                    println!("{}", serde_json::to_string_pretty(&res)?);
                }
                KvCmd::Delete { path, step_up } => {
                    let token = step_up.read()?;
                    let res = client
                        .kv_delete(&path, token.as_deref().map(String::as_str))
                        .await?;
                    println!("{}", serde_json::to_string_pretty(&res)?);
                }
            }
        }
        Commands::PqcPreset { sub } => {
            let client = client_for();
            let result = match sub {
                PresetCmd::Get(step_up) => {
                    let token = step_up.read()?;
                    client
                        .get_pqc_preset(token.as_deref().map(String::as_str))
                        .await?
                }
                PresetCmd::Set { preset, step_up } => {
                    let token = step_up.read()?;
                    client
                        .set_pqc_preset(&preset, token.as_deref().map(String::as_str))
                        .await?
                }
            };
            println!("{}", serde_json::to_string_pretty(&result)?);
        }
        Commands::Lease { sub } => {
            let client = client_for();
            match sub {
                LeaseCmd::List(step_up) => {
                    let token = step_up.read()?;
                    let res = client
                        .list_leases(token.as_deref().map(String::as_str))
                        .await?;
                    println!("{}", serde_json::to_string_pretty(&res)?);
                }
                LeaseCmd::Revoke { principal, step_up } => {
                    let token = step_up.read()?;
                    let res = client
                        .revoke_lease(&principal, token.as_deref().map(String::as_str))
                        .await?;
                    println!("{}", serde_json::to_string_pretty(&res)?);
                }
                LeaseCmd::RevokeHash { hash, step_up } => {
                    let token = step_up.read()?;
                    let res = client
                        .revoke_lease_hash(&hash, token.as_deref().map(String::as_str))
                        .await?;
                    println!("{}", serde_json::to_string_pretty(&res)?);
                }
                LeaseCmd::IssueStepUp {
                    action,
                    resource,
                    approval_file,
                    approval_stdin,
                    token_output_file,
                } => {
                    harden_process_memory_and_dumps()?;
                    let input = read_secret_text(
                        approval_stdin,
                        approval_file.as_deref(),
                        MAX_APPROVAL_BYTES,
                        "step-up approval",
                    )?
                    .ok_or("a protected step-up approval is required")?;
                    let approval: ApprovalInput = serde_json::from_str(&input)
                        .map_err(|_| "invalid step-up approval JSON")?;
                    drop(input);
                    match token_output_file.symlink_metadata() {
                        Ok(_) => return Err("step-up token output already exists".into()),
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                        Err(e) => return Err(e.into()),
                    }
                    let issued = client
                        .issue_step_up_with_approval(
                            &action,
                            &resource,
                            approval.approver_principal.as_str(),
                            approval.approval_nonce.as_str(),
                            approval.approval_expires_at_unix,
                            approval.approval_mac_hex.as_str(),
                        )
                        .await?;
                    drop(approval);
                    kms_os::offline::create_private(&token_output_file, issued.token.as_bytes())
                        .map_err(|e| format!(
                            "token delivery failed after issuance (approval {}, trace {}). Obtain a fresh approval. {e}",
                            issued.approval_id, issued.trace_id
                        ))?;
                    println!(
                        "{}",
                        serde_json::json!({
                            "trace_id": issued.trace_id,
                            "approval_id": issued.approval_id,
                            "expires_at_unix": issued.expires_at_unix,
                        })
                    );
                }
            }
        }
        Commands::Restore {
            input,
            backup_identity_file,
            audit_dir,
            target_dir,
            shamir_shares_stdin,
            shamir_shares_file,
            passphrase_stdin,
            passphrase_file,
            tpm,
            tpm_tcti,
            audit_hmac_key_file,
            verify_signing_pubkey,
            verify_signing_alg,
            recipient_key_file,
            recipient_passphrase_file,
            recipient_passphrase_stdin,
            shamir_escrow_file,
            recovery_receipt_output_file,
            force,
        } => {
            harden_process_memory_and_dumps()?;
            if let Some(path) = &recovery_receipt_output_file {
                match path.symlink_metadata() {
                    Ok(_) => return Err("recovery receipt output already exists".into()),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error.into()),
                }
            }
            if !matches!(
                target_dir.components().next_back(),
                Some(Component::Normal(_))
            ) {
                return Err("target-dir must end in a normal directory name".into());
            }
            if usize::from(shamir_shares_stdin)
                + usize::from(passphrase_stdin)
                + usize::from(recipient_passphrase_stdin)
                > 1
            {
                return Err("only one credential source can use stdin".into());
            }
            let shamir_count =
                usize::from(shamir_shares_stdin) + usize::from(shamir_shares_file.is_some());
            if shamir_count
                + usize::from(passphrase_stdin)
                + usize::from(passphrase_file.is_some())
                + usize::from(tpm)
                != 1
                || (shamir_escrow_file.is_some() && shamir_count != 1)
                || (tpm_tcti.is_some() && !tpm)
            {
                return Err("choose one MEK recovery method and one input source".into());
            }
            let audit_key = load_audit_hmac_key(audit_hmac_key_file.as_deref())?;
            let pin = verify_signing_pubkey
                .map(|path| -> Result<_, Box<dyn std::error::Error>> {
                    let alg = AlgId::parse_name(&verify_signing_alg)
                        .ok_or("unknown signing algorithm")?;
                    let text =
                        read_capped_string(std::fs::File::open(path)?, 32 * 1024, "signing pin")?;
                    Ok((alg, B64.decode(text.trim())?))
                })
                .transpose()?;
            let identity = recovery::read_backup_identity(&backup_identity_file)?;
            let reader = BackupReader::open(
                &input,
                pin.as_ref().map(|(alg, key)| (*alg, key.as_slice())),
            )?;
            reader.verify_identity(&identity)?;
            let manifest = reader.manifest();
            let is_recipient = manifest.backup_mode == BACKUP_MODE_PQ_HPKE;
            if is_recipient != recipient_key_file.is_some()
                || is_recipient
                    != (recipient_passphrase_file.is_some() || recipient_passphrase_stdin)
            {
                return Err("recipient backups require a protected recipient key and its passphrase, while seed backups accept neither".into());
            }
            if manifest.audit_hmac_enabled && audit_key.is_none() {
                return Err("backup requires its audit HMAC key".into());
            }
            let sealed: SealedMekFile = serde_json::from_slice(reader.sealed_mek())?;
            sealed.validate_header()?;
            if sealed.instance_uuid != manifest.instance_uuid {
                return Err("backup seal instance mismatch".into());
            }
            let escrow = shamir_escrow_file
                .as_deref()
                .map(recovery::read_seal)
                .transpose()?;
            if let Some(escrow) = &escrow
                && (escrow.instance_uuid != sealed.instance_uuid
                    || escrow.provider_id != kms_seal::PROVIDER_SHAMIR_V1)
            {
                return Err("escrow instance or provider mismatch".into());
            }
            let shares = read_shamir_shares(shamir_shares_stdin, shamir_shares_file.as_deref())?;
            let pass = read_passphrase(passphrase_stdin, passphrase_file.as_deref())?;
            let mek = unseal_sealed_file(
                escrow.as_ref().unwrap_or(&sealed),
                shares.as_deref().map(String::as_str),
                pass.as_ref(),
                tpm,
                tpm_tcti,
            )?;
            sealed.verify_mek(&mek)?;
            let secret = match recipient_key_file {
                Some(path) => {
                    let pass = read_passphrase(
                        recipient_passphrase_stdin,
                        recipient_passphrase_file.as_deref(),
                    )?
                    .ok_or("recipient passphrase required")?;
                    Some(recipient::load(
                        &path,
                        &pass,
                        manifest.recipient_kem_alg.as_deref(),
                    )?)
                }
                None => None,
            };
            let uuid = manifest.instance_uuid;
            let lock = recovery::lock_target(&target_dir)?;
            let mut op = Install::begin(
                lock,
                uuid,
                Kind::Restore {
                    backup: identity.clone(),
                },
                Some(&audit_dir),
                audit_key.is_some(),
                force,
            )?;
            let ready = (|| -> Result<_, Box<dyn std::error::Error>> {
                recovery::audit_check(&op, audit_key.as_deref())?;
                let audit = recovery::open_audit(&audit_dir, uuid, audit_key.as_deref())?;
                recovery::audit_check(&op, audit_key.as_deref())?;
                let keys = derive_mek_subkeys(&mek, uuid.as_bytes())?;
                drop(reader.stage_verified(&op, keys, secret.as_ref())?);
                if let Some(escrow) = &escrow {
                    recovery::keep_original(&sealed, escrow, &op.stage())?;
                }
                op.prepare()?;
                Ok(audit)
            })();
            let audit = match ready {
                Ok(audit) => audit,
                Err(err)
                    if matches!(
                        err.downcast_ref::<StoreError>(),
                        Some(StoreError::SchemaMismatch { .. })
                    ) =>
                {
                    return Err(err);
                }
                Err(err) => return Err(recovery::rollback_error(op, err)),
            };
            let keys = derive_mek_subkeys(&mek, uuid.as_bytes())?;
            let restore_generation = op.journal().id;
            op.publish(|target| {
                recovery::verify_target(target, keys, uuid, Some(restore_generation))
            })
            .map_err(|e| format!("restore publication requires recovery: {e}"))?;
            recovery::finish_audited(op, &audit, audit_key.as_deref())
                .await
                .map_err(|e| {
                    format!("restore published, audit or cleanup reconciliation required: {e}")
                })?;
            if let Some(path) = recovery_receipt_output_file {
                let receipt = RecoveryReceipt {
                    backup: identity,
                    restore_id: restore_generation,
                };
                kms_os::offline::create_private(&path, &serde_json::to_vec(&receipt)?)
                    .map_err(|error| format!("restore completed but the recovery receipt was not acknowledged: {error}"))?;
            }
            writeln!(
                std::io::stdout().lock(),
                "RESTORE VERIFIED for instance_uuid={uuid} audit_seq={}",
                manifest.audit_seq
            )
            .map_err(|e| {
                format!("instance {uuid} restored, could not write the confirmation: {e}")
            })?;
        }
        Commands::BackupRecipient { sub } => {
            harden_process_memory_and_dumps()?;
            let (secret, key_file, public_key_file, pass) = match sub {
                RecipientCmd::Generate {
                    alg,
                    key_file,
                    public_key_file,
                    passphrase_file,
                    passphrase_stdin,
                } => {
                    let alg = AlgId::parse_name(&alg)
                        .filter(|a| a.is_kem())
                        .ok_or("unknown recipient KEM")?;
                    let pass = read_passphrase(passphrase_stdin, passphrase_file.as_deref())?
                        .ok_or("recipient passphrase required")?;
                    (
                        kms_core::generate_kem_keypair(alg)?,
                        key_file,
                        public_key_file,
                        pass,
                    )
                }
                RecipientCmd::Import {
                    key_file,
                    public_key_file,
                    passphrase_file,
                } => {
                    let pass = read_passphrase(false, Some(&passphrase_file))?
                        .ok_or("recipient passphrase required")?;
                    let input = read_capped_bytes(
                        std::io::stdin(),
                        MAX_SECRET_INPUT_BYTES,
                        "recipient import",
                    )?;
                    let secret =
                        serde_json::from_slice(&input).map_err(|_| "invalid recipient key")?;
                    (secret, key_file, public_key_file, pass)
                }
            };
            recipient::save(&secret, &key_file, &public_key_file, &pass)?;
        }
        Commands::RecoverOperation { data_dir, sub } => {
            harden_process_memory_and_dumps()?;
            let op = Install::load(kms_os::offline::InstanceLock::acquire(&data_dir)?)?;
            match sub {
                RecoveryCmd::Status => {
                    let j = op.journal();
                    println!(
                        "operation={} instance={} kind={:?} phase={:?}",
                        j.id, j.instance, j.kind, j.phase
                    );
                }
                RecoveryCmd::Rollback => op.rollback()?,
                RecoveryCmd::Resume {
                    backup_identity_file,
                    audit_hmac_key_file,
                    shamir_shares_file,
                    passphrase_file,
                    tpm,
                    tpm_tcti,
                } => {
                    op.check_published()?;
                    let j = op.journal();
                    match (j.kind.backup(), backup_identity_file.as_deref()) {
                        (Some(expected), Some(path)) => {
                            if recovery::read_backup_identity(path)? != *expected {
                                return Err(StoreError::BackupIdentityMismatch.into());
                            }
                        }
                        (Some(_), None) => {
                            return Err(
                                "resume requires the independently retained backup identity".into(),
                            );
                        }
                        (None, Some(_)) => {
                            return Err(
                                "initialization resume does not use a backup identity".into()
                            );
                        }
                        (None, None) => {}
                    }
                    if usize::from(shamir_shares_file.is_some())
                        + usize::from(passphrase_file.is_some())
                        + usize::from(tpm)
                        != 1
                    {
                        return Err(
                            "supply one MEK recovery method to verify the published instance"
                                .into(),
                        );
                    }
                    let audit_key = load_audit_hmac_key(audit_hmac_key_file.as_deref())?;
                    if j.keyed && audit_key.is_none() {
                        return Err("operation requires its audit HMAC key".into());
                    }
                    let sealed = recovery::read_seal(&op.target().join("sealed.mek"))?;
                    let shares = read_shamir_shares(false, shamir_shares_file.as_deref())?;
                    let pass = read_passphrase(false, passphrase_file.as_deref())?;
                    let mek = unseal_sealed_file(
                        &sealed,
                        shares.as_deref().map(String::as_str),
                        pass.as_ref(),
                        tpm,
                        tpm_tcti,
                    )?;
                    let keys = derive_mek_subkeys(&mek, j.instance.as_bytes())?;
                    let restore_generation = (!matches!(j.kind, Kind::Init)).then_some(j.id);
                    recovery::verify_target(op.target(), keys, j.instance, restore_generation)?;
                    if matches!(j.kind, Kind::Extract { .. }) {
                        op.finish()?;
                        return Ok(());
                    }
                    let audit = recovery::open_audit(
                        j.audit_dir.as_deref().ok_or("missing audit directory")?,
                        j.instance,
                        audit_key.as_deref(),
                    )?;
                    recovery::finish_audited(op, &audit, audit_key.as_deref()).await?;
                }
            }
        }
        Commands::Tpm { sub } => match sub {
            TpmCmd::SmokeCheck { tcti } => {
                #[cfg(all(target_os = "linux", feature = "tpm2"))]
                {
                    let prov = kms_seal::linux_tpm2::Tpm2SealProvider::new(
                        tcti,
                        kms_seal::linux_tpm2::TpmPcrPolicyMode::default(),
                    );
                    let pcrs = prov.smoke_check()?;
                    for (idx, val) in pcrs {
                        println!("PCR[{idx}]={val}");
                    }
                }
                #[cfg(not(all(target_os = "linux", feature = "tpm2")))]
                {
                    let _ = tcti;
                    return Err("TPM 2.0 feature not compiled into this binary".into());
                }
            }
            TpmCmd::RekeyTpm {
                data_dir,
                tcti,
                shamir_shares_file,
                shamir_shares_stdin,
            } => {
                harden_process_memory_and_dumps()?;
                let instance_lock = kms_os::offline::InstanceLock::acquire(&data_dir)?;
                instance_lock.require_clean()?;
                #[cfg(all(target_os = "linux", feature = "tpm2"))]
                {
                    let escrow_path = data_dir.join("sealed.mek.shamir-escrow");
                    let escrow_exists = match std::fs::symlink_metadata(&escrow_path) {
                        Ok(_) => true,
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
                        Err(e) => return Err(e.into()),
                    };
                    let source_path = if escrow_exists {
                        escrow_path.clone()
                    } else {
                        data_dir.join("sealed.mek")
                    };
                    let src_file = open_verified_private_file(&source_path)?;
                    let src_bytes = read_capped_bytes(
                        src_file,
                        MAX_SEALED_MEK_BYTES,
                        &source_path.display().to_string(),
                    )?;
                    let sealed: SealedMekFile = serde_json::from_slice(&src_bytes)?;
                    sealed.validate_header()?;
                    let raw =
                        read_shamir_shares(shamir_shares_stdin, shamir_shares_file.as_deref())?
                            .ok_or("provide --shamir-shares-stdin or --shamir-shares-file")?;
                    let shares: Vec<&str> = raw
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .collect();
                    let meta: ShamirMetadata = serde_json::from_slice(&sealed.provider_metadata)?;
                    let shamir = ShamirSealProvider::new(meta.threshold_m, meta.total_n)?;
                    let mek = shamir.unseal_mek(&sealed, UnsealInput::ShamirShares(&shares))?;
                    let tpm_prov = kms_seal::linux_tpm2::Tpm2SealProvider::new(
                        tcti,
                        kms_seal::linux_tpm2::TpmPcrPolicyMode::default(),
                    );
                    let new_sealed = tpm_prov.seal_mek(sealed.instance_uuid, &mek)?;
                    // Preserve Shamir escrow before overwriting sealed.mek (0600, non-overwrite).
                    if !escrow_exists {
                        let mut opts = std::fs::OpenOptions::new();
                        opts.write(true).create_new(true);
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::OpenOptionsExt;
                            opts.mode(0o600);
                        }
                        let save_res = (|| -> Result<(), Box<dyn std::error::Error>> {
                            let mut f = opts.open(&escrow_path)?;
                            f.write_all(&src_bytes)?;
                            f.sync_all()?;
                            drop(f);
                            #[cfg(unix)]
                            if let Ok(d) = std::fs::File::open(&data_dir) {
                                let _ = d.sync_all();
                            }
                            Ok(())
                        })();
                        if save_res.is_err() {
                            let _ = std::fs::remove_file(&escrow_path);
                        }
                        save_res?;
                    }
                    write_file_0600_atomic(
                        &data_dir.join("sealed.mek"),
                        &serde_json::to_vec_pretty(&new_sealed)?,
                    )?;
                    println!(
                        "Re-sealed instance_uuid={} to live TPM 2.0 PCRs",
                        sealed.instance_uuid
                    );
                }
                #[cfg(not(all(target_os = "linux", feature = "tpm2")))]
                {
                    let _ = (data_dir, tcti, shamir_shares_file, shamir_shares_stdin);
                    return Err("TPM 2.0 feature not compiled into this binary".into());
                }
            }
        },
        Commands::SignArtifact {
            key,
            input,
            output,
            step_up_token_file,
            step_up_token_stdin,
        } => {
            let step_up_token =
                read_step_up_token(step_up_token_stdin, step_up_token_file.as_deref())?;
            harden_process_memory_and_dumps()?;
            let file_digest = sha384_file(&input)?;
            let digest = artifact_signing_digest(&file_digest);
            let client = client_for();
            let (sig, ver) = client
                .sign(
                    &key,
                    &digest,
                    step_up_token.as_ref().map(|token| token.as_str()),
                )
                .await?;
            write_file_0600_atomic(&output, B64.encode(&sig).as_bytes())?;
            println!(
                "Signed {} (SHA-384={}) under {key}:v{ver}",
                input.display(),
                hex::encode(&file_digest[..8])
            );
        }
        Commands::VerifyArtifact {
            alg,
            pubkey,
            input,
            signature,
        } => {
            let alg_id = AlgId::parse_name(&alg).ok_or("unknown algorithm")?;
            let pk = B64.decode(std::fs::read_to_string(&pubkey)?.trim())?;
            let file_digest = sha384_file(&input)?;
            let digest = artifact_signing_digest(&file_digest);
            let sig = B64.decode(std::fs::read_to_string(&signature)?.trim())?;
            let ok = verify_signature(alg_id, &pk, &digest, &sig)?;
            println!(
                "VERIFY={} alg={} raw_public_key_sha384={}",
                if ok { "PASS" } else { "FAIL" },
                alg_id.as_str(),
                hex::encode(sha384(&pk))
            );
            if !ok {
                std::process::exit(1);
            }
        }
        Commands::Exec { secrets, command } => {
            harden_process_memory_and_dumps()?;
            let mut selectors = std::collections::BTreeMap::new();
            for spec in &secrets {
                let (name, path) = spec
                    .split_once('=')
                    .ok_or("expected --secret NAME=prod/svc/name")?;
                let valid = name
                    .bytes()
                    .next()
                    .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
                    && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
                if !valid || selectors.insert(name, path).is_some() {
                    return Err("invalid or duplicate secret name".into());
                }
            }
            let client = client_for();
            let mut values = std::collections::BTreeMap::new();
            for (name, path) in selectors {
                let value = client.kv_get(path, None).await?;
                values.insert(name, value);
            }
            let (program, args) = command.split_first().ok_or("missing command after --")?;
            let status = run_with_secrets(program, args, values)?;
            if !status.success() {
                std::process::exit(status.code().unwrap_or(1));
            }
        }
    }

    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn envelope_input_supports_maximum_files_and_enforces_a_single_source()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory = std::env::temp_dir().join(format!("kms-cli-envelope-{}", Uuid::new_v4()));
        kms_os::offline::private_dir(&directory)?;
        let file = directory.join("envelope");
        let contents = vec![0; MAX_ENVELOPE_BYTES];
        std::fs::write(&file, format!("{}\r\n", B64.encode(&contents)))?;
        let path = file.to_str().ok_or("invalid fixture path")?;
        let cli = Cli::try_parse_from(["kms-cli", "key", "decrypt", "--envelope-file", path])?;
        let Some(Commands::Key {
            sub: KeyCmd::Decrypt { envelope, .. },
        }) = cli.cmd
        else {
            return Err("unexpected command".into());
        };
        assert!(envelope.read()? == contents);
        assert!(Cli::try_parse_from(["kms-cli", "key", "decrypt"]).is_err());
        assert!(
            Cli::try_parse_from([
                "kms-cli",
                "key",
                "decrypt",
                "--envelope-file",
                path,
                "--envelope-b64",
                "AA==",
            ])
            .is_err()
        );
        std::fs::write(&file, vec![b'A'; MAX_ENVELOPE_BASE64_BYTES + 3])?;
        assert!(
            EnvelopeInput {
                envelope_b64: None,
                envelope_file: Some(file)
            }
            .read()
            .is_err()
        );
        std::fs::remove_dir_all(directory)?;
        Ok(())
    }

    #[test]
    fn step_up_input_requires_a_private_bounded_file() -> Result<(), Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!("kms-cli-step-up-{}", Uuid::new_v4()));
        kms_os::offline::private_dir(&dir)?;
        let path = dir.join("token");
        kms_os::offline::create_private(&path, b"synthetic-token\r\n")?;
        let token = read_step_up_token(false, Some(&path))?.ok_or("empty fixture")?;
        assert_eq!(token.as_str(), "synthetic-token");
        assert!(read_step_up_token(true, Some(&path)).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))?;
        assert!(read_step_up_token(false, Some(&path)).is_err());

        let oversized = dir.join("oversized");
        let bytes = vec![b'x'; (MAX_STEP_UP_TOKEN_BYTES + 1) as usize];
        kms_os::offline::create_private(&oversized, &bytes)?;
        assert!(read_step_up_token(false, Some(&oversized)).is_err());
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn key_commands_accept_protected_approval_and_require_rotation_version() {
        assert!(
            Cli::try_parse_from([
                "kms-cli",
                "key",
                "describe",
                "prod/app/db",
                "--step-up-token-file",
                "token",
            ])
            .is_ok()
        );
        assert!(Cli::try_parse_from(["kms-cli", "key", "rotate", "prod/app/db",]).is_err());
        assert!(
            Cli::try_parse_from([
                "kms-cli",
                "key",
                "rotate",
                "prod/app/db",
                "--expected-active-version",
                "1",
                "--step-up-token-stdin",
            ])
            .is_ok()
        );
    }

    #[test]
    fn exec_hands_off_json_on_a_pipe() -> Result<(), Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!("kms-cli-exec-{}", Uuid::new_v4()));
        kms_os::offline::private_dir(&dir)?;
        let observed = dir.join("observed");
        let args = vec![
            "-c".into(),
            "test -z \"${KMS_PIPE_FIXTURE+x}\" && umask 077 && cat > \"$1\"".into(),
            "pipe-test".into(),
            observed.to_str().ok_or("non-UTF8 fixture path")?.into(),
        ];
        let values = std::collections::BTreeMap::from([(
            "KMS_PIPE_FIXTURE",
            Zeroizing::new(b"synthetic value".to_vec()),
        )]);
        assert!(run_with_secrets("/bin/sh", &args, values)?.success());
        let json: serde_json::Value = serde_json::from_slice(&std::fs::read(observed)?)?;
        assert_eq!(json["KMS_PIPE_FIXTURE"], "synthetic value");
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }
}
