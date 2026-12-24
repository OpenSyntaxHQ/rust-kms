mod recipient;
mod recovery;

use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use clap::{Parser, Subcommand};
use kms_audit::{verify_audit_dir, verify_audit_dir_with_hmac_key};
use kms_core::{
    AlgId, EncryptionContext, derive_mek_subkeys, random_locked, sha384, sha384_reader,
    spki_sha384_hex, verify_signature,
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
use uuid::Uuid;
use zeroize::Zeroizing;

const MAX_SECRET_INPUT_BYTES: u64 = 64 * 1024;
const MAX_KEY_FILE_BYTES: u64 = 256;
const MAX_STEP_UP_TOKEN_BYTES: u64 = 256;
#[cfg(all(target_os = "linux", feature = "tpm2"))]
const MAX_SEALED_MEK_BYTES: u64 = 1024 * 1024;

fn sha384_file(path: &Path) -> Result<[u8; 48], std::io::Error> {
    let f = std::fs::File::open(path)?;
    sha384_reader(std::io::BufReader::with_capacity(64 * 1024, f))
}

#[derive(Debug, Parser)]
#[command(name = "kms-cli", about = "Operator & Developer CLI for rust-kms")]
struct Cli {
    /// Override local daemon Unix socket / pipe path.
    #[arg(long)]
    socket: Option<PathBuf>,

    #[command(subcommand)]
    cmd: Option<Commands>,
}

#[derive(Debug, Subcommand)]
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
    Seal,
    /// Trigger an encrypted `.rkmsbak` backup on the running daemon (`POST /v1/backup`).
    Backup {
        #[arg(long)]
        output: PathBuf,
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
        #[arg(long)]
        expected_tip: Option<String>,
        /// Optional `0600` file containing 96 hex chars (48-byte audit HMAC-SHA-384 key).
        #[arg(long)]
        audit_hmac_key_file: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum PolicyCmd {
    List,
    Apply {
        #[arg(long)]
        dir: PathBuf,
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
        #[arg(long)]
        value_stdin: bool,
        #[arg(long)]
        file: Option<PathBuf>,
    },
    Get {
        path: String,
        #[arg(long)]
        version: Option<u32>,
    },
    List,
    Delete {
        path: String,
    },
}

#[derive(Debug, Subcommand)]
enum KeyCmd {
    Create {
        path: String,
        #[arg(long, default_value = "AES-256-GCM")]
        alg: String,
        #[arg(long, default_value = "encrypt-decrypt")]
        usage: String,
    },
    List {
        #[arg(long)]
        search: Option<String>,
    },
    Describe {
        alias: String,
    },
    Usage {
        alias: String,
    },
    Pubkey {
        alias: String,
        #[arg(long)]
        version: Option<u32>,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    Rotate {
        alias: String,
    },
    Enable {
        alias: String,
        #[arg(long)]
        version: u32,
    },
    Retire {
        alias: String,
        #[arg(long)]
        version: u32,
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
    },
    Decrypt {
        #[arg(long)]
        envelope_b64: String,
        #[arg(long, default_value = "")]
        ctx: String,
    },
    ReEncrypt {
        #[arg(long)]
        envelope_b64: String,
        #[arg(long)]
        dest: String,
        #[arg(long, default_value = "")]
        source_ctx: String,
        #[arg(long, default_value = "")]
        dest_ctx: String,
    },
    GenDek {
        alias: String,
        #[arg(long, default_value = "")]
        ctx: String,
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
    },
    Mac {
        alias: String,
        #[arg(long)]
        message_b64: String,
    },
    Derive {
        alias: String,
        #[arg(long)]
        info_b64: String,
        #[arg(long)]
        out_len: usize,
    },
    Encap {
        alias: String,
    },
    Decap {
        alias: String,
        #[arg(long)]
        version: u32,
        #[arg(long)]
        ciphertext_b64: String,
    },
}

#[derive(Debug, Subcommand)]
enum LeaseCmd {
    List,
    Revoke {
        #[arg(long)]
        principal: String,
    },
    RevokeHash {
        #[arg(long)]
        hash: String,
    },
    IssueStepUp {
        #[arg(long)]
        action: String,
        #[arg(long)]
        resource: String,
    },
}

fn client_for(sock: Option<PathBuf>) -> KmsClient {
    match sock {
        Some(p) => KmsClient::with_socket(p),
        None => KmsClient::connect_local(),
    }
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
    mut reader: impl Read,
    max_bytes: u64,
    label: &str,
) -> Result<Zeroizing<Vec<u8>>, Box<dyn std::error::Error>> {
    let mut buf = Zeroizing::new(Vec::new());
    reader
        .by_ref()
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)?;
    if (buf.len() as u64) > max_bytes {
        return Err(format!("{label} exceeds maximum size of {max_bytes} bytes").into());
    }
    Ok(buf)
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

fn load_audit_hmac_key(
    path: Option<&Path>,
) -> Result<Option<Zeroizing<[u8; 48]>>, Box<dyn std::error::Error>> {
    let Some(p) = path else {
        return Ok(None);
    };
    let file = open_verified_private_file(p)?;
    let text = read_capped_string(file, MAX_KEY_FILE_BYTES, &p.display().to_string())?;
    let raw = Zeroizing::new(hex::decode(text.trim())?);
    if raw.len() != 48 {
        return Err(
            "audit_hmac_key_file must contain exactly 48 hex-encoded bytes (96 hex chars)".into(),
        );
    }
    let mut key = Zeroizing::new([0u8; 48]);
    key.copy_from_slice(raw.as_slice());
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
        let shares: Vec<String> = raw_shares
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let meta: ShamirMetadata = serde_json::from_slice(&sealed.provider_metadata)?;
        let prov = ShamirSealProvider::new(meta.threshold_m, meta.total_n)?;
        return Ok(prov.unseal_mek(sealed, UnsealInput::ShamirShares(&shares))?);
    }
    if let Some(pass) = passphrase {
        let p_bytes = Zeroizing::new(pass.as_bytes().to_vec());
        if sealed.provider_id == kms_seal::PROVIDER_PBKDF2_V1 {
            let prov = Pbkdf2SealProvider::new(p_bytes.to_vec(), kms_seal::PBKDF2_MIN_ITERATIONS)?;
            return Ok(prov.unseal_mek(sealed, UnsealInput::Passphrase(p_bytes.as_slice()))?);
        }
        let prov = Argon2idSealProvider::new(p_bytes.to_vec())?;
        return Ok(prov.unseal_mek(sealed, UnsealInput::Passphrase(p_bytes.as_slice()))?);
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
enum RecoveryCmd {
    Status,
    Rollback,
    Resume {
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
                kms_sdk::SdkError::OutcomeUnknown { .. } => format!("{sdk}. Reconcile the key or KV version, lease, policy or backup destination before resubmitting.").into(),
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
            let client = client_for(cli.socket);
            let res = client.health().await?;
            println!("{}", serde_json::to_string_pretty(&res)?);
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
            match std::fs::symlink_metadata(&audit_dir) {
                Ok(_) => verify_private_dir_mode(&audit_dir, 0o027)?,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    ensure_non_symlink_dir(&audit_dir, 0o750)?
                }
                Err(e) => return Err(e.into()),
            }

            let shares_output =
                recovery::shares_output_path(&shares_output_file, lock.dir(), &audit_dir)?;
            let uuid = Uuid::new_v4();
            let mek = random_locked::<32>(true)?;
            let shamir = ShamirSealProvider::new(threshold, shares)?;
            let (shamir_sealed, envelopes) = shamir.seal_and_split(uuid, &mek)?;

            let primary_sealed = if let Some(pass) =
                read_passphrase(passphrase_stdin, passphrase_file.as_deref())?
            {
                let p_bytes = Zeroizing::new(pass.as_bytes().to_vec());
                if kms_core::is_fips_mode() {
                    let prov =
                        Pbkdf2SealProvider::new(p_bytes.to_vec(), kms_seal::PBKDF2_MIN_ITERATIONS)?;
                    prov.seal_mek(uuid, &mek)?
                } else {
                    let prov = Argon2idSealProvider::new(p_bytes.to_vec())?;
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
            let shares = raw_shares.map(|s| {
                s.split(',')
                    .map(|p| p.trim().to_string())
                    .filter(|p| !p.is_empty())
                    .collect::<Vec<_>>()
            });
            let pass = read_passphrase(passphrase_stdin, passphrase_file.as_deref())?;
            let client = client_for(cli.socket);
            let res = client.unseal(shares, pass, hardware).await?;
            println!("{}", serde_json::to_string_pretty(&res)?);
        }
        Commands::Seal => {
            let client = client_for(cli.socket);
            let res = client.seal().await?;
            println!("{}", serde_json::to_string_pretty(&res)?);
        }
        Commands::Backup { output } => {
            let client = client_for(cli.socket);
            let res = client.backup(&output.display().to_string()).await?;
            println!("{}", serde_json::to_string_pretty(&res)?);
        }
        Commands::Audit { sub } => match sub {
            AuditCmd::Verify {
                dir,
                instance_uuid,
                expected_tip,
                audit_hmac_key_file,
            } => {
                let hmac_key = load_audit_hmac_key(audit_hmac_key_file.as_deref())?;
                let tip = match hmac_key.as_ref() {
                    Some(k) => verify_audit_dir_with_hmac_key(
                        &dir,
                        instance_uuid,
                        expected_tip.as_deref(),
                        k,
                    )?,
                    None => verify_audit_dir(&dir, instance_uuid, expected_tip.as_deref())?,
                };
                println!(
                    "VERIFIED: segments={} records={} tip_seq={} tip_hash={}",
                    tip.segment_count, tip.total_records, tip.tip_seq, tip.tip_hash
                );
            }
        },
        Commands::Policy { sub } => match sub {
            PolicyCmd::List => {
                let client = client_for(cli.socket);
                let res = client.policy_list().await?;
                println!("{}", serde_json::to_string_pretty(&res)?);
            }
            PolicyCmd::Apply { dir } => {
                let mut tomls = Vec::new();
                for entry in std::fs::read_dir(&dir)? {
                    let p = entry?.path();
                    if p.extension().and_then(|e| e.to_str()) == Some("toml") {
                        tomls.push(std::fs::read_to_string(&p)?);
                    }
                }
                let client = client_for(cli.socket);
                let res = client.policy_apply(tomls).await?;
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
            let client = client_for(cli.socket);
            match sub {
                KeyCmd::Create { path, alg, usage } => {
                    let res = client.create_key(&path, &alg, &usage).await?;
                    println!("{}", serde_json::to_string_pretty(&res)?);
                }
                KeyCmd::List { search } => {
                    let res = client.list_keys(search.as_deref()).await?;
                    println!("{}", serde_json::to_string_pretty(&res)?);
                }
                KeyCmd::Describe { alias } => {
                    let res = client.describe_key(&alias).await?;
                    println!("{}", serde_json::to_string_pretty(&res)?);
                }
                KeyCmd::Usage { alias } => {
                    let res = client.get_usage(&alias).await?;
                    println!("{}", serde_json::to_string_pretty(&res)?);
                }
                KeyCmd::Pubkey {
                    alias,
                    version,
                    out,
                } => {
                    let res = client.get_public_key(&alias, version).await?;
                    if let Some(path) = out {
                        let pk_b64 = res["public_key_b64"]
                            .as_str()
                            .ok_or("missing public_key_b64")?;
                        write_file_0600_atomic(&path, format!("{pk_b64}\n").as_bytes())?;
                    }
                    println!("{}", serde_json::to_string_pretty(&res)?);
                }
                KeyCmd::Rotate { alias } => {
                    let res = client.rotate_key(&alias, None).await?;
                    println!("{}", serde_json::to_string_pretty(&res)?);
                }
                KeyCmd::Enable { alias, version } => {
                    let res = client
                        .update_key_state(
                            &serde_json::json!({
                                "key_ref": alias, "version": version, "state": "Enabled"
                            }),
                            None,
                        )
                        .await?;
                    println!("{}", serde_json::to_string_pretty(&res)?);
                }
                KeyCmd::Retire { alias, version } => {
                    let res = client
                        .update_key_state(
                            &serde_json::json!({
                                "key_ref": alias, "version": version, "state": "RetiredDecryptOnly"
                            }),
                            None,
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
                KeyCmd::Encrypt { alias, input, ctx } => {
                    let data = std::fs::read(&input)?;
                    let env = client.encrypt(&alias, &data, &parse_ctx(&ctx)?).await?;
                    println!("{}", B64.encode(env));
                }
                KeyCmd::Decrypt { envelope_b64, ctx } => {
                    harden_process_memory_and_dumps()?;
                    let env = B64.decode(envelope_b64.trim())?;
                    let pt = client.decrypt(&env, &parse_ctx(&ctx)?).await?;
                    std::io::stdout().write_all(pt.as_slice())?;
                }
                KeyCmd::ReEncrypt {
                    envelope_b64,
                    dest,
                    source_ctx,
                    dest_ctx,
                } => {
                    let env = B64.decode(envelope_b64.trim())?;
                    let re = client
                        .re_encrypt(
                            &env,
                            &parse_ctx(&source_ctx)?,
                            &dest,
                            &parse_ctx(&dest_ctx)?,
                        )
                        .await?;
                    println!("{}", B64.encode(re));
                }
                KeyCmd::GenDek { alias, ctx } => {
                    harden_process_memory_and_dumps()?;
                    let (dek, wrapped) =
                        client.generate_data_key(&alias, &parse_ctx(&ctx)?).await?;
                    let dek_b64 = Zeroizing::new(B64.encode(dek.as_slice()));
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "plaintext_dek_b64": dek_b64.as_str(),
                            "wrapped_dek_b64": B64.encode(wrapped),
                        }))?
                    );
                }
                KeyCmd::Sign {
                    alias,
                    message_b64,
                    step_up_token_file,
                    step_up_token_stdin,
                } => {
                    let step_up_token =
                        read_step_up_token(step_up_token_stdin, step_up_token_file.as_deref())?;
                    let msg = B64.decode(message_b64.trim())?;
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
                } => {
                    let msg = B64.decode(message_b64.trim())?;
                    let sig = B64.decode(signature_b64.trim())?;
                    let ok = client.verify(&alias, version, &msg, &sig).await?;
                    println!("{}", serde_json::json!({ "valid": ok }));
                    if !ok {
                        std::process::exit(1);
                    }
                }
                KeyCmd::Mac { alias, message_b64 } => {
                    let msg = B64.decode(message_b64.trim())?;
                    let (tag, ver) = client.mac_generate(&alias, &msg).await?;
                    println!(
                        "{}",
                        serde_json::json!({ "mac_b64": B64.encode(tag), "key_version": ver })
                    );
                }
                KeyCmd::Derive {
                    alias,
                    info_b64,
                    out_len,
                } => {
                    harden_process_memory_and_dumps()?;
                    let info = B64.decode(info_b64.trim())?;
                    let (dk, ver) = client.derive_key(&alias, &info, out_len).await?;
                    let dk_b64 = Zeroizing::new(B64.encode(dk.as_slice()));
                    println!(
                        "{}",
                        serde_json::json!({ "derived_key_b64": dk_b64.as_str(), "key_version": ver })
                    );
                }
                KeyCmd::Encap { alias } => {
                    let (ct, ss, ver) = client.encapsulate(&alias).await?;
                    let ss_b64 = Zeroizing::new(B64.encode(ss.as_slice()));
                    println!(
                        "{}",
                        serde_json::json!({
                            "kem_ciphertext_b64": B64.encode(ct),
                            "shared_secret_b64": ss_b64.as_str(),
                            "key_version": ver,
                        })
                    );
                }
                KeyCmd::Decap {
                    alias,
                    version,
                    ciphertext_b64,
                } => {
                    let ct = B64.decode(ciphertext_b64.trim())?;
                    let ss = client.decapsulate(&alias, version, &ct).await?;
                    let ss_b64 = Zeroizing::new(B64.encode(ss.as_slice()));
                    println!(
                        "{}",
                        serde_json::json!({ "shared_secret_b64": ss_b64.as_str() })
                    );
                }
            }
        }
        Commands::Kv { sub } => {
            let client = client_for(cli.socket);
            match sub {
                KvCmd::Put {
                    path,
                    value_stdin,
                    file,
                } => {
                    harden_process_memory_and_dumps()?;
                    let val = if value_stdin {
                        let mut buf = Zeroizing::new(Vec::new());
                        std::io::stdin().read_to_end(&mut buf)?;
                        buf
                    } else if let Some(p) = file {
                        Zeroizing::new(std::fs::read(p)?)
                    } else {
                        return Err("pass --value-stdin or --file <path>".into());
                    };
                    let res = client.kv_put(&path, val.as_slice()).await?;
                    println!("{}", serde_json::to_string_pretty(&res)?);
                }
                KvCmd::Get { path, version } => {
                    harden_process_memory_and_dumps()?;
                    let val = client.kv_get_version(&path, version).await?;
                    std::io::stdout().write_all(val.as_slice())?;
                }
                KvCmd::List => {
                    let res = client.kv_list().await?;
                    println!("{}", serde_json::to_string_pretty(&res)?);
                }
                KvCmd::Delete { path } => {
                    let res = client.kv_delete(&path).await?;
                    println!("{}", serde_json::to_string_pretty(&res)?);
                }
            }
        }
        Commands::Lease { sub } => {
            let client = client_for(cli.socket);
            match sub {
                LeaseCmd::List => {
                    let res = client.list_leases().await?;
                    println!("{}", serde_json::to_string_pretty(&res)?);
                }
                LeaseCmd::Revoke { principal } => {
                    let res = client.revoke_lease(&principal).await?;
                    println!("{}", serde_json::to_string_pretty(&res)?);
                }
                LeaseCmd::RevokeHash { hash } => {
                    let res = client.revoke_lease_hash(&hash).await?;
                    println!("{}", serde_json::to_string_pretty(&res)?);
                }
                LeaseCmd::IssueStepUp { action, resource } => {
                    harden_process_memory_and_dumps()?;
                    let tok = client.issue_step_up(&action, &resource).await?;
                    println!("{}", tok.as_str());
                }
            }
        }
        Commands::Restore {
            input,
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
            force,
        } => {
            harden_process_memory_and_dumps()?;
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
            let reader = BackupReader::open(
                &input,
                pin.as_ref().map(|(alg, key)| (*alg, key.as_slice())),
            )?;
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
                    seq: manifest.audit_seq,
                    tip: manifest.audit_tip_hash.clone(),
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
                    audit_hmac_key_file,
                    shamir_shares_file,
                    passphrase_file,
                    tpm,
                    tpm_tcti,
                } => {
                    op.check_published()?;
                    let j = op.journal();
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
                    if matches!(j.kind, Kind::Extract) {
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
                    let shares: Zeroizing<Vec<String>> = Zeroizing::new(
                        raw.split(',')
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .collect(),
                    );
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
            // SEC-22: domain-separate release artifact signatures inside message bytes (FIPS v4
            // forbids non-empty ML-DSA context strings).
            let mut domain_buf = Vec::with_capacity(21 + file_digest.len());
            domain_buf.extend_from_slice(b"rust-kms-artifact-v1\0");
            domain_buf.extend_from_slice(&file_digest);
            let digest = sha384(&domain_buf);
            let client = client_for(cli.socket);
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
            let mut domain_buf = Vec::with_capacity(21 + file_digest.len());
            domain_buf.extend_from_slice(b"rust-kms-artifact-v1\0");
            domain_buf.extend_from_slice(&file_digest);
            let digest = sha384(&domain_buf);
            let sig = B64.decode(std::fs::read_to_string(&signature)?.trim())?;
            let ok = verify_signature(alg_id, &pk, &digest, &sig)?;
            println!(
                "VERIFY={} alg={} spki_sha384={}",
                if ok { "PASS" } else { "FAIL" },
                alg_id.as_str(),
                &spki_sha384_hex(&pk)[..16]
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
            let client = client_for(cli.socket);
            let mut values = std::collections::BTreeMap::new();
            for (name, path) in selectors {
                let value = client.kv_get(path).await?;
                std::str::from_utf8(value.as_slice())?;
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
