use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use clap::Parser;
use kms_audit::{AuditEventInput, AuditWriter, DEFAULT_SEGMENT_MAX_BYTES, SERVER_AUDIT_PRINCIPAL};
use kms_auth::LeaseManager;
use kms_core::serde_zeroizing::SecretBuffer;
use kms_core::{AlgId, derive_mek_subkeys};
use kms_keys::KeyManager;
use kms_os::{
    ScrubbingJsonFormatter, harden_process, open_verified_private_file,
    open_verified_readonly_config_file, verify_private_dir_mode, verify_readonly_config_dir,
};
#[cfg(unix)]
use kms_os::{SeccompPolicy, install_seccomp_filter};
use kms_policy::{PolicyDoc, PqcPreset, validate_policy_set};
use kms_seal::{
    Argon2idSealProvider, Pbkdf2SealProvider, SealProvider, SealedMekFile, ShamirMetadata,
    ShamirSealProvider, UnsealInput,
};
use kms_store::{KmsStore, META_PQC_PRESET, RecoveryVerifier, StoreError, T_POLICIES};
use kms_transport::{
    AppState, AuthBindings, BackupRuntimeConfig, LifecycleController, UnsealReq, UnsealedServices,
    build_router,
};
use serde::Deserialize;
use tracing_subscriber::EnvFilter;
use uuid::Uuid;
use zeroize::Zeroizing;

#[derive(Debug, Parser)]
#[command(
    name = "kms-daemon",
    about = "Proprietary Single-Server Rust KMS Daemon"
)]
struct Args {
    /// Path to TOML daemon configuration file.
    #[arg(long)]
    config: Option<PathBuf>,

    /// Run cryptographic & PQ TLS startup self-tests and exit.
    #[arg(long)]
    self_test: bool,

    /// Assert that the binary is running with an active FIPS 140-3 module and exit.
    #[arg(long)]
    fips_self_test: bool,

    /// Run as a Windows Service under SCM (Windows builds only).
    #[arg(long)]
    service: bool,
}

const MAX_CONFIG_FILE_BYTES: u64 = 1024 * 1024;
const MAX_KEY_FILE_BYTES: u64 = 256;
const MAX_SEALED_MEK_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MtlsConfig {
    listen_addr: String,
    server_cert_pem: PathBuf,
    server_key_pem: PathBuf,
    client_ca_pem: PathBuf,
    #[serde(default)]
    cnsa2_strict: bool,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum UnsealMode {
    Tpm2,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DaemonConfig {
    data_dir: PathBuf,
    invocation_ledger_path: PathBuf,
    audit_dir: PathBuf,
    socket_path: PathBuf,
    policy_dir: Option<PathBuf>,
    #[serde(default)]
    pqc_preset: PqcPreset,
    #[cfg_attr(not(unix), allow(dead_code))]
    #[serde(default)]
    allow_root_cli: bool,
    #[serde(default)]
    enable_seccomp: bool,
    #[serde(default = "default_segment_bytes")]
    audit_max_segment_bytes: u64,
    #[serde(default)]
    audit_rotate_daily: bool,
    #[serde(default = "default_backup_max_age_hours")]
    backup_max_age_hours: u64,
    #[serde(default)]
    backup_dir: Option<PathBuf>,
    backup_identity_dir: Option<PathBuf>,
    #[serde(default)]
    audit_hmac_key_file: Option<PathBuf>,
    #[serde(default)]
    step_up_hmac_key_file: Option<PathBuf>,
    #[serde(default)]
    auth_bindings: AuthBindingsConfig,
    /// Optional TPM-backed unattended unseal.
    #[serde(default)]
    unseal_mode: Option<UnsealMode>,
    #[serde(default)]
    tpm_tcti: Option<String>,
    #[serde(default)]
    backup_recipient_alg: Option<String>,
    #[serde(default)]
    backup_recipient_pubkey_b64: Option<String>,
    #[serde(default)]
    backup_signing_key_alias: Option<String>,
    #[serde(default)]
    backup_recovery_verifier_pubkey_b64: Option<String>,
    /// Additional account SIDs granted client data access on the Windows pipe.
    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    #[serde(default)]
    windows_pipe_allowed_sids: Vec<String>,
    #[serde(default)]
    mtls: Option<MtlsConfig>,
}

fn default_segment_bytes() -> u64 {
    DEFAULT_SEGMENT_MAX_BYTES
}

fn default_backup_max_age_hours() -> u64 {
    kms_transport::router::DEFAULT_BACKUP_MAX_AGE_HOURS
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthBindingsConfig {
    #[serde(default)]
    unix_uids: HashMap<String, String>,
    #[serde(default)]
    windows_sids: HashMap<String, String>,
    #[serde(default)]
    mtls_spkis: HashMap<String, String>,
}

impl AuthBindingsConfig {
    fn into_bindings(self) -> Result<AuthBindings, String> {
        let mut unix_uids = HashMap::new();
        for (k, v) in self.unix_uids {
            let uid = k
                .parse::<u32>()
                .map_err(|e| format!("invalid unix_uids key `{k}`: {e}"))?;
            if unix_uids.insert(uid, v).is_some() {
                return Err(format!("duplicate unix_uids entry for uid {uid}"));
            }
        }
        let mut mtls_spkis = HashMap::new();
        let mut seen_spkis = HashSet::new();
        for (k, v) in self.mtls_spkis {
            if k.len() != 96 || !k.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!(
                    "invalid mtls_spkis key `{k}`: expected exactly 96 hex characters (SHA-384)"
                ));
            }
            let normalized = k.to_ascii_lowercase();
            if !seen_spkis.insert(normalized.clone()) {
                return Err(format!(
                    "duplicate mtls_spkis entry after case normalization: `{normalized}`"
                ));
            }
            mtls_spkis.insert(normalized, v);
        }
        Ok(AuthBindings {
            unix_uids,
            windows_sids: self.windows_sids,
            mtls_spkis,
        })
    }
}

fn read_file_bytes_capped(
    file: std::fs::File,
    max_bytes: u64,
    label: &str,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let limit =
        usize::try_from(max_bytes).map_err(|_| format!("invalid size limit for `{label}`"))?;
    match SecretBuffer::read_from(file, limit) {
        Ok(buf) => Ok(buf.into_inner()),
        Err(err) if err.kind() == std::io::ErrorKind::InvalidData => Err(format!(
            "`{label}` exceeds maximum size of {max_bytes} bytes"
        )),
        Err(err) => Err(format!("failed to read `{label}`: {err}")),
    }
}

fn read_file_to_string_capped(
    file: std::fs::File,
    max_bytes: u64,
    label: &str,
) -> Result<Zeroizing<String>, String> {
    let mut bytes = read_file_bytes_capped(file, max_bytes, label)?;
    let raw = std::mem::take(&mut *bytes);
    match String::from_utf8(raw) {
        Ok(s) => Ok(Zeroizing::new(s)),
        Err(e) => {
            let _scrub = Zeroizing::new(e.into_bytes());
            Err(format!("`{label}` contains invalid UTF-8"))
        }
    }
}

fn init_scrubbing_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .event_format(ScrubbingJsonFormatter)
        .try_init();
}

fn load_policies_from_dir(policy_dir: Option<&PathBuf>) -> Result<Vec<PolicyDoc>, String> {
    let Some(dir) = policy_dir else {
        return Ok(Vec::new());
    };
    match std::fs::symlink_metadata(dir) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(format!(
                "failed to stat policy_dir `{}`: {e}",
                dir.display()
            ));
        }
    }
    verify_readonly_config_dir(dir).map_err(|e| e.to_string())?;
    let mut paths = Vec::new();
    for entry in std::fs::read_dir(dir)
        .map_err(|e| format!("failed to read policy_dir `{}`: {e}", dir.display()))?
    {
        let entry = entry.map_err(|e| format!("failed to iterate policy_dir: {e}"))?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) == Some("toml") {
            paths.push(path);
        }
    }
    paths.sort();
    let mut out = Vec::new();
    for path in paths {
        let file = open_verified_readonly_config_file(&path).map_err(|e| e.to_string())?;
        let text =
            read_file_to_string_capped(file, MAX_CONFIG_FILE_BYTES, &path.display().to_string())?;
        out.push(
            PolicyDoc::from_toml_str(&text)
                .map_err(|e| format!("invalid policy `{}`: {e}", path.display()))?,
        );
    }
    if !out.is_empty() {
        validate_policy_set(&out).map_err(|e| e.to_string())?;
    }
    Ok(out)
}

fn load_policies_from_store(
    store: &KmsStore,
) -> Result<Vec<PolicyDoc>, Box<dyn std::error::Error>> {
    let rows = store.list_str_encrypted(T_POLICIES, "policies")?;
    let mut out = Vec::new();
    for (_name, pt) in rows {
        let raw = std::str::from_utf8(pt.as_slice())?;
        out.push(PolicyDoc::from_toml_str(raw)?);
    }
    if !out.is_empty() {
        validate_policy_set(&out)?;
    }
    Ok(out)
}

fn read_sealed_header(sealed_path: &Path) -> Result<SealedMekFile, Box<dyn std::error::Error>> {
    let file = open_verified_private_file(sealed_path)?;
    let bytes = read_file_bytes_capped(
        file,
        MAX_SEALED_MEK_BYTES,
        &sealed_path.display().to_string(),
    )?;
    let sealed: SealedMekFile = serde_json::from_slice(&bytes)?;
    sealed.validate_header()?;
    Ok(sealed)
}

fn shamir_provider_from_sealed(sealed: &SealedMekFile) -> Result<ShamirSealProvider, String> {
    let meta: ShamirMetadata = serde_json::from_slice(&sealed.provider_metadata)
        .map_err(|e| format!("invalid Shamir metadata in sealed.mek: {e}"))?;
    ShamirSealProvider::new(meta.threshold_m, meta.total_n).map_err(|e| e.to_string())
}

fn unseal_mek_from_req(
    sealed: &SealedMekFile,
    req: &UnsealReq,
    tpm_tcti: Option<String>,
) -> Result<kms_os::LockedBuf<32>, String> {
    if let Some(shares) = &req.shamir_shares {
        let prov = shamir_provider_from_sealed(sealed)?;
        let shares: Vec<&str> = shares.iter().map(|share| share.as_str()).collect();
        return prov
            .unseal_mek(sealed, UnsealInput::ShamirShares(&shares))
            .map_err(|e| e.to_string());
    }
    if let Some(pass) = &req.passphrase {
        let p_bytes = pass.as_str().as_bytes();
        if sealed.provider_id == kms_seal::PROVIDER_PBKDF2_V1 {
            let prov = Pbkdf2SealProvider::new(p_bytes, kms_seal::PBKDF2_MIN_ITERATIONS)
                .map_err(|e| e.to_string())?;
            return prov
                .unseal_mek(sealed, UnsealInput::Passphrase(p_bytes))
                .map_err(|e| e.to_string());
        }
        let prov = Argon2idSealProvider::new(p_bytes).map_err(|e| e.to_string())?;
        return prov
            .unseal_mek(sealed, UnsealInput::Passphrase(p_bytes))
            .map_err(|e| e.to_string());
    }
    if req.hardware {
        #[cfg(all(target_os = "linux", feature = "tpm2"))]
        {
            let prov = kms_seal::linux_tpm2::Tpm2SealProvider::new(tpm_tcti, Default::default());
            return prov
                .unseal_mek(sealed, UnsealInput::Hardware)
                .map_err(|e| e.to_string());
        }
        #[cfg(not(all(target_os = "linux", feature = "tpm2")))]
        {
            let _ = tpm_tcti;
            return Err("hardware TPM2 feature not compiled into this binary".into());
        }
    }
    Err("unseal request must provide shamir_shares, passphrase, or hardware=true".into())
}

#[cfg(target_os = "linux")]
fn notify_systemd_ready() {
    let _ = sd_notify::notify(&[sd_notify::NotifyState::Ready]);
}

#[cfg(not(target_os = "linux"))]
fn notify_systemd_ready() {}

#[cfg(target_os = "linux")]
fn notify_systemd_watchdog() {
    let _ = sd_notify::notify(&[sd_notify::NotifyState::Watchdog]);
}

#[cfg(not(target_os = "linux"))]
fn notify_systemd_watchdog() {}

#[derive(Debug, thiserror::Error)]
enum PresetLookupError {
    #[error("cannot read the authenticated PQC preset: {0}")]
    Read(#[from] StoreError),
    #[error("stored PQC preset is not valid UTF-8")]
    Utf8(#[from] std::str::Utf8Error),
    #[error("stored PQC preset is unrecognized")]
    Invalid,
}

fn reconcile_pqc_preset(
    stored: Result<Option<Vec<u8>>, StoreError>,
    cfg_preset: PqcPreset,
) -> Result<PqcPreset, PresetLookupError> {
    let Some(raw) = stored? else {
        return Ok(cfg_preset);
    };
    let name = std::str::from_utf8(&raw)?;
    let stored = PqcPreset::deserialize(
        serde::de::value::StrDeserializer::<serde::de::value::Error>::new(name),
    )
    .map_err(|_| PresetLookupError::Invalid)?;
    if stored != cfg_preset {
        tracing::warn!(
            stored = ?stored,
            configured = ?cfg_preset,
            "using stored META_PQC_PRESET from state.redb; update via PUT /v1/pqc-preset to change"
        );
    }
    Ok(stored)
}

fn open_services(
    cfg: &DaemonLifecycle,
    instance_uuid: Uuid,
    mek: kms_os::LockedBuf<32>,
    auth_bindings: Arc<AuthBindings>,
    policies: Arc<RwLock<Vec<PolicyDoc>>>,
    policies_db_managed: &AtomicBool,
) -> Result<UnsealedServices, String> {
    let db_path = cfg.data_dir.join("state.redb");
    let subkeys = derive_mek_subkeys(&mek, instance_uuid.as_bytes()).map_err(|e| e.to_string())?;
    drop(mek); // Immediately zeroize & unlock MEK after deriving subkeys.
    let store = Arc::new(
        KmsStore::open(&db_path, &cfg.invocation_ledger_path, subkeys)
            .map_err(|e| e.to_string())?,
    );
    let effective_preset = reconcile_pqc_preset(store.get_meta(META_PQC_PRESET), cfg.pqc_preset)
        .map_err(|error| error.to_string())?;
    let keys = Arc::new(KeyManager::new(store.clone(), effective_preset));
    let leases = Arc::new(LeaseManager::load(store.clone()).map_err(|e| e.to_string())?);

    // SEC-01: fail closed if `T_POLICIES` was marked DB-managed and then emptied offline.
    let db_managed = store.policies_managed().map_err(|e| e.to_string())?;
    let db_policies = load_policies_from_store(&store).map_err(|e| e.to_string())?;
    if db_managed && db_policies.is_empty() {
        return Err(
            "T_POLICIES is marked DB-managed but contains zero policies (refusing disk fallback)"
                .into(),
        );
    }
    if !db_policies.is_empty() {
        let mut g = policies
            .write()
            .map_err(|_| "policy lock poisoned".to_string())?;
        *g = db_policies;
        policies_db_managed.store(true, Ordering::Release);
    }

    let audit = AuditWriter::open_with_options(
        cfg.audit_dir.clone(),
        instance_uuid,
        cfg.audit_max_segment_bytes,
        cfg.audit_rotate_daily,
        cfg.audit_hmac_key.as_deref().map(|key| &**key),
    )
    .map_err(|e| e.to_string())?;

    Ok(UnsealedServices {
        store,
        keys,
        leases,
        audit,
        policies,
        auth_bindings,
    })
}

struct DaemonLifecycle {
    data_dir: PathBuf,
    invocation_ledger_path: PathBuf,
    audit_dir: PathBuf,
    pqc_preset: PqcPreset,
    audit_max_segment_bytes: u64,
    audit_rotate_daily: bool,
    backup_dir: Option<PathBuf>,
    backup_identity_dir: Option<PathBuf>,
    backup_signing_key_alias: Option<String>,
    audit_hmac_key: Option<Arc<Zeroizing<[u8; 48]>>>,
    tpm_tcti: Option<String>,
    recipient_kem: Option<(AlgId, Vec<u8>)>,
}

impl LifecycleController for DaemonLifecycle {
    fn prepare_unseal(
        &self,
        req: &UnsealReq,
        auth_bindings: Arc<AuthBindings>,
        bootstrap_policies: Vec<PolicyDoc>,
    ) -> Result<(UnsealedServices, bool), String> {
        let sealed_path = self.data_dir.join("sealed.mek");
        let sealed = read_sealed_header(&sealed_path).map_err(|e| e.to_string())?;
        let mek = unseal_mek_from_req(&sealed, req, self.tpm_tcti.clone())?;
        let uuid = sealed.instance_uuid;
        let staged_policies = Arc::new(RwLock::new(bootstrap_policies));
        let managed = AtomicBool::new(false);
        let svc = open_services(self, uuid, mek, auth_bindings, staged_policies, &managed)?;
        Ok((svc, managed.load(Ordering::Acquire)))
    }

    fn backup_config(&self) -> Option<BackupRuntimeConfig> {
        Some(BackupRuntimeConfig {
            data_dir: self.data_dir.clone(),
            audit_dir: self.audit_dir.clone(),
            backup_dir: self.backup_dir.clone(),
            backup_identity_dir: self.backup_identity_dir.clone(),
            recipient_kem: self.recipient_kem.clone(),
            audit_hmac_key: self.audit_hmac_key.clone(),
            signing_key_alias: self.backup_signing_key_alias.clone(),
        })
    }
}

impl std::fmt::Debug for DaemonLifecycle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DaemonLifecycle")
            .field("data_dir", &self.data_dir)
            .field("invocation_ledger_path", &self.invocation_ledger_path)
            .field("audit_dir", &self.audit_dir)
            .field("pqc_preset", &self.pqc_preset)
            .field("backup_dir", &self.backup_dir)
            .field("backup_identity_dir", &self.backup_identity_dir)
            .field(
                "audit_hmac_key",
                &self.audit_hmac_key.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

fn try_auto_unseal(
    lc: &DaemonLifecycle,
    mode: Option<UnsealMode>,
) -> Result<Option<(Uuid, kms_os::LockedBuf<32>)>, Box<dyn std::error::Error>> {
    let Some(UnsealMode::Tpm2) = mode else {
        return Ok(None);
    };
    #[cfg(not(all(target_os = "linux", feature = "tpm2")))]
    {
        let _ = lc;
        Err("unseal_mode=\"tpm2\" requires a Linux build with the `tpm2` feature enabled".into())
    }
    #[cfg(all(target_os = "linux", feature = "tpm2"))]
    {
        let sealed_path = lc.data_dir.join("sealed.mek");
        match std::fs::symlink_metadata(&sealed_path) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        }
        let sealed = read_sealed_header(&sealed_path)?;
        let req = UnsealReq {
            shamir_shares: None,
            passphrase: None,
            hardware: true,
        };
        let mek = unseal_mek_from_req(&sealed, &req, lc.tpm_tcti.clone())?;
        Ok(Some((sealed.instance_uuid, mek)))
    }
}

type RecipientKem = (AlgId, Vec<u8>);

fn parse_recipient_kem(
    alg_opt: Option<&str>,
    pk_b64_opt: Option<&str>,
) -> Result<Option<RecipientKem>, Box<dyn std::error::Error>> {
    match (alg_opt, pk_b64_opt) {
        (Some(alg_s), Some(pk_b64)) => {
            let alg = AlgId::parse_name(alg_s)
                .filter(|a| a.is_kem())
                .ok_or_else(|| format!("invalid backup_recipient_alg `{alg_s}`"))?;
            let pk = B64.decode(pk_b64.trim())?;
            // Exercise the actual compiled provider before accepting this backup configuration.
            kms_core::kem_encapsulate_public(alg, &pk)
                .map_err(|_| "unsupported or invalid backup recipient public key")?;
            Ok(Some((alg, pk)))
        }
        (None, None) => Ok(None),
        _ => Err("backup_recipient_alg and backup_recipient_pubkey_b64 must both be set".into()),
    }
}

fn load_hex48_key_file(
    path: Option<&PathBuf>,
    field_name: &str,
) -> Result<Option<Zeroizing<[u8; 48]>>, Box<dyn std::error::Error>> {
    let Some(p) = path else {
        return Ok(None);
    };
    let file = open_verified_private_file(p)?;
    let text = read_file_to_string_capped(file, MAX_KEY_FILE_BYTES, &p.display().to_string())?;
    let mut key = Zeroizing::new([0u8; 48]);
    hex::decode_to_slice(text.trim(), key.as_mut()).map_err(|_| {
        format!("{field_name} must contain exactly 48 hex-encoded bytes (96 hex chars)")
    })?;
    Ok(Some(key))
}

fn load_audit_hmac_key(
    path: Option<&PathBuf>,
) -> Result<Option<Zeroizing<[u8; 48]>>, Box<dyn std::error::Error>> {
    load_hex48_key_file(path, "audit_hmac_key_file")
}

fn load_step_up_hmac_key(
    path: Option<&PathBuf>,
) -> Result<Option<Zeroizing<[u8; 48]>>, Box<dyn std::error::Error>> {
    load_hex48_key_file(path, "step_up_hmac_key_file")
}

#[cfg(unix)]
fn take_systemd_unix_listener(
    socket_path: &std::path::Path,
) -> Result<Option<tokio::net::UnixListener>, Box<dyn std::error::Error>> {
    use std::os::unix::fs::FileTypeExt;
    use std::os::unix::io::{FromRawFd, IntoRawFd};

    static SOCKET_TAKEN: AtomicBool = AtomicBool::new(false);

    let listen_pid = match std::env::var("LISTEN_PID") {
        Ok(v) => v,
        Err(std::env::VarError::NotPresent) => return Ok(None),
        Err(e) => return Err(format!("invalid LISTEN_PID: {e}").into()),
    };
    let pid = listen_pid
        .parse::<u32>()
        .map_err(|e| format!("non-integer LISTEN_PID `{listen_pid}`: {e}"))?;
    if pid != std::process::id() {
        return Ok(None);
    }

    let listen_fds = match std::env::var("LISTEN_FDS") {
        Ok(v) => v,
        Err(std::env::VarError::NotPresent) => return Ok(None),
        Err(e) => return Err(format!("invalid LISTEN_FDS: {e}").into()),
    };
    let n_fds = listen_fds
        .parse::<u32>()
        .map_err(|e| format!("non-integer LISTEN_FDS `{listen_fds}`: {e}"))?;
    if n_fds == 0 {
        return Ok(None);
    }
    if n_fds != 1 {
        return Err(
            format!("expected LISTEN_FDS=1 for systemd socket activation, got {n_fds}").into(),
        );
    }
    if SOCKET_TAKEN
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return Ok(None);
    }

    // SAFETY: fcntl checks that descriptor 3 is valid without taking ownership.
    if unsafe { libc::fcntl(3, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: systemd guarantees fd 3 (`SD_LISTEN_FDS_START`) is open when `LISTEN_PID` matches
    // our PID and `LISTEN_FDS == 1`, and `SOCKET_TAKEN` ensures single ownership transfer.
    let probe = unsafe { std::fs::File::from_raw_fd(3) };
    let meta = match probe.metadata() {
        Ok(m) => m,
        Err(e) => {
            std::mem::forget(probe);
            return Err(format!("fstat failed on systemd activation fd 3: {e}").into());
        }
    };
    if !meta.file_type().is_socket() {
        std::mem::forget(probe);
        return Err("systemd activation fd 3 is not a socket".into());
    }
    let raw_fd = probe.into_raw_fd();
    // SAFETY: `probe` was verified via `fstat` to be a socket and `into_raw_fd` transfers ownership.
    let std_listener = unsafe { std::os::unix::net::UnixListener::from_raw_fd(raw_fd) };
    kms_transport::verify_inherited_unix_listener(&std_listener, socket_path)?;
    std_listener.set_nonblocking(true)?;
    Ok(Some(tokio::net::UnixListener::from_std(std_listener)?))
}

async fn prepare_automatic_start(
    services: &UnsealedServices,
    verifier: Option<Arc<RecoveryVerifier>>,
    max_age_hours: u64,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut event = AuditEventInput {
        trace_id: Uuid::new_v4().to_string(),
        user: SERVER_AUDIT_PRINCIPAL.into(),
        peer: "internal:daemon".into(),
        action: "kms:DaemonStart".into(),
        resource: "unsealed".into(),
        key_uuid: None,
        key_version: None,
        alg_id: None,
        outcome: "ATTEMPT".into(),
        error_code: None,
        policy_warning: None,
        approval: None,
    };
    services.audit.append(event.clone()).await?;
    let store = services.store.clone();
    let leases = services.leases.clone();
    let preparation = tokio::task::spawn_blocking(move || {
        let mut changed = false;
        let result = (|| -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
            changed = leases.sweep_expired()? != 0;
            changed |= store.configure_backup_verifier(verifier.as_deref())?;
            UnsealedServices::check_backup_health(&store, verifier.as_deref(), max_age_hours)?;
            Ok(())
        })();
        (result, changed)
    })
    .await;
    let (result, outcome) = match preparation {
        Ok((Ok(()), _)) => (Ok(()), "ALLOW"),
        Ok((Err(error), _)) if services.store.needs_reopen() => (Err(error), "UNKNOWN"),
        Ok((Err(error), true)) => (Err(error), "PARTIAL"),
        Ok((Err(error), false)) => (Err(error), "FAILED"),
        Err(error) => (Err(error.into()), "UNKNOWN"),
    };
    event.outcome = outcome.into();
    event.error_code = result
        .as_ref()
        .err()
        .map(|_| "StartupPreparationFailed".into());
    services.audit.append(event).await?;
    result.map_err(|error| error as Box<dyn std::error::Error>)
}

struct DaemonStartup {
    cfg: DaemonConfig,
    instance_lock: kms_os::offline::InstanceLock,
    lifecycle: Arc<DaemonLifecycle>,
    bootstrap_policies: Arc<RwLock<Vec<PolicyDoc>>>,
    auth_bindings: Arc<AuthBindings>,
    step_up_hmac_key: Option<Zeroizing<[u8; 48]>>,
    recovery_verifier: Option<Arc<RecoveryVerifier>>,
    known_uuid: Uuid,
    automatic: Option<(UnsealedServices, bool)>,
}

fn prepare_daemon(
    cfg_path: &Path,
) -> Result<DaemonStartup, Box<dyn std::error::Error + Send + Sync>> {
    let cfg_file = open_verified_readonly_config_file(cfg_path)?;
    let cfg_text = read_file_to_string_capped(
        cfg_file,
        MAX_CONFIG_FILE_BYTES,
        &cfg_path.display().to_string(),
    )?;
    let mut cfg: DaemonConfig = toml::from_str(&cfg_text)?;

    // MANDATORY FIRST ACTION: Harden process dumps, umask, and data_dir permissions (0700).
    harden_process(&cfg.data_dir)?;
    let instance_lock = kms_os::offline::InstanceLock::acquire(&cfg.data_dir)?;
    instance_lock.require_clean()?;
    if std::fs::symlink_metadata(&cfg.audit_dir).is_ok() {
        verify_private_dir_mode(&cfg.audit_dir, 0o027)?;
    }
    if let Some(pdir) = cfg.policy_dir.as_ref()
        && std::fs::symlink_metadata(pdir).is_ok()
    {
        verify_readonly_config_dir(pdir)?;
    }

    let mut managed_dirs = vec![instance_lock.dir(), cfg.audit_dir.as_path()];
    managed_dirs.extend(cfg.backup_dir.as_deref());
    managed_dirs.extend(cfg.backup_identity_dir.as_deref());
    let invocation_ledger_path =
        kms_os::offline::private_file_path_outside(&cfg.invocation_ledger_path, &managed_dirs)?;

    let recipient_kem = parse_recipient_kem(
        cfg.backup_recipient_alg.as_deref(),
        cfg.backup_recipient_pubkey_b64.as_deref(),
    )
    .map_err(|error| error.to_string())?;
    let audit_hmac_key =
        load_audit_hmac_key(cfg.audit_hmac_key_file.as_ref()).map_err(|error| error.to_string())?;
    let step_up_hmac_key = load_step_up_hmac_key(cfg.step_up_hmac_key_file.as_ref())
        .map_err(|error| error.to_string())?;
    let recovery_verifier = cfg
        .backup_recovery_verifier_pubkey_b64
        .as_deref()
        .map(
            |key| -> Result<_, Box<dyn std::error::Error + Send + Sync>> {
                let pin = RecoveryVerifier::new(B64.decode(key.trim())?)
                    .map_err(|_| "invalid ML-DSA-65 backup recovery verifier public key")?;
                Ok(Arc::new(pin))
            },
        )
        .transpose()?;
    let lifecycle = Arc::new(DaemonLifecycle {
        data_dir: cfg.data_dir.clone(),
        invocation_ledger_path,
        audit_dir: cfg.audit_dir.clone(),
        pqc_preset: cfg.pqc_preset,
        audit_max_segment_bytes: cfg.audit_max_segment_bytes,
        audit_rotate_daily: cfg.audit_rotate_daily,
        backup_dir: cfg.backup_dir.clone(),
        backup_identity_dir: cfg.backup_identity_dir.clone(),
        backup_signing_key_alias: cfg.backup_signing_key_alias.clone(),
        audit_hmac_key: audit_hmac_key.map(Arc::new),
        tpm_tcti: cfg.tpm_tcti.clone(),
        recipient_kem,
    });
    if let Some(config) = lifecycle.backup_config() {
        config.backup_directories()?;
    }

    let file_policies = load_policies_from_dir(cfg.policy_dir.as_ref())?;
    let bootstrap_policies = Arc::new(RwLock::new(file_policies.clone()));
    let auth_bindings = Arc::new(std::mem::take(&mut cfg.auth_bindings).into_bindings()?);

    let sealed_path = cfg.data_dir.join("sealed.mek");
    let known_uuid = match std::fs::symlink_metadata(&sealed_path) {
        Ok(_) => {
            open_verified_private_file(&lifecycle.invocation_ledger_path)?;
            read_sealed_header(&sealed_path)
                .map_err(|error| error.to_string())?
                .instance_uuid
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Uuid::nil(),
        Err(e) => return Err(e.into()),
    };

    let automatic =
        match try_auto_unseal(&lifecycle, cfg.unseal_mode).map_err(|error| error.to_string())? {
            Some((instance_uuid, mek)) => {
                let db_managed = AtomicBool::new(false);
                let svc = open_services(
                    &lifecycle,
                    instance_uuid,
                    mek,
                    auth_bindings.clone(),
                    Arc::new(RwLock::new(file_policies)),
                    &db_managed,
                )?;
                Some((svc, db_managed.into_inner()))
            }
            None => None,
        };
    Ok(DaemonStartup {
        cfg,
        instance_lock,
        lifecycle,
        bootstrap_policies,
        auth_bindings,
        step_up_hmac_key,
        recovery_verifier,
        known_uuid,
        automatic,
    })
}

async fn run_daemon(
    cfg_path: PathBuf,
    external_stop: Option<tokio::sync::oneshot::Receiver<()>>,
    on_ready: Option<Box<dyn FnOnce() + Send>>,
    on_stopping: Option<Box<dyn FnOnce() + Send>>,
) -> Result<(), Box<dyn std::error::Error>> {
    let DaemonStartup {
        mut cfg,
        instance_lock: _instance_lock,
        lifecycle,
        bootstrap_policies,
        auth_bindings,
        step_up_hmac_key,
        recovery_verifier,
        known_uuid,
        automatic,
    } = tokio::task::spawn_blocking(move || prepare_daemon(&cfg_path))
        .await?
        .map_err(|error| error as Box<dyn std::error::Error>)?;

    let state = match automatic {
        Some((svc, db_managed)) => {
            prepare_automatic_start(
                &svc,
                recovery_verifier.clone(),
                cfg.backup_max_age_hours.max(1),
            )
            .await?;
            let app_state = AppState::new_unsealed(svc)
                .with_lifecycle(
                    lifecycle.clone(),
                    bootstrap_policies,
                    cfg.backup_max_age_hours,
                )
                .with_step_up_hmac_key(step_up_hmac_key);
            app_state
                .policies_db_managed
                .store(db_managed, Ordering::Release);
            app_state
        }
        None => {
            tracing::warn!("starting in SEALED mode (503 until unsealed via kms-cli unseal)");
            AppState::new_sealed_with_lifecycle(
                known_uuid,
                auth_bindings.clone(),
                bootstrap_policies,
                lifecycle.clone(),
                cfg.backup_max_age_hours,
            )
            .with_step_up_hmac_key(step_up_hmac_key)
        }
    }
    .with_recovery_verifier(recovery_verifier);

    let mtls = if let Some(mtls) = cfg.mtls.take() {
        let (listen_addr, tls) = tokio::task::spawn_blocking(move || {
            let tls = kms_transport::load_pq_mtls_config_from_pem_files(
                &mtls.server_cert_pem,
                &mtls.server_key_pem,
                &mtls.client_ca_pem,
                mtls.cnsa2_strict,
            )?;
            Ok::<_, kms_transport::TransportError>((mtls.listen_addr, tls))
        })
        .await??;
        let listener = tokio::net::TcpListener::bind(&listen_addr).await?;
        tracing::info!(addr = %listener.local_addr()?, "bound PQ mTLS listener");
        Some((listener, tls))
    } else {
        None
    };

    #[cfg(unix)]
    let (listener, socket_path, mut signals, mut sighup) = {
        use std::os::unix::fs::MetadataExt;
        use tokio::signal::unix::{SignalKind, signal};
        let signals = (
            signal(SignalKind::interrupt())?,
            signal(SignalKind::terminate())?,
        );
        let sighup = signal(SignalKind::hangup())?;
        let (listener, socket_path) = match take_systemd_unix_listener(&cfg.socket_path)? {
            Some(listener) => (listener, None),
            None => {
                let (listener, lock) = kms_transport::bind_unix_socket_guarded(&cfg.socket_path)?;
                let metadata = std::fs::symlink_metadata(&cfg.socket_path)?;
                (
                    listener,
                    Some(OwnedSocket {
                        path: cfg.socket_path.clone(),
                        identity: (metadata.dev(), metadata.ino()),
                        _lock: lock,
                    }),
                )
            }
        };
        if cfg.enable_seccomp {
            install_seccomp_filter(SeccompPolicy::default())?;
        }
        tracing::info!(socket = %cfg.socket_path.display(), socket_activated = socket_path.is_none(), "bound local IPC");
        (listener, socket_path, signals, sighup)
    };

    #[cfg(target_os = "windows")]
    let (listener, pipe_name, sddl, mut interrupt) = {
        let _ = cfg.enable_seccomp;
        let interrupt = tokio::signal::windows::ctrl_c()?;
        let sddl = kms_transport::windows_pipe_sddl(&cfg.windows_pipe_allowed_sids)?;
        let pipe_name = cfg
            .socket_path
            .to_str()
            .ok_or("invalid Windows pipe path")?
            .to_owned();
        let listener = kms_transport::create_windows_named_pipe(&pipe_name, &sddl, true)?;
        (listener, pipe_name, sddl, interrupt)
    };

    let (stop, stop_rx) = tokio::sync::watch::channel(false);
    let (failure_tx, mut failure_rx) = tokio::sync::mpsc::unbounded_channel();
    let control = kms_transport::ListenerControl::new(stop_rx.clone(), failure_tx);
    let app = build_router(state.clone());
    let mut workers = tokio::task::JoinSet::new();
    let local_control = control.clone();
    #[cfg(unix)]
    workers.spawn(kms_transport::serve_unix(
        listener,
        app.clone(),
        cfg.allow_root_cli,
        local_control,
    ));
    #[cfg(target_os = "windows")]
    workers.spawn(kms_transport::serve_windows(
        listener,
        pipe_name,
        sddl,
        app.clone(),
        local_control,
    ));
    if let Some((listener, tls)) = mtls {
        workers.spawn(kms_transport::serve_mtls(listener, tls, app, control));
    } else {
        drop(control);
    }
    workers.spawn(run_maintenance(state.clone(), stop_rx.clone()));
    workers.spawn(run_purge(state.clone(), lifecycle, stop_rx.clone()));

    #[cfg(unix)]
    {
        let state = state.clone();
        let mut stopped = stop_rx;
        let policy_dir = cfg.policy_dir.clone();
        workers.spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = wait_for_stop(&mut stopped) => return Ok(()),
                    signal = sighup.recv() => {
                        if signal.is_none() {
                            return Err(std::io::Error::other("SIGHUP listener stopped").into());
                        }
                        reload_policies(&state, policy_dir.clone()).await?;
                    }
                }
            }
        });
    }

    notify_systemd_ready();
    if let Some(ready) = on_ready {
        ready();
    }
    let (watchdog_stop, mut watchdog_rx) = tokio::sync::watch::channel(false);
    let watchdog = tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(5));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                biased;
                _ = watchdog_rx.wait_for(|stop| *stop) => break,
                _ = tick.tick() => notify_systemd_watchdog(),
            }
        }
    });

    let os_stop = async {
        #[cfg(unix)]
        tokio::select! {
            _ = signals.0.recv() => {}
            _ = signals.1.recv() => {}
        }
        #[cfg(target_os = "windows")]
        let _ = interrupt.recv().await;
    };
    let mut error = tokio::select! {
        biased;
        failure = failure_rx.recv() => Some(match failure {
            Some((listener, cause)) => format!("{listener} failed: {cause}"),
            None => "listener reporting channel closed".into(),
        }),
        joined = workers.join_next() => Some(worker_error(joined).unwrap_or_else(|| "daemon worker exited before shutdown".into())),
        _ = os_stop => None,
        _ = async {
            match external_stop {
                Some(rx) => { let _ = rx.await; }
                None => std::future::pending().await,
            }
        } => None,
    };

    if let Err(cause) = state.stop_admission() {
        error.get_or_insert(cause);
    }
    if let Some(stopping) = on_stopping {
        stopping();
    }
    stop.send_replace(true);
    while let Some(result) = workers.join_next().await {
        if let Some(cause) = worker_error(Some(result)) {
            error.get_or_insert(cause);
        }
    }
    if let Err(cause) = state
        .shutdown(error.as_deref().map(|_| "SupervisorError"))
        .await
    {
        tracing::error!(%cause, "daemon shutdown was not fully acknowledged");
        error.get_or_insert(cause);
    }
    #[cfg(unix)]
    drop(socket_path);
    watchdog_stop.send_replace(true);
    if let Err(cause) = watchdog.await {
        error.get_or_insert_with(|| cause.to_string());
    }
    match error {
        Some(error) => Err(error.into()),
        None => Ok(()),
    }
}

fn worker_error(
    joined: Option<Result<Result<(), kms_transport::TransportError>, tokio::task::JoinError>>,
) -> Option<String> {
    match joined {
        Some(Ok(Ok(()))) => None,
        Some(Ok(Err(error))) => Some(error.to_string()),
        Some(Err(error)) => Some(error.to_string()),
        None => Some("daemon worker set is empty".into()),
    }
}

#[cfg(unix)]
struct OwnedSocket {
    path: PathBuf,
    identity: (u64, u64),
    _lock: std::fs::File,
}

#[cfg(unix)]
impl Drop for OwnedSocket {
    fn drop(&mut self) {
        use std::os::unix::fs::MetadataExt;
        let removed = std::fs::symlink_metadata(&self.path).and_then(|metadata| {
            if self.identity == (metadata.dev(), metadata.ino()) {
                std::fs::remove_file(&self.path)
            } else {
                Ok(())
            }
        });
        if let Err(error) = removed
            && error.kind() != std::io::ErrorKind::NotFound
        {
            tracing::error!(%error, path = %self.path.display(), "failed to remove daemon socket");
        }
    }
}

async fn run_maintenance(
    state: AppState,
    mut stop: tokio::sync::watch::Receiver<bool>,
) -> Result<(), kms_transport::TransportError> {
    let mut sweep = tokio::time::interval(Duration::from_secs(60));
    sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            biased;
            _ = wait_for_stop(&mut stop) => return Ok(()),
            _ = sweep.tick() => {
                state.maintain(|svc| {
                    if let Err(error) = svc.leases.sweep_expired() {
                        tracing::warn!(%error, "lease sweep failed");
                    }
                    svc.keys.prune_signing_rate_windows();
                }).await.map_err(std::io::Error::other)?;
            }
        }
    }
}

async fn run_purge(
    state: AppState,
    lifecycle: Arc<DaemonLifecycle>,
    mut stop: tokio::sync::watch::Receiver<bool>,
) -> Result<(), kms_transport::TransportError> {
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            biased;
            _ = wait_for_stop(&mut stop) => return Ok(()),
            _ = tick.tick() => {
                let lifecycle = lifecycle.clone();
                if let Some(Err(error)) = state
                    .maintain(move |svc| publish_key_purge(svc, &lifecycle))
                    .await
                    .map_err(std::io::Error::other)?
                {
                    tracing::warn!(%error, "key purge or audit publication did not complete");
                    tick.reset_after(Duration::from_secs(60));
                }
            }
        }
    }
}

fn publish_key_purge(
    services: &UnsealedServices,
    lifecycle: &DaemonLifecycle,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut receipts = services.keys.pending_purge_receipts()?;
    let retrying = !receipts.is_empty();
    if !retrying {
        receipts = services.keys.purge_expired_deletions()?;
    }
    if receipts.is_empty() {
        return Ok(());
    }
    let events: Vec<_> = receipts
        .iter()
        .map(|receipt| AuditEventInput {
            trace_id: receipt.trace_id.to_string(),
            user: SERVER_AUDIT_PRINCIPAL.into(),
            peer: "internal:daemon".into(),
            action: kms_audit::event::PURGE_EXPIRED_KEY_VERSION.into(),
            resource: receipt.alias.clone(),
            key_uuid: Some(receipt.key_uuid.to_string()),
            key_version: Some(receipt.version),
            alg_id: Some(receipt.alg_id.as_str().into()),
            outcome: "APPLIED".into(),
            error_code: None,
            policy_warning: None,
            approval: None,
        })
        .collect();

    // The generation permit remains owned by the blocking job through audit acknowledgement.
    // No lifecycle or redb writer lock is held while awaiting the audit actor.
    let runtime = tokio::runtime::Handle::current();
    let durable = if retrying {
        let (seq, hash) = runtime.block_on(services.audit.append_server(
            "kms:ReconcilePurgeEvidence",
            "*",
            "ALLOW",
            None,
        ))?;
        kms_audit::verify::verify_events_in_acknowledged_prefix(
            &lifecycle.audit_dir,
            services.store.instance_uuid(),
            (seq, &hash),
            lifecycle.audit_hmac_key.as_deref().map(|key| &**key),
            &events,
        )?
    } else {
        vec![false; events.len()]
    };
    runtime.block_on(async {
        let mut writes = tokio::task::JoinSet::new();
        for (event, already_durable) in events.into_iter().zip(durable) {
            if !already_durable {
                let audit = services.audit.clone();
                writes.spawn(async move { audit.append(event).await });
            }
        }
        while let Some(completed) = writes.join_next().await {
            completed??;
        }
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    })?;
    services.keys.acknowledge_purge_receipts(&receipts)?;
    tracing::info!(
        count = receipts.len(),
        "recorded automatic key version destruction"
    );
    Ok(())
}

async fn wait_for_stop(stop: &mut tokio::sync::watch::Receiver<bool>) {
    let _ = stop.wait_for(|stopped| *stopped).await;
}

#[cfg(unix)]
async fn reload_policies(
    state: &AppState,
    policy_dir: Option<PathBuf>,
) -> Result<(), kms_transport::TransportError> {
    let docs =
        match tokio::task::spawn_blocking(move || load_policies_from_dir(policy_dir.as_ref()))
            .await
            .map_err(std::io::Error::other)?
        {
            Ok(docs) => docs,
            Err(error) => {
                tracing::error!(%error, "SIGHUP failed; keeping previous file policies");
                return Ok(());
            }
        };
    // A replacement or unseal may have made the store authoritative while the files loaded.
    let _guard = state.policy_write_lock.lock().await;
    state.replace_bootstrap_policies(docs.clone())?;
    tracing::info!(
        count = docs.len(),
        "SIGHUP reloaded bootstrap policies from disk"
    );
    let managed = state.policies_db_managed.clone();
    if managed.load(Ordering::Acquire) {
        return Ok(());
    }
    let active = state.maintain(move |svc| -> std::io::Result<()> {
        match load_policies_from_store(&svc.store) {
            Ok(docs) if !docs.is_empty() => {
                managed.store(true, Ordering::Release);
                tracing::info!("SIGHUP kept database-managed active policy");
                Ok(())
            }
            Ok(_) => {
                *svc.policies.write().map_err(|_| std::io::Error::other("policy lock poisoned"))? = docs;
                Ok(())
            }
            Err(error) => {
                tracing::error!(%error, "SIGHUP could not load database policy; keeping previous policies");
                Ok(())
            }
        }
    }).await.map_err(std::io::Error::other)?;
    if let Some(result) = active {
        result?;
    }
    Ok(())
}

#[cfg(target_os = "windows")]
static WINDOWS_CFG_PATH: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

#[cfg(target_os = "windows")]
fn run_windows_service_dispatcher(cfg_path: PathBuf) -> Result<(), Box<dyn std::error::Error>> {
    use windows_service::define_windows_service;
    use windows_service::service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
    use windows_service::service_dispatcher;

    let _ = WINDOWS_CFG_PATH.set(cfg_path);
    define_windows_service!(ffi_service_main, rust_kms_service_main);

    fn rust_kms_service_main(_arguments: Vec<std::ffi::OsString>) {
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
        let stop_slot = std::sync::Mutex::new(Some(stop_tx));
        let event_handler = move |control_event| match control_event {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                if let Ok(mut g) = stop_slot.lock()
                    && let Some(tx) = g.take()
                {
                    let _ = tx.send(());
                }
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        };
        if let Ok(status_handle) = service_control_handler::register("rust-kms", event_handler) {
            let _ = status_handle.set_service_status(ServiceStatus {
                service_type: ServiceType::OWN_PROCESS,
                current_state: ServiceState::StartPending,
                controls_accepted: ServiceControlAccept::empty(),
                exit_code: ServiceExitCode::Win32(0),
                checkpoint: 1,
                wait_hint: Duration::from_secs(30),
                process_id: None,
            });
            let ready_handle = status_handle;
            let stop_handle = status_handle;
            let on_ready = Box::new(move || {
                let _ = ready_handle.set_service_status(ServiceStatus {
                    service_type: ServiceType::OWN_PROCESS,
                    current_state: ServiceState::Running,
                    controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
                    exit_code: ServiceExitCode::Win32(0),
                    checkpoint: 0,
                    wait_hint: Duration::default(),
                    process_id: None,
                });
            });
            let on_stopping = Box::new(move || {
                let _ = stop_handle.set_service_status(ServiceStatus {
                    service_type: ServiceType::OWN_PROCESS,
                    current_state: ServiceState::StopPending,
                    controls_accepted: ServiceControlAccept::empty(),
                    exit_code: ServiceExitCode::Win32(0),
                    checkpoint: 1,
                    wait_hint: Duration::from_secs(30),
                    process_id: None,
                });
            });
            let exit_code = match (
                WINDOWS_CFG_PATH.get().cloned(),
                tokio::runtime::Runtime::new(),
            ) {
                (Some(cfg), Ok(rt)) => {
                    match rt.block_on(run_daemon(
                        cfg,
                        Some(stop_rx),
                        Some(on_ready),
                        Some(on_stopping),
                    )) {
                        Ok(()) => 0,
                        Err(e) => {
                            tracing::error!(error = %e, "Windows service daemon failed");
                            1
                        }
                    }
                }
                (None, _) => {
                    tracing::error!("Windows service config path missing");
                    1
                }
                (_, Err(e)) => {
                    tracing::error!(error = %e, "failed to create Tokio runtime for Windows service");
                    1
                }
            };
            let _ = status_handle.set_service_status(ServiceStatus {
                service_type: ServiceType::OWN_PROCESS,
                current_state: ServiceState::Stopped,
                controls_accepted: ServiceControlAccept::empty(),
                exit_code: ServiceExitCode::Win32(exit_code),
                checkpoint: 0,
                wait_hint: Duration::default(),
                process_id: None,
            });
        } else {
            tracing::error!("failed to register Windows service control handler");
        }
    }

    service_dispatcher::start("rust-kms", ffi_service_main)?;
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();

    let pq_tls_ok = kms_transport::verify_pq_tls_provider_priority();
    let fips_active = kms_core::is_fips_mode();
    let digest = kms_core::sha384(b"rust-kms-self-test");

    if args.fips_self_test {
        if !fips_active {
            eprintln!("FAIL: --fips-self-test requested, but FIPS mode is NOT active.");
            std::process::exit(1);
        }
        if !pq_tls_ok {
            eprintln!("FAIL: rustls provider does not prioritize X25519MLKEM768.");
            std::process::exit(1);
        }
        println!(
            "PASS: platform={} fips_active={} fips_ver={:?} pq_tls_priority={} sha384_prefix={:02x}{:02x}",
            kms_os::platform_name(),
            fips_active,
            kms_core::fips_version(),
            pq_tls_ok,
            digest[0],
            digest[1]
        );
        return Ok(());
    }

    if args.self_test {
        if !pq_tls_ok {
            eprintln!("FAIL: rustls provider does not prioritize X25519MLKEM768.");
            std::process::exit(1);
        }
        println!(
            "PASS: platform={} fips_active={} pq_tls_priority={} sha384_prefix={:02x}{:02x}",
            kms_os::platform_name(),
            fips_active,
            pq_tls_ok,
            digest[0],
            digest[1]
        );
        return Ok(());
    }

    #[cfg(target_os = "windows")]
    if args.service {
        init_scrubbing_tracing();
        let cfg_path = args
            .config
            .ok_or("--config <path> is required when running with --service")?;
        return run_windows_service_dispatcher(cfg_path);
    }

    init_scrubbing_tracing();

    let Some(cfg_path) = args.config else {
        println!(
            "rust-kms daemon ready (platform={}, fips={}). Pass --config <path> to start server.",
            kms_os::platform_name(),
            fips_active
        );
        return Ok(());
    };

    let rt = tokio::runtime::Runtime::new()?;
    rt.block_on(run_daemon(cfg_path, None, None, None))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[tokio::test]
    async fn file_reload_preserves_database_managed_active_policy()
    -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let dir = tempfile::tempdir()?;
        kms_os::set_private_path_permissions(dir.path(), 0o700)?;
        let policy_dir = dir.path().join("policies");
        std::fs::create_dir(&policy_dir)?;
        kms_os::set_private_path_permissions(&policy_dir, 0o700)?;
        let policy_file = policy_dir.join("policy.toml");
        let policy = r#"
policy_version = 1
name = "file-policy"
principals = ["svc:operator"]
[[rules]]
effect = "allow"
resources = ["*"]
actions = ["kms:GetPolicy"]
"#;
        std::fs::write(&policy_file, policy)?;
        kms_os::set_private_path_permissions(&policy_file, 0o600)?;

        let uuid = Uuid::new_v4();
        let mek = kms_core::random_locked::<32>(true)?;
        let store = Arc::new(KmsStore::create(
            &dir.path().join("state.redb"),
            &dir.path().join("invocations.redb"),
            uuid,
            derive_mek_subkeys(&mek, uuid.as_bytes())?,
            "pq-hybrid",
        )?);
        let audit_dir = dir.path().join("audit");
        let audit = AuditWriter::open(audit_dir.clone(), uuid, 1024 * 1024)?;
        let bootstrap = Arc::new(RwLock::new(Vec::new()));
        let state = AppState::new_unsealed(UnsealedServices {
            keys: Arc::new(KeyManager::new(store.clone(), PqcPreset::PqHybrid)),
            leases: Arc::new(LeaseManager::load(store.clone())?),
            audit,
            policies: Arc::new(RwLock::new(Vec::new())),
            auth_bindings: Arc::new(AuthBindings::default()),
            store: store.clone(),
        })
        .with_lifecycle(
            Arc::new(DaemonLifecycle {
                data_dir: dir.path().to_path_buf(),
                invocation_ledger_path: dir.path().join("invocations.redb"),
                audit_dir,
                pqc_preset: PqcPreset::PqHybrid,
                audit_max_segment_bytes: 1024 * 1024,
                audit_rotate_daily: false,
                backup_dir: None,
                backup_identity_dir: None,
                backup_signing_key_alias: None,
                audit_hmac_key: None,
                tpm_tcti: None,
                recipient_kem: None,
            }),
            bootstrap.clone(),
            default_backup_max_age_hours(),
        );

        let snapshot = |policies: &RwLock<Vec<PolicyDoc>>| {
            policies
                .read()
                .map(|docs| docs.clone())
                .map_err(|_| std::io::Error::other("policy lock poisoned"))
        };
        reload_policies(&state, Some(policy_dir.clone())).await?;
        let expected = vec![PolicyDoc::from_toml_str(policy)?];
        assert_eq!(snapshot(&bootstrap)?, expected);
        assert_eq!(snapshot(&state.policies)?, expected);

        std::fs::write(&policy_file, "invalid policy")?;
        let writer = state.policy_write_lock.lock().await;
        tokio::time::timeout(
            Duration::from_secs(3),
            reload_policies(&state, Some(policy_dir.clone())),
        )
        .await??;
        drop(writer);
        assert_eq!(snapshot(&bootstrap)?, expected);
        assert_eq!(snapshot(&state.policies)?, expected);

        // Model a successful API replacement while reload waits for the writer lock.
        let new_file = policy.replace("file-policy", "new-file-policy");
        std::fs::write(&policy_file, &new_file)?;
        let managed = policy.replace("file-policy", "managed-policy");
        let managed_doc = PolicyDoc::from_toml_str(&managed)?;
        let writer = state.policy_write_lock.lock().await;
        let (reloaded, committed) =
            tokio::join!(reload_policies(&state, Some(policy_dir)), async {
                let txn = store.db().begin_write()?;
                let blob = store.seal_value(
                    "policies",
                    managed_doc.name.as_bytes(),
                    managed.as_bytes(),
                )?;
                txn.open_table(T_POLICIES)?
                    .insert(managed_doc.name.as_str(), blob.as_slice())?;
                store.commit_managed_policies(
                    txn,
                    store.row_mac("policies", managed_doc.name.as_bytes(), &blob),
                )?;
                *state
                    .policies
                    .write()
                    .map_err(|_| std::io::Error::other("policy lock poisoned"))? =
                    vec![managed_doc.clone()];
                state.policies_db_managed.store(true, Ordering::Release);
                drop(writer);
                Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
            });
        committed?;
        reloaded?;
        assert_eq!(
            snapshot(&bootstrap)?,
            vec![PolicyDoc::from_toml_str(&new_file)?],
        );
        assert_eq!(snapshot(&state.policies)?, vec![managed_doc]);
        Ok(())
    }

    fn fixture_lifecycle(root: &Path) -> DaemonLifecycle {
        DaemonLifecycle {
            data_dir: root.to_path_buf(),
            invocation_ledger_path: root.join("invocations.redb"),
            audit_dir: root.join("audit"),
            pqc_preset: PqcPreset::AuditWarn,
            audit_max_segment_bytes: DEFAULT_SEGMENT_MAX_BYTES,
            audit_rotate_daily: false,
            backup_dir: None,
            backup_identity_dir: None,
            backup_signing_key_alias: None,
            audit_hmac_key: None,
            tpm_tcti: None,
            recipient_kem: None,
        }
    }

    fn open_fixture_services(
        lifecycle: &DaemonLifecycle,
        uuid: Uuid,
        mek: kms_os::LockedBuf<32>,
    ) -> Result<UnsealedServices, String> {
        open_services(
            lifecycle,
            uuid,
            mek,
            Arc::new(AuthBindings::default()),
            Arc::new(RwLock::new(Vec::new())),
            &AtomicBool::new(false),
        )
    }

    #[test]
    fn preset_algorithm_contract_uses_authenticated_preset()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        kms_os::set_private_path_permissions(dir.path(), 0o700)?;
        let cfg = fixture_lifecycle(dir.path());
        let uuid = Uuid::new_v4();
        let mek = kms_core::random_locked::<32>(true)?;
        drop(KmsStore::create(
            &cfg.data_dir.join("state.redb"),
            &cfg.invocation_ledger_path,
            uuid,
            derive_mek_subkeys(&mek, uuid.as_bytes())?,
            "pq-strict",
        )?);
        let services = open_fixture_services(&cfg, uuid, mek)?;
        assert_eq!(services.keys.pqc_preset(), PqcPreset::PqStrict);
        Ok(())
    }

    #[test]
    fn preset_algorithm_contract_fallback_requires_successful_absence()
    -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(
            reconcile_pqc_preset(Ok(None), PqcPreset::PqHybrid)?,
            PqcPreset::PqHybrid
        );
        let unreadable = Err(StoreError::Io(std::io::Error::other(
            "injected metadata read error",
        )));
        assert!(matches!(
            reconcile_pqc_preset(unreadable, PqcPreset::AuditWarn),
            Err(PresetLookupError::Read(StoreError::Io(_)))
        ));
        for (raw, preset) in [
            ("pq-strict", PqcPreset::PqStrict),
            ("pq-hybrid", PqcPreset::PqHybrid),
            ("cnsa2", PqcPreset::Cnsa2),
            ("audit-warn", PqcPreset::AuditWarn),
        ] {
            assert_eq!(
                reconcile_pqc_preset(Ok(Some(raw.as_bytes().to_vec())), PqcPreset::AuditWarn)?,
                preset
            );
            assert_eq!(serde_json::to_value(preset)?, raw);
        }
        Ok(())
    }

    #[test]
    fn preset_algorithm_contract_recipient_config_uses_application_names()
    -> Result<(), Box<dyn std::error::Error>> {
        let alg = AlgId::HybridX25519MlKem768;
        let secret = kms_core::generate_kem_keypair(alg)?;
        let public_key = secret.public_key_bytes();
        let encoded = B64.encode(&public_key);
        assert_eq!(
            parse_recipient_kem(Some(alg.as_str()), Some(&encoded))?,
            Some((alg, public_key))
        );
        for rejected in ["X25519MLKEM768", "X25519-MLKEM768", "X-WING"] {
            assert!(parse_recipient_kem(Some(rejected), Some(&encoded)).is_err());
        }
        Ok(())
    }

    #[test]
    fn preset_algorithm_contract_rejects_invalid_authenticated_bytes()
    -> Result<(), Box<dyn std::error::Error>> {
        for value in [b"unknown".as_slice(), b"\xff", b"", br"pq-\u0073trict"] {
            let dir = tempfile::tempdir()?;
            kms_os::set_private_path_permissions(dir.path(), 0o700)?;
            let cfg = fixture_lifecycle(dir.path());
            let uuid = Uuid::new_v4();
            let mek = kms_core::random_locked::<32>(true)?;
            let store = KmsStore::create(
                &cfg.data_dir.join("state.redb"),
                &cfg.invocation_ledger_path,
                uuid,
                derive_mek_subkeys(&mek, uuid.as_bytes())?,
                "pq-strict",
            )?;
            store.put_meta(META_PQC_PRESET, value)?;
            drop(store);
            assert!(
                open_fixture_services(&cfg, uuid, mek).is_err(),
                "startup accepted a malformed authenticated preset"
            );
            assert!(!cfg.audit_dir.exists());
        }
        Ok(())
    }

    #[test]
    fn preset_algorithm_contract_rejects_missing_or_corrupt_required_row()
    -> Result<(), Box<dyn std::error::Error>> {
        for missing in [true, false] {
            let dir = tempfile::tempdir()?;
            kms_os::set_private_path_permissions(dir.path(), 0o700)?;
            let cfg = fixture_lifecycle(dir.path());
            let uuid = Uuid::new_v4();
            let mek = kms_core::random_locked::<32>(true)?;
            let path = cfg.data_dir.join("state.redb");
            drop(KmsStore::create(
                &path,
                &cfg.invocation_ledger_path,
                uuid,
                derive_mek_subkeys(&mek, uuid.as_bytes())?,
                "pq-strict",
            )?);
            let db = redb::Database::open(&path)?;
            let txn = db.begin_write()?;
            {
                let mut meta = txn.open_table(kms_store::T_META)?;
                if missing {
                    meta.remove(META_PQC_PRESET)?;
                } else {
                    meta.insert(META_PQC_PRESET, b"corrupt".as_slice())?;
                }
            }
            txn.commit()?;
            drop(db);
            assert!(open_fixture_services(&cfg, uuid, mek).is_err());
            assert!(!cfg.audit_dir.exists());
        }
        Ok(())
    }

    #[test]
    fn removed_auth_configuration_fails_closed() {
        let base = r#"
data_dir = "data"
invocation_ledger_path = "custody/invocations.redb"
audit_dir = "audit"
socket_path = "socket"
"#;
        assert!(toml::from_str::<DaemonConfig>(base).is_ok());
        let tpm = format!("{base}unseal_mode = \"tpm2\"");
        assert!(toml::from_str::<DaemonConfig>(&tpm).is_ok());
        for mode in ["env-passphrase", "env-shamir"] {
            let config = format!("{base}unseal_mode = \"{mode}\"");
            assert!(toml::from_str::<DaemonConfig>(&config).is_err());
        }
        let config = format!("{base}[auth_bindings.mtls_cns]\n\"example.test\" = \"svc:test\"");
        assert!(toml::from_str::<DaemonConfig>(&config).is_err());
    }

    #[test]
    fn removed_pcr_configuration_is_rejected() -> Result<(), Box<dyn std::error::Error>> {
        let base = r#"
data_dir = "data"
invocation_ledger_path = "custody/invocations.redb"
audit_dir = "audit"
socket_path = "socket"
unseal_mode = "tpm2"
tpm_tcti = "device:/dev/tpmrm0"
"#;
        assert!(toml::from_str::<DaemonConfig>(base).is_ok());
        for (key, value) in [
            ("tpm_policy_mode", "\"strict-pcr\""),
            ("tpm_policy_mode", "\"cloud-pcr-or-recovery\""),
            ("tpm_pcrs", "[7]"),
        ] {
            let config = format!("{base}{key} = {value}");
            let error = toml::from_str::<DaemonConfig>(&config)
                .err()
                .ok_or("obsolete PCR option accepted")?;
            assert!(error.message().contains("unknown field"));
            assert!(error.message().contains(key));
        }
        Ok(())
    }
}
