use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use clap::Parser;
use kms_audit::{AuditWriter, DEFAULT_SEGMENT_MAX_BYTES};
use kms_auth::LeaseManager;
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
use kms_store::{KmsStore, META_PQC_PRESET, T_POLICIES};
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

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DaemonConfig {
    data_dir: PathBuf,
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
    #[serde(default)]
    audit_hmac_key_file: Option<PathBuf>,
    #[serde(default)]
    step_up_hmac_key_file: Option<PathBuf>,
    #[serde(default)]
    auth_bindings: AuthBindingsConfig,
    /// Optional unseal mode for unattended dev/TPM startup (prefer `kms-cli unseal` over IPC).
    #[serde(default)]
    unseal_mode: Option<String>,
    #[serde(default)]
    tpm_tcti: Option<String>,
    #[serde(default)]
    tpm_policy_mode: Option<String>,
    #[serde(default)]
    tpm_pcrs: Option<Vec<u32>>,
    #[serde(default)]
    backup_recipient_alg: Option<String>,
    #[serde(default)]
    backup_recipient_pubkey_b64: Option<String>,
    #[serde(default)]
    backup_signing_key_alias: Option<String>,
    /// Additional Windows SID strings granted `GRGW` on `\\.\pipe\rust-kms` (`COMP-02`).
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
    #[serde(default)]
    mtls_cns: HashMap<String, String>,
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
        if !self.mtls_cns.is_empty() {
            tracing::warn!(
                count = self.mtls_cns.len(),
                "auth_bindings.mtls_cns is deprecated and ignored for authorization; configure auth_bindings.mtls_spkis"
            );
        }
        Ok(AuthBindings {
            unix_uids,
            windows_sids: self.windows_sids,
            mtls_spkis,
            mtls_cns: self.mtls_cns,
        })
    }
}

fn read_file_bytes_capped(
    file: std::fs::File,
    max_bytes: u64,
    label: &str,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut buf = Zeroizing::new(Vec::new());
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed to read `{label}`: {e}"))?;
    if (buf.len() as u64) > max_bytes {
        return Err(format!(
            "`{label}` exceeds maximum size of {max_bytes} bytes"
        ));
    }
    Ok(buf)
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
    tpm_policy_mode: Option<&str>,
    tpm_pcrs: Option<&[u32]>,
) -> Result<kms_os::LockedBuf<32>, String> {
    if let Some(shares) = &req.shamir_shares {
        let prov = shamir_provider_from_sealed(sealed)?;
        return prov
            .unseal_mek(sealed, UnsealInput::ShamirShares(shares))
            .map_err(|e| e.to_string());
    }
    if let Some(pass) = &req.passphrase {
        let p_bytes = Zeroizing::new(pass.as_bytes().to_vec());
        if sealed.provider_id == kms_seal::PROVIDER_PBKDF2_V1 {
            let prov = Pbkdf2SealProvider::new(p_bytes.to_vec(), kms_seal::PBKDF2_MIN_ITERATIONS)
                .map_err(|e| e.to_string())?;
            return prov
                .unseal_mek(sealed, UnsealInput::Passphrase(p_bytes.as_slice()))
                .map_err(|e| e.to_string());
        }
        let prov = Argon2idSealProvider::new(p_bytes.to_vec()).map_err(|e| e.to_string())?;
        return prov
            .unseal_mek(sealed, UnsealInput::Passphrase(p_bytes.as_slice()))
            .map_err(|e| e.to_string());
    }
    if req.hardware {
        #[cfg(all(target_os = "linux", feature = "tpm2"))]
        {
            let mode = build_tpm_policy_mode(tpm_policy_mode, tpm_pcrs)?;
            let prov = kms_seal::linux_tpm2::Tpm2SealProvider::new(tpm_tcti, mode);
            return prov
                .unseal_mek(sealed, UnsealInput::Hardware)
                .map_err(|e| e.to_string());
        }
        #[cfg(not(all(target_os = "linux", feature = "tpm2")))]
        {
            let _ = (tpm_tcti, tpm_policy_mode, tpm_pcrs);
            return Err("hardware TPM2 feature not compiled into this binary".into());
        }
    }
    Err("unseal request must provide shamir_shares, passphrase, or hardware=true".into())
}

#[cfg(all(target_os = "linux", feature = "tpm2"))]
fn build_tpm_policy_mode(
    mode_str: Option<&str>,
    pcrs: Option<&[u32]>,
) -> Result<kms_seal::linux_tpm2::TpmPcrPolicyMode, String> {
    let pcr_list = pcrs.map(|s| s.to_vec()).unwrap_or_else(|| vec![7]);
    match mode_str.unwrap_or("strict-pcr") {
        "strict-pcr" => Ok(kms_seal::linux_tpm2::TpmPcrPolicyMode::StrictPcr { pcrs: pcr_list }),
        "cloud-pcr-or-recovery" => {
            // Note: actual policy digest comes from sealed.mek metadata during unseal.
            Ok(kms_seal::linux_tpm2::TpmPcrPolicyMode::CloudPcrOrRecovery {
                pcrs: pcr_list,
                recovery_policy_digest: [0u8; 32],
            })
        }
        other => Err(format!("unknown tpm_policy_mode `{other}`")),
    }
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

fn reconcile_pqc_preset(store: &KmsStore, cfg_preset: PqcPreset) -> PqcPreset {
    if let Ok(Some(raw)) = store.get_meta(META_PQC_PRESET)
        && let Ok(s) = std::str::from_utf8(&raw)
    {
        let quoted = format!("\"{s}\"");
        if let Ok(stored) = serde_json::from_str::<PqcPreset>(&quoted) {
            if stored != cfg_preset {
                tracing::warn!(
                    stored = ?stored,
                    configured = ?cfg_preset,
                    "using stored META_PQC_PRESET from state.redb; update via PUT /v1/pqc-preset to change"
                );
            }
            return stored;
        }
    }
    cfg_preset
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
    let store = Arc::new(KmsStore::open(&db_path, subkeys).map_err(|e| e.to_string())?);
    let effective_preset = reconcile_pqc_preset(&store, cfg.pqc_preset);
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

    // COMP-06: warn immediately on unseal/startup if verified backup is missing or stale.
    let last_bak = store
        .get_meta(kms_store::META_LAST_VERIFIED_BACKUP)
        .ok()
        .flatten()
        .and_then(|v| <[u8; 8]>::try_from(v.as_slice()).ok())
        .map(u64::from_be_bytes)
        .unwrap_or(0);
    let max_age_secs = cfg.backup_max_age_hours.saturating_mul(3600);
    if last_bak == 0 || kms_os::unix_now_secs().saturating_sub(last_bak) > max_age_secs {
        tracing::warn!(
            instance_uuid = %instance_uuid,
            last_verified_backup_unix = last_bak,
            backup_max_age_hours = cfg.backup_max_age_hours,
            "verified backup is missing or stale at unseal"
        );
    }

    let audit = AuditWriter::open_with_options(
        cfg.audit_dir.clone(),
        instance_uuid,
        cfg.audit_max_segment_bytes,
        cfg.audit_rotate_daily,
        cfg.audit_hmac_key.as_deref().copied(),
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
    audit_dir: PathBuf,
    pqc_preset: PqcPreset,
    audit_max_segment_bytes: u64,
    audit_rotate_daily: bool,
    backup_max_age_hours: u64,
    backup_dir: Option<PathBuf>,
    backup_signing_key_alias: Option<String>,
    audit_hmac_key: Option<Zeroizing<[u8; 48]>>,
    tpm_tcti: Option<String>,
    tpm_policy_mode: Option<String>,
    tpm_pcrs: Option<Vec<u32>>,
    recipient_kem: Option<(AlgId, Vec<u8>)>,
}

impl LifecycleController for DaemonLifecycle {
    fn unseal(
        &self,
        req: &UnsealReq,
        state: &AppState,
        auth_bindings: Arc<AuthBindings>,
        policies: Arc<RwLock<Vec<PolicyDoc>>>,
    ) -> Result<Uuid, String> {
        if state
            .unsealed
            .read()
            .map_err(|_| "state lock poisoned".to_string())?
            .is_some()
        {
            return Err("KMS is already unsealed".into());
        }
        let sealed_path = self.data_dir.join("sealed.mek");
        let sealed = read_sealed_header(&sealed_path).map_err(|e| e.to_string())?;
        let mek = unseal_mek_from_req(
            &sealed,
            req,
            self.tpm_tcti.clone(),
            self.tpm_policy_mode.as_deref(),
            self.tpm_pcrs.as_deref(),
        )?;
        let uuid = sealed.instance_uuid;
        let svc = open_services(
            self,
            uuid,
            mek,
            auth_bindings,
            policies,
            &state.policies_db_managed,
        )?;
        let mut guard = state
            .unsealed
            .write()
            .map_err(|_| "state lock poisoned".to_string())?;
        if guard.is_some() {
            return Err("KMS is already unsealed".into());
        }
        *guard = Some(svc);
        Ok(uuid)
    }

    fn backup_config(&self) -> Option<BackupRuntimeConfig> {
        Some(BackupRuntimeConfig {
            data_dir: self.data_dir.clone(),
            audit_dir: self.audit_dir.clone(),
            backup_dir: self.backup_dir.clone(),
            backup_max_age_hours: self.backup_max_age_hours,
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
            .field("audit_dir", &self.audit_dir)
            .field("pqc_preset", &self.pqc_preset)
            .field("backup_dir", &self.backup_dir)
            .field(
                "audit_hmac_key",
                &self.audit_hmac_key.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

fn try_auto_unseal(
    lc: &DaemonLifecycle,
    mode: Option<&str>,
) -> Result<Option<(Uuid, kms_os::LockedBuf<32>)>, Box<dyn std::error::Error>> {
    // Validate mode upfront so typos/unsupported modes always fail closed even if sealed.mek is absent.
    match mode {
        None | Some("env-passphrase") | Some("env-shamir") => {}
        #[cfg(all(target_os = "linux", feature = "tpm2"))]
        Some("tpm2") => {}
        #[cfg(not(all(target_os = "linux", feature = "tpm2")))]
        Some("tpm2") => {
            return Err(
                "unseal_mode=\"tpm2\" requires a Linux build with the `tpm2` feature enabled"
                    .into(),
            );
        }
        Some(other) => {
            return Err(format!("unknown or unsupported unseal_mode `{other}`").into());
        }
    }

    let Some(mode) = mode else {
        return Ok(None);
    };
    let sealed_path = lc.data_dir.join("sealed.mek");
    match std::fs::symlink_metadata(&sealed_path) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let sealed = read_sealed_header(&sealed_path)?;

    match mode {
        "env-passphrase" => {
            tracing::warn!(
                "unseal_mode=\"env-passphrase\" reads KMS_UNSEAL_PASSPHRASE from env; prefer `kms-cli unseal` over IPC or systemd LoadCredential="
            );
            let pass_raw = match std::env::var("KMS_UNSEAL_PASSPHRASE") {
                Ok(v) => Zeroizing::new(v),
                Err(std::env::VarError::NotPresent) => return Ok(None),
                Err(e) => return Err(format!("invalid KMS_UNSEAL_PASSPHRASE env var: {e}").into()),
            };
            let p_bytes = Zeroizing::new(pass_raw.as_bytes().to_vec());
            let mek = if sealed.provider_id == kms_seal::PROVIDER_PBKDF2_V1 {
                let prov =
                    Pbkdf2SealProvider::new(p_bytes.to_vec(), kms_seal::PBKDF2_MIN_ITERATIONS)?;
                prov.unseal_mek(&sealed, UnsealInput::Passphrase(p_bytes.as_slice()))?
            } else {
                let prov = Argon2idSealProvider::new(p_bytes.to_vec())?;
                prov.unseal_mek(&sealed, UnsealInput::Passphrase(p_bytes.as_slice()))?
            };
            Ok(Some((sealed.instance_uuid, mek)))
        }
        "env-shamir" => {
            tracing::warn!(
                "unseal_mode=\"env-shamir\" reads KMS_UNSEAL_SHAMIR_SHARES from env; prefer `kms-cli unseal` over IPC or systemd LoadCredential="
            );
            let raw = match std::env::var("KMS_UNSEAL_SHAMIR_SHARES") {
                Ok(v) => Zeroizing::new(v),
                Err(std::env::VarError::NotPresent) => return Ok(None),
                Err(e) => {
                    return Err(format!("invalid KMS_UNSEAL_SHAMIR_SHARES env var: {e}").into());
                }
            };
            let shares: Zeroizing<Vec<String>> = Zeroizing::new(
                raw.split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect(),
            );
            let prov = shamir_provider_from_sealed(&sealed)?;
            let mek = prov.unseal_mek(&sealed, UnsealInput::ShamirShares(&shares))?;
            Ok(Some((sealed.instance_uuid, mek)))
        }
        #[cfg(all(target_os = "linux", feature = "tpm2"))]
        "tpm2" => {
            let req = UnsealReq {
                shamir_shares: None,
                passphrase: None,
                hardware: true,
            };
            let mek = unseal_mek_from_req(
                &sealed,
                &req,
                lc.tpm_tcti.clone(),
                lc.tpm_policy_mode.as_deref(),
                lc.tpm_pcrs.as_deref(),
            )?;
            Ok(Some((sealed.instance_uuid, mek)))
        }
        other => Err(format!("unknown or unsupported unseal_mode `{other}`").into()),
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
    let raw = Zeroizing::new(hex::decode(text.trim())?);
    if raw.len() != 48 {
        return Err(format!(
            "{field_name} must contain exactly 48 hex-encoded bytes (96 hex chars)"
        )
        .into());
    }
    let mut key = Zeroizing::new([0u8; 48]);
    key.copy_from_slice(raw.as_slice());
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
fn take_systemd_unix_listener()
-> Result<Option<tokio::net::UnixListener>, Box<dyn std::error::Error>> {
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
    std_listener
        .local_addr()
        .map_err(|e| format!("systemd activation fd 3 is not a valid Unix domain socket: {e}"))?;
    std_listener.set_nonblocking(true)?;
    Ok(Some(tokio::net::UnixListener::from_std(std_listener)?))
}

async fn run_daemon(
    cfg_path: PathBuf,
    external_stop: Option<tokio::sync::oneshot::Receiver<()>>,
    on_ready: Option<Box<dyn FnOnce() + Send>>,
) -> Result<(), Box<dyn std::error::Error>> {
    let cfg_file = open_verified_readonly_config_file(&cfg_path)?;
    let cfg_text = read_file_to_string_capped(
        cfg_file,
        MAX_CONFIG_FILE_BYTES,
        &cfg_path.display().to_string(),
    )?;
    let cfg: DaemonConfig = toml::from_str(&cfg_text)?;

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
    if let Some(bdir) = cfg.backup_dir.as_ref() {
        verify_private_dir_mode(bdir, 0o077)?;
    }

    let recipient_kem = parse_recipient_kem(
        cfg.backup_recipient_alg.as_deref(),
        cfg.backup_recipient_pubkey_b64.as_deref(),
    )?;
    let audit_hmac_key = load_audit_hmac_key(cfg.audit_hmac_key_file.as_ref())?;
    let step_up_hmac_key = load_step_up_hmac_key(cfg.step_up_hmac_key_file.as_ref())?;
    let lifecycle = Arc::new(DaemonLifecycle {
        data_dir: cfg.data_dir.clone(),
        audit_dir: cfg.audit_dir.clone(),
        pqc_preset: cfg.pqc_preset,
        audit_max_segment_bytes: cfg.audit_max_segment_bytes,
        audit_rotate_daily: cfg.audit_rotate_daily,
        backup_max_age_hours: cfg.backup_max_age_hours.max(1),
        backup_dir: cfg.backup_dir.clone(),
        backup_signing_key_alias: cfg.backup_signing_key_alias.clone(),
        audit_hmac_key,
        tpm_tcti: cfg.tpm_tcti.clone(),
        tpm_policy_mode: cfg.tpm_policy_mode.clone(),
        tpm_pcrs: cfg.tpm_pcrs.clone(),
        recipient_kem,
    });

    let policies = Arc::new(RwLock::new(
        load_policies_from_dir(cfg.policy_dir.as_ref())
            .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?,
    ));
    let auth_bindings = Arc::new(
        cfg.auth_bindings
            .into_bindings()
            .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?,
    );

    let sealed_path = cfg.data_dir.join("sealed.mek");
    let known_uuid = match std::fs::symlink_metadata(&sealed_path) {
        Ok(_) => read_sealed_header(&sealed_path)?.instance_uuid,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Uuid::nil(),
        Err(e) => return Err(e.into()),
    };

    let state = match try_auto_unseal(&lifecycle, cfg.unseal_mode.as_deref())? {
        Some((instance_uuid, mek)) => {
            let db_managed = AtomicBool::new(false);
            let svc = open_services(
                &lifecycle,
                instance_uuid,
                mek,
                auth_bindings.clone(),
                policies.clone(),
                &db_managed,
            )?;
            svc.audit
                .append_server("kms:DaemonStart", "unsealed", "ALLOW", None)
                .await?;
            let app_state = AppState::new_unsealed(svc)
                .with_lifecycle(lifecycle.clone(), cfg.backup_max_age_hours)
                .with_step_up_hmac_key(step_up_hmac_key);
            app_state
                .policies_db_managed
                .store(db_managed.load(Ordering::Acquire), Ordering::Release);
            app_state
        }
        None => {
            tracing::warn!("starting in SEALED mode (503 until unsealed via kms-cli unseal)");
            AppState::new_sealed_with_lifecycle(
                known_uuid,
                auth_bindings.clone(),
                policies.clone(),
                lifecycle.clone(),
                cfg.backup_max_age_hours,
            )
            .with_step_up_hmac_key(step_up_hmac_key)
        }
    };

    // PERF-02 / PERF-17: dedicated systemd watchdog task completely decoupled from blocking redb
    // writes so backup/compaction/flush cannot starve WatchdogSec=30s and cause SIGABRT.
    let (bg_stop_tx, mut wd_stop_rx) = tokio::sync::watch::channel(false);
    let mut gc_stop_rx = bg_stop_tx.subscribe();
    let wd_task = tokio::spawn(async move {
        let mut wd_tick = tokio::time::interval(Duration::from_secs(5));
        wd_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = wd_tick.tick() => notify_systemd_watchdog(),
                _ = wd_stop_rx.changed() => break,
            }
        }
    });
    let bg_state = state.clone();
    let gc_task = tokio::spawn(async move {
        let mut flush_tick = tokio::time::interval(Duration::from_secs(5));
        flush_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut gc_tick = tokio::time::interval(Duration::from_secs(60));
        gc_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = gc_stop_rx.changed() => break,
                _ = flush_tick.tick() => {
                    if let Some(svc) = bg_state.unsealed.read().ok().and_then(|g| g.clone()) {
                        let k = svc.keys.clone();
                        match tokio::task::spawn_blocking(move || k.flush_usage_deltas()).await {
                            Ok(Err(e)) => tracing::warn!(error = %e, "flush_usage_deltas failed"),
                            Err(e) => tracing::error!(error = %e, "flush_usage_deltas panicked"),
                            Ok(Ok(_)) => {}
                        }
                    }
                }
                _ = gc_tick.tick() => {
                    if let Some(svc) = bg_state.unsealed.read().ok().and_then(|g| g.clone()) {
                        let l = svc.leases.clone();
                        let k = svc.keys.clone();
                        match tokio::task::spawn_blocking(move || l.sweep_expired()).await {
                            Ok(Err(e)) => tracing::warn!(error = %e, "lease sweep_expired failed"),
                            Err(e) => tracing::error!(error = %e, "lease sweep_expired panicked"),
                            Ok(Ok(_)) => {}
                        }
                        match tokio::task::spawn_blocking(move || k.purge_expired_deletions()).await {
                            Ok(Err(e)) => tracing::warn!(error = %e, "purge_expired_deletions failed"),
                            Err(e) => tracing::error!(error = %e, "purge_expired_deletions panicked"),
                            Ok(Ok(n)) if n > 0 => tracing::info!(purged = n, "purged expired key deletions"),
                            Ok(Ok(_)) => {}
                        }
                    }
                }
            }
        }
    });

    let router = build_router(state.clone());

    // Optional PQ mTLS listener.
    let mtls_task = if let Some(ref mtls) = cfg.mtls {
        let tls_cfg = kms_transport::load_pq_mtls_config_from_pem_files(
            &mtls.server_cert_pem,
            &mtls.server_key_pem,
            &mtls.client_ca_pem,
            mtls.cnsa2_strict,
        )?;
        let tcp_listener = tokio::net::TcpListener::bind(&mtls.listen_addr).await?;
        tracing::info!(addr = %mtls.listen_addr, cnsa2_strict = mtls.cnsa2_strict, "kms-daemon listening on PQ mTLS");
        let app_mtls = router.clone();
        Some(tokio::spawn(async move {
            if let Err(e) = kms_transport::serve_mtls(tcp_listener, tls_cfg, app_mtls).await {
                tracing::error!(error = %e, "PQ mTLS listener terminated");
            }
        }))
    } else {
        None
    };

    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};

        let (listener, _sock_lock, socket_activated) = match take_systemd_unix_listener()? {
            Some(l) => {
                tracing::info!("using systemd socket-activated Unix domain socket (fd 3)");
                (l, None, true)
            }
            None => {
                let (l, lock) = kms_transport::bind_unix_socket_guarded(&cfg.socket_path)?;
                (l, Some(lock), false)
            }
        };
        if cfg.enable_seccomp {
            install_seccomp_filter(SeccompPolicy::default())?;
        }
        notify_systemd_ready();
        if let Some(cb) = on_ready {
            cb();
        }
        tracing::info!(
            socket = %cfg.socket_path.display(),
            socket_activated,
            "kms-daemon listening on UDS"
        );

        let allow_root = cfg.allow_root_cli;
        let mut sigterm = signal(SignalKind::terminate())?;
        let mut sighup = signal(SignalKind::hangup())?;
        let pdir_reload = cfg.policy_dir.clone();
        let pol_reload = policies.clone();
        let state_reload = state.clone();
        let stop_rx = external_stop;
        let mut listener_failed = false;

        tokio::select! {
            res = kms_transport::serve_unix(listener, router, allow_root) => {
                if let Err(e) = res {
                    listener_failed = true;
                    tracing::error!(error = %e, "UDS listener terminated");
                }
            }
            _ = async {
                if let Some(rx) = stop_rx {
                    let _ = rx.await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                tracing::info!("external stop signal received; sealing state");
            }
            _ = tokio::signal::ctrl_c() => {
                tracing::info!("SIGINT received; sealing state");
            }
            _ = sigterm.recv() => {
                tracing::info!("SIGTERM received; sealing state");
            }
            _ = async {
                loop {
                    let _ = sighup.recv().await;
                    let _policy_guard = state_reload.policy_write_lock.lock().await;
                    if state_reload.policies_db_managed.load(Ordering::Acquire) {
                        tracing::warn!(
                            "SIGHUP ignored for policy_dir because T_POLICIES overrides disk policies; update via POST /v1/policy/apply"
                        );
                        continue;
                    }
                    let svc_opt = state_reload
                        .unsealed
                        .read()
                        .ok()
                        .and_then(|g| g.clone());
                    if let Some(svc) = svc_opt {
                        let store = svc.store.clone();
                        match tokio::task::spawn_blocking(move || {
                            load_policies_from_store(&store).map_err(|e| e.to_string())
                        })
                        .await
                        {
                            Ok(Ok(db_policies)) if !db_policies.is_empty() => {
                                state_reload
                                    .policies_db_managed
                                    .store(true, Ordering::Release);
                                tracing::warn!(
                                    "SIGHUP ignored for policy_dir because T_POLICIES overrides disk policies; update via POST /v1/policy/apply"
                                );
                                continue;
                            }
                            Ok(Ok(_)) => {}
                            Ok(Err(e)) => {
                                tracing::error!(
                                    error = %e,
                                    "SIGHUP aborted: failed to read T_POLICIES; keeping previous policies"
                                );
                                continue;
                            }
                            Err(e) => {
                                tracing::error!(
                                    error = %e,
                                    "SIGHUP aborted: T_POLICIES reader task failed; keeping previous policies"
                                );
                                continue;
                            }
                        }
                    }
                    let pdir = pdir_reload.clone();
                    match tokio::task::spawn_blocking(move || load_policies_from_dir(pdir.as_ref()))
                        .await
                    {
                        Ok(Ok(new_docs)) => match pol_reload.write() {
                            Ok(mut g) => {
                                let count = new_docs.len();
                                *g = new_docs;
                                tracing::info!(count, "SIGHUP reloaded policies from disk");
                            }
                            Err(_) => {
                                tracing::error!("SIGHUP policy reload failed: policy lock poisoned");
                            }
                        },
                        Ok(Err(e)) => {
                            tracing::error!(error = %e, "SIGHUP policy reload failed; keeping previous policies");
                        }
                        Err(e) => {
                            tracing::error!(error = %e, "SIGHUP policy reload task failed; keeping previous policies");
                        }
                    }
                }
            } => {}
        }

        if let Some(t) = mtls_task {
            t.abort();
        }
        let _ = bg_stop_tx.send(true);
        let _ = wd_task.await;
        let _ = gc_task.await;
        // Flush deltas, audit shutdown, seal memory, and unlink socket (unless socket-activated).
        let taken = state.unsealed.write().ok().and_then(|mut g| g.take());
        if let Some(svc) = taken {
            let k = svc.keys.clone();
            match tokio::task::spawn_blocking(move || k.flush_usage_deltas()).await {
                Ok(Err(e)) => tracing::error!(error = %e, "shutdown flush_usage_deltas failed"),
                Err(e) => tracing::error!(error = %e, "shutdown flush_usage_deltas task failed"),
                Ok(Ok(_)) => {}
            }
            let outcome = if listener_failed { "ERROR" } else { "ALLOW" };
            let err_code = listener_failed.then(|| "ListenerError".to_string());
            if let Err(e) = svc
                .audit
                .append_server("kms:DaemonShutdown", "sealed", outcome, err_code)
                .await
            {
                tracing::error!(error = %e, "failed to record kms:DaemonShutdown audit event");
            }
        }
        if !socket_activated {
            let _ = std::fs::remove_file(&cfg.socket_path);
        }
    }

    #[cfg(target_os = "windows")]
    {
        let _ = cfg.enable_seccomp;
        // COMP-02: build explicit protected SDDL granting GA to SY/BA and GRGW to configured SIDs.
        let mut sddl = String::from("D:P(A;;GA;;;SY)(A;;GA;;;BA)");
        for sid in &cfg.windows_pipe_allowed_sids {
            let trimmed = sid.trim();
            let valid_sid = trimmed.strip_prefix("S-1-").is_some_and(|rest| {
                !rest.is_empty()
                    && rest
                        .split('-')
                        .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
            });
            if !valid_sid {
                return Err(format!(
                    "invalid Windows SID `{trimmed}` in windows_pipe_allowed_sids"
                )
                .into());
            }
            sddl.push_str(&format!("(A;;GRGW;;;{trimmed})"));
        }
        let pipe_name = cfg.socket_path.to_string_lossy().to_string();
        let stop_rx = external_stop;
        notify_systemd_ready();
        if let Some(cb) = on_ready {
            cb();
        }
        let mut listener_failed = false;
        tokio::select! {
            res = kms_transport::serve_windows(pipe_name, sddl.to_string(), router) => {
                if let Err(e) = res {
                    listener_failed = true;
                    tracing::error!(error = %e, "Windows Named Pipe listener terminated");
                }
            }
            _ = async {
                if let Some(rx) = stop_rx {
                    let _ = rx.await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                tracing::info!("SCM stop signal received; sealing state");
            }
            _ = tokio::signal::ctrl_c() => {
                tracing::info!("shutdown signal received; sealing state");
            }
        }
        if let Some(t) = mtls_task {
            t.abort();
        }
        let _ = bg_stop_tx.send(true);
        let _ = wd_task.await;
        let _ = gc_task.await;
        let taken = state.unsealed.write().ok().and_then(|mut g| g.take());
        if let Some(svc) = taken {
            let k = svc.keys.clone();
            match tokio::task::spawn_blocking(move || k.flush_usage_deltas()).await {
                Ok(Err(e)) => tracing::error!(error = %e, "shutdown flush_usage_deltas failed"),
                Err(e) => tracing::error!(error = %e, "shutdown flush_usage_deltas task failed"),
                Ok(Ok(_)) => {}
            }
            let outcome = if listener_failed { "ERROR" } else { "ALLOW" };
            let err_code = listener_failed.then(|| "ListenerError".to_string());
            if let Err(e) = svc
                .audit
                .append_server("kms:DaemonShutdown", "sealed", outcome, err_code)
                .await
            {
                tracing::error!(error = %e, "failed to record kms:DaemonShutdown audit event");
            }
        }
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
            let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();
            let ready_handle = status_handle;
            let ready_watcher = std::thread::spawn(move || {
                if ready_rx.blocking_recv().is_ok() {
                    let _ = ready_handle.set_service_status(ServiceStatus {
                        service_type: ServiceType::OWN_PROCESS,
                        current_state: ServiceState::Running,
                        controls_accepted: ServiceControlAccept::STOP
                            | ServiceControlAccept::SHUTDOWN,
                        exit_code: ServiceExitCode::Win32(0),
                        checkpoint: 0,
                        wait_hint: Duration::default(),
                        process_id: None,
                    });
                }
            });
            let exit_code = match (
                WINDOWS_CFG_PATH.get().cloned(),
                tokio::runtime::Runtime::new(),
            ) {
                (Some(cfg), Ok(rt)) => {
                    let on_ready = Box::new(move || {
                        let _ = ready_tx.send(());
                    });
                    match rt.block_on(run_daemon(cfg, Some(stop_rx), Some(on_ready))) {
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
            let _ = ready_watcher.join();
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
    rt.block_on(run_daemon(cfg_path, None, None))
}
