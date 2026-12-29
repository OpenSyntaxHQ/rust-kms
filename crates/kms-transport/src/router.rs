pub(crate) mod operation;

use operation::{Credential, Effect};

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Extension, FromRequest, Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use kms_audit::event::UNSEAL_READY;
use kms_audit::{ApprovalEvidence, AuditEventInput, AuditWriter};
use kms_auth::{AuthError, LeaseManager, MAX_LEASE_SCOPE_LEN, StepUpApproval};
use kms_core::envelope::{
    MAX_CIPHERTEXT_LEN, MAX_ENVELOPE_BASE64_BYTES, MAX_ENVELOPE_BYTES, MAX_KEM_CT_LEN,
};
use kms_core::serde_zeroizing::{
    Base64Ref, MAX_RPC_REQUEST_BODY_BYTES, MAX_RPC_RESPONSE_BYTES, SecretBuffer, SecretText,
};
use kms_core::{AlgId, EncryptionContext, KmsEnvelopeV1, hmac_sha384_verify};
use kms_keys::{
    DeriveKdf, KeyError, KeyManager, KeyOperation, KeyRecord, KeySummary, KeyUsage,
    KeyVersionState, UsagePosition,
};
use kms_policy::{EvalRequest, PolicyDoc, PqcPreset, evaluate_policies, validate_policy_set};
use kms_store::store::xor_digest_into;
use kms_store::{
    BackupHeaderSigner, BackupHealth, BackupOptions, KmsStore, MAX_RECOVERY_EVIDENCE_BYTES,
    META_PQC_PRESET, RecoveryEvidence, RecoveryVerifier, StoreError, T_KV_SECRETS, T_POLICIES,
    create_encrypted_backup_with_options,
};
use redb::{Durability, ReadableDatabase, ReadableTable};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::ipc::PeerIdentity;
use generation::{Access, Gate, Generation, Phase, UnsealTransition};

mod collection;
mod generation;

/// Default backup staleness threshold used by `GET /v1/health`.
pub const DEFAULT_BACKUP_MAX_AGE_HOURS: u64 = 24;
/// Maximum allowed length for a caller-supplied `x-kms-trace-id` header.
pub const MAX_TRACE_ID_LEN: usize = 128;

/// Principal binding entry mapping OS peer identity or pinned mTLS SPKI SHA-384 to a principal.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthBindings {
    /// Linux UID -> principal name (e.g., `1001 -> "svc:app-backend"`).
    #[serde(default)]
    pub unix_uids: HashMap<u32, String>,
    /// Windows SID -> principal name.
    #[serde(default)]
    pub windows_sids: HashMap<String, String>,
    /// Pinned mTLS leaf SubjectPublicKeyInfo SHA-384 (full 96 lowercase hex chars) -> principal.
    #[serde(default)]
    pub mtls_spkis: HashMap<String, String>,
}

impl AuthBindings {
    pub fn resolve(&self, peer: &PeerIdentity) -> Option<String> {
        match peer {
            PeerIdentity::Unix { uid, .. } => self.unix_uids.get(uid).cloned(),
            PeerIdentity::Windows { sid, .. } => self.windows_sids.get(sid).cloned(),
            PeerIdentity::MtlsCert {
                subject_cn: _,
                spki_sha384,
            } => self
                .mtls_spkis
                .get(&spki_sha384.to_ascii_lowercase())
                .cloned(),
        }
    }
}

/// Optional runtime configuration for daemon-triggered encrypted backups.
#[derive(Clone)]
pub struct BackupRuntimeConfig {
    pub data_dir: PathBuf,
    pub audit_dir: PathBuf,
    pub backup_dir: Option<PathBuf>,
    pub backup_identity_dir: Option<PathBuf>,
    pub recipient_kem: Option<(AlgId, Vec<u8>)>,
    pub audit_hmac_key: Option<Arc<Zeroizing<[u8; 48]>>>,
    /// Optional signing key alias (e.g. `prod/backup/manifest-signing`) authenticating `.rkmsbak`.
    pub signing_key_alias: Option<String>,
}

impl BackupRuntimeConfig {
    /// Validates the separately provisioned archive and origin-side custody directories.
    pub fn backup_directories(&self) -> std::io::Result<Option<(PathBuf, PathBuf)>> {
        use std::io::{Error, ErrorKind};
        let (archive, custody) = match (&self.backup_dir, &self.backup_identity_dir) {
            (None, None) => return Ok(None),
            (Some(archive), Some(custody)) => (archive, custody),
            _ => {
                return Err(Error::new(
                    ErrorKind::InvalidInput,
                    "backup_dir and backup_identity_dir must be configured together",
                ));
            }
        };
        kms_os::verify_private_directory(archive).map_err(Error::other)?;
        kms_os::verify_private_directory(custody).map_err(Error::other)?;
        let archive = archive.canonicalize()?;
        let custody = custody.canonicalize()?;
        let data = self.data_dir.canonicalize()?;
        let audit = kms_os::offline::canonical_path_allow_missing(&self.audit_dir)?;
        let overlaps = |first: &PathBuf, second: &PathBuf| {
            first.starts_with(second) || second.starts_with(first)
        };
        if overlaps(&archive, &custody)
            || [&data, &audit]
                .into_iter()
                .any(|dir| overlaps(&archive, dir) || overlaps(&custody, dir))
        {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "backup_dir and backup_identity_dir must be disjoint from each other, data_dir and audit_dir",
            ));
        }
        Ok(Some((archive, custody)))
    }
}

impl std::fmt::Debug for BackupRuntimeConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BackupRuntimeConfig")
            .field("data_dir", &self.data_dir)
            .field("audit_dir", &self.audit_dir)
            .field("backup_dir", &self.backup_dir)
            .field("backup_identity_dir", &self.backup_identity_dir)
            .field(
                "recipient_kem",
                &self.recipient_kem.as_ref().map(|(a, pk)| (*a, pk.len())),
            )
            .field(
                "audit_hmac_key",
                &self.audit_hmac_key.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

struct ProtectedJson<T>(T);

impl<S: Send + Sync, T: DeserializeOwned> FromRequest<S> for ProtectedJson<T> {
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        Json::<T>::from_request(req, state)
            .await
            .map(|Json(value)| Self(value))
            .map_err(|err| ApiError::pre_dispatch(err.status(), "invalid JSON request"))
    }
}

fn secret_response(value: &impl Serialize) -> Result<Response, ApiError> {
    let mut body = SecretBuffer::new(MAX_RPC_RESPONSE_BYTES);
    serde_json::to_writer(&mut body, value)
        .map_err(|_| ApiError::internal("could not serialize response"))?;
    let headers = [
        (axum::http::header::CONTENT_TYPE, "application/json"),
        (axum::http::header::CACHE_CONTROL, "no-store"),
    ];
    Ok((headers, Bytes::from_owner(body)).into_response())
}

#[derive(Serialize)]
struct LoginReply<'a> {
    trace_id: &'a str,
    principal: &'a str,
    lease_token: &'a str,
    expires_at_unix: u64,
    deduplicated: bool,
}

#[derive(Serialize)]
struct StepUpReply<'a> {
    trace_id: &'a str,
    step_up_token: &'a str,
    approval_id: Uuid,
    bound_action: &'a str,
    bound_resource: &'a str,
    approver_principal: &'a str,
    expires_at_unix: u64,
}

#[derive(Serialize)]
struct PlaintextReply<'a> {
    trace_id: &'a str,
    plaintext_b64: Base64Ref<'a>,
    key_uuid: Uuid,
    key_version: u32,
    policy_warning: Option<&'static str>,
}

#[derive(Serialize)]
struct DataKeyReply<'a> {
    trace_id: &'a str,
    plaintext_dek_b64: Base64Ref<'a>,
    wrapped_dek_b64: Base64Ref<'a>,
    key_uuid: Uuid,
    key_version: u32,
    policy_warning: Option<&'static str>,
}

#[derive(Serialize)]
struct EncapsulationReply<'a> {
    trace_id: &'a str,
    kem_ciphertext_b64: Base64Ref<'a>,
    shared_secret_b64: Base64Ref<'a>,
    key_version: u32,
    policy_warning: Option<&'static str>,
}

#[derive(Serialize)]
struct DecapsulationReply<'a> {
    trace_id: &'a str,
    shared_secret_b64: Base64Ref<'a>,
    policy_warning: Option<&'static str>,
}

#[derive(Serialize)]
struct DerivationReply<'a> {
    trace_id: &'a str,
    derived_key_b64: Base64Ref<'a>,
    key_version: u32,
    policy_warning: Option<&'static str>,
}

#[derive(Serialize)]
struct KvReply<'a> {
    trace_id: &'a str,
    path: &'a str,
    version: u32,
    value_b64: Base64Ref<'a>,
}

/// Request body for `POST /v1/unseal`.
#[derive(Deserialize)]
pub struct UnsealReq {
    /// Shamir share envelopes (for `shamir-gf256-v1` sealed MEKs).
    #[serde(default)]
    pub shamir_shares: Option<Vec<SecretText>>,
    /// Passphrase (for `argon2id-v1` or `pbkdf2-hmac-sha384-v1` sealed MEKs).
    #[serde(default)]
    pub passphrase: Option<SecretText>,
    /// Use platform hardware TPM 2.0 unseal (`linux-tpm2-esapi-v1`).
    #[serde(default)]
    pub hardware: bool,
}

impl std::fmt::Debug for UnsealReq {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnsealReq")
            .field(
                "shamir_shares",
                &self
                    .shamir_shares
                    .as_ref()
                    .map(|v| format!("[{} redacted]", v.len())),
            )
            .field(
                "passphrase",
                &self.passphrase.as_ref().map(|_| "[REDACTED]"),
            )
            .field("hardware", &self.hardware)
            .finish()
    }
}

/// Optional daemon lifecycle hook enabling `POST /v1/unseal` and `POST /v1/seal` without creating
/// a dependency cycle between `kms-transport` and `kms-seal`.
pub trait LifecycleController: Send + Sync + std::fmt::Debug {
    /// Prepares unsealed services and policy state for publication by the router.
    fn prepare_unseal(
        &self,
        req: &UnsealReq,
        auth_bindings: Arc<AuthBindings>,
        bootstrap_policies: Vec<PolicyDoc>,
    ) -> Result<(UnsealedServices, bool), String>;
    /// Optional backup runtime configuration used by `POST /v1/backup` and `GET /v1/health`.
    fn backup_config(&self) -> Option<BackupRuntimeConfig>;
}

/// Shared runtime state held by the axum router when unsealed.
#[derive(Debug)]
pub struct UnsealedServices {
    pub store: Arc<KmsStore>,
    pub keys: Arc<KeyManager>,
    pub leases: Arc<LeaseManager>,
    pub audit: AuditWriter,
    pub policies: Arc<RwLock<Vec<PolicyDoc>>>,
    pub auth_bindings: Arc<AuthBindings>,
}

impl UnsealedServices {
    /// Check authenticated recovery status before admitting work.
    pub fn check_backup_health(
        store: &KmsStore,
        verifier: Option<&RecoveryVerifier>,
        max_age_hours: u64,
    ) -> Result<(), StoreError> {
        let health = store.backup_health(verifier, max_age_hours)?;
        if health.stale {
            tracing::warn!(
                instance_uuid = %store.instance_uuid(),
                backup_status = health.status,
                backup_max_age_hours = max_age_hours,
                "verified backup is missing or stale at unseal"
            );
        }
        Ok(())
    }
}

/// Top-level daemon state (`Sealed` rejects all crypto calls with `503`).
#[derive(Clone)]
pub struct AppState {
    pub instance_uuid: Uuid,
    gate: Arc<Gate>,
    /// Retained while sealed so `POST /v1/unseal` and `POST /v1/seal` verify peer bindings.
    pub auth_bindings: Arc<AuthBindings>,
    /// File-backed policy for manual unseal, independent of managed policy.
    bootstrap_policies: Arc<RwLock<Vec<PolicyDoc>>>,
    pub policies: Arc<RwLock<Vec<PolicyDoc>>>,
    pub lifecycle: Option<Arc<dyn LifecycleController>>,
    pub backup_max_age_hours: u64,
    recovery_verifier: Option<Arc<RecoveryVerifier>>,
    /// Optional HMAC-SHA-384 key verifying distinct-approver step-up MFA attestations.
    /// When `None`, `POST /v1/auth/step-up` fails closed with `503 ServiceUnavailable`.
    step_up_hmac_key: Option<Arc<Zeroizing<[u8; 48]>>>,
    /// Serializes policy replacement, file reload, and unseal activation.
    /// Writers take this before inspecting active authority or opening a policy transaction.
    pub policy_write_lock: Arc<tokio::sync::Mutex<()>>,
    /// Serializes `PUT /v1/pqc-preset` DB + memory updates.
    pub preset_write_lock: Arc<tokio::sync::Mutex<()>>,
    /// Serializes runtime transitions, including the full drain and unseal preparation.
    transition: Arc<tokio::sync::Mutex<()>>,
    /// Single-flight lock preventing concurrent multi-hundred-MiB backups.
    pub backup_lock: Arc<tokio::sync::Mutex<()>>,
    /// Tracks whether `T_POLICIES` in `redb` authoritatively manages active policies.
    pub policies_db_managed: Arc<AtomicBool>,
    unseal_failures: Arc<Mutex<(u32, u64)>>,
}

impl std::fmt::Debug for AppState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppState")
            .field("instance_uuid", &self.instance_uuid)
            .field("backup_max_age_hours", &self.backup_max_age_hours)
            .field(
                "step_up_hmac_key",
                &self.step_up_hmac_key.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

impl AppState {
    pub fn new_sealed(instance_uuid: Uuid) -> Self {
        Self {
            instance_uuid,
            gate: Arc::new(Gate::new(Phase::Sealed)),
            auth_bindings: Arc::new(AuthBindings::default()),
            bootstrap_policies: Arc::new(RwLock::new(Vec::new())),
            policies: Arc::new(RwLock::new(Vec::new())),
            lifecycle: None,
            backup_max_age_hours: DEFAULT_BACKUP_MAX_AGE_HOURS,
            step_up_hmac_key: None,
            policy_write_lock: Arc::new(tokio::sync::Mutex::new(())),
            preset_write_lock: Arc::new(tokio::sync::Mutex::new(())),
            transition: Arc::new(tokio::sync::Mutex::new(())),
            backup_lock: Arc::new(tokio::sync::Mutex::new(())),
            recovery_verifier: None,
            policies_db_managed: Arc::new(AtomicBool::new(false)),
            unseal_failures: Arc::new(Mutex::new((0, 0))),
        }
    }

    pub fn new_sealed_with_lifecycle(
        instance_uuid: Uuid,
        auth_bindings: Arc<AuthBindings>,
        bootstrap_policies: Arc<RwLock<Vec<PolicyDoc>>>,
        lifecycle: Arc<dyn LifecycleController>,
        backup_max_age_hours: u64,
    ) -> Self {
        Self {
            instance_uuid,
            gate: Arc::new(Gate::new(Phase::Sealed)),
            auth_bindings,
            bootstrap_policies,
            policies: Arc::new(RwLock::new(Vec::new())),
            lifecycle: Some(lifecycle),
            backup_max_age_hours: backup_max_age_hours.max(1),
            step_up_hmac_key: None,
            policy_write_lock: Arc::new(tokio::sync::Mutex::new(())),
            preset_write_lock: Arc::new(tokio::sync::Mutex::new(())),
            transition: Arc::new(tokio::sync::Mutex::new(())),
            backup_lock: Arc::new(tokio::sync::Mutex::new(())),
            recovery_verifier: None,
            policies_db_managed: Arc::new(AtomicBool::new(false)),
            unseal_failures: Arc::new(Mutex::new((0, 0))),
        }
    }

    pub fn new_unsealed(svc: UnsealedServices) -> Self {
        let uuid = svc.store.instance_uuid();
        let bindings = svc.auth_bindings.clone();
        let policies = svc.policies.clone();
        Self {
            instance_uuid: uuid,
            gate: Arc::new(Gate::new(Phase::Unsealed(Generation::new(svc)))),
            auth_bindings: bindings,
            bootstrap_policies: Arc::new(RwLock::new(Vec::new())),
            policies,
            lifecycle: None,
            backup_max_age_hours: DEFAULT_BACKUP_MAX_AGE_HOURS,
            step_up_hmac_key: None,
            policy_write_lock: Arc::new(tokio::sync::Mutex::new(())),
            preset_write_lock: Arc::new(tokio::sync::Mutex::new(())),
            transition: Arc::new(tokio::sync::Mutex::new(())),
            backup_lock: Arc::new(tokio::sync::Mutex::new(())),
            recovery_verifier: None,
            policies_db_managed: Arc::new(AtomicBool::new(false)),
            unseal_failures: Arc::new(Mutex::new((0, 0))),
        }
    }

    pub fn with_lifecycle(
        mut self,
        lifecycle: Arc<dyn LifecycleController>,
        bootstrap_policies: Arc<RwLock<Vec<PolicyDoc>>>,
        backup_max_age_hours: u64,
    ) -> Self {
        self.lifecycle = Some(lifecycle);
        self.bootstrap_policies = bootstrap_policies;
        self.backup_max_age_hours = backup_max_age_hours.max(1);
        self
    }

    pub fn with_step_up_hmac_key(mut self, key: Option<Zeroizing<[u8; 48]>>) -> Self {
        self.step_up_hmac_key = key.map(Arc::new);
        self
    }

    pub fn with_recovery_verifier(mut self, verifier: Option<Arc<RecoveryVerifier>>) -> Self {
        self.recovery_verifier = verifier;
        self
    }

    /// Replace the file-backed snapshot while holding `policy_write_lock`.
    pub fn replace_bootstrap_policies(&self, docs: Vec<PolicyDoc>) -> std::io::Result<()> {
        let mut bootstrap = self
            .bootstrap_policies
            .write()
            .map_err(|_| std::io::Error::other("bootstrap policy lock poisoned"))?;
        *bootstrap = docs;
        Ok(())
    }

    fn access_unsealed(&self) -> Result<Access, ApiError> {
        let svc = self.gate.access()?;
        if svc.store.needs_reopen() {
            return Err(ApiError::service_unavailable(
                "store requires verified reopen",
            ));
        }
        Ok(svc)
    }

    fn require_unsealed(&self) -> Result<Access, ApiError> {
        let svc = self.access_unsealed()?;
        operation::retain(svc.clone());
        Ok(svc)
    }

    /// Synchronous maintenance owns a generation permit through the blocking job.
    pub async fn maintain<T: Send + 'static>(
        &self,
        work: impl FnOnce(&UnsealedServices) -> T + Send + 'static,
    ) -> Result<Option<T>, tokio::task::JoinError> {
        let Ok(access) = self.access_unsealed() else {
            return Ok(None);
        };
        tokio::task::spawn_blocking(move || work(&access))
            .await
            .map(Some)
    }

    /// Stop admitting requests and maintenance before stopping the listeners.
    pub fn stop_admission(&self) -> Result<(), String> {
        self.gate.stop_admission().map_err(|error| error.message)
    }

    #[cfg(all(test, unix))]
    pub(crate) fn ingress_in_use(&self) -> (usize, usize) {
        self.gate.ingress_in_use()
    }

    pub fn is_sealed(&self) -> bool {
        self.gate
            .lock()
            .is_ok_and(|status| !status.stopping && matches!(status.phase, Phase::Sealed))
    }

    /// Run after signalling the listeners and maintenance. The request gate also tracks
    /// owned work whose HTTP connection is already gone.
    pub async fn shutdown(&self, failure: Option<&str>) -> Result<(), String> {
        self.stop_admission()?;
        self.gate.drain_requests().await;
        let _transition = self.transition.lock().await;
        let generation = {
            let mut state = self.gate.lock().map_err(|error| error.message)?;
            match std::mem::replace(&mut state.phase, Phase::Sealing) {
                Phase::Unsealed(generation) => Some(generation),
                _ => None,
            }
        };
        let result = if let Some(generation) = generation {
            let services = generation.drain().await;
            let error_code = failure;
            let audited = services
                .audit
                .append_server(
                    "kms:DaemonShutdown",
                    "sealed",
                    if error_code.is_some() {
                        "ERROR"
                    } else {
                        "ALLOW"
                    },
                    error_code.map(str::to_owned),
                )
                .await
                .map_err(|error| error.to_string());
            let dropped = drop_generation(services).await;
            audited.map(|_| ()).and(dropped)
        } else {
            Ok(())
        };
        self.gate.lock().map_err(|error| error.message)?.phase = Phase::Sealed;
        result
    }
}

async fn drop_generation(services: impl Send + 'static) -> Result<(), String> {
    tokio::task::spawn_blocking(move || drop(services))
        .await
        .map_err(|_| "generation cleanup worker stopped".to_owned())
}

#[derive(Debug)]
struct ApiError {
    status: StatusCode,
    code: &'static str,
    message: String,
}

impl ApiError {
    fn pre_dispatch(status: StatusCode, message: &'static str) -> Self {
        Self {
            status,
            code: "RequestRejectedBeforeDispatch",
            message: message.into(),
        }
    }
    fn bad_request(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            code: "BadRequest",
            message: msg.into(),
        }
    }
    fn payload_too_large(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::PAYLOAD_TOO_LARGE,
            code: "PayloadTooLarge",
            message: msg.into(),
        }
    }
    fn unauthorized(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::UNAUTHORIZED,
            code: "Unauthorized",
            message: msg.into(),
        }
    }
    fn forbidden(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            code: "PolicyDenied",
            message: msg.into(),
        }
    }
    fn not_found(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            code: "NotFound",
            message: msg.into(),
        }
    }
    fn conflict(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::CONFLICT,
            code: "Conflict",
            message: msg.into(),
        }
    }
    fn too_many_requests(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::TOO_MANY_REQUESTS,
            code: "RateLimited",
            message: msg.into(),
        }
    }
    fn service_unavailable(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::SERVICE_UNAVAILABLE,
            code: "ServiceUnavailable",
            message: msg.into(),
        }
    }
    fn audit_unavailable(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::SERVICE_UNAVAILABLE,
            code: "AuditUnavailable",
            message: msg.into(),
        }
    }
    fn internal(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            code: "InternalError",
            message: msg.into(),
        }
    }
}

impl From<KeyError> for ApiError {
    fn from(e: KeyError) -> Self {
        match e {
            KeyError::Store(StoreError::OutcomeUnknown) => Self::internal("commit outcome unknown"),
            KeyError::Store(StoreError::AesGcmInvocationLimit) => Self::conflict(e.to_string()),
            KeyError::Store(
                StoreError::InvocationLedgerUncertain | StoreError::InvocationLedgerUnavailable(_),
            ) => Self::service_unavailable("invocation ledger requires verified reopen"),
            KeyError::LifecycleLockPoisoned => Self::internal("key lifecycle unavailable"),
            KeyError::NotFound(_) => Self::not_found(e.to_string()),
            KeyError::AlreadyExists(_)
            | KeyError::KeyInActiveUse(_)
            | KeyError::DeletionWindowActive { .. }
            | KeyError::ActiveVersionDenied { .. }
            | KeyError::ActiveVersionChanged { .. } => Self::conflict(e.to_string()),
            KeyError::RateLimited { .. } => Self::too_many_requests(e.to_string()),
            KeyError::PqcDenied(_) | KeyError::StateDenied { .. } => Self::forbidden(e.to_string()),
            _ => Self::bad_request(e.to_string()),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = serde_json::json!({
            "error": self.code,
            "message": self.message,
        });
        (self.status, Json(body)).into_response()
    }
}

/// Sanitizes an incoming trace ID to `<= 128` safe ASCII characters (`[A-Za-z0-9._:-]`),
/// returning `None` if empty or containing disallowed characters.
pub fn sanitize_trace_id(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_TRACE_ID_LEN {
        return None;
    }
    if trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        Some(trimmed.to_string())
    } else {
        None
    }
}

/// Validates and trims a lease `scope` string (`1..=64` printable ASCII without `\0`/control).
pub fn sanitize_scope(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_LEASE_SCOPE_LEN {
        return None;
    }
    if trimmed
        .bytes()
        .all(|b| (0x20..0x7f).contains(&b) && b != b'\0')
    {
        Some(trimmed.to_string())
    } else {
        None
    }
}

fn trace_id_from(headers: &HeaderMap) -> String {
    headers
        .get("x-kms-trace-id")
        .and_then(|v| v.to_str().ok())
        .and_then(sanitize_trace_id)
        .unwrap_or_else(|| Uuid::new_v4().to_string())
}

fn step_up_header(headers: &HeaderMap) -> Option<&HeaderValue> {
    let all = headers.get_all("x-kms-stepup-token");
    let mut values = all.iter();
    let token = values.next()?;
    (values.next().is_none() && !token.is_empty() && token.len() <= 256 && token.to_str().is_ok())
        .then_some(token)
}

#[derive(Debug)]
struct AuditParams<'a> {
    trace_id: &'a str,
    user: &'a str,
    peer: &'a PeerIdentity,
    action: &'a str,
    resource: &'a str,
    key_uuid: Option<Uuid>,
    key_version: Option<u32>,
    alg_id: Option<&'a str>,
    outcome: &'a str,
    error_code: Option<String>,
    policy_warning: Option<&'a str>,
}

async fn audit_or_fail(audit: &AuditWriter, p: AuditParams<'_>) -> Result<(), ApiError> {
    operation::append(audit, p.event()).await.map(|_| ())
}

impl AuditParams<'_> {
    fn approval_event(self, approval: &StepUpApproval) -> AuditEventInput {
        let mut entry = self.event();
        entry.approval = Some(ApprovalEvidence {
            action: approval.action.clone(),
            approval_id: approval.approval_id,
            approver_principal: approval.approver_principal.clone(),
            resource: approval.resource.clone(),
        });
        entry
    }

    fn event(self) -> AuditEventInput {
        AuditEventInput {
            trace_id: self.trace_id.to_string(),
            user: self.user.to_string(),
            peer: self.peer.audit_label(),
            action: self.action.to_string(),
            resource: self.resource.to_string(),
            key_uuid: self.key_uuid.map(|u| u.to_string()),
            key_version: self.key_version,
            alg_id: self.alg_id.map(ToString::to_string),
            outcome: self.outcome.to_string(),
            error_code: self.error_code,
            policy_warning: self.policy_warning.map(ToString::to_string),
            approval: None,
        }
    }
}

async fn audit_attempt(
    svc: &UnsealedServices,
    auth: &AuthContext,
    peer: &PeerIdentity,
    action: &str,
    resource: &str,
) -> Result<(u64, String), ApiError> {
    operation::append(
        &svc.audit,
        AuditParams {
            trace_id: &auth.trace_id,
            user: &auth.principal,
            peer,
            action,
            resource,
            key_uuid: None,
            key_version: None,
            alg_id: None,
            outcome: "ATTEMPT",
            error_code: None,
            policy_warning: None,
        }
        .event(),
    )
    .await
}

fn mutation_store_error(error: StoreError) -> ApiError {
    operation::effect(if matches!(error, StoreError::OutcomeUnknown) {
        Effect::Unknown
    } else {
        Effect::NotApplied
    });
    if let StoreError::KvVersionCapacity { limit } = error {
        return ApiError {
            status: StatusCode::CONFLICT,
            code: "KvVersionCapacity",
            message: format!("KV path has reached its {limit} version limit"),
        };
    }
    ApiError::internal("storage mutation failed")
}

fn mutation_auth_error(error: AuthError) -> ApiError {
    match error {
        AuthError::Store(error) => mutation_store_error(error),
        _ => {
            operation::effect(Effect::NotApplied);
            ApiError::internal("lease mutation failed")
        }
    }
}

async fn audit_key_err(
    svc: &UnsealedServices,
    auth: &AuthContext,
    peer: &PeerIdentity,
    action: &str,
    resource: &str,
    err: KeyError,
) -> ApiError {
    if operation::pending() {
        operation::effect(
            if matches!(err, KeyError::Store(StoreError::OutcomeUnknown)) {
                Effect::Unknown
            } else {
                Effect::NotApplied
            },
        );
        return ApiError::from(err);
    }
    let code = match &err {
        KeyError::PqcDenied(_) => "PqcDenied",
        KeyError::StateDenied { .. } => "StateDenied",
        KeyError::RateLimited { .. } => "RateLimited",
        KeyError::Store(StoreError::AesGcmInvocationLimit) => "AesGcmInvocationLimit",
        KeyError::DeletionWindowActive { .. } => "DeletionWindowActive",
        KeyError::ActiveVersionDenied { .. } => "ActiveVersionDenied",
        KeyError::KeyInActiveUse(_) => "KeyInActiveUse",
        KeyError::NotFound(_) => "NotFound",
        KeyError::AlreadyExists(_) => "AlreadyExists",
        _ => "KeyError",
    };
    let _ = audit_or_fail(
        &svc.audit,
        AuditParams {
            trace_id: &auth.trace_id,
            user: &auth.principal,
            peer,
            action,
            resource,
            key_uuid: None,
            key_version: None,
            alg_id: None,
            outcome: "DENY",
            error_code: Some(code.into()),
            policy_warning: None,
        },
    )
    .await;
    ApiError::from(err)
}

#[derive(Debug)]
struct AuthContext {
    principal: String,
    trace_id: String,
    step_up_consumed: bool,
}

async fn authenticate_lease(
    svc: &UnsealedServices,
    headers: &HeaderMap,
    peer: &PeerIdentity,
    action: &str,
    resource: &str,
) -> Result<(String, String, bool), ApiError> {
    let trace_id = trace_id_from(headers);
    let lease_tok = match headers
        .get("x-kms-lease-token")
        .and_then(|value| value.to_str().ok())
    {
        Some(t) => t,
        None => {
            audit_or_fail(
                &svc.audit,
                AuditParams {
                    trace_id: &trace_id,
                    user: "unauthenticated",
                    peer,
                    action,
                    resource,
                    key_uuid: None,
                    key_version: None,
                    alg_id: None,
                    outcome: "DENY",
                    error_code: Some("MissingLease".into()),
                    policy_warning: None,
                },
            )
            .await?;
            return Err(ApiError::unauthorized("missing x-kms-lease-token header"));
        }
    };
    let lease = match svc.leases.validate_token(lease_tok) {
        Ok(l) => l,
        Err(AuthError::Store(StoreError::OutcomeUnknown)) => {
            return Err(ApiError::service_unavailable(
                "store requires verified reopen",
            ));
        }
        Err(_) => {
            audit_or_fail(
                &svc.audit,
                AuditParams {
                    trace_id: &trace_id,
                    user: "unauthenticated",
                    peer,
                    action,
                    resource,
                    key_uuid: None,
                    key_version: None,
                    alg_id: None,
                    outcome: "DENY",
                    error_code: Some("InvalidLease".into()),
                    policy_warning: None,
                },
            )
            .await?;
            return Err(ApiError::unauthorized("invalid, expired, or revoked lease"));
        }
    };
    // Bind session lease token strictly to the full normalized caller peer identity (96-hex SPKI
    // for mTLS, cross-UID / cross-transport replay rejected).
    let expected_peer = kms_auth::normalize_peer_for_dedup(&lease.peer_endpoint);
    let actual_peer = kms_auth::normalize_peer_for_dedup(&peer.canonical_binding_key());
    if expected_peer != actual_peer {
        audit_or_fail(
            &svc.audit,
            AuditParams {
                trace_id: &trace_id,
                user: &lease.principal,
                peer,
                action,
                resource,
                key_uuid: None,
                key_version: None,
                alg_id: None,
                outcome: "DENY",
                error_code: Some("PeerBindingMismatch".into()),
                policy_warning: None,
            },
        )
        .await?;
        return Err(ApiError::unauthorized("lease peer binding mismatch"));
    }
    if svc.auth_bindings.resolve(peer).as_deref() != Some(lease.principal.as_str()) {
        audit_or_fail(
            &svc.audit,
            AuditParams {
                trace_id: &trace_id,
                user: "unauthenticated",
                peer,
                action,
                resource,
                key_uuid: None,
                key_version: None,
                alg_id: None,
                outcome: "DENY",
                error_code: Some("LeasePrincipalMismatch".into()),
                policy_warning: None,
            },
        )
        .await?;
        return Err(ApiError::unauthorized("lease principal binding changed"));
    }
    Ok((lease.principal, trace_id, lease.is_admin))
}

/// Resolves a UUID `key_ref` to its canonical alias so UUIDs can never bypass alias `deny` rules.
/// Returns `403 PolicyDenied` (and emits a `DENY` audit) on lookup failure unless the caller holds
/// wildcard policy permission on `action`, eliminating authenticated UUID existence oracles.
async fn resolve_canonical_for_caller(
    svc: &UnsealedServices,
    peer: &PeerIdentity,
    principal: &str,
    trace_id: &str,
    action: &str,
    key_ref: &str,
) -> Result<String, ApiError> {
    resolve_canonical_with_policy(svc, peer, principal, trace_id, action, key_ref, None).await
}

async fn resolve_canonical_with_policy(
    svc: &UnsealedServices,
    peer: &PeerIdentity,
    principal: &str,
    trace_id: &str,
    action: &str,
    key_ref: &str,
    policies: Option<&[PolicyDoc]>,
) -> Result<String, ApiError> {
    if let Ok(uuid) = Uuid::parse_str(key_ref) {
        let keys = svc.keys.clone();
        match tokio::task::spawn_blocking(move || keys.get_key_by_uuid(uuid))
            .await
            .map_err(|_| ApiError::internal("worker panicked"))?
        {
            Ok(rec) => return Ok(rec.alias),
            Err(err) => {
                let wildcard = |policies: &[PolicyDoc]| {
                    evaluate_policies(
                        policies,
                        &EvalRequest {
                            principal,
                            transport: peer.transport_kind(),
                            action,
                            resource: "*",
                            encryption_context: &BTreeMap::new(),
                            has_step_up: false,
                        },
                    )
                    .allowed
                };
                let wildcard = match policies {
                    Some(snapshot) => wildcard(snapshot),
                    None => svc.policies.read().is_ok_and(|live| wildcard(&live)),
                };
                if wildcard {
                    return Err(ApiError::from(err));
                }
                audit_or_fail(
                    &svc.audit,
                    AuditParams {
                        trace_id,
                        user: principal,
                        peer,
                        action,
                        resource: key_ref,
                        key_uuid: Some(uuid),
                        key_version: None,
                        alg_id: None,
                        outcome: "DENY",
                        error_code: Some("PolicyDenied".into()),
                        policy_warning: None,
                    },
                )
                .await?;
                return Err(ApiError::forbidden("access denied"));
            }
        }
    }
    Ok(key_ref.to_string())
}

#[allow(clippy::too_many_arguments)]
async fn authorize_with_principal(
    svc: &UnsealedServices,
    headers: &HeaderMap,
    peer: &PeerIdentity,
    principal: &str,
    trace_id: &str,
    action: &str,
    resource: &str,
    ctx: &BTreeMap<String, String>,
) -> Result<AuthContext, ApiError> {
    authorize_after_preflight(
        svc,
        headers,
        peer,
        principal,
        trace_id,
        action,
        resource,
        ctx,
        || async { Ok(()) },
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn authorize_after_preflight<F, Fut>(
    svc: &UnsealedServices,
    headers: &HeaderMap,
    peer: &PeerIdentity,
    principal: &str,
    trace_id: &str,
    action: &str,
    resource: &str,
    ctx: &BTreeMap<String, String>,
    preflight: F,
) -> Result<AuthContext, ApiError>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<(), ApiError>>,
{
    let policies = svc
        .policies
        .read()
        .map_err(|_| ApiError::internal("policy lock poisoned"))?
        .clone();

    let request = EvalRequest {
        principal,
        transport: peer.transport_kind(),
        action,
        resource,
        encryption_context: ctx,
        has_step_up: false,
    };
    authorize_snapshot(svc, headers, peer, trace_id, &policies, request, preflight).await
}

async fn authorize_snapshot<F, Fut>(
    svc: &UnsealedServices,
    headers: &HeaderMap,
    peer: &PeerIdentity,
    trace_id: &str,
    policies: &[PolicyDoc],
    mut request: EvalRequest<'_>,
    preflight: F,
) -> Result<AuthContext, ApiError>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<(), ApiError>>,
{
    let EvalRequest {
        principal,
        action,
        resource,
        ..
    } = request;
    let initial = evaluate_policies(policies, &request);
    if initial.allowed {
        preflight().await?;
        return Ok(AuthContext {
            principal: principal.to_string(),
            trace_id: trace_id.to_string(),
            step_up_consumed: false,
        });
    }

    request.has_step_up = true;
    if initial.step_up_required
        && evaluate_policies(policies, &request).allowed
        && let Some(token) = step_up_header(headers)
        && consume_step_up_set_after_preflight(
            svc,
            peer,
            principal,
            trace_id,
            &[(action, resource)],
            &[token],
            preflight,
        )
        .await?
    {
        return Ok(AuthContext {
            principal: principal.to_string(),
            trace_id: trace_id.to_string(),
            step_up_consumed: true,
        });
    }

    let err_code = match (initial.step_up_required, initial.matched_rule.as_deref()) {
        (true, Some(rule)) => format!("StepUpRequired:{rule}"),
        (true, None) => "StepUpRequired".to_string(),
        (false, Some(rule)) => format!("PolicyDenied:{rule}"),
        (false, None) => "PolicyDenied".to_string(),
    };
    audit_or_fail(
        &svc.audit,
        AuditParams {
            trace_id,
            user: principal,
            peer,
            action,
            resource,
            key_uuid: None,
            key_version: None,
            alg_id: None,
            outcome: "DENY",
            error_code: Some(err_code),
            policy_warning: None,
        },
    )
    .await?;
    Err(ApiError::forbidden(initial.reason))
}

async fn authorize(
    svc: &UnsealedServices,
    headers: &HeaderMap,
    peer: &PeerIdentity,
    action: &str,
    resource: &str,
    ctx: &BTreeMap<String, String>,
) -> Result<AuthContext, ApiError> {
    let (principal, trace_id, _is_admin) =
        authenticate_lease(svc, headers, peer, action, resource).await?;
    authorize_with_principal(
        svc, headers, peer, &principal, &trace_id, action, resource, ctx,
    )
    .await
}

async fn policy_requires_step_up(
    svc: &UnsealedServices,
    policies: &[PolicyDoc],
    peer: &PeerIdentity,
    trace_id: &str,
    mut request: EvalRequest<'_>,
) -> Result<bool, ApiError> {
    let decision = evaluate_policies(policies, &request);
    if decision.allowed {
        return Ok(false);
    }
    request.has_step_up = true;
    if decision.step_up_required && evaluate_policies(policies, &request).allowed {
        return Ok(true);
    }
    audit_or_fail(
        &svc.audit,
        AuditParams {
            trace_id,
            user: request.principal,
            peer,
            action: request.action,
            resource: request.resource,
            key_uuid: None,
            key_version: None,
            alg_id: None,
            outcome: "DENY",
            error_code: Some(decision.matched_rule.map_or_else(
                || "PolicyDenied".into(),
                |rule| format!("PolicyDenied:{rule}"),
            )),
            policy_warning: None,
        },
    )
    .await?;
    Err(ApiError::forbidden(decision.reason))
}

async fn consume_step_up_audited(
    svc: &UnsealedServices,
    peer: &PeerIdentity,
    principal: &str,
    trace_id: &str,
    action: &str,
    resource: &str,
    token: &HeaderValue,
) -> Result<bool, ApiError> {
    consume_step_up_set_audited(
        svc,
        peer,
        principal,
        trace_id,
        &[(action, resource)],
        &[token],
    )
    .await
}

async fn consume_step_up_set_audited(
    svc: &UnsealedServices,
    peer: &PeerIdentity,
    principal: &str,
    trace_id: &str,
    targets: &[(&str, &str)],
    tokens: &[&HeaderValue],
) -> Result<bool, ApiError> {
    consume_step_up_set_after_preflight(svc, peer, principal, trace_id, targets, tokens, || async {
        Ok(())
    })
    .await
}

async fn consume_step_up_set_after_preflight<F, Fut>(
    svc: &UnsealedServices,
    peer: &PeerIdentity,
    principal: &str,
    trace_id: &str,
    targets: &[(&str, &str)],
    tokens: &[&HeaderValue],
    preflight: F,
) -> Result<bool, ApiError>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<(), ApiError>>,
{
    let event = |action, resource, outcome| AuditParams {
        trace_id,
        user: principal,
        peer,
        action,
        resource,
        key_uuid: None,
        key_version: None,
        alg_id: None,
        outcome,
        error_code: None,
        policy_warning: None,
    };
    let tokens: Vec<HeaderValue> = tokens.iter().map(|token| (*token).clone()).collect();
    let owned_targets: Vec<_> = targets
        .iter()
        .map(|(action, resource)| (action.to_string(), resource.to_string()))
        .collect();
    let principal_owned = principal.to_string();
    let peer_key = peer.canonical_binding_key();
    let run = |consume| {
        let (tokens, owned_targets, principal, peer) = (
            tokens.clone(),
            owned_targets.clone(),
            principal_owned.clone(),
            peer_key.clone(),
        );
        let leases = svc.leases.clone();
        tokio::task::spawn_blocking(move || {
            let tokens: Vec<_> = tokens
                .iter()
                .map(|token| token.to_str().map_err(|_| AuthError::InvalidLease))
                .collect::<Result<_, _>>()?;
            let targets: Vec<_> = owned_targets
                .iter()
                .map(|(action, resource)| (action.as_str(), resource.as_str()))
                .collect();
            if consume {
                leases.consume_step_up_set(&tokens, &principal, &targets, &peer)
            } else {
                leases.inspect_step_up_set(&tokens, &principal, &targets, &peer)
            }
        })
    };
    let records = match run(false)
        .await
        .map_err(|_| ApiError::internal("step-up worker stopped"))?
    {
        Ok(records) => records,
        Err(AuthError::InvalidLease) => {
            for &(action, resource) in targets {
                audit_or_fail(&svc.audit, event(action, resource, "CREDENTIAL_FAILED")).await?;
            }
            return Ok(false);
        }
        Err(_) => return Err(ApiError::internal("step-up verification failed")),
    };
    preflight().await?;
    let approvals = records
        .iter()
        .map(|record| {
            record
                .approval
                .as_ref()
                .ok_or_else(|| ApiError::internal("missing verified approval"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    for approval in &approvals {
        operation::append(
            &svc.audit,
            event(&approval.action, &approval.resource, "CREDENTIAL_ATTEMPT")
                .approval_event(approval),
        )
        .await?;
    }
    operation::credential(Credential::Unknown);
    let result = run(true)
        .await
        .map_err(|_| ApiError::internal("step-up worker stopped"))?;
    let (outcome, result) = match result {
        Ok(_) => {
            operation::credential(Credential::Consumed);
            ("CREDENTIAL_CONSUMED", Ok(true))
        }
        Err(AuthError::InvalidLease) => {
            operation::credential(Credential::Unused);
            ("CREDENTIAL_FAILED", Ok(false))
        }
        Err(AuthError::Store(StoreError::OutcomeUnknown)) => (
            "CREDENTIAL_UNKNOWN",
            Err(ApiError::internal("step-up consumption outcome unknown")),
        ),
        Err(_) => {
            operation::credential(Credential::Unused);
            (
                "CREDENTIAL_FAILED",
                Err(ApiError::internal("step-up consumption failed")),
            )
        }
    };
    for approval in approvals {
        operation::append(
            &svc.audit,
            event(&approval.action, &approval.resource, outcome).approval_event(approval),
        )
        .await?;
    }
    result
}

async fn require_step_up_if_needed(
    svc: &UnsealedServices,
    headers: &HeaderMap,
    peer: &PeerIdentity,
    auth: &mut AuthContext,
    action: &str,
    resource: &str,
    reason: &str,
) -> Result<(), ApiError> {
    if auth.step_up_consumed {
        return Ok(());
    }
    let ok = match step_up_header(headers) {
        Some(tok) => {
            consume_step_up_audited(
                svc,
                peer,
                &auth.principal,
                &auth.trace_id,
                action,
                resource,
                tok,
            )
            .await?
        }
        None => false,
    };
    if !ok {
        audit_or_fail(
            &svc.audit,
            AuditParams {
                trace_id: &auth.trace_id,
                user: &auth.principal,
                peer,
                action,
                resource,
                key_uuid: None,
                key_version: None,
                alg_id: None,
                outcome: "DENY",
                error_code: Some("StepUpRequired".into()),
                policy_warning: None,
            },
        )
        .await?;
        return Err(ApiError::forbidden(reason));
    }
    auth.step_up_consumed = true;
    Ok(())
}

async fn echo_trace_id(mut req: Request, next: Next) -> Response {
    for (header, value) in req.headers_mut().iter_mut() {
        if matches!(header.as_str(), "x-kms-lease-token" | "x-kms-stepup-token") {
            value.set_sensitive(true);
        }
    }
    let tid = trace_id_from(req.headers());
    if let Ok(hv) = HeaderValue::from_str(&tid) {
        req.headers_mut().insert("x-kms-trace-id", hv.clone());
        let mut resp = next.run(req).await;
        resp.headers_mut().insert("x-kms-trace-id", hv);
        resp
    } else {
        next.run(req).await
    }
}

/// Builds the complete KMS HTTP/IPC router with route-specific request limits.
pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/v1/health", get(handle_health))
        .route("/metrics", get(handle_metrics))
        .route("/v1/unseal", post(handle_unseal))
        .route("/v1/seal", post(handle_seal))
        .route("/v1/auth/ipc-login", post(handle_ipc_login))
        .route("/v1/auth/mtls-login", post(handle_mtls_login))
        .route("/v1/auth/step-up", post(handle_step_up))
        .route("/v1/keys", post(handle_create_key).get(handle_list_keys))
        .route("/v1/keys/describe", get(handle_describe_key))
        .route("/v1/keys/usage", get(handle_get_usage))
        .route("/v1/keys/public-key", get(handle_get_public_key))
        .route("/v1/encrypt", post(handle_encrypt))
        .route("/v1/decrypt", post(handle_decrypt))
        .route("/v1/generate-data-key", post(handle_generate_data_key))
        .route("/v1/re-encrypt", post(handle_re_encrypt))
        .route("/v1/sign", post(handle_sign))
        .route("/v1/verify", post(handle_verify))
        .route("/v1/encapsulate", post(handle_encapsulate))
        .route("/v1/decapsulate", post(handle_decapsulate))
        .route("/v1/hpke-open", post(handle_hpke_open))
        .route("/v1/mac", post(handle_mac_generate))
        .route("/v1/mac/verify", post(handle_mac_verify))
        .route("/v1/derive-key", post(handle_derive_key))
        .route("/v1/rotate", post(handle_rotate))
        .route("/v1/key-state", post(handle_key_state))
        .route("/v1/leases", get(handle_list_leases))
        .route("/v1/lease/revoke", post(handle_lease_revoke))
        .route("/v1/lease/revoke-hash", post(handle_lease_revoke_hash))
        .route("/v1/backup", post(handle_backup))
        .route(
            "/v1/backup/evidence",
            post(handle_backup_evidence).layer(DefaultBodyLimit::max(MAX_RECOVERY_EVIDENCE_BYTES)),
        )
        .route("/v1/policy", get(handle_list_policies))
        .route("/v1/policy/apply", post(handle_apply_policy))
        .route(
            "/v1/pqc-preset",
            get(handle_get_pqc_preset).put(handle_set_pqc_preset),
        )
        .route("/v1/kv", get(handle_kv_list))
        .route(
            "/v1/kv/{*path}",
            post(handle_kv_put)
                .get(handle_kv_get)
                .delete(handle_kv_delete),
        )
        .route_layer(middleware::from_fn_with_state(
            state.gate.clone(),
            operation::run,
        ))
        .layer(middleware::from_fn(echo_trace_id))
        .layer(DefaultBodyLimit::max(MAX_RPC_REQUEST_BODY_BYTES))
        .with_state(state)
}

async fn handle_health(State(state): State<AppState>) -> impl IntoResponse {
    let (mut lifecycle, sealed, access) = match state.gate.lock() {
        Ok(guard) if guard.stopping => (
            "stopping",
            matches!(guard.phase, Phase::Sealed | Phase::Unsealing),
            None,
        ),
        Ok(guard) => match &guard.phase {
            Phase::Sealed => ("sealed", true, None),
            Phase::Unsealing => ("unsealing", true, None),
            Phase::Sealing => ("sealing", false, None),
            Phase::Unsealed(generation) => ("unsealed", false, generation.access().ok()),
        },
        Err(_) => ("unavailable", false, None),
    };
    let mut backup = BackupHealth::unavailable();
    let mut approval_context = None;
    let mut instance_uuid = state.instance_uuid;
    if let Some(svc) = access {
        operation::retain(svc.clone());
        instance_uuid = svc.store.instance_uuid();
        let generation = svc.store.approval_generation();
        let verifier = state.recovery_verifier.clone();
        let max_age = state.backup_max_age_hours;
        match tokio::task::spawn_blocking(move || {
            svc.store.backup_health(verifier.as_deref(), max_age)
        })
        .await
        {
            Ok(Ok(health)) => {
                backup = health;
                if state.step_up_hmac_key.is_some() {
                    approval_context =
                        Some(serde_json::json!({ "version": 2, "generation": generation }));
                }
            }
            _ => lifecycle = "unavailable",
        }
    } else if lifecycle == "unsealed" {
        lifecycle = "unavailable";
    }
    let status = if lifecycle == "unsealed" {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (
        status,
        Json(serde_json::json!({
            "instance_uuid": instance_uuid,
            "step_up_approval_context": approval_context,
            "sealed": sealed,
            "lifecycle": lifecycle,
            "fips_mode": kms_core::is_fips_mode(),
            "pq_tls_priority": crate::mtls::verify_pq_tls_provider_priority(),
            "backup": backup,
        })),
    )
}

async fn handle_metrics(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerIdentity>,
    headers: HeaderMap,
) -> Result<String, ApiError> {
    let svc = state.require_unsealed()?;
    let auth = authorize(&svc, &headers, &peer, "kms:Metrics", "*", &BTreeMap::new()).await?;
    let body = svc.leases.render_metrics();
    audit_or_fail(
        &svc.audit,
        AuditParams {
            trace_id: &auth.trace_id,
            user: &auth.principal,
            peer: &peer,
            action: "kms:Metrics",
            resource: "*",
            key_uuid: None,
            key_version: None,
            alg_id: None,
            outcome: "ALLOW",
            error_code: None,
            policy_warning: None,
        },
    )
    .await?;
    Ok(body)
}

async fn audit_unseal_denial(
    state: &AppState,
    peer: &PeerIdentity,
    trace_id: &str,
    principal: &str,
    code: &'static str,
) -> Result<(), ApiError> {
    if let Ok(svc) = state.require_unsealed() {
        audit_or_fail(
            &svc.audit,
            AuditParams {
                trace_id,
                user: principal,
                peer,
                action: "kms:Unseal",
                resource: "*",
                key_uuid: None,
                key_version: None,
                alg_id: None,
                outcome: "DENY",
                error_code: Some(code.into()),
                policy_warning: None,
            },
        )
        .await
    } else {
        tracing::warn!(%trace_id, code, "unseal denied without an available audit writer");
        Ok(())
    }
}

async fn handle_unseal(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerIdentity>,
    headers: HeaderMap,
    ProtectedJson(req): ProtectedJson<UnsealReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let trace_id = trace_id_from(&headers);
    if peer.transport_kind() != "ipc" {
        audit_unseal_denial(
            &state,
            &peer,
            &trace_id,
            "unauthenticated",
            "WrongTransport",
        )
        .await?;
        return Err(ApiError::forbidden(
            "unseal is permitted only over local IPC",
        ));
    }
    let Some(principal) = state.auth_bindings.resolve(&peer) else {
        audit_unseal_denial(&state, &peer, &trace_id, "unauthenticated", "UnboundPeer").await?;
        return Err(ApiError::unauthorized(
            "peer identity not bound to any principal",
        ));
    };
    let Ok(_transition) = state.transition.try_lock() else {
        return Err(ApiError::conflict(
            "a service transition is already in progress",
        ));
    };
    let _policy_guard = state.policy_write_lock.lock().await;
    let policies = state
        .bootstrap_policies
        .read()
        .map_err(|_| ApiError::internal("policy lock poisoned"))?
        .clone();
    let decision = evaluate_policies(
        &policies,
        &EvalRequest {
            principal: &principal,
            transport: peer.transport_kind(),
            action: "kms:Unseal",
            resource: "*",
            encryption_context: &BTreeMap::new(),
            has_step_up: false,
        },
    );
    if !decision.allowed {
        audit_unseal_denial(&state, &peer, &trace_id, &principal, "PolicyDenied").await?;
        return Err(ApiError::forbidden(decision.reason));
    }
    let already_open = {
        let guard = state.gate.lock()?;
        if guard.stopping {
            return Err(ApiError::service_unavailable("KMS is stopping"));
        }
        !matches!(guard.phase, Phase::Sealed)
    };
    if already_open {
        audit_unseal_denial(&state, &peer, &trace_id, &principal, "AlreadyUnsealed").await?;
        return Err(ApiError::conflict("KMS is already unsealed"));
    }
    let now = kms_os::unix_now_secs();
    if let Ok(g) = state.unseal_failures.lock()
        && now < g.1
    {
        return Err(ApiError::too_many_requests(
            "too many failed unseal attempts; retry after backoff",
        ));
    }
    let lc = state
        .lifecycle
        .clone()
        .ok_or_else(|| ApiError::service_unavailable("runtime unseal controller not configured"))?;
    {
        let mut guard = state.gate.lock()?;
        if guard.stopping {
            return Err(ApiError::service_unavailable("KMS is stopping"));
        }
        guard.phase = Phase::Unsealing;
    }
    let _unsealing = UnsealTransition(&state.gate);
    let bindings = state.auth_bindings.clone();
    let unseal_res =
        tokio::task::spawn_blocking(move || lc.prepare_unseal(&req, bindings, policies))
            .await
            .map_err(|_| ApiError::internal("unseal worker panicked"))?;
    let (svc, managed) = match unseal_res {
        Ok(prepared) => {
            if let Ok(mut g) = state.unseal_failures.lock() {
                *g = (0, 0);
            }
            prepared
        }
        Err(_) => {
            if let Ok(mut g) = state.unseal_failures.lock() {
                g.0 = g.0.saturating_add(1);
                let shift = g.0.saturating_sub(1).min(6);
                let delay = (1u64 << shift).min(60);
                g.1 = kms_os::unix_now_secs().saturating_add(delay);
            }
            audit_unseal_denial(
                &state,
                &peer,
                &trace_id,
                &principal,
                "UnsealPreparationFailed",
            )
            .await?;
            return Err(ApiError::bad_request("unseal preparation failed"));
        }
    };

    let auth = AuthContext {
        principal,
        trace_id: trace_id.clone(),
        step_up_consumed: false,
    };
    let uuid = svc.store.instance_uuid();
    let ready = acknowledge_unseal(&state, &svc, &auth, &peer).await;
    let prepared_policies = match ready {
        Ok(policies) => policies,
        Err(error) => {
            // Release the request's writer clone before dropping the candidate
            // and giving another transition access to the same directory.
            let audited = operation::finish_pending(error.status).await;
            let dropped = drop_generation(svc).await;
            audited?;
            dropped.map_err(ApiError::internal)?;
            return Err(error);
        }
    };

    // Admission is still closed when shutdown starts. Once READY was submitted,
    // complete publication on acknowledgement and let shutdown own any drain.
    // Owning the candidate here also keeps any exceptional teardown off async.
    let publishing = state.clone();
    tokio::task::spawn_blocking(move || {
        let mut guard = publishing.gate.lock()?;
        let mut policies = publishing
            .policies
            .write()
            .map_err(|_| ApiError::internal("policy lock poisoned"))?;
        *policies = prepared_policies;
        publishing
            .policies_db_managed
            .store(managed, Ordering::Release);
        let mut svc = svc;
        svc.policies = publishing.policies.clone();
        guard.phase = Phase::Unsealed(Generation::new(svc));
        Ok::<_, ApiError>(())
    })
    .await
    .map_err(|_| {
        operation::effect(Effect::Unknown);
        ApiError::internal("unseal publication worker stopped")
    })??;
    operation::effect(Effect::Applied);
    Ok(Json(serde_json::json!({
        "trace_id": trace_id,
        "instance_uuid": uuid,
        "sealed": false,
    })))
}

async fn acknowledge_unseal(
    state: &AppState,
    svc: &UnsealedServices,
    auth: &AuthContext,
    peer: &PeerIdentity,
) -> Result<Vec<PolicyDoc>, ApiError> {
    let prepared_policies = svc
        .policies
        .read()
        .map_err(|_| ApiError::internal("staged policy lock poisoned"))?
        .clone();
    if state.gate.lock()?.stopping {
        return Err(ApiError::service_unavailable("KMS is stopping"));
    }
    audit_attempt(svc, auth, peer, "kms:Unseal", "*").await?;
    if state.gate.lock()?.stopping {
        return Err(ApiError::service_unavailable("KMS is stopping"));
    }
    let store = svc.store.clone();
    let leases = svc.leases.clone();
    let verifier = state.recovery_verifier.clone();
    let max_age_hours = state.backup_max_age_hours;
    let (purged, backup) = tokio::task::spawn_blocking(move || {
        let purged = leases.sweep_expired()?;
        let backup = store
            .configure_backup_verifier(verifier.as_deref())
            .map(|retired| {
                let health = UnsealedServices::check_backup_health(
                    &store,
                    verifier.as_deref(),
                    max_age_hours,
                );
                (retired, health)
            });
        Ok::<_, AuthError>((purged, backup))
    })
    .await
    .map_err(|_| {
        operation::effect(Effect::Unknown);
        ApiError::internal("unseal preparation worker stopped")
    })?
    .map_err(|error| match error {
        AuthError::Store(error) => mutation_store_error(error),
        _ => ApiError::internal("expired lease cleanup failed"),
    })?;
    if purged != 0 {
        operation::effect(Effect::Partial);
    }
    let (retired, health) = backup.map_err(|error| {
        if matches!(error, StoreError::OutcomeUnknown) {
            operation::effect(Effect::Unknown);
        }
        ApiError::internal("backup verifier update failed")
    })?;
    if retired {
        operation::effect(Effect::Partial);
    }
    health.map_err(|_| ApiError::internal("backup health unavailable"))?;
    if state.gate.lock()?.stopping {
        return Err(ApiError::service_unavailable("KMS is stopping"));
    }
    audit_or_fail(
        &svc.audit,
        AuditParams {
            trace_id: &auth.trace_id,
            user: &auth.principal,
            peer,
            action: "kms:Unseal",
            resource: "*",
            key_uuid: None,
            key_version: None,
            alg_id: None,
            outcome: UNSEAL_READY,
            error_code: None,
            policy_warning: None,
        },
    )
    .await?;
    Ok(prepared_policies)
}

async fn handle_seal(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerIdentity>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    let Ok(_transition) = state.transition.try_lock() else {
        return Err(ApiError::conflict(
            "a service transition is already in progress",
        ));
    };
    let svc = state.access_unsealed()?;
    let auth = authorize(&svc, &headers, &peer, "kms:Seal", "*", &BTreeMap::new()).await?;
    audit_attempt(&svc, &auth, &peer, "kms:Seal", "*").await?;
    let generation = {
        let mut guard = state.gate.lock()?;
        let Phase::Unsealed(generation) = std::mem::replace(&mut guard.phase, Phase::Sealing)
        else {
            return Err(ApiError::internal("unsealed generation missing"));
        };
        generation
    };
    drop(svc);
    let svc = generation.drain().await;
    let audited = audit_or_fail(
        &svc.audit,
        AuditParams {
            trace_id: &auth.trace_id,
            user: &auth.principal,
            peer: &peer,
            action: "kms:Seal",
            resource: "*",
            key_uuid: None,
            key_version: None,
            alg_id: None,
            outcome: "ALLOW",
            error_code: None,
            policy_warning: None,
        },
    )
    .await;
    let dropped = drop_generation(svc).await;
    state.gate.lock()?.phase = Phase::Sealed;
    audited?;
    dropped.map_err(ApiError::internal)?;
    Ok(Json(serde_json::json!({
        "trace_id": auth.trace_id,
        "sealed": true,
    })))
}

/// Login request body (`POST /v1/auth/ipc-login` and `/v1/auth/mtls-login`).
#[derive(Debug, Deserialize)]
pub struct LoginReq {
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub ttl_secs: Option<u64>,
}

async fn perform_login(
    state: &AppState,
    peer: &PeerIdentity,
    headers: &HeaderMap,
    req: LoginReq,
    required_transport: &'static str,
    audit_action: &'static str,
) -> Result<Response, ApiError> {
    let svc = state.require_unsealed()?;
    let trace_id = trace_id_from(headers);
    if peer.transport_kind() != required_transport {
        audit_or_fail(
            &svc.audit,
            AuditParams {
                trace_id: &trace_id,
                user: "unauthenticated",
                peer,
                action: audit_action,
                resource: peer.transport_kind(),
                key_uuid: None,
                key_version: None,
                alg_id: None,
                outcome: "DENY",
                error_code: Some("WrongTransport".into()),
                policy_warning: None,
            },
        )
        .await?;
        return Err(ApiError::forbidden(format!(
            "{audit_action} requires `{required_transport}` transport"
        )));
    }
    let principal = match svc.auth_bindings.resolve(peer) {
        Some(p) => p,
        None => {
            operation::effect(Effect::NotApplied);
            audit_or_fail(
                &svc.audit,
                AuditParams {
                    trace_id: &trace_id,
                    user: "unauthenticated",
                    peer,
                    action: audit_action,
                    resource: "default",
                    key_uuid: None,
                    key_version: None,
                    alg_id: None,
                    outcome: "DENY",
                    error_code: Some("UnboundPeer".into()),
                    policy_warning: None,
                },
            )
            .await?;
            return Err(ApiError::unauthorized(
                "peer identity not bound to any principal",
            ));
        }
    };
    let raw_scope = req.scope.unwrap_or_else(|| "default".to_string());
    let scope =
        sanitize_scope(&raw_scope).ok_or_else(|| ApiError::bad_request("invalid lease scope"))?;

    let auth = AuthContext {
        principal: principal.clone(),
        trace_id: trace_id.clone(),
        step_up_consumed: false,
    };
    audit_attempt(&svc, &auth, peer, audit_action, &scope).await?;
    operation::effect(Effect::Unknown);
    let leases = svc.leases.clone();
    let prin = principal.clone();
    let sc = scope.clone();
    let peer_label = peer.canonical_binding_key();
    let issued_res = tokio::task::spawn_blocking(move || {
        leases.issue_lease(&prin, &sc, &peer_label, req.ttl_secs, false)
    })
    .await
    .map_err(|_| ApiError::internal("worker panicked"))?;

    let issued = match issued_res {
        Ok(i) => i,
        Err(AuthError::Store(StoreError::OutcomeUnknown)) => {
            return Err(ApiError::internal("login outcome unknown"));
        }
        Err(AuthError::LeaseCapExceeded(msg)) => {
            operation::effect(Effect::NotApplied);
            audit_or_fail(
                &svc.audit,
                AuditParams {
                    trace_id: &trace_id,
                    user: &principal,
                    peer,
                    action: audit_action,
                    resource: &scope,
                    key_uuid: None,
                    key_version: None,
                    alg_id: None,
                    outcome: "DENY",
                    error_code: Some("LeaseCapExceeded".into()),
                    policy_warning: None,
                },
            )
            .await?;
            return Err(ApiError::too_many_requests(msg));
        }
        Err(e) => {
            operation::effect(Effect::NotApplied);
            audit_or_fail(
                &svc.audit,
                AuditParams {
                    trace_id: &trace_id,
                    user: &principal,
                    peer,
                    action: audit_action,
                    resource: &scope,
                    key_uuid: None,
                    key_version: None,
                    alg_id: None,
                    outcome: "DENY",
                    error_code: Some("LoginDenied".into()),
                    policy_warning: None,
                },
            )
            .await?;
            return Err(ApiError::unauthorized(e.to_string()));
        }
    };

    audit_or_fail(
        &svc.audit,
        AuditParams {
            trace_id: &trace_id,
            user: &principal,
            peer,
            action: audit_action,
            resource: &scope,
            key_uuid: None,
            key_version: None,
            alg_id: None,
            outcome: "ALLOW",
            error_code: None,
            policy_warning: None,
        },
    )
    .await?;

    secret_response(&LoginReply {
        trace_id: &trace_id,
        principal: &principal,
        lease_token: issued.token.as_str(),
        expires_at_unix: issued.record.expires_at_unix,
        deduplicated: issued.deduplicated,
    })
}

async fn handle_ipc_login(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerIdentity>,
    headers: HeaderMap,
    ProtectedJson(req): ProtectedJson<LoginReq>,
) -> Result<Response, ApiError> {
    perform_login(&state, &peer, &headers, req, "ipc", "kms:IpcLogin").await
}

async fn handle_mtls_login(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerIdentity>,
    headers: HeaderMap,
    ProtectedJson(req): ProtectedJson<LoginReq>,
) -> Result<Response, ApiError> {
    perform_login(&state, &peer, &headers, req, "mtls", "kms:MtlsLogin").await
}

#[derive(Debug, Deserialize)]
struct StepUpReq {
    action: String,
    resource: String,
    /// Distinct approving principal (must differ from requester; prevents self-minting).
    #[serde(default)]
    approver_principal: Option<SecretText>,
    /// Unique nonce bound into the approval MAC (single-use replay protection).
    #[serde(default)]
    approval_nonce: Option<SecretText>,
    /// UNIX expiry timestamp of the approval attestation (must be within `now..=now+300`).
    #[serde(default)]
    approval_expires_at_unix: Option<u64>,
    /// Hex-encoded v2 HMAC-SHA-384 attestation bound to the instance and approval generation.
    #[serde(default)]
    approval_mac_hex: Option<SecretText>,
}

fn valid_step_up_target(action: &str, resource: &str) -> bool {
    let global_action = matches!(
        action,
        "kms:Metrics"
            | "kms:Seal"
            | "kms:ListLeases"
            | "kms:RevokeLease"
            | "kms:Backup"
            | "kms:RecordBackupRecovery"
            | "kms:GetPolicy"
            | "kms:PutPolicy"
            | "kms:GetPqcPreset"
            | "kms:SetPqcPreset"
    );
    let resource_action = matches!(
        action,
        "kms:CreateKey"
            | "kms:DescribeKey"
            | "kms:GetUsage"
            | "kms:GetPublicKey"
            | "kms:Encrypt"
            | "kms:Decrypt"
            | "kms:GenerateDataKey"
            | "kms:ReEncrypt"
            | "kms:Sign"
            | "kms:Verify"
            | "kms:Encapsulate"
            | "kms:Decapsulate"
            | "kms:HpkeOpen"
            | "kms:GenerateMac"
            | "kms:VerifyMac"
            | "kms:DeriveKey"
            | "kms:RotateKey"
            | "kms:ScheduleDeletion"
            | "kms:DisableKey"
            | "kms:DestroyKey"
            | "kms:UpdateKeyState"
            | "kms:KvPut"
            | "kms:KvGet"
            | "kms:KvDelete"
    );
    (global_action && resource == "*")
        || (resource_action && kms_policy::validate_resource_path(resource).is_ok())
}

async fn handle_step_up(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerIdentity>,
    headers: HeaderMap,
    ProtectedJson(req): ProtectedJson<StepUpReq>,
) -> Result<Response, ApiError> {
    let svc = state.require_unsealed()?;
    let (principal, trace_id, _is_admin) =
        authenticate_lease(&svc, &headers, &peer, "kms:IssueStepUp", &req.resource).await?;
    let canon_res = resolve_canonical_for_caller(
        &svc,
        &peer,
        &principal,
        &trace_id,
        "kms:IssueStepUp",
        &req.resource,
    )
    .await?;
    if !valid_step_up_target(&req.action, &canon_res) {
        audit_or_fail(
            &svc.audit,
            AuditParams {
                trace_id: &trace_id,
                user: &principal,
                peer: &peer,
                action: "kms:IssueStepUp",
                resource: &canon_res,
                key_uuid: None,
                key_version: None,
                alg_id: None,
                outcome: "DENY",
                error_code: Some("InvalidStepUpRequest".into()),
                policy_warning: None,
            },
        )
        .await?;
        return Err(ApiError::bad_request(
            "step-up token requires an exact action and resource",
        ));
    }
    let auth = authorize_with_principal(
        &svc,
        &headers,
        &peer,
        &principal,
        &trace_id,
        "kms:IssueStepUp",
        &canon_res,
        &BTreeMap::new(),
    )
    .await?;

    // Fail closed unless a cryptographic step-up MFA attestation verifier key is configured.
    // (External WebAuthn/FIDO2/IdP integration plugs in at this boundary in Phase 4.)
    let Some(verifier_key) = state.step_up_hmac_key.as_ref() else {
        audit_or_fail(
            &svc.audit,
            AuditParams {
                trace_id: &trace_id,
                user: &principal,
                peer: &peer,
                action: "kms:IssueStepUp",
                resource: &canon_res,
                key_uuid: None,
                key_version: None,
                alg_id: None,
                outcome: "DENY",
                error_code: Some("StepUpVerifierUnconfigured".into()),
                policy_warning: None,
            },
        )
        .await?;
        return Err(ApiError::service_unavailable(
            "step-up MFA verifier is not configured (step_up_hmac_key_file unset)",
        ));
    };

    let (Some(approver), Some(nonce), Some(expires), Some(mac_hex)) = (
        req.approver_principal.as_ref().map(SecretText::as_str),
        req.approval_nonce,
        req.approval_expires_at_unix,
        req.approval_mac_hex.as_ref().map(SecretText::as_str),
    ) else {
        audit_or_fail(
            &svc.audit,
            AuditParams {
                trace_id: &trace_id,
                user: &principal,
                peer: &peer,
                action: "kms:IssueStepUp",
                resource: &canon_res,
                key_uuid: None,
                key_version: None,
                alg_id: None,
                outcome: "DENY",
                error_code: Some("MissingMfaProof".into()),
                policy_warning: None,
            },
        )
        .await?;
        return Err(ApiError::forbidden(
            "step-up requires distinct-approver MFA attestation fields",
        ));
    };

    let approver_trimmed = approver.trim();
    let now = kms_os::unix_now_secs();
    let approver_valid = !approver_trimmed.is_empty()
        && approver_trimmed.len() <= 128
        && !approver_trimmed
            .chars()
            .any(|c| c.is_control() || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
        && approver_trimmed != principal.trim();
    let proof_valid = approver_valid
        && (16..=128).contains(&nonce.as_str().len())
        && !nonce.as_str().bytes().any(|b| b < 0x20 || b == 0x7f)
        && expires > now
        && expires <= now.saturating_add(kms_auth::STEP_UP_TTL_SECS);
    if !proof_valid {
        audit_or_fail(
            &svc.audit,
            AuditParams {
                trace_id: &trace_id,
                user: &principal,
                peer: &peer,
                action: "kms:IssueStepUp",
                resource: &canon_res,
                key_uuid: None,
                key_version: None,
                alg_id: None,
                outcome: "DENY",
                error_code: Some("InvalidMfaApproval".into()),
                policy_warning: None,
            },
        )
        .await?;
        return Err(ApiError::forbidden(
            "invalid, expired, or self-issued step-up MFA approval",
        ));
    }

    let mut mac_bytes = Zeroizing::new([0u8; 48]);
    match hex::decode_to_slice(mac_hex.trim(), mac_bytes.as_mut()) {
        Ok(()) => {}
        Err(_) => {
            audit_or_fail(
                &svc.audit,
                AuditParams {
                    trace_id: &trace_id,
                    user: &principal,
                    peer: &peer,
                    action: "kms:IssueStepUp",
                    resource: &canon_res,
                    key_uuid: None,
                    key_version: None,
                    alg_id: None,
                    outcome: "DENY",
                    error_code: Some("InvalidMfaProof".into()),
                    policy_warning: None,
                },
            )
            .await?;
            return Err(ApiError::forbidden("invalid step-up approval MAC encoding"));
        }
    };
    let domain = b"rust-kms-step-up-v2\0";
    let instance = svc.store.instance_uuid();
    let generation = svc.store.approval_generation();
    let fields = [
        principal.as_str(),
        &req.action,
        &canon_res,
        approver,
        nonce.as_str(),
    ];
    let expiry = expires.to_be_bytes();
    let mut msg = Zeroizing::new(Vec::with_capacity(
        domain.len()
            + instance.as_bytes().len()
            + generation.as_bytes().len()
            + fields.iter().map(|field| 4 + field.len()).sum::<usize>()
            + expiry.len(),
    ));
    msg.extend_from_slice(domain);
    msg.extend_from_slice(instance.as_bytes());
    msg.extend_from_slice(generation.as_bytes());
    for field in fields {
        let len = u32::try_from(field.len())
            .map_err(|_| ApiError::bad_request("step-up approval field exceeds encoding limit"))?;
        msg.extend_from_slice(&len.to_be_bytes());
        msg.extend_from_slice(field.as_bytes());
    }
    msg.extend_from_slice(&expiry);
    let verify = hmac_sha384_verify(verifier_key.as_slice(), &msg, mac_bytes.as_slice());
    drop(msg);
    drop(mac_bytes);
    drop(req.approval_mac_hex);
    if verify.is_err() {
        audit_or_fail(
            &svc.audit,
            AuditParams {
                trace_id: &trace_id,
                user: &principal,
                peer: &peer,
                action: "kms:IssueStepUp",
                resource: &canon_res,
                key_uuid: None,
                key_version: None,
                alg_id: None,
                outcome: "DENY",
                error_code: Some("InvalidMfaProof".into()),
                policy_warning: None,
            },
        )
        .await?;
        return Err(ApiError::forbidden(
            "step-up MFA attestation verification failed",
        ));
    }

    let approval = StepUpApproval::new(approver.trim(), &req.action, &canon_res);
    let approval_event = |outcome, error_code| {
        AuditParams {
            trace_id: &auth.trace_id,
            user: &auth.principal,
            peer: &peer,
            action: "kms:IssueStepUp",
            resource: &canon_res,
            key_uuid: None,
            key_version: None,
            alg_id: None,
            outcome,
            error_code,
            policy_warning: None,
        }
        .approval_event(&approval)
    };
    operation::append(&svc.audit, approval_event("ATTEMPT", None)).await?;
    operation::effect(Effect::Unknown);
    operation::credential(Credential::Unknown);
    let leases = svc.leases.clone();
    let approval_to_redeem = approval.clone();
    let principal_to_bind = principal.clone();
    let peer_label = peer.canonical_binding_key();
    let redemption = tokio::task::spawn_blocking(move || {
        leases.redeem_step_up(
            &principal_to_bind,
            approval_to_redeem,
            &peer_label,
            nonce.as_str(),
            expires,
        )
    })
    .await
    .map_err(|_| ApiError::internal("step-up redemption worker stopped"))?;
    let issued = match redemption {
        Ok(Some(issued)) => issued,
        Ok(None) => {
            operation::credential(Credential::Unused);
            operation::effect(Effect::NotApplied);
            operation::append(
                &svc.audit,
                approval_event("DENY", Some("StepUpRedemptionRejected".into())),
            )
            .await?;
            return Err(ApiError::forbidden("step-up approval cannot be redeemed"));
        }
        Err(AuthError::Store(StoreError::OutcomeUnknown)) => {
            operation::append(&svc.audit, approval_event("APPROVAL_UNKNOWN", None)).await?;
            return Err(ApiError::internal("step-up redemption outcome unknown"));
        }
        Err(AuthError::LeaseCapExceeded(_)) => {
            operation::credential(Credential::Unused);
            operation::effect(Effect::NotApplied);
            operation::append(
                &svc.audit,
                approval_event("DENY", Some("LeaseCapExceeded".into())),
            )
            .await?;
            return Err(ApiError::too_many_requests("live lease capacity reached"));
        }
        Err(error) => {
            operation::credential(Credential::Unused);
            return Err(mutation_auth_error(error));
        }
    };
    operation::credential(Credential::Consumed);
    operation::effect(Effect::Applied);
    operation::append(&svc.audit, approval_event("APPROVAL_CONSUMED", None)).await?;
    operation::append(&svc.audit, approval_event("ALLOW", None)).await?;
    secret_response(&StepUpReply {
        trace_id: &trace_id,
        step_up_token: issued.token.as_str(),
        approval_id: approval.approval_id,
        bound_action: &req.action,
        bound_resource: &canon_res,
        approver_principal: approver,
        expires_at_unix: issued.record.expires_at_unix,
    })
}

// API algorithm names are independent of the stored metadata's Serde representation.
#[derive(Serialize)]
struct KeySummaryReply<'a> {
    key_uuid: Uuid,
    alias: &'a str,
    alg_id: &'static str,
    usage: KeyUsage,
    active_version: u32,
    step_up_required: bool,
}

impl<'a> From<&'a KeySummary> for KeySummaryReply<'a> {
    fn from(summary: &'a KeySummary) -> Self {
        Self {
            key_uuid: summary.key_uuid,
            alias: &summary.alias,
            alg_id: summary.alg_id.as_str(),
            usage: summary.usage,
            active_version: summary.active_version,
            step_up_required: summary.step_up_required,
        }
    }
}

#[derive(Serialize)]
struct KeyRecordReply<'a> {
    #[serde(flatten)]
    summary: KeySummaryReply<'a>,
    created_at_unix: u64,
}

impl<'a> From<&'a KeyRecord> for KeyRecordReply<'a> {
    fn from(record: &'a KeyRecord) -> Self {
        Self {
            summary: KeySummaryReply {
                key_uuid: record.key_uuid,
                alias: &record.alias,
                alg_id: record.alg_id.as_str(),
                usage: record.usage,
                active_version: record.active_version,
                step_up_required: record.step_up_required,
            },
            created_at_unix: record.created_at_unix,
        }
    }
}

#[derive(Debug, Deserialize)]
struct CreateKeyReq {
    alias: String,
    alg: String,
    usage: KeyUsage,
}

async fn handle_create_key(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerIdentity>,
    headers: HeaderMap,
    ProtectedJson(req): ProtectedJson<CreateKeyReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let svc = state.require_unsealed()?;
    let (principal, trace_id, _) =
        authenticate_lease(&svc, &headers, &peer, "kms:CreateKey", &req.alias).await?;
    let alg = AlgId::parse_name(&req.alg)
        .ok_or_else(|| ApiError::bad_request(format!("unknown algorithm `{}`", req.alg)))?;
    kms_policy::validate_resource_path(&req.alias)
        .map_err(|_| ApiError::bad_request("invalid key alias"))?;
    let auth = authorize_after_preflight(
        &svc,
        &headers,
        &peer,
        &principal,
        &trace_id,
        "kms:CreateKey",
        &req.alias,
        &BTreeMap::new(),
        || async {
            if step_up_header(&headers).is_some() {
                let keys = svc.keys.clone();
                let alias = req.alias.clone();
                let usage = req.usage;
                tokio::task::spawn_blocking(move || keys.check_create_key(&alias, alg, usage))
                    .await
                    .map_err(|_| ApiError::internal("worker panicked"))??;
            }
            Ok(())
        },
    )
    .await?;
    audit_attempt(&svc, &auth, &peer, "kms:CreateKey", &req.alias).await?;
    operation::effect(Effect::Unknown);
    let keys = svc.keys.clone();
    let alias = req.alias.clone();
    let (rec, warn) = match tokio::task::spawn_blocking(move || {
        keys.create_key_with_warning(&alias, alg, req.usage)
    })
    .await
    .map_err(|_| ApiError::internal("worker panicked"))?
    {
        Ok(ok) => ok,
        Err(e) => {
            return Err(audit_key_err(&svc, &auth, &peer, "kms:CreateKey", &req.alias, e).await);
        }
    };

    audit_or_fail(
        &svc.audit,
        AuditParams {
            trace_id: &auth.trace_id,
            user: &auth.principal,
            peer: &peer,
            action: "kms:CreateKey",
            resource: &rec.alias,
            key_uuid: Some(rec.key_uuid),
            key_version: Some(rec.active_version),
            alg_id: Some(rec.alg_id.as_str()),
            outcome: "ALLOW",
            error_code: None,
            policy_warning: warn,
        },
    )
    .await?;
    Ok(Json(serde_json::json!({
        "trace_id": auth.trace_id,
        "key": KeyRecordReply::from(&rec),
        "policy_warning": warn,
    })))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ListKeysQuery {
    search: Option<String>,
    page_size: Option<usize>,
    cursor: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ListKvQuery {
    page_size: Option<usize>,
    cursor: Option<String>,
}

// A decision on "*" only determines whether an empty list is permitted.
// Every entry must independently satisfy narrower denies and step-up requirements.
fn collection_filter(
    svc: &UnsealedServices,
    principal: &str,
    peer: &PeerIdentity,
    action: &'static str,
) -> Result<(bool, impl Fn(&str) -> bool + use<>), ApiError> {
    let policies = svc
        .policies
        .read()
        .map_err(|_| ApiError::internal("policy lock poisoned"))?
        .clone();
    let principal = principal.to_owned();
    let transport = peer.transport_kind();
    let encryption_context = BTreeMap::new();
    let has_grant = kms_policy::has_collection_grant(&policies, &principal, transport, action);
    Ok((has_grant, move |resource: &str| {
        evaluate_policies(
            &policies,
            &EvalRequest {
                principal: &principal,
                transport,
                action,
                resource,
                encryption_context: &encryption_context,
                has_step_up: false,
            },
        )
        .allowed
    }))
}

async fn handle_list_keys(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerIdentity>,
    headers: HeaderMap,
    Query(q): Query<ListKeysQuery>,
) -> Result<Response, ApiError> {
    const ACTION: &str = "kms:ListKeys";
    let svc = state.require_unsealed()?;
    let (principal, trace_id, _) = authenticate_lease(&svc, &headers, &peer, ACTION, "*").await?;
    let limit = collection::page_size(q.page_size)?;
    if q.search.as_ref().is_some_and(|search| search.len() > 96) {
        return Err(ApiError::bad_request("search exceeds 96 bytes"));
    }
    let search = q.search.filter(|text| !text.is_empty());
    let cursor = collection::Cursor {
        store: &svc.store,
        action: ACTION,
        principal: &principal,
        search: search.as_deref(),
    };
    let after = q
        .cursor
        .as_deref()
        .map(|token| {
            Uuid::from_slice(cursor.decode(token)?.as_slice())
                .map_err(|_| ApiError::bad_request("invalid collection cursor"))
        })
        .transpose()?;
    let (has_grant, allowed) = collection_filter(&svc, &principal, &peer, ACTION)?;
    if !has_grant {
        audit_collection(&svc, &peer, &principal, &trace_id, ACTION, true).await?;
    }
    let wildcard = allowed("*");
    let keys = svc.keys.clone();
    let needle = search.clone();
    let (listed, next) = tokio::task::spawn_blocking(move || {
        keys.list_keys(needle.as_deref(), after, limit, allowed)
    })
    .await
    .map_err(|_| ApiError::internal("worker panicked"))??;
    let next_cursor = next.map(|key| cursor.encode(key.as_bytes())).transpose()?;
    let denied = !wildcard && after.is_none() && listed.is_empty() && next_cursor.is_none();
    audit_collection(&svc, &peer, &principal, &trace_id, ACTION, denied).await?;
    let listed: Vec<_> = listed.iter().map(KeySummaryReply::from).collect();
    secret_response(
        &serde_json::json!({"trace_id": trace_id, "keys": listed, "next_cursor": next_cursor}),
    )
}

async fn audit_collection(
    svc: &UnsealedServices,
    peer: &PeerIdentity,
    principal: &str,
    trace_id: &str,
    action: &str,
    denied: bool,
) -> Result<(), ApiError> {
    audit_or_fail(
        &svc.audit,
        AuditParams {
            trace_id,
            user: principal,
            peer,
            action,
            resource: "*",
            key_uuid: None,
            key_version: None,
            alg_id: None,
            outcome: if denied { "DENY" } else { "ALLOW" },
            error_code: denied.then(|| "PolicyDenied".into()),
            policy_warning: None,
        },
    )
    .await?;
    if denied {
        return Err(ApiError::forbidden(format!("no policy permits {action}")));
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyRefQuery {
    key_ref: String,
    page_size: Option<usize>,
    cursor: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PageQuery {
    page_size: Option<usize>,
    cursor: Option<String>,
}

fn usage_point((version, digest): UsagePosition) -> [u8; 52] {
    let mut point = [0; 52];
    point[..4].copy_from_slice(&version.to_be_bytes());
    point[4..].copy_from_slice(&digest);
    point
}

fn usage_position(point: [u8; 52]) -> UsagePosition {
    let mut version = [0; 4];
    version.copy_from_slice(&point[..4]);
    let mut hash = [0; 48];
    hash.copy_from_slice(&point[4..]);
    (u32::from_be_bytes(version), hash)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PubKeyQuery {
    key_ref: String,
    version: Option<u32>,
}

fn validate_key_ref(key_ref: &str) -> Result<&str, ApiError> {
    if Uuid::parse_str(key_ref).is_err() {
        kms_policy::validate_resource_path(key_ref)
            .map_err(|_| ApiError::bad_request("invalid key_ref"))?;
    }
    Ok(key_ref)
}

async fn handle_get_public_key(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerIdentity>,
    headers: HeaderMap,
    Query(q): Query<PubKeyQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let svc = state.require_unsealed()?;
    let raw_ref = validate_key_ref(&q.key_ref)?;
    let (principal, trace_id, _is_admin) =
        authenticate_lease(&svc, &headers, &peer, "kms:GetPublicKey", raw_ref).await?;
    let alias = resolve_canonical_for_caller(
        &svc,
        &peer,
        &principal,
        &trace_id,
        "kms:GetPublicKey",
        raw_ref,
    )
    .await?;
    let auth = authorize_after_preflight(
        &svc,
        &headers,
        &peer,
        &principal,
        &trace_id,
        "kms:GetPublicKey",
        &alias,
        &BTreeMap::new(),
        || async {
            if step_up_header(&headers).is_some() {
                let keys = svc.keys.clone();
                let reference = alias.clone();
                tokio::task::spawn_blocking(move || {
                    keys.get_public_key(&reference, q.version).map(|_| ())
                })
                .await
                .map_err(|_| ApiError::internal("worker panicked"))??;
            }
            Ok(())
        },
    )
    .await?;
    let keys = svc.keys.clone();
    let alias_c = alias.clone();
    let ver = q.version;
    let pk = tokio::task::spawn_blocking(move || keys.get_public_key(&alias_c, ver))
        .await
        .map_err(|_| ApiError::internal("worker panicked"))??;
    audit_or_fail(
        &svc.audit,
        AuditParams {
            trace_id: &auth.trace_id,
            user: &auth.principal,
            peer: &peer,
            action: "kms:GetPublicKey",
            resource: &pk.alias,
            key_uuid: Some(pk.key_uuid),
            key_version: Some(pk.version),
            alg_id: Some(pk.alg_id.as_str()),
            outcome: "ALLOW",
            error_code: None,
            policy_warning: None,
        },
    )
    .await?;
    Ok(Json(serde_json::json!({
        "trace_id": auth.trace_id,
        "key_uuid": pk.key_uuid,
        "alias": pk.alias,
        "version": pk.version,
        "alg_id": pk.alg_id.as_str(),
        "public_key_b64": B64.encode(&pk.public_key),
        "raw_public_key_sha384": pk.raw_public_key_sha384,
    })))
}

async fn handle_get_usage(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerIdentity>,
    headers: HeaderMap,
    Query(q): Query<KeyRefQuery>,
) -> Result<Response, ApiError> {
    let svc = state.require_unsealed()?;
    let raw_ref = validate_key_ref(&q.key_ref)?;
    let (principal, trace_id, _is_admin) =
        authenticate_lease(&svc, &headers, &peer, "kms:GetUsage", raw_ref).await?;
    let alias =
        resolve_canonical_for_caller(&svc, &peer, &principal, &trace_id, "kms:GetUsage", raw_ref)
            .await?;
    let limit = collection::page_size(q.page_size)?;
    let cursor = collection::Cursor {
        store: &svc.store,
        action: "kms:GetUsage",
        principal: &principal,
        search: Some(&alias),
    };
    let after = cursor.position(q.cursor.as_deref())?.map(usage_position);
    let auth = authorize_after_preflight(
        &svc,
        &headers,
        &peer,
        &principal,
        &trace_id,
        "kms:GetUsage",
        &alias,
        &BTreeMap::new(),
        || async {
            if step_up_header(&headers).is_some() {
                let keys = svc.keys.clone();
                let reference = alias.clone();
                tokio::task::spawn_blocking(move || keys.get_key_by_ref(&reference).map(|_| ()))
                    .await
                    .map_err(|_| ApiError::internal("worker panicked"))??;
            }
            Ok(())
        },
    )
    .await?;
    let keys = svc.keys.clone();
    let alias_c = alias.clone();
    let (usage, next) = tokio::task::spawn_blocking(move || keys.get_usage(&alias_c, after, limit))
        .await
        .map_err(|_| ApiError::internal("worker panicked"))??;
    audit_or_fail(
        &svc.audit,
        AuditParams {
            trace_id: &auth.trace_id,
            user: &auth.principal,
            peer: &peer,
            action: "kms:GetUsage",
            resource: &alias,
            key_uuid: None,
            key_version: None,
            alg_id: None,
            outcome: "ALLOW",
            error_code: None,
            policy_warning: None,
        },
    )
    .await?;
    collection::bounded_page(
        &cursor,
        serde_json::json!({ "trace_id": auth.trace_id, "usage": [], "next_cursor": null }),
        "/usage",
        usage,
        next.map(usage_point),
        |entry| usage_point(entry.position()),
    )
}

async fn handle_describe_key(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerIdentity>,
    headers: HeaderMap,
    Query(q): Query<KeyRefQuery>,
) -> Result<Response, ApiError> {
    let svc = state.require_unsealed()?;
    let raw_ref = validate_key_ref(&q.key_ref)?;
    let (principal, trace_id, _is_admin) =
        authenticate_lease(&svc, &headers, &peer, "kms:DescribeKey", raw_ref).await?;
    let alias = resolve_canonical_for_caller(
        &svc,
        &peer,
        &principal,
        &trace_id,
        "kms:DescribeKey",
        raw_ref,
    )
    .await?;
    let limit = collection::page_size(q.page_size)?;
    let cursor = collection::Cursor {
        store: &svc.store,
        action: "kms:DescribeKey",
        principal: &principal,
        search: Some(&alias),
    };
    let after = cursor
        .position(q.cursor.as_deref())?
        .map(u32::from_be_bytes);
    let auth = authorize_after_preflight(
        &svc,
        &headers,
        &peer,
        &principal,
        &trace_id,
        "kms:DescribeKey",
        &alias,
        &BTreeMap::new(),
        || async {
            if step_up_header(&headers).is_some() {
                let keys = svc.keys.clone();
                let reference = alias.clone();
                tokio::task::spawn_blocking(move || keys.get_key_by_ref(&reference).map(|_| ()))
                    .await
                    .map_err(|_| ApiError::internal("worker panicked"))??;
            }
            Ok(())
        },
    )
    .await?;
    let keys = svc.keys.clone();
    let alias_c = alias.clone();
    let (rec, versions, next) =
        tokio::task::spawn_blocking(move || keys.describe_versions(&alias_c, after, limit))
            .await
            .map_err(|_| ApiError::internal("worker panicked"))??;
    audit_or_fail(
        &svc.audit,
        AuditParams {
            trace_id: &auth.trace_id,
            user: &auth.principal,
            peer: &peer,
            action: "kms:DescribeKey",
            resource: &rec.alias,
            key_uuid: Some(rec.key_uuid),
            key_version: Some(rec.active_version),
            alg_id: Some(rec.alg_id.as_str()),
            outcome: "ALLOW",
            error_code: None,
            policy_warning: None,
        },
    )
    .await?;
    let mut key = serde_json::json!(KeyRecordReply::from(&rec));
    key["versions"] = serde_json::json!([]);
    collection::bounded_page(
        &cursor,
        serde_json::json!({ "trace_id": auth.trace_id, "key": key, "next_cursor": null }),
        "/key/versions",
        versions,
        next.map(u32::to_be_bytes),
        |meta| meta.version.to_be_bytes(),
    )
}

/// Request body for `POST /v1/encrypt`.
#[derive(Debug, Deserialize)]
pub struct EncryptReq {
    pub key_ref: String,
    pub plaintext_b64: SecretText,
    #[serde(default)]
    pub encryption_context: BTreeMap<String, String>,
}

fn checked_encryption_context(
    fields: BTreeMap<String, String>,
) -> Result<EncryptionContext, ApiError> {
    let context = EncryptionContext(fields);
    context
        .canonical_len()
        .map_err(|error| ApiError::payload_too_large(error.to_string()))?;
    Ok(context)
}

fn decode_request_envelope(encoded: &str) -> Result<Vec<u8>, ApiError> {
    if encoded.len() > MAX_ENVELOPE_BASE64_BYTES {
        return Err(ApiError::payload_too_large(
            "encoded envelope exceeds its size limit",
        ));
    }
    let raw = B64
        .decode(encoded)
        .map_err(|_| ApiError::bad_request("invalid base64 envelope"))?;
    if raw.len() > MAX_ENVELOPE_BYTES {
        return Err(ApiError::payload_too_large(
            "envelope exceeds its size limit",
        ));
    }
    Ok(raw)
}

fn parse_request_envelope(encoded: &str) -> Result<KmsEnvelopeV1, ApiError> {
    KmsEnvelopeV1::decode(&decode_request_envelope(encoded)?)
        .map_err(|error| ApiError::bad_request(error.to_string()))
}

async fn preflight_key_approval(
    svc: &UnsealedServices,
    headers: &HeaderMap,
    alias: &str,
    version: Option<u32>,
    operation: KeyOperation,
) -> Result<(), ApiError> {
    if step_up_header(headers).is_some() {
        let keys = svc.keys.clone();
        let alias = alias.to_owned();
        tokio::task::spawn_blocking(move || keys.check_operation(&alias, version, operation))
            .await
            .map_err(|_| ApiError::internal("worker panicked"))??;
    }
    Ok(())
}

async fn handle_encrypt(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerIdentity>,
    headers: HeaderMap,
    ProtectedJson(req): ProtectedJson<EncryptReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let svc = state.require_unsealed()?;
    let (principal, trace_id, _is_admin) =
        authenticate_lease(&svc, &headers, &peer, "kms:Encrypt", &req.key_ref).await?;
    let ctx = checked_encryption_context(req.encryption_context)?;
    if req.plaintext_b64.as_str().len() > MAX_CIPHERTEXT_LEN.div_ceil(3) * 4 {
        return Err(ApiError::payload_too_large(
            "plaintext exceeds its size limit",
        ));
    }
    let pt = req
        .plaintext_b64
        .decode_base64()
        .map_err(|_| ApiError::bad_request("invalid base64 plaintext"))?;
    if pt.len() > MAX_CIPHERTEXT_LEN {
        return Err(ApiError::payload_too_large(
            "plaintext exceeds its size limit",
        ));
    }
    let alias = resolve_canonical_for_caller(
        &svc,
        &peer,
        &principal,
        &trace_id,
        "kms:Encrypt",
        &req.key_ref,
    )
    .await?;
    let auth = authorize_after_preflight(
        &svc,
        &headers,
        &peer,
        &principal,
        &trace_id,
        "kms:Encrypt",
        &alias,
        &ctx.0,
        || preflight_key_approval(&svc, &headers, &alias, None, KeyOperation::Encrypt),
    )
    .await?;
    let keys = svc.keys.clone();
    let alias_c = alias.clone();
    let prin = auth.principal.clone();
    let (env, warn) = match tokio::task::spawn_blocking(move || {
        keys.encrypt(&alias_c, pt.as_slice(), &ctx, &prin)
    })
    .await
    .map_err(|_| ApiError::internal("worker panicked"))?
    {
        Ok(ok) => ok,
        Err(e) => return Err(audit_key_err(&svc, &auth, &peer, "kms:Encrypt", &alias, e).await),
    };
    let encoded = env
        .encode()
        .map_err(|e| ApiError::internal(e.to_string()))?;

    audit_or_fail(
        &svc.audit,
        AuditParams {
            trace_id: &auth.trace_id,
            user: &auth.principal,
            peer: &peer,
            action: "kms:Encrypt",
            resource: &alias,
            key_uuid: Some(env.key_uuid),
            key_version: Some(env.key_version),
            alg_id: Some(env.alg_id.as_str()),
            outcome: "ALLOW",
            error_code: None,
            policy_warning: warn,
        },
    )
    .await?;
    Ok(Json(serde_json::json!({
        "trace_id": auth.trace_id,
        "envelope_b64": B64.encode(&encoded),
        "key_uuid": env.key_uuid,
        "key_version": env.key_version,
        "policy_warning": warn,
    })))
}

/// Request body for `POST /v1/decrypt`.
#[derive(Debug, Deserialize)]
pub struct DecryptReq {
    pub envelope_b64: String,
    #[serde(default)]
    pub encryption_context: BTreeMap<String, String>,
}

async fn handle_decrypt(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerIdentity>,
    headers: HeaderMap,
    ProtectedJson(req): ProtectedJson<DecryptReq>,
) -> Result<Response, ApiError> {
    let svc = state.require_unsealed()?;
    // CRITICAL #3 FIX: Authenticate lease BEFORE decoding envelope or querying UUIDs.
    let (principal, trace_id, _is_admin) =
        authenticate_lease(&svc, &headers, &peer, "kms:Decrypt", "*").await?;
    let env = parse_request_envelope(&req.envelope_b64)?;
    let ctx = checked_encryption_context(req.encryption_context)?;
    let target_uuid = env.key_uuid;
    let alias = resolve_canonical_for_caller(
        &svc,
        &peer,
        &principal,
        &trace_id,
        "kms:Decrypt",
        &target_uuid.to_string(),
    )
    .await?;
    let auth = authorize_after_preflight(
        &svc,
        &headers,
        &peer,
        &principal,
        &trace_id,
        "kms:Decrypt",
        &alias,
        &ctx.0,
        || {
            preflight_key_approval(
                &svc,
                &headers,
                &alias,
                Some(env.key_version),
                KeyOperation::Decrypt(env.alg_id),
            )
        },
    )
    .await?;

    let key_version = env.key_version;
    let keys = svc.keys.clone();
    let prin = auth.principal.clone();
    // SEC-03: /v1/decrypt rejects HPKE envelopes so callers cannot bypass `kms:HpkeOpen` policy.
    let (pt, rec, warn) =
        match tokio::task::spawn_blocking(move || keys.decrypt_symmetric_only(&env, &ctx, &prin))
            .await
            .map_err(|_| ApiError::internal("worker panicked"))?
        {
            Ok(ok) => ok,
            Err(e) => {
                return Err(audit_key_err(&svc, &auth, &peer, "kms:Decrypt", &alias, e).await);
            }
        };

    // FAIL-CLOSED: commit audit BEFORE returning plaintext; discard `pt` if audit fails.
    audit_or_fail(
        &svc.audit,
        AuditParams {
            trace_id: &auth.trace_id,
            user: &auth.principal,
            peer: &peer,
            action: "kms:Decrypt",
            resource: &rec.alias,
            key_uuid: Some(rec.key_uuid),
            key_version: Some(key_version),
            alg_id: Some(rec.alg_id.as_str()),
            outcome: "ALLOW",
            error_code: None,
            policy_warning: warn,
        },
    )
    .await?;
    secret_response(&PlaintextReply {
        trace_id: &auth.trace_id,
        plaintext_b64: Base64Ref(pt.as_slice()),
        key_uuid: rec.key_uuid,
        key_version,
        policy_warning: warn,
    })
}

#[derive(Debug, Deserialize)]
struct GdkReq {
    key_ref: String,
    #[serde(default)]
    encryption_context: BTreeMap<String, String>,
}

async fn handle_generate_data_key(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerIdentity>,
    headers: HeaderMap,
    ProtectedJson(req): ProtectedJson<GdkReq>,
) -> Result<Response, ApiError> {
    let svc = state.require_unsealed()?;
    let (principal, trace_id, _is_admin) =
        authenticate_lease(&svc, &headers, &peer, "kms:GenerateDataKey", &req.key_ref).await?;
    let alias = resolve_canonical_for_caller(
        &svc,
        &peer,
        &principal,
        &trace_id,
        "kms:GenerateDataKey",
        &req.key_ref,
    )
    .await?;
    let ctx = checked_encryption_context(req.encryption_context)?;
    let auth = authorize_after_preflight(
        &svc,
        &headers,
        &peer,
        &principal,
        &trace_id,
        "kms:GenerateDataKey",
        &alias,
        &ctx.0,
        || preflight_key_approval(&svc, &headers, &alias, None, KeyOperation::Encrypt),
    )
    .await?;
    let keys = svc.keys.clone();
    let alias_c = alias.clone();
    let prin = auth.principal.clone();
    let (dek, wrapped, warn) =
        match tokio::task::spawn_blocking(move || keys.generate_data_key(&alias_c, &ctx, &prin))
            .await
            .map_err(|_| ApiError::internal("worker panicked"))?
        {
            Ok(ok) => ok,
            Err(e) => {
                return Err(
                    audit_key_err(&svc, &auth, &peer, "kms:GenerateDataKey", &alias, e).await,
                );
            }
        };
    let wrapped_bytes = wrapped
        .encode()
        .map_err(|e| ApiError::internal(e.to_string()))?;

    // FAIL-CLOSED: commit audit BEFORE releasing plaintext DEK.
    audit_or_fail(
        &svc.audit,
        AuditParams {
            trace_id: &auth.trace_id,
            user: &auth.principal,
            peer: &peer,
            action: "kms:GenerateDataKey",
            resource: &alias,
            key_uuid: Some(wrapped.key_uuid),
            key_version: Some(wrapped.key_version),
            alg_id: Some(wrapped.alg_id.as_str()),
            outcome: "ALLOW",
            error_code: None,
            policy_warning: warn,
        },
    )
    .await?;
    secret_response(&DataKeyReply {
        trace_id: &auth.trace_id,
        plaintext_dek_b64: Base64Ref(dek.as_slice()),
        wrapped_dek_b64: Base64Ref(&wrapped_bytes),
        key_uuid: wrapped.key_uuid,
        key_version: wrapped.key_version,
        policy_warning: warn,
    })
}

/// Request body for `POST /v1/re-encrypt`.
#[derive(Debug, Deserialize)]
pub struct ReEncryptReq {
    pub source_envelope_b64: String,
    #[serde(default)]
    pub source_ctx: BTreeMap<String, String>,
    pub dest_key_ref: String,
    #[serde(default)]
    pub dest_ctx: BTreeMap<String, String>,
}

async fn handle_re_encrypt(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerIdentity>,
    headers: HeaderMap,
    ProtectedJson(req): ProtectedJson<ReEncryptReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let svc = state.require_unsealed()?;
    // Authenticate lease first (avoid UUID oracle).
    let (principal, trace_id, _is_admin) =
        authenticate_lease(&svc, &headers, &peer, "kms:ReEncrypt", &req.dest_key_ref).await?;
    let src_env = parse_request_envelope(&req.source_envelope_b64)?;
    let src_ctx = checked_encryption_context(req.source_ctx)?;
    let dst_ctx = checked_encryption_context(req.dest_ctx)?;
    let policies = svc
        .policies
        .read()
        .map_err(|_| ApiError::internal("policy lock poisoned"))?
        .clone();
    let src_uuid = src_env.key_uuid;
    let src_ver = src_env.key_version;
    let src_alias = resolve_canonical_with_policy(
        &svc,
        &peer,
        &principal,
        &trace_id,
        "kms:Decrypt",
        &src_uuid.to_string(),
        Some(&policies),
    )
    .await?;

    let dest_alias = resolve_canonical_with_policy(
        &svc,
        &peer,
        &principal,
        &trace_id,
        "kms:ReEncrypt",
        &req.dest_key_ref,
        Some(&policies),
    )
    .await?;

    // Authorize both legs from one snapshot before validating or spending either credential.
    let mut targets = Vec::with_capacity(2);
    for (action, resource, context) in [
        ("kms:Decrypt", src_alias.as_str(), &src_ctx.0),
        ("kms:ReEncrypt", dest_alias.as_str(), &dst_ctx.0),
    ] {
        let request = EvalRequest {
            principal: &principal,
            transport: peer.transport_kind(),
            action,
            resource,
            encryption_context: context,
            has_step_up: false,
        };
        if policy_requires_step_up(&svc, &policies, &peer, &trace_id, request).await? {
            targets.push((action, resource));
        }
    }
    if !targets.is_empty() {
        let keys = svc.keys.clone();
        let source = src_alias.clone();
        let destination = dest_alias.clone();
        let source_alg = src_env.alg_id;
        tokio::task::spawn_blocking(move || {
            keys.check_operation(&source, Some(src_ver), KeyOperation::Decrypt(source_alg))?;
            keys.check_operation(&destination, None, KeyOperation::Encrypt)
        })
        .await
        .map_err(|_| ApiError::internal("worker panicked"))??;
    }
    let tokens: Vec<_> = headers
        .get_all("x-kms-stepup-token")
        .iter()
        .take(3)
        .collect();
    if tokens.len() != targets.len()
        || tokens
            .iter()
            .any(|token| token.is_empty() || token.len() > 256)
        || (!targets.is_empty()
            && !consume_step_up_set_audited(&svc, &peer, &principal, &trace_id, &targets, &tokens)
                .await?)
    {
        audit_or_fail(
            &svc.audit,
            AuditParams {
                trace_id: &trace_id,
                user: &principal,
                peer: &peer,
                action: "kms:ReEncrypt",
                resource: &dest_alias,
                key_uuid: None,
                key_version: None,
                alg_id: None,
                outcome: "DENY",
                error_code: Some("InvalidStepUpSet".into()),
                policy_warning: None,
            },
        )
        .await?;
        return Err(ApiError::forbidden(
            "invalid re-encryption step-up credentials",
        ));
    }
    let dst_auth = AuthContext {
        principal,
        trace_id,
        step_up_consumed: !targets.is_empty(),
    };
    let keys = svc.keys.clone();
    let dest_c = req.dest_key_ref;
    let prin = dst_auth.principal.clone();
    let (src_used, new_env, src_warn, dst_warn) = match tokio::task::spawn_blocking(move || {
        keys.re_encrypt_checked(&src_env, &src_ctx, &dest_c, &dst_ctx, &prin)
    })
    .await
    .map_err(|_| ApiError::internal("worker panicked"))?
    {
        Ok(ok) => ok,
        Err(e) => {
            return Err(
                audit_key_err(&svc, &dst_auth, &peer, "kms:ReEncrypt", &dest_alias, e).await,
            );
        }
    };
    let encoded = new_env
        .encode()
        .map_err(|e| ApiError::internal(e.to_string()))?;

    audit_or_fail(
        &svc.audit,
        AuditParams {
            trace_id: &dst_auth.trace_id,
            user: &dst_auth.principal,
            peer: &peer,
            action: "kms:ReEncryptFrom",
            resource: &src_used.alias,
            key_uuid: Some(src_used.key_uuid),
            key_version: Some(src_ver),
            alg_id: Some(src_used.alg_id.as_str()),
            outcome: "ALLOW",
            error_code: None,
            policy_warning: src_warn,
        },
    )
    .await?;
    audit_or_fail(
        &svc.audit,
        AuditParams {
            trace_id: &dst_auth.trace_id,
            user: &dst_auth.principal,
            peer: &peer,
            action: "kms:ReEncrypt",
            resource: &dest_alias,
            key_uuid: Some(new_env.key_uuid),
            key_version: Some(new_env.key_version),
            alg_id: Some(new_env.alg_id.as_str()),
            outcome: "ALLOW",
            error_code: None,
            policy_warning: dst_warn,
        },
    )
    .await?;
    Ok(Json(serde_json::json!({
        "trace_id": dst_auth.trace_id,
        "envelope_b64": B64.encode(&encoded),
        "source_key_uuid": src_used.key_uuid,
        "source_key_version": src_ver,
        "key_uuid": new_env.key_uuid,
        "key_version": new_env.key_version,
        "policy_warning": dst_warn.or(src_warn),
    })))
}

/// Request body for `POST /v1/sign`.
#[derive(Debug, Deserialize)]
pub struct SignReq {
    pub key_ref: String,
    pub message_b64: SecretText,
}

async fn handle_sign(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerIdentity>,
    headers: HeaderMap,
    ProtectedJson(req): ProtectedJson<SignReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let svc = state.require_unsealed()?;
    let (principal, trace_id, _is_admin) =
        authenticate_lease(&svc, &headers, &peer, "kms:Sign", &req.key_ref).await?;
    let policies = svc
        .policies
        .read()
        .map_err(|_| ApiError::internal("policy lock poisoned"))?
        .clone();
    let alias = resolve_canonical_with_policy(
        &svc,
        &peer,
        &principal,
        &trace_id,
        "kms:Sign",
        &req.key_ref,
        Some(&policies),
    )
    .await?;
    let policy_step_up = policy_requires_step_up(
        &svc,
        &policies,
        &peer,
        &trace_id,
        EvalRequest {
            principal: &principal,
            transport: peer.transport_kind(),
            action: "kms:Sign",
            resource: &alias,
            encryption_context: &BTreeMap::new(),
            has_step_up: false,
        },
    )
    .await?;
    let mut auth = AuthContext {
        principal,
        trace_id,
        step_up_consumed: false,
    };

    // Decode & validate message BEFORE reserving a rate-limit slot or consuming a step-up token.
    let msg = req
        .message_b64
        .decode_base64()
        .map_err(|_| ApiError::bad_request("invalid message base64"))?;

    // Atomically reserve a signing rate-limit slot BEFORE consuming step-up MFA so concurrent
    // requests at the limit never burn valid single-use step-up tokens.
    let keys = svc.keys.clone();
    let key_ref = req.key_ref;
    let prepared = tokio::task::spawn_blocking(move || keys.prepare_signing(&key_ref))
        .await
        .map_err(|_| ApiError::internal("worker panicked"))?;
    let (summary, reservation) = match prepared {
        Ok(prepared) => prepared,
        Err(error) => {
            return Err(audit_key_err(&svc, &auth, &peer, "kms:Sign", &alias, error).await);
        }
    };
    if policy_step_up || summary.step_up_required {
        require_step_up_if_needed(
            &svc,
            &headers,
            &peer,
            &mut auth,
            "kms:Sign",
            &summary.alias,
            "signing requires a bound single-use step-up MFA token",
        )
        .await?;
    }

    let keys = svc.keys.clone();
    let prin = auth.principal.clone();
    let sign_res = tokio::task::spawn_blocking(move || {
        keys.sign_with_reservation(reservation, None, &msg, &prin)
    })
    .await
    .map_err(|_| ApiError::internal("worker panicked"))?;
    let (sig, ver, rec, warn) = match sign_res {
        Ok(ok) => ok,
        Err(e) => {
            let err_code = match &e {
                KeyError::RateLimited { .. } => "RateLimited",
                KeyError::PqcDenied(_) => "PqcDenied",
                KeyError::StateDenied { .. } => "StateDenied",
                _ => "SignFailed",
            };
            let _ = audit_or_fail(
                &svc.audit,
                AuditParams {
                    trace_id: &auth.trace_id,
                    user: &auth.principal,
                    peer: &peer,
                    action: "kms:Sign",
                    resource: &summary.alias,
                    key_uuid: Some(summary.key_uuid),
                    key_version: Some(summary.active_version),
                    alg_id: Some(summary.alg_id.as_str()),
                    outcome: "DENY",
                    error_code: Some(err_code.into()),
                    policy_warning: None,
                },
            )
            .await;
            return Err(ApiError::from(e));
        }
    };

    audit_or_fail(
        &svc.audit,
        AuditParams {
            trace_id: &auth.trace_id,
            user: &auth.principal,
            peer: &peer,
            action: "kms:Sign",
            resource: &rec.alias,
            key_uuid: Some(rec.key_uuid),
            key_version: Some(ver),
            alg_id: Some(rec.alg_id.as_str()),
            outcome: "ALLOW",
            error_code: None,
            policy_warning: warn,
        },
    )
    .await?;
    Ok(Json(serde_json::json!({
        "trace_id": auth.trace_id,
        "signature_b64": B64.encode(&sig),
        "key_version": ver,
        "alg_id": rec.alg_id.as_str(),
        "policy_warning": warn,
    })))
}

#[derive(Debug, Deserialize)]
struct VerifyReq {
    key_ref: String,
    key_version: u32,
    message_b64: SecretText,
    signature_b64: String,
}

async fn handle_verify(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerIdentity>,
    headers: HeaderMap,
    ProtectedJson(req): ProtectedJson<VerifyReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let svc = state.require_unsealed()?;
    let (principal, trace_id, _is_admin) =
        authenticate_lease(&svc, &headers, &peer, "kms:Verify", &req.key_ref).await?;
    let alias = resolve_canonical_for_caller(
        &svc,
        &peer,
        &principal,
        &trace_id,
        "kms:Verify",
        &req.key_ref,
    )
    .await?;
    let msg = req
        .message_b64
        .decode_base64()
        .map_err(|_| ApiError::bad_request("invalid message base64"))?;
    let sig = B64
        .decode(&req.signature_b64)
        .map_err(|_| ApiError::bad_request("invalid signature base64"))?;
    let auth = authorize_after_preflight(
        &svc,
        &headers,
        &peer,
        &principal,
        &trace_id,
        "kms:Verify",
        &alias,
        &BTreeMap::new(),
        || {
            preflight_key_approval(
                &svc,
                &headers,
                &alias,
                Some(req.key_version),
                KeyOperation::Verify,
            )
        },
    )
    .await?;
    let keys = svc.keys.clone();
    let alias_c = alias.clone();
    let ver = req.key_version;
    let prin = auth.principal.clone();
    let (valid, warn) =
        match tokio::task::spawn_blocking(move || keys.verify(&alias_c, ver, &msg, &sig, &prin))
            .await
            .map_err(|_| ApiError::internal("worker panicked"))?
        {
            Ok(ok) => ok,
            Err(e) => return Err(audit_key_err(&svc, &auth, &peer, "kms:Verify", &alias, e).await),
        };
    audit_or_fail(
        &svc.audit,
        AuditParams {
            trace_id: &auth.trace_id,
            user: &auth.principal,
            peer: &peer,
            action: "kms:Verify",
            resource: &alias,
            key_uuid: None,
            key_version: Some(ver),
            alg_id: None,
            outcome: "ALLOW",
            error_code: None,
            policy_warning: warn,
        },
    )
    .await?;
    Ok(Json(serde_json::json!({
        "trace_id": auth.trace_id,
        "valid": valid,
        "policy_warning": warn,
    })))
}

#[derive(Debug, Deserialize)]
struct EncapReq {
    key_ref: String,
}

async fn handle_encapsulate(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerIdentity>,
    headers: HeaderMap,
    ProtectedJson(req): ProtectedJson<EncapReq>,
) -> Result<Response, ApiError> {
    let svc = state.require_unsealed()?;
    let (principal, trace_id, _is_admin) =
        authenticate_lease(&svc, &headers, &peer, "kms:Encapsulate", &req.key_ref).await?;
    let alias = resolve_canonical_for_caller(
        &svc,
        &peer,
        &principal,
        &trace_id,
        "kms:Encapsulate",
        &req.key_ref,
    )
    .await?;
    let auth = authorize_after_preflight(
        &svc,
        &headers,
        &peer,
        &principal,
        &trace_id,
        "kms:Encapsulate",
        &alias,
        &BTreeMap::new(),
        || preflight_key_approval(&svc, &headers, &alias, None, KeyOperation::Encapsulate),
    )
    .await?;
    let keys = svc.keys.clone();
    let alias_c = alias.clone();
    let prin = auth.principal.clone();
    let (ct, ss, ver, warn) =
        match tokio::task::spawn_blocking(move || keys.encapsulate(&alias_c, &prin))
            .await
            .map_err(|_| ApiError::internal("worker panicked"))?
        {
            Ok(ok) => ok,
            Err(e) => {
                return Err(audit_key_err(&svc, &auth, &peer, "kms:Encapsulate", &alias, e).await);
            }
        };
    audit_or_fail(
        &svc.audit,
        AuditParams {
            trace_id: &auth.trace_id,
            user: &auth.principal,
            peer: &peer,
            action: "kms:Encapsulate",
            resource: &alias,
            key_uuid: None,
            key_version: Some(ver),
            alg_id: None,
            outcome: "ALLOW",
            error_code: None,
            policy_warning: warn,
        },
    )
    .await?;
    secret_response(&EncapsulationReply {
        trace_id: &auth.trace_id,
        kem_ciphertext_b64: Base64Ref(&ct),
        shared_secret_b64: Base64Ref(ss.as_bytes()),
        key_version: ver,
        policy_warning: warn,
    })
}

#[derive(Debug, Deserialize)]
struct DecapReq {
    key_ref: String,
    key_version: u32,
    kem_ciphertext_b64: String,
}

async fn handle_decapsulate(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerIdentity>,
    headers: HeaderMap,
    ProtectedJson(req): ProtectedJson<DecapReq>,
) -> Result<Response, ApiError> {
    let svc = state.require_unsealed()?;
    let (principal, trace_id, _is_admin) =
        authenticate_lease(&svc, &headers, &peer, "kms:Decapsulate", &req.key_ref).await?;
    let alias = resolve_canonical_for_caller(
        &svc,
        &peer,
        &principal,
        &trace_id,
        "kms:Decapsulate",
        &req.key_ref,
    )
    .await?;
    if req.kem_ciphertext_b64.len() > MAX_KEM_CT_LEN.div_ceil(3) * 4 {
        return Err(ApiError::payload_too_large(
            "KEM ciphertext exceeds its size limit",
        ));
    }
    let ct = B64
        .decode(&req.kem_ciphertext_b64)
        .map_err(|_| ApiError::bad_request("invalid kem ciphertext base64"))?;
    let auth = authorize_after_preflight(
        &svc,
        &headers,
        &peer,
        &principal,
        &trace_id,
        "kms:Decapsulate",
        &alias,
        &BTreeMap::new(),
        || {
            preflight_key_approval(
                &svc,
                &headers,
                &alias,
                Some(req.key_version),
                KeyOperation::Decapsulate(ct.len()),
            )
        },
    )
    .await?;
    let keys = svc.keys.clone();
    let alias_c = alias.clone();
    let ver = req.key_version;
    let prin = auth.principal.clone();
    let (ss, warn) =
        match tokio::task::spawn_blocking(move || keys.decapsulate(&alias_c, ver, &ct, &prin))
            .await
            .map_err(|_| ApiError::internal("worker panicked"))?
        {
            Ok(ok) => ok,
            Err(e) => {
                return Err(audit_key_err(&svc, &auth, &peer, "kms:Decapsulate", &alias, e).await);
            }
        };
    audit_or_fail(
        &svc.audit,
        AuditParams {
            trace_id: &auth.trace_id,
            user: &auth.principal,
            peer: &peer,
            action: "kms:Decapsulate",
            resource: &alias,
            key_uuid: None,
            key_version: Some(ver),
            alg_id: None,
            outcome: "ALLOW",
            error_code: None,
            policy_warning: warn,
        },
    )
    .await?;
    secret_response(&DecapsulationReply {
        trace_id: &auth.trace_id,
        shared_secret_b64: Base64Ref(ss.as_bytes()),
        policy_warning: warn,
    })
}

#[derive(Deserialize)]
struct HpkeOpenReq {
    envelope_b64: String,
    #[serde(default)]
    encryption_context: BTreeMap<String, String>,
    #[serde(default)]
    psk_b64: Option<SecretText>,
    #[serde(default)]
    psk_id_b64: Option<SecretText>,
}

impl std::fmt::Debug for HpkeOpenReq {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HpkeOpenReq")
            .field("envelope_b64_len", &self.envelope_b64.len())
            .field("psk_b64", &self.psk_b64.as_ref().map(|_| "[REDACTED]"))
            .field(
                "psk_id_b64",
                &self.psk_id_b64.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

async fn handle_hpke_open(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerIdentity>,
    headers: HeaderMap,
    ProtectedJson(req): ProtectedJson<HpkeOpenReq>,
) -> Result<Response, ApiError> {
    let svc = state.require_unsealed()?;
    let (principal, trace_id, _is_admin) =
        authenticate_lease(&svc, &headers, &peer, "kms:HpkeOpen", "*").await?;
    let env = parse_request_envelope(&req.envelope_b64)?;
    let target_uuid = env.key_uuid;
    let alias = resolve_canonical_for_caller(
        &svc,
        &peer,
        &principal,
        &trace_id,
        "kms:HpkeOpen",
        &target_uuid.to_string(),
    )
    .await?;
    let psk_pair = match (req.psk_b64, req.psk_id_b64) {
        (Some(p), Some(id)) => {
            use kms_core::hpke::{HPKE_MAX_PSK_ID_LEN, HPKE_MAX_PSK_LEN};
            if p.as_str().len() > HPKE_MAX_PSK_LEN.div_ceil(3) * 4
                || id.as_str().len() > HPKE_MAX_PSK_ID_LEN.div_ceil(3) * 4
            {
                return Err(ApiError::payload_too_large(
                    "encoded HPKE PSK or PSK ID exceeds its size limit",
                ));
            }
            let p_bytes = p
                .decode_base64()
                .map_err(|_| ApiError::bad_request("invalid psk_b64"))?;
            let id_bytes = id
                .decode_base64()
                .map_err(|_| ApiError::bad_request("invalid psk_id_b64"))?;
            Some((p_bytes, id_bytes))
        }
        (None, None) => None,
        _ => {
            return Err(ApiError::bad_request(
                "psk_b64 and psk_id_b64 must both be supplied together",
            ));
        }
    };

    let key_version = env.key_version;
    let ctx = checked_encryption_context(req.encryption_context)?;
    let auth = authorize_after_preflight(
        &svc,
        &headers,
        &peer,
        &principal,
        &trace_id,
        "kms:HpkeOpen",
        &alias,
        &ctx.0,
        || async {
            let psk = psk_pair
                .as_ref()
                .map(|(key, id)| (key.as_slice(), id.as_slice()));
            kms_core::hpke::validate_hpke_open_inputs(&env, psk)
                .map_err(|error| ApiError::bad_request(error.to_string()))?;
            preflight_key_approval(
                &svc,
                &headers,
                &alias,
                Some(env.key_version),
                KeyOperation::HpkeOpen(env.alg_id),
            )
            .await
        },
    )
    .await?;
    let keys = svc.keys.clone();
    let prin = auth.principal.clone();
    let (pt, rec, warn) = match tokio::task::spawn_blocking(move || {
        let psk_ref = psk_pair
            .as_ref()
            .map(|(p, id)| (p.as_slice(), id.as_slice()));
        keys.hpke_open(&env, &ctx, psk_ref, &prin)
    })
    .await
    .map_err(|_| ApiError::internal("worker panicked"))?
    {
        Ok(ok) => ok,
        Err(e) => {
            return Err(audit_key_err(&svc, &auth, &peer, "kms:HpkeOpen", &alias, e).await);
        }
    };

    audit_or_fail(
        &svc.audit,
        AuditParams {
            trace_id: &auth.trace_id,
            user: &auth.principal,
            peer: &peer,
            action: "kms:HpkeOpen",
            resource: &rec.alias,
            key_uuid: Some(rec.key_uuid),
            key_version: Some(key_version),
            alg_id: Some(rec.alg_id.as_str()),
            outcome: "ALLOW",
            error_code: None,
            policy_warning: warn,
        },
    )
    .await?;
    secret_response(&PlaintextReply {
        trace_id: &auth.trace_id,
        plaintext_b64: Base64Ref(pt.as_slice()),
        key_uuid: rec.key_uuid,
        key_version,
        policy_warning: warn,
    })
}

#[derive(Debug, Deserialize)]
struct MacReq {
    key_ref: String,
    message_b64: SecretText,
}

async fn handle_mac_generate(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerIdentity>,
    headers: HeaderMap,
    ProtectedJson(req): ProtectedJson<MacReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let svc = state.require_unsealed()?;
    let (principal, trace_id, _is_admin) =
        authenticate_lease(&svc, &headers, &peer, "kms:GenerateMac", &req.key_ref).await?;
    let alias = resolve_canonical_for_caller(
        &svc,
        &peer,
        &principal,
        &trace_id,
        "kms:GenerateMac",
        &req.key_ref,
    )
    .await?;
    let msg = req
        .message_b64
        .decode_base64()
        .map_err(|_| ApiError::bad_request("invalid message base64"))?;
    let auth = authorize_after_preflight(
        &svc,
        &headers,
        &peer,
        &principal,
        &trace_id,
        "kms:GenerateMac",
        &alias,
        &BTreeMap::new(),
        || preflight_key_approval(&svc, &headers, &alias, None, KeyOperation::GenerateMac),
    )
    .await?;
    let keys = svc.keys.clone();
    let alias_c = alias.clone();
    let prin = auth.principal.clone();
    let (tag, ver, warn) =
        match tokio::task::spawn_blocking(move || keys.mac_generate(&alias_c, &msg, &prin))
            .await
            .map_err(|_| ApiError::internal("worker panicked"))?
        {
            Ok(ok) => ok,
            Err(e) => {
                return Err(audit_key_err(&svc, &auth, &peer, "kms:GenerateMac", &alias, e).await);
            }
        };
    audit_or_fail(
        &svc.audit,
        AuditParams {
            trace_id: &auth.trace_id,
            user: &auth.principal,
            peer: &peer,
            action: "kms:GenerateMac",
            resource: &alias,
            key_uuid: None,
            key_version: Some(ver),
            alg_id: None,
            outcome: "ALLOW",
            error_code: None,
            policy_warning: warn,
        },
    )
    .await?;
    Ok(Json(serde_json::json!({
        "trace_id": auth.trace_id,
        "mac_b64": B64.encode(&tag),
        "key_version": ver,
        "policy_warning": warn,
    })))
}

#[derive(Debug, Deserialize)]
struct MacVerifyReq {
    key_ref: String,
    key_version: u32,
    message_b64: SecretText,
    mac_b64: String,
}

async fn handle_mac_verify(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerIdentity>,
    headers: HeaderMap,
    ProtectedJson(req): ProtectedJson<MacVerifyReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let svc = state.require_unsealed()?;
    let (principal, trace_id, _is_admin) =
        authenticate_lease(&svc, &headers, &peer, "kms:VerifyMac", &req.key_ref).await?;
    let alias = resolve_canonical_for_caller(
        &svc,
        &peer,
        &principal,
        &trace_id,
        "kms:VerifyMac",
        &req.key_ref,
    )
    .await?;
    let msg = req
        .message_b64
        .decode_base64()
        .map_err(|_| ApiError::bad_request("invalid message base64"))?;
    let tag = B64
        .decode(&req.mac_b64)
        .map_err(|_| ApiError::bad_request("invalid mac base64"))?;
    let auth = authorize_after_preflight(
        &svc,
        &headers,
        &peer,
        &principal,
        &trace_id,
        "kms:VerifyMac",
        &alias,
        &BTreeMap::new(),
        || {
            preflight_key_approval(
                &svc,
                &headers,
                &alias,
                Some(req.key_version),
                KeyOperation::VerifyMac,
            )
        },
    )
    .await?;
    let keys = svc.keys.clone();
    let alias_c = alias.clone();
    let ver = req.key_version;
    let prin = auth.principal.clone();
    let (valid, warn) = match tokio::task::spawn_blocking(move || {
        keys.mac_verify(&alias_c, ver, &msg, &tag, &prin)
    })
    .await
    .map_err(|_| ApiError::internal("worker panicked"))?
    {
        Ok(ok) => ok,
        Err(e) => {
            return Err(audit_key_err(&svc, &auth, &peer, "kms:VerifyMac", &alias, e).await);
        }
    };
    audit_or_fail(
        &svc.audit,
        AuditParams {
            trace_id: &auth.trace_id,
            user: &auth.principal,
            peer: &peer,
            action: "kms:VerifyMac",
            resource: &alias,
            key_uuid: None,
            key_version: Some(ver),
            alg_id: None,
            outcome: "ALLOW",
            error_code: None,
            policy_warning: warn,
        },
    )
    .await?;
    Ok(Json(serde_json::json!({
        "trace_id": auth.trace_id,
        "valid": valid,
        "policy_warning": warn,
    })))
}

#[derive(Debug, Deserialize)]
struct DeriveKeyReq {
    key_ref: String,
    info_b64: SecretText,
    out_len: usize,
    #[serde(default)]
    kdf: DeriveKdf,
}

async fn handle_derive_key(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerIdentity>,
    headers: HeaderMap,
    ProtectedJson(req): ProtectedJson<DeriveKeyReq>,
) -> Result<Response, ApiError> {
    let svc = state.require_unsealed()?;
    let (principal, trace_id, _is_admin) =
        authenticate_lease(&svc, &headers, &peer, "kms:DeriveKey", &req.key_ref).await?;
    let alias = resolve_canonical_for_caller(
        &svc,
        &peer,
        &principal,
        &trace_id,
        "kms:DeriveKey",
        &req.key_ref,
    )
    .await?;
    let info = req
        .info_b64
        .decode_base64()
        .map_err(|_| ApiError::bad_request("invalid info_b64"))?;
    if !(1..=1024).contains(&req.out_len) {
        return Err(ApiError::bad_request("out_len must be in 1..=1024"));
    }
    let auth = authorize_after_preflight(
        &svc,
        &headers,
        &peer,
        &principal,
        &trace_id,
        "kms:DeriveKey",
        &alias,
        &BTreeMap::new(),
        || preflight_key_approval(&svc, &headers, &alias, None, KeyOperation::Derive),
    )
    .await?;
    let keys = svc.keys.clone();
    let alias_c = alias.clone();
    let kdf = req.kdf;
    let out_len = req.out_len;
    let prin = auth.principal.clone();
    let (derived, ver, warn) = match tokio::task::spawn_blocking(move || {
        keys.derive_key_with_kdf(&alias_c, kdf, &info, out_len, &prin)
    })
    .await
    .map_err(|_| ApiError::internal("worker panicked"))?
    {
        Ok(ok) => ok,
        Err(e) => return Err(audit_key_err(&svc, &auth, &peer, "kms:DeriveKey", &alias, e).await),
    };

    // FAIL-CLOSED: commit audit before releasing derived key material.
    audit_or_fail(
        &svc.audit,
        AuditParams {
            trace_id: &auth.trace_id,
            user: &auth.principal,
            peer: &peer,
            action: "kms:DeriveKey",
            resource: &alias,
            key_uuid: None,
            key_version: Some(ver),
            alg_id: None,
            outcome: "ALLOW",
            error_code: None,
            policy_warning: warn,
        },
    )
    .await?;
    secret_response(&DerivationReply {
        trace_id: &auth.trace_id,
        derived_key_b64: Base64Ref(derived.as_slice()),
        key_version: ver,
        policy_warning: warn,
    })
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RotateReq {
    key_ref: String,
    expected_active_version: u32,
    #[serde(default)]
    sample_ciphertext_b64: Option<String>,
}

async fn handle_rotate(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerIdentity>,
    headers: HeaderMap,
    ProtectedJson(req): ProtectedJson<RotateReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let svc = state.require_unsealed()?;
    let (principal, trace_id, _is_admin) =
        authenticate_lease(&svc, &headers, &peer, "kms:RotateKey", &req.key_ref).await?;
    let alias = resolve_canonical_for_caller(
        &svc,
        &peer,
        &principal,
        &trace_id,
        "kms:RotateKey",
        &req.key_ref,
    )
    .await?;
    let sample = req
        .sample_ciphertext_b64
        .as_deref()
        .map(decode_request_envelope)
        .transpose()?;
    let key_ref = req.key_ref;
    let expected = req.expected_active_version;
    let auth = authorize_after_preflight(
        &svc,
        &headers,
        &peer,
        &principal,
        &trace_id,
        "kms:RotateKey",
        &alias,
        &BTreeMap::new(),
        || async {
            let keys = svc.keys.clone();
            let checked = key_ref.clone();
            let record =
                tokio::task::spawn_blocking(move || keys.check_rotation(&checked, expected))
                    .await
                    .map_err(|_| ApiError::internal("worker panicked"))??;
            if let Some(bytes) = &sample {
                let envelope = KmsEnvelopeV1::decode(bytes)
                    .map_err(|_| ApiError::bad_request("invalid rotation sample envelope"))?;
                if envelope.key_uuid != record.key_uuid || envelope.key_version != expected {
                    return Err(ApiError::bad_request(
                        "rotation sample must use the expected active version",
                    ));
                }
            }
            Ok(())
        },
    )
    .await?;
    audit_attempt(&svc, &auth, &peer, "kms:RotateKey", &alias).await?;
    operation::effect(Effect::Unknown);
    let keys = svc.keys.clone();
    let (rec, old_v, new_v, warn) = match tokio::task::spawn_blocking(move || {
        keys.rotate_key_verified_with_options(&key_ref, expected, sample.as_deref())
    })
    .await
    .map_err(|_| ApiError::internal("worker panicked"))?
    {
        Ok(ok) => ok,
        Err(e) => return Err(audit_key_err(&svc, &auth, &peer, "kms:RotateKey", &alias, e).await),
    };

    operation::effect(Effect::Applied);
    // The key manager verifies the candidate before committing its version.
    // Acknowledge both with the terminal record for the original request.
    audit_or_fail(
        &svc.audit,
        AuditParams {
            trace_id: &auth.trace_id,
            user: &auth.principal,
            peer: &peer,
            action: "kms:RotateKey",
            resource: &rec.alias,
            key_uuid: Some(rec.key_uuid),
            key_version: Some(new_v),
            alg_id: Some(rec.alg_id.as_str()),
            outcome: "ALLOW",
            error_code: None,
            policy_warning: warn,
        },
    )
    .await?;
    Ok(Json(serde_json::json!({
        "trace_id": auth.trace_id,
        "old_version": old_v,
        "new_version": new_v,
        "policy_warning": warn,
    })))
}

/// Request body for `POST /v1/key-state`.
#[derive(Debug, Deserialize)]
pub struct KeyStateReq {
    pub key_ref: String,
    pub version: u32,
    pub state: KeyVersionState,
    #[serde(default)]
    pub deletion_window_secs: Option<u64>,
    #[serde(default)]
    pub force_with_approval: bool,
    #[serde(default)]
    pub allow_active: bool,
    #[serde(default)]
    pub emergency_destroy: bool,
}

async fn handle_key_state(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerIdentity>,
    headers: HeaderMap,
    ProtectedJson(req): ProtectedJson<KeyStateReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let svc = state.require_unsealed()?;
    let action = match req.state {
        KeyVersionState::PendingDeletion => "kms:ScheduleDeletion",
        KeyVersionState::Disabled => "kms:DisableKey",
        KeyVersionState::Destroyed => "kms:DestroyKey",
        _ => "kms:UpdateKeyState",
    };
    let (principal, trace_id, _is_admin) =
        authenticate_lease(&svc, &headers, &peer, action, &req.key_ref).await?;
    let alias =
        resolve_canonical_for_caller(&svc, &peer, &principal, &trace_id, action, &req.key_ref)
            .await?;
    let keys = svc.keys.clone();
    let ver = req.version;
    let target = req.state;
    let win = req.deletion_window_secs;
    let force = req.force_with_approval;
    let allow_active = req.allow_active;
    let emergency = req.emergency_destroy;
    let mut auth = authorize_after_preflight(
        &svc,
        &headers,
        &peer,
        &principal,
        &trace_id,
        action,
        &alias,
        &BTreeMap::new(),
        || async {
            if step_up_header(&headers).is_some() {
                let checked_keys = keys.clone();
                let checked_alias = alias.clone();
                tokio::task::spawn_blocking(move || {
                    checked_keys.check_transition(
                        &checked_alias,
                        ver,
                        target,
                        win,
                        force,
                        allow_active,
                        emergency,
                    )
                })
                .await
                .map_err(|_| ApiError::internal("worker panicked"))??;
            }
            Ok(())
        },
    )
    .await?;
    if force || allow_active || emergency || target == KeyVersionState::Destroyed {
        require_step_up_if_needed(
            &svc,
            &headers,
            &peer,
            &mut auth,
            action,
            &alias,
            "key destruction or emergency state override requires bound single-use step-up MFA",
        )
        .await?;
    }

    audit_attempt(&svc, &auth, &peer, action, &alias).await?;
    operation::effect(Effect::Unknown);
    let alias_c = alias.clone();
    let rec = match tokio::task::spawn_blocking(move || {
        keys.transition_version_with_options(
            &alias_c,
            ver,
            target,
            win,
            force,
            allow_active,
            emergency,
        )
    })
    .await
    .map_err(|_| ApiError::internal("worker panicked"))?
    {
        Ok(ok) => ok,
        Err(e) => return Err(audit_key_err(&svc, &auth, &peer, action, &alias, e).await),
    };

    audit_or_fail(
        &svc.audit,
        AuditParams {
            trace_id: &auth.trace_id,
            user: &auth.principal,
            peer: &peer,
            action,
            resource: &rec.alias,
            key_uuid: Some(rec.key_uuid),
            key_version: Some(ver),
            alg_id: Some(rec.alg_id.as_str()),
            outcome: "ALLOW",
            error_code: None,
            policy_warning: None,
        },
    )
    .await?;
    Ok(Json(
        serde_json::json!({ "trace_id": auth.trace_id, "key": KeyRecordReply::from(&rec) }),
    ))
}

async fn handle_list_leases(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerIdentity>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
) -> Result<Response, ApiError> {
    const ACTION: &str = "kms:ListLeases";
    let svc = state.require_unsealed()?;
    let (principal, trace_id, _) = authenticate_lease(&svc, &headers, &peer, ACTION, "*").await?;
    let limit = collection::page_size(q.page_size)?;
    let cursor = collection::Cursor {
        store: &svc.store,
        action: ACTION,
        principal: &principal,
        search: None,
    };
    let after = cursor.position(q.cursor.as_deref())?;
    let auth = authorize_with_principal(
        &svc,
        &headers,
        &peer,
        &principal,
        &trace_id,
        ACTION,
        "*",
        &BTreeMap::new(),
    )
    .await?;
    let leases = svc.leases.clone();
    let (list, next) = tokio::task::spawn_blocking(move || leases.list_active_page(after, limit))
        .await
        .map_err(|_| ApiError::internal("worker panicked"))?
        .map_err(|_| ApiError::internal("could not read lease history"))?;
    let sanitized = list
        .into_iter()
        .map(|l| LeasePageItem {
            position: l.token_hash,
            reply: serde_json::json!({
                "token_hash_hex": hex::encode(l.token_hash),
                "principal": l.principal,
                "scope": l.scope,
                "peer_endpoint": l.peer_endpoint,
                "issued_at_unix": l.issued_at_unix,
                "expires_at_unix": l.expires_at_unix,
                "is_step_up": l.is_step_up,
                "is_admin": l.is_admin,
            }),
        })
        .collect();
    audit_or_fail(
        &svc.audit,
        AuditParams {
            trace_id: &auth.trace_id,
            user: &auth.principal,
            peer: &peer,
            action: ACTION,
            resource: "*",
            key_uuid: None,
            key_version: None,
            alg_id: None,
            outcome: "ALLOW",
            error_code: None,
            policy_warning: None,
        },
    )
    .await?;
    collection::bounded_page(
        &cursor,
        serde_json::json!({ "trace_id": auth.trace_id, "leases": [], "next_cursor": null }),
        "/leases",
        sanitized,
        next,
        |lease| lease.position,
    )
}

#[derive(Serialize)]
struct LeasePageItem {
    #[serde(skip)]
    position: [u8; 48],
    #[serde(flatten)]
    reply: serde_json::Value,
}

#[derive(Debug, Deserialize)]
struct RevokeReq {
    principal: String,
}

async fn handle_lease_revoke(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerIdentity>,
    headers: HeaderMap,
    ProtectedJson(req): ProtectedJson<RevokeReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let svc = state.require_unsealed()?;
    let auth = authorize(
        &svc,
        &headers,
        &peer,
        "kms:RevokeLease",
        "*",
        &BTreeMap::new(),
    )
    .await?;
    audit_attempt(&svc, &auth, &peer, "kms:RevokeLease", &req.principal).await?;
    operation::effect(Effect::Unknown);
    let leases = svc.leases.clone();
    let target = req.principal.clone();
    let count = tokio::task::spawn_blocking(move || leases.revoke_principal(&target))
        .await
        .map_err(|_| ApiError::internal("worker panicked"))?
        .map_err(mutation_auth_error)?;
    audit_or_fail(
        &svc.audit,
        AuditParams {
            trace_id: &auth.trace_id,
            user: &auth.principal,
            peer: &peer,
            action: "kms:RevokeLease",
            resource: &req.principal,
            key_uuid: None,
            key_version: None,
            alg_id: None,
            outcome: "ALLOW",
            error_code: None,
            policy_warning: None,
        },
    )
    .await?;
    Ok(Json(
        serde_json::json!({ "trace_id": auth.trace_id, "revoked": count }),
    ))
}

#[derive(Debug, Deserialize)]
struct RevokeHashReq {
    token_hash_hex: String,
}

async fn handle_lease_revoke_hash(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerIdentity>,
    headers: HeaderMap,
    ProtectedJson(req): ProtectedJson<RevokeHashReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let svc = state.require_unsealed()?;
    let (principal, trace_id, _) =
        authenticate_lease(&svc, &headers, &peer, "kms:RevokeLease", "*").await?;
    let mut hash = [0; 48];
    let auth = authorize_after_preflight(
        &svc,
        &headers,
        &peer,
        &principal,
        &trace_id,
        "kms:RevokeLease",
        "*",
        &BTreeMap::new(),
        || async {
            hex::decode_to_slice(req.token_hash_hex.trim(), &mut hash)
                .map_err(|_| ApiError::bad_request("token hash must encode 48 bytes in hex"))
        },
    )
    .await?;
    audit_attempt(&svc, &auth, &peer, "kms:RevokeLeaseHash", "*").await?;
    operation::effect(Effect::Unknown);
    let leases = svc.leases.clone();
    let count = tokio::task::spawn_blocking(move || leases.revoke_by_hash(&hash))
        .await
        .map_err(|_| ApiError::internal("worker panicked"))?
        .map_err(mutation_auth_error)?;
    audit_or_fail(
        &svc.audit,
        AuditParams {
            trace_id: &auth.trace_id,
            user: &auth.principal,
            peer: &peer,
            action: "kms:RevokeLeaseHash",
            resource: "*",
            key_uuid: None,
            key_version: None,
            alg_id: None,
            outcome: "ALLOW",
            error_code: None,
            policy_warning: None,
        },
    )
    .await?;
    Ok(Json(
        serde_json::json!({ "trace_id": auth.trace_id, "revoked": count }),
    ))
}

#[derive(Debug, Deserialize)]
struct BackupReq {
    output_path: PathBuf,
}

async fn handle_backup(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerIdentity>,
    headers: HeaderMap,
    ProtectedJson(req): ProtectedJson<BackupReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let svc = state.require_unsealed()?;
    let (principal, trace_id, _) =
        authenticate_lease(&svc, &headers, &peer, "kms:Backup", "*").await?;
    let keys = svc.keys.clone();
    let out_display = req.output_path.display().to_string();
    let mut prepared = None;
    let auth = authorize_after_preflight(
        &svc,
        &headers,
        &peer,
        &principal,
        &trace_id,
        "kms:Backup",
        "*",
        &BTreeMap::new(),
        || async {
            let cfg = state
                .lifecycle
                .as_ref()
                .and_then(|lc| lc.backup_config())
                .ok_or_else(|| ApiError::service_unavailable("backup runtime config unavailable"))?;

            if cfg.backup_dir.is_none() {
                audit_or_fail(
                    &svc.audit,
                    AuditParams {
                        trace_id: &trace_id,
                        user: &principal,
                        peer: &peer,
                        action: "kms:Backup",
                        resource: &out_display,
                        key_uuid: None,
                        key_version: None,
                        alg_id: None,
                        outcome: "DENY",
                        error_code: Some("BackupDirUnconfigured".into()),
                        policy_warning: None,
                    },
                )
                .await?;
                return Err(ApiError::service_unavailable(
                    "backup_dir must be configured in daemon config to permit API-triggered backups",
                ));
            }

            // PERF-02: single-flight guard prevents concurrent multi-hundred-MiB backups.
            let Ok(backup_guard) = state.backup_lock.clone().try_lock_owned() else {
                return Err(ApiError::conflict(
                    "a backup operation is already in progress",
                ));
            };

            let directory_config = cfg.clone();
            let req_out_path = req.output_path.clone();
            // PERF-12: execute all blocking canonicalize() syscalls inside spawn_blocking.
            let safe_out_path = tokio::task::spawn_blocking(move || -> Result<(PathBuf, PathBuf), ApiError> {
                let (canon_bdir, custody) = directory_config.backup_directories()
                    .map_err(|error| {
                        if error.kind() == std::io::ErrorKind::InvalidInput {
                            ApiError::forbidden(error.to_string())
                        } else {
                            ApiError::internal("backup or identity directory is unavailable")
                        }
                    })?
                    .ok_or_else(|| ApiError::service_unavailable("backup directories are not configured"))?;
                let path_bytes = req_out_path.as_os_str().as_encoded_bytes();
                let is_separator = |byte: u8| std::path::is_separator(char::from(byte));
                if path_bytes.last().copied().is_some_and(is_separator)
                    || path_bytes
                        .split(|byte| is_separator(*byte))
                        .any(|part| matches!(part, b"." | b".."))
                {
                    return Err(ApiError::bad_request(
                        "backup output_path must name a file without traversal components",
                    ));
                }
                let file_name = req_out_path
                    .file_name()
                    .ok_or_else(|| ApiError::bad_request("backup output_path must end in a filename"))?;
                let parent = req_out_path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .ok_or_else(|| ApiError::bad_request("backup output_path must specify backup_dir"))?;
                let canon_parent = std::fs::canonicalize(parent)
                    .map_err(|_| ApiError::bad_request("backup output parent directory does not exist"))?;
                if !canon_parent.starts_with(&canon_bdir) {
                    return Err(ApiError::forbidden(
                        "backup output_path must reside inside configured backup_dir",
                    ));
                }
                let path = canon_parent.join(file_name);
                match std::fs::symlink_metadata(&path) {
                    Ok(_) => Err(ApiError::conflict("backup output_path already exists")),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok((path, custody)),
                    Err(_) => Err(ApiError::internal(
                        "backup destination metadata unavailable",
                    )),
                }
            })
            .await
            .map_err(|_| ApiError::internal("worker panicked"))?;
            let (out_path, custody) = match safe_out_path {
                Ok(p) => p,
                Err(e) => {
                    audit_or_fail(
                        &svc.audit,
                        AuditParams {
                            trace_id: &trace_id,
                            user: &principal,
                            peer: &peer,
                            action: "kms:Backup",
                            resource: &out_display,
                            key_uuid: None,
                            key_version: None,
                            alg_id: None,
                            outcome: "DENY",
                            error_code: Some(e.code.into()),
                            policy_warning: None,
                        },
                    )
                    .await?;
                    return Err(e);
                }
            };

            let signing = if let Some(alias) = cfg.signing_key_alias.clone() {
                let keys = keys.clone();
                Some(
                    tokio::task::spawn_blocking(move || {
                        let (summary, reservation) = keys.prepare_signing(&alias)?;
                        let public = keys.get_public_key(&alias, Some(summary.active_version))?;
                        Ok::<_, KeyError>((public, reservation))
                    })
                    .await
                    .map_err(|_| ApiError::internal("backup signing worker stopped"))??,
                )
            } else {
                None
            };
            prepared = Some((cfg, out_path, custody, signing, backup_guard));
            Ok(())
        },
    )
    .await?;
    let (cfg, out_path, custody, signing, _backup_guard) =
        prepared.ok_or_else(|| ApiError::internal("backup preflight did not complete"))?;
    let store = svc.store.clone();
    let db_path = cfg.data_dir.join("state.redb");
    let sealed_mek_path = cfg.data_dir.join("sealed.mek");
    let recipient = cfg.recipient_kem.clone();
    let audit_hmac_enabled = cfg.audit_hmac_key.is_some();

    // The writer assigns this checkpoint in queue order and acknowledges it after sync.
    let (audit_seq, audit_hash) =
        audit_attempt(&svc, &auth, &peer, "kms:Backup", &out_display).await?;
    operation::effect(Effect::Unknown);
    let manifest_res = tokio::task::spawn_blocking(move || {
        let header_signer = signing.map(|(public, reservation)| {
            let key_version = public.version;
            BackupHeaderSigner {
                alg_id: public.alg_id,
                public_key: public.public_key,
                sign_fn: Box::new(move |header: &[u8]| {
                    keys.sign_with_reservation(
                        reservation,
                        Some(key_version),
                        header,
                        "system:backup",
                    )
                    .map(|(signature, ..)| signature)
                    .map_err(|error| StoreError::Io(std::io::Error::other(error)))
                }),
            }
        });
        let opts = BackupOptions {
            identity_dir: Some(&custody),
            recipient_kem: recipient.as_ref().map(|(alg, pk)| (*alg, pk.as_slice())),
            signing_key: None,
            header_signer,
            audit_hmac_enabled,
        };
        create_encrypted_backup_with_options(
            &store,
            &db_path,
            &sealed_mek_path,
            &out_path,
            audit_seq,
            audit_hash,
            opts,
        )
    })
    .await
    .map_err(|_| ApiError::internal("worker panicked"))?;

    let backup = manifest_res.map_err(|error| {
        match error {
            StoreError::BackupMetadataUnconfirmed(_) | StoreError::BackupPending(_) => {
                operation::effect(Effect::Partial)
            }
            StoreError::BackupPublicationUnknown(_) => operation::effect(Effect::Unknown),
            StoreError::BackupIdentityUnconfirmed(_) => operation::effect(Effect::NotApplied),
            StoreError::BackupCapacity { .. } => {
                operation::effect(Effect::NotApplied);
                return ApiError {
                    status: StatusCode::INSUFFICIENT_STORAGE,
                    code: "BackupCapacity",
                    message: error.to_string(),
                };
            }
            _ => return mutation_store_error(error),
        }
        ApiError::internal(error.to_string())
    })?;

    audit_or_fail(
        &svc.audit,
        AuditParams {
            trace_id: &auth.trace_id,
            user: &auth.principal,
            peer: &peer,
            action: "kms:Backup",
            resource: &req.output_path.display().to_string(),
            key_uuid: None,
            key_version: None,
            alg_id: None,
            outcome: "ALLOW",
            error_code: None,
            policy_warning: None,
        },
    )
    .await?;
    Ok(Json(serde_json::json!({
        "trace_id": auth.trace_id,
        "manifest": backup.manifest,
        "identity": backup.identity,
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BackupEvidenceReq {
    payload_b64: String,
    signature_b64: String,
}

async fn handle_backup_evidence(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerIdentity>,
    headers: HeaderMap,
    ProtectedJson(req): ProtectedJson<BackupEvidenceReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    const ACTION: &str = "kms:RecordBackupRecovery";
    let svc = state.require_unsealed()?;
    let (principal, trace_id, _) = authenticate_lease(&svc, &headers, &peer, ACTION, "*").await?;
    let verifier = state.recovery_verifier.clone().ok_or_else(|| {
        ApiError::service_unavailable("backup recovery verifier is not configured")
    })?;
    let invalid = |_| ApiError::bad_request("invalid backup recovery evidence");
    let payload = B64.decode(req.payload_b64).map_err(invalid)?;
    let signature = B64.decode(req.signature_b64).map_err(invalid)?;
    let decoded = RecoveryEvidence::decode(&payload)
        .map_err(|_| ApiError::bad_request("invalid backup recovery evidence"))?;
    let resource = decoded.receipt.backup.archive_sha384;
    let auth = authorize_after_preflight(
        &svc,
        &headers,
        &peer,
        &principal,
        &trace_id,
        ACTION,
        "*",
        &BTreeMap::new(),
        || async {
            if step_up_header(&headers).is_some() {
                let store = svc.store.clone();
                let verifier = verifier.clone();
                let (payload, signature) = (payload.clone(), signature.clone());
                tokio::task::spawn_blocking(move || {
                    store.check_recovery_evidence(&verifier, &payload, &signature)
                })
                .await
                .map_err(|_| ApiError::internal("recovery evidence worker stopped"))?
                .map_err(recovery_evidence_error)?;
            }
            Ok(())
        },
    )
    .await?;
    audit_attempt(&svc, &auth, &peer, ACTION, &resource).await?;
    operation::effect(Effect::Unknown);
    let store = svc.store.clone();
    let recorded = tokio::task::spawn_blocking(move || {
        store.record_recovery_evidence(&verifier, &payload, &signature)
    })
    .await
    .map_err(|_| ApiError::internal("recovery evidence worker stopped"))?;
    let evidence = recorded.map_err(recovery_evidence_error)?;
    audit_or_fail(
        &svc.audit,
        AuditParams {
            trace_id: &auth.trace_id,
            user: &auth.principal,
            peer: &peer,
            action: ACTION,
            resource: &resource,
            key_uuid: None,
            key_version: None,
            alg_id: None,
            outcome: "ALLOW",
            error_code: None,
            policy_warning: None,
        },
    )
    .await?;
    Ok(Json(serde_json::json!({
        "trace_id": auth.trace_id,
        "identity": evidence.receipt.backup,
        "restore_id": evidence.receipt.restore_id,
        "verified_at_unix": evidence.verified_at_unix,
    })))
}

fn recovery_evidence_error(error: StoreError) -> ApiError {
    match error {
        StoreError::InvalidRecoveryEvidence => {
            operation::effect(Effect::NotApplied);
            ApiError::bad_request(error.to_string())
        }
        StoreError::BackupEvidenceMismatch | StoreError::BackupEvidenceRecorded => {
            operation::effect(Effect::NotApplied);
            ApiError::conflict(error.to_string())
        }
        _ => mutation_store_error(error),
    }
}

async fn handle_list_policies(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerIdentity>,
    headers: HeaderMap,
    #[cfg(all(test, unix))] after_authorize: Option<Extension<Arc<tokio::sync::Barrier>>>,
) -> Result<Json<serde_json::Value>, ApiError> {
    const ACTION: &str = "kms:GetPolicy";
    let svc = state.require_unsealed()?;
    let (principal, trace_id, _) = authenticate_lease(&svc, &headers, &peer, ACTION, "*").await?;
    let docs = svc
        .policies
        .read()
        .map_err(|_| ApiError::internal("policy lock poisoned"))?
        .clone();
    let auth = authorize_snapshot(
        &svc,
        &headers,
        &peer,
        &trace_id,
        &docs,
        EvalRequest {
            principal: &principal,
            transport: peer.transport_kind(),
            action: ACTION,
            resource: "*",
            encryption_context: &BTreeMap::new(),
            has_step_up: false,
        },
        || async { Ok(()) },
    )
    .await?;
    #[cfg(all(test, unix))]
    if let Some(Extension(barrier)) = after_authorize {
        barrier.wait().await;
        barrier.wait().await;
    }
    audit_or_fail(
        &svc.audit,
        AuditParams {
            trace_id: &auth.trace_id,
            user: &auth.principal,
            peer: &peer,
            action: ACTION,
            resource: "*",
            key_uuid: None,
            key_version: None,
            alg_id: None,
            outcome: "ALLOW",
            error_code: None,
            policy_warning: None,
        },
    )
    .await?;
    Ok(Json(
        serde_json::json!({ "trace_id": auth.trace_id, "policies": docs }),
    ))
}

#[derive(Debug, Deserialize)]
struct ApplyPolicyReq {
    policies_toml: Vec<String>,
}

async fn handle_apply_policy(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerIdentity>,
    headers: HeaderMap,
    #[cfg(all(test, unix))] before_lock: Option<Extension<Arc<tokio::sync::Notify>>>,
    ProtectedJson(req): ProtectedJson<ApplyPolicyReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    const ACTION: &str = "kms:PutPolicy";
    let svc = state.require_unsealed()?;
    authenticate_lease(&svc, &headers, &peer, ACTION, "*").await?;
    if req.policies_toml.is_empty() {
        return Err(ApiError::bad_request("refusing to apply empty policy set"));
    }
    let docs = req
        .policies_toml
        .iter()
        .map(|raw| {
            PolicyDoc::from_toml_str(raw)
                .map_err(|e| ApiError::bad_request(format!("invalid policy TOML: {e}")))
        })
        .collect::<Result<Vec<_>, _>>()?;
    validate_policy_set(&docs)
        .map_err(|e| ApiError::bad_request(format!("policy set invalid: {e}")))?;
    let entries: Vec<_> = docs
        .iter()
        .map(|doc| doc.name.clone())
        .zip(req.policies_toml)
        .collect();

    #[cfg(all(test, unix))]
    if let Some(Extension(queued)) = before_lock {
        queued.notify_one();
    }
    let _policy_guard = state.policy_write_lock.lock().await;
    // A queued caller's lease or policy grant can change while another writer
    // holds the mutex. Verify both before spending any single-use approval.
    let auth = authorize(&svc, &headers, &peer, ACTION, "*", &BTreeMap::new()).await?;
    audit_attempt(&svc, &auth, &peer, ACTION, "*").await?;

    operation::effect(Effect::Unknown);
    let store = svc.store.clone();
    tokio::task::spawn_blocking(move || {
        let mut wtxn = store.db().begin_write()?;
        wtxn.set_durability(Durability::Immediate)?;
        let mut delta = [0u8; 48];
        {
            let mut tbl = wtxn.open_table(T_POLICIES)?;
            let mut existing = Vec::new();
            for item in tbl.iter()? {
                let (k, v) = item?;
                xor_digest_into(
                    &mut delta,
                    &store.row_mac("policies", k.value().as_bytes(), v.value()),
                );
                existing.push(k.value().to_string());
            }
            for k in existing {
                tbl.remove(k.as_str())?;
            }
            for (name, raw) in &entries {
                let blob = store.seal_value("policies", name.as_bytes(), raw.as_bytes())?;
                tbl.insert(name.as_str(), blob.as_slice())?;
                xor_digest_into(
                    &mut delta,
                    &store.row_mac("policies", name.as_bytes(), &blob),
                );
            }
        }
        store.commit_managed_policies(wtxn, delta)?;
        Ok::<_, StoreError>(())
    })
    .await
    .map_err(|_| ApiError::internal("worker panicked"))?
    .map_err(mutation_store_error)?;

    operation::effect(Effect::Partial);
    let count = docs.len();
    {
        let mut guard = svc
            .policies
            .write()
            .map_err(|_| ApiError::internal("policy lock poisoned"))?;
        *guard = docs;
    }
    state.policies_db_managed.store(true, Ordering::Release);
    audit_or_fail(
        &svc.audit,
        AuditParams {
            trace_id: &auth.trace_id,
            user: &auth.principal,
            peer: &peer,
            action: ACTION,
            resource: "*",
            key_uuid: None,
            key_version: None,
            alg_id: None,
            outcome: "ALLOW",
            error_code: None,
            policy_warning: None,
        },
    )
    .await?;
    Ok(Json(serde_json::json!({
        "trace_id": auth.trace_id,
        "count": count,
    })))
}

async fn handle_get_pqc_preset(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerIdentity>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    let svc = state.require_unsealed()?;
    let auth = authorize(
        &svc,
        &headers,
        &peer,
        "kms:GetPqcPreset",
        "*",
        &BTreeMap::new(),
    )
    .await?;
    let preset = svc.keys.pqc_preset();
    audit_or_fail(
        &svc.audit,
        AuditParams {
            trace_id: &auth.trace_id,
            user: &auth.principal,
            peer: &peer,
            action: "kms:GetPqcPreset",
            resource: "*",
            key_uuid: None,
            key_version: None,
            alg_id: None,
            outcome: "ALLOW",
            error_code: None,
            policy_warning: None,
        },
    )
    .await?;
    Ok(Json(serde_json::json!({
        "trace_id": auth.trace_id,
        "pqc_preset": preset,
    })))
}

#[derive(Debug, Deserialize)]
struct SetPqcPresetReq {
    pqc_preset: PqcPreset,
}

async fn handle_set_pqc_preset(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerIdentity>,
    headers: HeaderMap,
    ProtectedJson(req): ProtectedJson<SetPqcPresetReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let svc = state.require_unsealed()?;
    let auth = authorize(
        &svc,
        &headers,
        &peer,
        "kms:SetPqcPreset",
        "*",
        &BTreeMap::new(),
    )
    .await?;
    let preset_str = serde_json::to_value(req.pqc_preset)
        .ok()
        .and_then(|v| v.as_str().map(ToString::to_string))
        .ok_or_else(|| ApiError::internal("failed to serialize preset"))?;
    audit_attempt(&svc, &auth, &peer, "kms:SetPqcPreset", &preset_str).await?;
    let _preset_guard = state.preset_write_lock.lock().await;
    let store = svc.store.clone();
    let ps = preset_str.clone();
    operation::effect(Effect::Unknown);
    tokio::task::spawn_blocking(move || store.put_meta(META_PQC_PRESET, ps.as_bytes()))
        .await
        .map_err(|_| ApiError::internal("worker panicked"))?
        .map_err(mutation_store_error)?;
    svc.keys.set_pqc_preset(req.pqc_preset);
    audit_or_fail(
        &svc.audit,
        AuditParams {
            trace_id: &auth.trace_id,
            user: &auth.principal,
            peer: &peer,
            action: "kms:SetPqcPreset",
            resource: &preset_str,
            key_uuid: None,
            key_version: None,
            alg_id: None,
            outcome: "ALLOW",
            error_code: None,
            policy_warning: None,
        },
    )
    .await?;
    Ok(Json(serde_json::json!({
        "trace_id": auth.trace_id,
        "pqc_preset": req.pqc_preset,
    })))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct KvGetQuery {
    version: Option<u32>,
}

#[derive(Serialize)]
struct KvListEntry {
    path: String,
    latest_version: u32,
}

async fn handle_kv_list(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerIdentity>,
    headers: HeaderMap,
    Query(q): Query<ListKvQuery>,
) -> Result<Response, ApiError> {
    use std::ops::Bound::{Excluded, Unbounded};
    const ACTION: &str = "kms:KvList";
    let svc = state.require_unsealed()?;
    let (principal, trace_id, _) = authenticate_lease(&svc, &headers, &peer, ACTION, "*").await?;
    let limit = collection::page_size(q.page_size)?;
    let cursor = collection::Cursor {
        store: &svc.store,
        action: ACTION,
        principal: &principal,
        search: None,
    };
    let after = q
        .cursor
        .as_deref()
        .map(|token| {
            let clear = cursor.decode(token)?;
            let bytes = clear.split(|byte| *byte == 0).next().unwrap_or_default();
            let path = std::str::from_utf8(bytes)
                .map_err(|_| ApiError::bad_request("invalid collection cursor"))?;
            kms_policy::validate_resource_path(path)
                .map_err(|_| ApiError::bad_request("invalid collection cursor"))?;
            Ok::<_, ApiError>(path.to_owned())
        })
        .transpose()?;
    let initial_page = after.is_none();
    let (has_grant, allowed) = collection_filter(&svc, &principal, &peer, ACTION)?;
    if !has_grant {
        audit_collection(&svc, &peer, &principal, &trace_id, ACTION, true).await?;
    }
    let wildcard = allowed("*");
    let store = svc.store.clone();
    let (secrets, next) = tokio::task::spawn_blocking(move || {
        let rtxn = store.db().begin_read()?;
        let table = rtxn.open_table(T_KV_SECRETS)?;
        let mut listed = Vec::new();
        let mut last = after;
        for _ in 0..512 {
            let start = last
                .as_deref()
                .map_or(Unbounded, |path| Excluded((path, u32::MAX)));
            let Some((key, _)) = table.range((start, Unbounded))?.next().transpose()? else {
                return Ok::<_, StoreError>((listed, None));
            };
            let (path, _) = key.value();
            if allowed(path) {
                let (latest, _) = table
                    .range((path, 0u32)..=(path, u32::MAX))?
                    .next_back()
                    .transpose()?
                    .ok_or(StoreError::StateRootMismatch)?;
                listed.push(KvListEntry {
                    path: path.to_owned(),
                    latest_version: latest.value().1,
                });
            }
            last = Some(path.to_owned());
            if listed.len() == limit {
                break;
            }
        }
        let start = last
            .as_deref()
            .map_or(Unbounded, |path| Excluded((path, u32::MAX)));
        let has_more = table
            .range((start, Unbounded))?
            .next()
            .transpose()?
            .is_some();
        Ok((listed, last.filter(|_| has_more)))
    })
    .await
    .map_err(|_| ApiError::internal("worker panicked"))?
    .map_err(|_| ApiError::internal("KV inventory read failed"))?;
    let next_cursor = next
        .map(|path| {
            let mut position = [0; 96];
            let prefix = position
                .get_mut(..path.len())
                .ok_or_else(|| ApiError::internal("invalid stored KV path"))?;
            prefix.copy_from_slice(path.as_bytes());
            cursor.encode(&position)
        })
        .transpose()?;
    let denied = !wildcard && initial_page && secrets.is_empty() && next_cursor.is_none();
    audit_collection(&svc, &peer, &principal, &trace_id, ACTION, denied).await?;
    secret_response(
        &serde_json::json!({"trace_id": trace_id, "secrets": secrets, "next_cursor": next_cursor}),
    )
}

const MAX_KV_VERSIONS_PER_PATH: u32 = 1024;

async fn handle_kv_put(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerIdentity>,
    headers: HeaderMap,
    Path(path): Path<String>,
    body: Bytes,
) -> Result<Json<serde_json::Value>, ApiError> {
    let svc = state.require_unsealed()?;
    let (principal, trace_id, _) =
        authenticate_lease(&svc, &headers, &peer, "kms:KvPut", &path).await?;
    kms_policy::validate_resource_path(&path)
        .map_err(|_| ApiError::bad_request("invalid KV path"))?;
    let auth = authorize_with_principal(
        &svc,
        &headers,
        &peer,
        &principal,
        &trace_id,
        "kms:KvPut",
        &path,
        &BTreeMap::new(),
    )
    .await?;
    audit_attempt(&svc, &auth, &peer, "kms:KvPut", &path).await?;
    operation::effect(Effect::Unknown);
    let store = svc.store.clone();
    let path_c = path.clone();
    let new_ver = tokio::task::spawn_blocking(move || {
        let mut wtxn = store.db().begin_write()?;
        wtxn.set_durability(Durability::Immediate)?;
        let mut delta = [0u8; 48];
        let ver = {
            let mut t = wtxn.open_table(T_KV_SECRETS)?;
            // PERF-07: O(log N) latest-version lookup via DoubleEndedIterator.
            let max_ver = t
                .range((path_c.as_str(), 0u32)..=(path_c.as_str(), u32::MAX))?
                .next_back()
                .transpose()?
                .map_or(0u32, |(k, _)| k.value().1);
            // Versions increase consecutively and only a whole-path delete resets them.
            if max_ver >= MAX_KV_VERSIONS_PER_PATH {
                return Err(StoreError::KvVersionCapacity {
                    limit: MAX_KV_VERSIONS_PER_PATH,
                });
            }
            let next_ver = max_ver + 1;
            let enc_key = kms_store::encode_kv_key(&path_c, next_ver);
            let blob = store.seal_value("kv_secrets", &enc_key, &body)?;
            t.insert((path_c.as_str(), next_ver), blob.as_slice())?;
            xor_digest_into(&mut delta, &store.row_mac("kv_secrets", &enc_key, &blob));
            next_ver
        };
        store.commit_write_txn(wtxn, Some(delta))?;
        Ok::<_, StoreError>(ver)
    })
    .await
    .map_err(|_| ApiError::internal("worker panicked"))?
    .map_err(mutation_store_error)?;

    operation::effect(Effect::Applied);
    audit_or_fail(
        &svc.audit,
        AuditParams {
            trace_id: &auth.trace_id,
            user: &auth.principal,
            peer: &peer,
            action: "kms:KvPut",
            resource: &path,
            key_uuid: None,
            key_version: Some(new_ver),
            alg_id: None,
            outcome: "ALLOW",
            error_code: None,
            policy_warning: None,
        },
    )
    .await?;
    Ok(Json(serde_json::json!({
        "trace_id": auth.trace_id,
        "path": path,
        "version": new_ver,
    })))
}

async fn handle_kv_get(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerIdentity>,
    headers: HeaderMap,
    Path(path): Path<String>,
    Query(q): Query<KvGetQuery>,
) -> Result<Response, ApiError> {
    let svc = state.require_unsealed()?;
    let (principal, trace_id, _) =
        authenticate_lease(&svc, &headers, &peer, "kms:KvGet", &path).await?;
    kms_policy::validate_resource_path(&path)
        .map_err(|_| ApiError::bad_request("invalid KV path"))?;
    if q.version == Some(0) {
        return Err(ApiError::bad_request("KV version must be positive"));
    }
    let auth = authorize_after_preflight(
        &svc,
        &headers,
        &peer,
        &principal,
        &trace_id,
        "kms:KvGet",
        &path,
        &BTreeMap::new(),
        || async {
            if step_up_header(&headers).is_some() {
                let store = svc.store.clone();
                let lookup_path = path.clone();
                let present = tokio::task::spawn_blocking(move || -> Result<bool, StoreError> {
                    let txn = store.db().begin_read()?;
                    let table = txn.open_table(T_KV_SECRETS)?;
                    Ok(match q.version {
                        Some(version) => table.get((lookup_path.as_str(), version))?.is_some(),
                        None => table
                            .range((lookup_path.as_str(), 0u32)..=(lookup_path.as_str(), u32::MAX))?
                            .next_back()
                            .transpose()?
                            .is_some(),
                    })
                })
                .await
                .map_err(|_| ApiError::internal("worker panicked"))?
                .map_err(|_| ApiError::internal("KV target read failed"))?;
                if !present {
                    return Err(ApiError::not_found(format!("KV target `{path}` not found")));
                }
            }
            Ok(())
        },
    )
    .await?;
    let store = svc.store.clone();
    let path_c = path.clone();
    let req_ver = q.version;
    let (ver, pt) = tokio::task::spawn_blocking(move || {
        let rtxn = store
            .db()
            .begin_read()
            .map_err(|e| ApiError::internal(e.to_string()))?;
        let t = rtxn
            .open_table(T_KV_SECRETS)
            .map_err(|e| ApiError::internal(e.to_string()))?;
        let target_ver = match req_ver {
            Some(v) => v,
            None => {
                // PERF-07: O(log N) latest-version lookup via DoubleEndedIterator.
                let Some((k, _)) = t
                    .range((path_c.as_str(), 0u32)..=(path_c.as_str(), u32::MAX))
                    .map_err(|e| ApiError::internal(e.to_string()))?
                    .next_back()
                    .transpose()
                    .map_err(|e| ApiError::internal(e.to_string()))?
                else {
                    return Err(ApiError::not_found(format!(
                        "kv secret `{path_c}` not found"
                    )));
                };
                k.value().1
            }
        };
        let raw = t
            .get((path_c.as_str(), target_ver))
            .map_err(|e| ApiError::internal(e.to_string()))?
            .ok_or_else(|| {
                ApiError::not_found(format!("kv secret `{path_c}:v{target_ver}` not found"))
            })?;
        let enc_key = kms_store::encode_kv_key(&path_c, target_ver);
        let pt = store
            .open_value("kv_secrets", &enc_key, raw.value())
            .map_err(|e| ApiError::internal(e.to_string()))?;
        Ok::<_, ApiError>((target_ver, pt))
    })
    .await
    .map_err(|_| ApiError::internal("worker panicked"))??;

    // FAIL-CLOSED: commit audit BEFORE returning secret value.
    audit_or_fail(
        &svc.audit,
        AuditParams {
            trace_id: &auth.trace_id,
            user: &auth.principal,
            peer: &peer,
            action: "kms:KvGet",
            resource: &path,
            key_uuid: None,
            key_version: Some(ver),
            alg_id: None,
            outcome: "ALLOW",
            error_code: None,
            policy_warning: None,
        },
    )
    .await?;
    secret_response(&KvReply {
        trace_id: &auth.trace_id,
        path: &path,
        version: ver,
        value_b64: Base64Ref(pt.as_slice()),
    })
}

async fn handle_kv_delete(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerIdentity>,
    headers: HeaderMap,
    Path(path): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let svc = state.require_unsealed()?;
    let (principal, trace_id, _) =
        authenticate_lease(&svc, &headers, &peer, "kms:KvDelete", &path).await?;
    kms_policy::validate_resource_path(&path)
        .map_err(|_| ApiError::bad_request("invalid KV path"))?;
    let auth = authorize_with_principal(
        &svc,
        &headers,
        &peer,
        &principal,
        &trace_id,
        "kms:KvDelete",
        &path,
        &BTreeMap::new(),
    )
    .await?;
    audit_attempt(&svc, &auth, &peer, "kms:KvDelete", &path).await?;
    operation::effect(Effect::Unknown);
    let store = svc.store.clone();
    let path_c = path.clone();
    let deleted = tokio::task::spawn_blocking(move || {
        let mut wtxn = store.db().begin_write()?;
        wtxn.set_durability(Durability::Immediate)?;
        let mut delta = [0u8; 48];
        let count = {
            let mut t = wtxn.open_table(T_KV_SECRETS)?;
            let mut count = 0usize;
            t.retain_in(
                (path_c.as_str(), 0u32)..=(path_c.as_str(), u32::MAX),
                |(path, version), value| {
                    let key = kms_store::encode_kv_key(path, version);
                    xor_digest_into(&mut delta, &store.row_mac("kv_secrets", &key, value));
                    count += 1;
                    false
                },
            )?;
            count
        };
        if count > 0 {
            store.commit_write_txn(wtxn, Some(delta))?;
        }
        Ok::<_, StoreError>(count)
    })
    .await
    .map_err(|_| ApiError::internal("worker panicked"))?
    .map_err(mutation_store_error)?;

    operation::effect(if deleted == 0 {
        Effect::NotApplied
    } else {
        Effect::Applied
    });
    audit_or_fail(
        &svc.audit,
        AuditParams {
            trace_id: &auth.trace_id,
            user: &auth.principal,
            peer: &peer,
            action: "kms:KvDelete",
            resource: &path,
            key_uuid: None,
            key_version: None,
            alg_id: None,
            outcome: "ALLOW",
            error_code: None,
            policy_warning: None,
        },
    )
    .await?;
    Ok(Json(serde_json::json!({
        "trace_id": auth.trace_id,
        "path": path,
        "deleted_versions": deleted,
    })))
}

#[cfg(test)]
mod step_up_target_tests {
    use super::valid_step_up_target;

    #[test]
    fn step_up_accepts_only_bindable_targets() {
        for action in [
            "kms:Metrics",
            "kms:Seal",
            "kms:ListLeases",
            "kms:RevokeLease",
            "kms:Backup",
            "kms:RecordBackupRecovery",
            "kms:GetPolicy",
            "kms:PutPolicy",
            "kms:GetPqcPreset",
            "kms:SetPqcPreset",
        ] {
            assert!(valid_step_up_target(action, "*"));
            assert!(!valid_step_up_target(action, "prod/key"));
        }
        for action in [
            "kms:Unseal",
            "kms:ListKeys",
            "kms:KvList",
            "kms:*",
            "kms:Sign",
        ] {
            assert!(!valid_step_up_target(action, "*"));
        }
        assert!(valid_step_up_target("kms:Sign", "prod/app/key"));
        assert!(!valid_step_up_target("kms:Sign", "prod/key"));
        assert!(!valid_step_up_target("kms:ListKeys", "prod/app/key"));
        assert!(!valid_step_up_target("kms:Sign", "prod/*"));
        assert!(!valid_step_up_target("kms:*", "prod/key"));
    }
}
