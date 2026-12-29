//! Thin ergonomic Rust SDK for co-located host application integration.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use bytes::Bytes;
use http::HeaderValue;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use kms_core::envelope::{MAX_CIPHERTEXT_LEN, MAX_ENVELOPE_BYTES};
use kms_core::serde_zeroizing::{
    Base64Ref, MAX_RPC_REQUEST_BYTES, MAX_RPC_RESPONSE_BYTES, SecretBuffer, SecretText,
    rpc_request_body_limit,
};
use kms_core::{AEAD_NONCE_LEN, aes256_gcm_open_raw, aes256_gcm_seal_raw, fill_random, sha384};
pub use kms_core::{EncryptionContext, KmsEnvelopeV1};
use kms_os::LockedBuf;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use thiserror::Error;
use uuid::Uuid;
use zeroize::Zeroizing;

pub const SDK_API_VERSION: &str = "v1";
pub const DEFAULT_UNIX_SOCKET: &str = "/run/rust-kms/kms.sock";
pub const DEFAULT_WINDOWS_PIPE: &str = r"\\.\pipe\rust-kms";

/// Managed public key and fingerprint over its raw algorithm-specific bytes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublicKeyResponse {
    pub trace_id: Uuid,
    pub key_uuid: Uuid,
    pub alias: String,
    pub version: u32,
    pub alg_id: String,
    pub public_key_b64: String,
    pub raw_public_key_sha384: String,
}

const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const DEK_CACHE_TTL: Duration = Duration::from_secs(300);
const DEK_CACHE_MAX_OPS: u64 = 10_000;
const DEK_CACHE_MAX_ENTRIES: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestPhase {
    Dispatch,
    Body,
    Decode,
    Server,
}

type Sender = hyper::client::conn::http1::SendRequest<Full<Bytes>>;

struct Reply {
    trace_id: Uuid,
    status: u16,
    body: SecretBuffer,
}

impl Reply {
    fn read<T: DeserializeOwned>(&self) -> Result<T, SdkError> {
        serde_json::from_slice(self.body.as_ref()).map_err(|_| self.decode_error())
    }

    fn decode_error(&self) -> SdkError {
        SdkError::OutcomeUnknown {
            trace_id: self.trace_id,
            phase: RequestPhase::Decode,
            status: Some(self.status),
        }
    }

    fn decode<T>(
        self,
        parse: impl FnOnce(serde_json::Value) -> Result<T, SdkError>,
    ) -> Result<T, SdkError> {
        parse(self.read()?).map_err(|_| self.decode_error())
    }
}

fn request_body(value: &impl Serialize, limit: usize) -> Result<Bytes, SdkError> {
    let mut body = SecretBuffer::new(limit);
    serde_json::to_writer(&mut body, value)
        .map_err(|_| SdkError::InvalidInput("could not encode request within body limit".into()))?;
    Ok(Bytes::from_owner(body))
}

fn check_context(context: &EncryptionContext) -> Result<(), SdkError> {
    context
        .canonical_len()
        .map(|_| ())
        .map_err(|error| SdkError::InvalidInput(error.to_string()))
}

fn credential_header(token: SecretText) -> Result<HeaderValue, SdkError> {
    let mut value = HeaderValue::from_maybe_shared(Bytes::from_owner(token))
        .map_err(|_| SdkError::InvalidInput("invalid IPC credential".into()))?;
    value.set_sensitive(true);
    Ok(value)
}

fn borrowed_credential_header(token: &str) -> Result<HeaderValue, SdkError> {
    credential_header(Zeroizing::new(token.to_owned()).into())
}

#[derive(Deserialize)]
struct LeaseReply {
    lease_token: SecretText,
    expires_at_unix: u64,
}

#[derive(Deserialize)]
struct StepUpReply {
    step_up_token: SecretText,
    approval_id: Uuid,
    expires_at_unix: u64,
}

#[derive(Deserialize)]
struct PlaintextReply {
    #[serde(with = "kms_core::serde_zeroizing")]
    plaintext_b64: Zeroizing<Vec<u8>>,
}

#[derive(Deserialize)]
struct DataKeyReply {
    #[serde(with = "kms_core::serde_zeroizing")]
    plaintext_dek_b64: Zeroizing<Vec<u8>>,
    wrapped_dek_b64: String,
}

#[derive(Deserialize)]
struct SharedSecretReply {
    #[serde(with = "kms_core::serde_zeroizing")]
    shared_secret_b64: Zeroizing<Vec<u8>>,
}

#[derive(Deserialize)]
struct EncapsulationReply {
    #[serde(with = "kms_core::serde_zeroizing")]
    shared_secret_b64: Zeroizing<Vec<u8>>,
    kem_ciphertext_b64: String,
    key_version: u32,
}

#[derive(Deserialize)]
struct DerivationReply {
    #[serde(with = "kms_core::serde_zeroizing")]
    derived_key_b64: Zeroizing<Vec<u8>>,
    key_version: u32,
}

#[derive(Deserialize)]
struct KvReply {
    #[serde(with = "kms_core::serde_zeroizing")]
    value_b64: Zeroizing<Vec<u8>>,
}

fn fixed_secret(reply: &Reply, bytes: &[u8]) -> Result<Zeroizing<[u8; 32]>, SdkError> {
    let bytes: &[u8; 32] = bytes.try_into().map_err(|_| reply.decode_error())?;
    let mut out = Zeroizing::new([0; 32]);
    out.copy_from_slice(bytes);
    Ok(out)
}

/// A single-use token returned by an approved step-up request.
pub struct IssuedStepUp {
    pub token: Zeroizing<String>,
    pub trace_id: Uuid,
    pub approval_id: Uuid,
    /// Exclusive deadline for using the issued token.
    pub expires_at_unix: u64,
}

impl std::fmt::Debug for IssuedStepUp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IssuedStepUp")
            .field("token", &"[REDACTED]")
            .field("trace_id", &self.trace_id)
            .field("approval_id", &self.approval_id)
            .field("expires_at_unix", &self.expires_at_unix)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MutationState {
    NotApplied,
    Applied,
    Partial,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditState {
    NotRecorded,
    Confirmed,
    Unconfirmed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialState {
    Unused,
    Consumed,
    Unknown,
}

fn response_outcome(
    headers: &http::HeaderMap,
    trace_id: Uuid,
) -> Option<(MutationState, AuditState, CredentialState)> {
    let header = |name| {
        let mut values = headers.get_all(name).iter();
        let value = values.next()?.to_str().ok()?;
        values.next().is_none().then_some(value)
    };
    if header("x-kms-trace-id")?.parse::<Uuid>().ok()? != trace_id {
        return None;
    }
    let mutation = match header("x-kms-mutation-state")? {
        "not_applied" => MutationState::NotApplied,
        "applied" => MutationState::Applied,
        "partial" => MutationState::Partial,
        "unknown" => MutationState::Unknown,
        _ => return None,
    };
    let audit = match header("x-kms-audit-state")? {
        "not_recorded" => AuditState::NotRecorded,
        "confirmed" => AuditState::Confirmed,
        "unconfirmed" => AuditState::Unconfirmed,
        _ => return None,
    };
    let credential = match header("x-kms-credential-state")? {
        "unused" => CredentialState::Unused,
        "consumed" => CredentialState::Consumed,
        "unknown" => CredentialState::Unknown,
        _ => return None,
    };
    Some((mutation, audit, credential))
}

/// Errors returned by [`KmsClient`].
#[derive(Debug, Error)]
pub enum SdkError {
    /// The daemon may have applied the operation. Reconcile before resubmitting.
    #[error(
        "operation outcome unknown (trace {trace_id}, {phase:?}, status {status:?}). Check audit and resource state before retrying"
    )]
    OutcomeUnknown {
        trace_id: Uuid,
        phase: RequestPhase,
        status: Option<u16>,
    },
    /// A response with independently classified operation and audit outcomes.
    #[error(
        "KMS operation failed (trace {trace_id}, HTTP {status}, mutation {mutation:?}, audit {audit:?}, credential {credential:?})"
    )]
    OperationFailed {
        trace_id: Uuid,
        status: u16,
        mutation: MutationState,
        audit: AuditState,
        credential: CredentialState,
    },
    #[error("IPC connection failed: {0}")]
    Io(#[from] std::io::Error),

    #[error("HTTP/IPC protocol error: {0}")]
    Http(String),

    #[error("request timed out")]
    Timeout,

    #[error("invalid path or identifier: {0}")]
    InvalidInput(String),

    #[error("KMS returned error status {status} (trace {trace_id}): {body}")]
    Remote {
        trace_id: Uuid,
        status: u16,
        body: String,
    },

    #[error("base64 decode error: {0}")]
    Base64(#[from] base64::DecodeError),

    #[error("crypto error: {0}")]
    Crypto(#[from] kms_core::CoreError),

    #[error("OS memory error: {0}")]
    Os(#[from] kms_os::OsError),
}

struct CachedLease {
    token: HeaderValue,
    expires_at_unix: u64,
}

impl std::fmt::Debug for CachedLease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CachedLease")
            .field("token", &"[REDACTED]")
            .field("expires_at_unix", &self.expires_at_unix)
            .finish()
    }
}

#[derive(Debug)]
struct CachedDek {
    dek: LockedBuf<32>,
    wrapped: Vec<u8>,
    created_at: Instant,
    ops_used: u64,
}

/// Thin local-IPC client for co-located applications with single-flight auto-refreshing leases,
/// HTTP/1.1 keep-alive pooling, and a `LockedBuf<32>` DEK cache (5-min TTL / 10,000-op cap).
pub struct KmsClient {
    socket_path: PathBuf,
    #[cfg(unix)]
    unix_server_uid: Option<u32>,
    #[cfg(target_os = "windows")]
    windows_server_sid: Option<String>,
    connect_timeout: Duration,
    request_timeout: Duration,
    lease: Mutex<Option<CachedLease>>,
    /// Serializes lease refreshes so concurrent expiry produces 1 login and 0 cascading 401s.
    login_lock: tokio::sync::Mutex<()>,
    dek_cache: Mutex<HashMap<[u8; 48], CachedDek>>,
    #[cfg(unix)]
    unix_pool: tokio::sync::Mutex<Vec<Sender>>,
}

impl std::fmt::Debug for KmsClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KmsClient")
            .field("socket_path", &self.socket_path)
            .field("connect_timeout", &self.connect_timeout)
            .field("request_timeout", &self.request_timeout)
            .field("lease", &"[REDACTED]")
            .finish()
    }
}

impl KmsClient {
    /// Connects to the default platform local IPC endpoint.
    pub fn connect_local() -> Self {
        Self::with_socket(default_socket_path())
    }

    pub fn with_socket(socket_path: PathBuf) -> Self {
        Self {
            socket_path,
            #[cfg(unix)]
            unix_server_uid: None,
            #[cfg(target_os = "windows")]
            windows_server_sid: None,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            lease: Mutex::new(None),
            login_lock: tokio::sync::Mutex::new(()),
            dek_cache: Mutex::new(HashMap::new()),
            #[cfg(unix)]
            unix_pool: tokio::sync::Mutex::new(Vec::new()),
        }
    }

    /// Pins the account of a standalone Unix server running as another UID.
    #[cfg(unix)]
    pub fn with_unix_server_uid(mut self, uid: u32) -> Self {
        self.unix_server_uid = Some(uid);
        self
    }

    /// Pins the Windows service account SID. Windows connections require a SID
    /// obtained from trusted deployment configuration.
    #[cfg(target_os = "windows")]
    pub fn with_windows_server_sid(mut self, sid: String) -> Self {
        self.windows_server_sid = Some(sid);
        self
    }

    /// Overrides connect and per-request timeouts.
    pub fn with_timeouts(mut self, connect: Duration, request: Duration) -> Self {
        self.connect_timeout = connect;
        self.request_timeout = request;
        self
    }

    /// Calls `POST /v1/auth/ipc-login` and caches the short-TTL lease handle + expiry in memory.
    pub async fn login(&self) -> Result<(), SdkError> {
        let reply = self
            .send_unauthenticated("POST", "/v1/auth/ipc-login", Bytes::from_static(b"{}"))
            .await?;
        let lease: LeaseReply = reply.read()?;
        if lease.expires_at_unix == 0 {
            return Err(reply.decode_error());
        }
        let token = credential_header(lease.lease_token).map_err(|_| reply.decode_error())?;
        let mut guard = self.lease.lock().map_err(|_| reply.decode_error())?;
        *guard = Some(CachedLease {
            token,
            expires_at_unix: lease.expires_at_unix,
        });
        Ok(())
    }

    fn current_valid_token(&self) -> Result<Option<HeaderValue>, SdkError> {
        let now = kms_os::unix_now_secs();
        let guard = self
            .lease
            .lock()
            .map_err(|_| SdkError::Http("lease cache lock poisoned".into()))?;
        Ok(guard.as_ref().and_then(|c| {
            // Refresh slightly early (15s skew).
            if c.expires_at_unix > now.saturating_add(15) {
                Some(c.token.clone())
            } else {
                None
            }
        }))
    }

    async fn ensure_token(&self) -> Result<HeaderValue, SdkError> {
        if let Some(t) = self.current_valid_token()? {
            return Ok(t);
        }
        // Single-flight refresh avoids dedup token-rotation 401 retry storms across tasks.
        let _guard = self.login_lock.lock().await;
        if let Some(t) = self.current_valid_token()? {
            return Ok(t);
        }
        self.login().await?;
        self.current_valid_token()?
            .ok_or_else(|| SdkError::Http("failed to acquire lease token".into()))
    }

    fn invalidate_token(&self, rejected: &HeaderValue) {
        if let Ok(mut guard) = self.lease.lock()
            && guard.as_ref().is_some_and(|l| l.token == *rejected)
        {
            *guard = None;
        }
    }

    fn validate_uri_path(raw: &str) -> Result<String, SdkError> {
        if raw.is_empty()
            || raw.contains("..")
            || raw.contains('\r')
            || raw.contains('\n')
            || raw.contains('\0')
            || raw.contains('#')
        {
            return Err(SdkError::InvalidInput(format!("unsafe URI path `{raw}`")));
        }
        Ok(raw.to_string())
    }

    fn encode_segment_path(raw: &str) -> Result<String, SdkError> {
        let trimmed = raw.trim_start_matches('/');
        if trimmed.is_empty()
            || trimmed.contains("..")
            || trimmed.contains('?')
            || trimmed.contains('#')
            || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f)
        {
            return Err(SdkError::InvalidInput(format!(
                "unsafe resource path `{raw}`"
            )));
        }
        let mut out = String::with_capacity(trimmed.len());
        for (i, seg) in trimmed.split('/').enumerate() {
            if i > 0 {
                out.push('/');
            }
            if seg.is_empty() {
                return Err(SdkError::InvalidInput("empty path segment".into()));
            }
            for b in seg.bytes() {
                if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.') {
                    out.push(b as char);
                } else {
                    out.push('%');
                    out.push_str(&format!("{b:02X}"));
                }
            }
        }
        Ok(out)
    }

    async fn authed_request(
        &self,
        method: &str,
        path: &str,
        step_up: Option<&str>,
        payload: Option<&serde_json::Value>,
    ) -> Result<Reply, SdkError> {
        let bytes = payload
            .map(|value| request_body(value, MAX_RPC_REQUEST_BYTES))
            .transpose()?
            .unwrap_or_default();
        self.authenticated(method, path, step_up, bytes, "application/json")
            .await
    }

    async fn authenticated(
        &self,
        method: &str,
        path: &str,
        step_up: Option<&str>,
        bytes: Bytes,
        content_type: &'static str,
    ) -> Result<Reply, SdkError> {
        self.authenticated_with_step_up(method, path, step_up.as_slice(), bytes, content_type)
            .await
    }

    async fn authenticated_with_step_up(
        &self,
        method: &str,
        path: &str,
        step_up: &[&str],
        bytes: Bytes,
        content_type: &'static str,
    ) -> Result<Reply, SdkError> {
        let validated = Self::validate_uri_path(path)?;
        let step_up = step_up
            .iter()
            .map(|token| borrowed_credential_header(token))
            .collect::<Result<Vec<_>, _>>()?;
        let route = validated.split('?').next().unwrap_or_default();
        let mut token = self.ensure_token().await?;
        let trace_id = Uuid::new_v4();
        let mut refresh = step_up.is_empty()
            // Refresh once on lease-authenticated routes without a single-use proof.
            && (matches!(route, "/v1/keys"|"/v1/keys/describe"|"/v1/keys/usage"|"/v1/keys/public-key"|"/v1/kv"|"/v1/rotate"|"/v1/key-state"|"/v1/seal"|"/v1/encrypt"|"/v1/decrypt"|"/v1/generate-data-key"|"/v1/re-encrypt"|"/v1/sign"|"/v1/verify"|"/v1/encapsulate"|"/v1/decapsulate"|"/v1/hpke-open"|"/v1/mac"|"/v1/mac/verify"|"/v1/derive-key"|"/v1/leases"|"/v1/lease/revoke"|"/v1/lease/revoke-hash"|"/v1/backup"|"/v1/backup/evidence"|"/v1/policy"|"/v1/policy/apply"|"/v1/pqc-preset") || route.starts_with("/v1/kv/"));
        loop {
            let result = self
                .dispatch(
                    method,
                    &validated,
                    Some(&token),
                    &step_up,
                    bytes.clone(),
                    content_type,
                    trace_id,
                )
                .await;
            // For writes, dispatch only returns this rejection with correlated effect metadata.
            if refresh
                && matches!(&result,Err(SdkError::Remote{status:401,body,..}) if body=="Unauthorized")
            {
                refresh = false;
                self.invalidate_token(&token);
                token = self.ensure_token().await?;
            } else {
                return result;
            }
        }
    }

    async fn typed_post(
        &self,
        path: &str,
        step_up: Option<&str>,
        payload: &impl Serialize,
    ) -> Result<Reply, SdkError> {
        self.authenticated(
            "POST",
            path,
            step_up,
            request_body(payload, rpc_request_body_limit(path))?,
            "application/json",
        )
        .await
    }

    /// Returns health, including the structured lifecycle body when the daemon is unavailable.
    pub async fn health(&self) -> Result<serde_json::Value, SdkError> {
        self.send_unauthenticated("GET", "/v1/health", Bytes::new())
            .await
            .and_then(|r| r.read())
    }

    /// Requests daemon unseal over local IPC (`POST /v1/unseal`).
    pub async fn unseal(
        &self,
        shamir_shares: Option<&[&str]>,
        passphrase: Option<&str>,
        hardware: bool,
    ) -> Result<serde_json::Value, SdkError> {
        #[derive(Serialize)]
        struct UnsealRequest<'a> {
            shamir_shares: Option<&'a [&'a str]>,
            passphrase: Option<&'a str>,
            hardware: bool,
        }
        let body = request_body(
            &UnsealRequest {
                shamir_shares,
                passphrase,
                hardware,
            },
            MAX_RPC_REQUEST_BYTES,
        )?;
        self.send_unauthenticated("POST", "/v1/unseal", body)
            .await
            .and_then(|r| r.read())
    }

    /// Seals the running daemon in memory (`POST /v1/seal`).
    pub async fn seal(&self, step_up: Option<&str>) -> Result<serde_json::Value, SdkError> {
        self.post_json_with_stepup("/v1/seal", step_up, &serde_json::json!({}))
            .await
    }

    /// Mints a bound single-use step-up MFA token (`POST /v1/auth/step-up`) using a signed
    /// distinct-approver MFA attestation (`approval_mac_hex`). The issuer signs the instance UUID
    /// and v2 approval generation advertised by [`Self::health`] along with the request fields.
    /// Redeem the attestation before `approval_expires_at_unix`. The returned token can be used
    /// until [`IssuedStepUp::expires_at_unix`], five minutes after issuance.
    pub async fn issue_step_up_with_approval(
        &self,
        action: &str,
        resource: &str,
        approver_principal: &str,
        approval_nonce: &str,
        approval_expires_at_unix: u64,
        approval_mac_hex: &str,
    ) -> Result<IssuedStepUp, SdkError> {
        #[derive(Serialize)]
        struct ApprovalRequest<'a> {
            action: &'a str,
            resource: &'a str,
            approver_principal: &'a str,
            approval_nonce: &'a str,
            approval_expires_at_unix: u64,
            approval_mac_hex: &'a str,
        }
        let reply = self
            .typed_post(
                "/v1/auth/step-up",
                None,
                &ApprovalRequest {
                    action,
                    resource,
                    approver_principal,
                    approval_nonce,
                    approval_expires_at_unix,
                    approval_mac_hex,
                },
            )
            .await?;
        let issued: StepUpReply = reply.read()?;
        Ok(IssuedStepUp {
            trace_id: reply.trace_id,
            approval_id: issued.approval_id,
            token: issued.step_up_token.into_inner(),
            expires_at_unix: issued.expires_at_unix,
        })
    }

    pub async fn create_key(
        &self,
        alias: &str,
        alg: &str,
        usage: &str,
        step_up: Option<&str>,
    ) -> Result<serde_json::Value, SdkError> {
        self.post_json_with_stepup(
            "/v1/keys",
            step_up,
            &serde_json::json!({ "alias": alias, "alg": alg, "usage": usage }),
        )
        .await
    }

    pub async fn list_keys(
        &self,
        search: Option<&str>,
        page_size: Option<usize>,
        cursor: Option<&str>,
    ) -> Result<serde_json::Value, SdkError> {
        let path = collection_uri(
            "/v1/keys",
            search.map(|value| ("search", value)),
            page_size,
            cursor,
        );
        self.get_json(&path, None).await
    }

    pub async fn describe_key(
        &self,
        key_ref: &str,
        page_size: Option<usize>,
        cursor: Option<&str>,
        step_up: Option<&str>,
    ) -> Result<serde_json::Value, SdkError> {
        let path = collection_uri(
            "/v1/keys/describe",
            Some(("key_ref", key_ref)),
            page_size,
            cursor,
        );
        self.get_json(&path, step_up).await
    }

    pub async fn get_public_key(
        &self,
        key_ref: &str,
        version: Option<u32>,
        step_up: Option<&str>,
    ) -> Result<PublicKeyResponse, SdkError> {
        let key_ref = url_encode_query(key_ref);
        let path = match version {
            Some(v) => format!("/v1/keys/public-key?key_ref={key_ref}&version={v}"),
            None => format!("/v1/keys/public-key?key_ref={key_ref}"),
        };
        self.get_json(&path, step_up).await
    }

    pub async fn get_usage(
        &self,
        key_ref: &str,
        page_size: Option<usize>,
        cursor: Option<&str>,
        step_up: Option<&str>,
    ) -> Result<serde_json::Value, SdkError> {
        let path = collection_uri(
            "/v1/keys/usage",
            Some(("key_ref", key_ref)),
            page_size,
            cursor,
        );
        self.get_json(&path, step_up).await
    }

    /// Envelope-encrypts a payload via KMS (`POST /v1/encrypt`).
    pub async fn encrypt(
        &self,
        key_ref: &str,
        plaintext: &[u8],
        ctx: &EncryptionContext,
        step_up: Option<&str>,
    ) -> Result<Vec<u8>, SdkError> {
        if plaintext.len() > MAX_CIPHERTEXT_LEN {
            return Err(SdkError::InvalidInput(
                "plaintext exceeds its size limit".into(),
            ));
        }
        check_context(ctx)?;
        #[derive(Serialize)]
        struct Request<'a> {
            key_ref: &'a str,
            plaintext_b64: Base64Ref<'a>,
            encryption_context: &'a EncryptionContext,
        }
        let payload = Request {
            key_ref,
            plaintext_b64: Base64Ref(plaintext),
            encryption_context: ctx,
        };
        let val = self.typed_post("/v1/encrypt", step_up, &payload).await?;
        val.decode(|val| {
            let env_b64 = val["envelope_b64"]
                .as_str()
                .ok_or_else(|| SdkError::Http("missing envelope_b64".into()))?;
            Ok(B64.decode(env_b64)?)
        })
    }

    /// Decrypts a `KmsEnvelopeV1` blob via KMS (`POST /v1/decrypt`).
    pub async fn decrypt(
        &self,
        envelope: &[u8],
        ctx: &EncryptionContext,
        step_up: Option<&str>,
    ) -> Result<Zeroizing<Vec<u8>>, SdkError> {
        if envelope.len() > MAX_ENVELOPE_BYTES {
            return Err(SdkError::InvalidInput(
                "envelope exceeds its size limit".into(),
            ));
        }
        check_context(ctx)?;
        #[derive(Serialize)]
        struct Request<'a> {
            envelope_b64: Base64Ref<'a>,
            encryption_context: &'a EncryptionContext,
        }
        let payload = Request {
            envelope_b64: Base64Ref(envelope),
            encryption_context: ctx,
        };
        let val = self.typed_post("/v1/decrypt", step_up, &payload).await?;
        Ok(val.read::<PlaintextReply>()?.plaintext_b64)
    }

    /// Re-encrypts an envelope from source key/context to destination key/context (`POST /v1/re-encrypt`).
    pub async fn re_encrypt(
        &self,
        source_envelope: &[u8],
        source_ctx: &EncryptionContext,
        dest_key_ref: &str,
        dest_ctx: &EncryptionContext,
        step_up: &[&str],
    ) -> Result<Vec<u8>, SdkError> {
        if step_up.len() > 2 {
            return Err(SdkError::InvalidInput(
                "re-encryption accepts at most two step-up tokens".into(),
            ));
        }
        if source_envelope.len() > MAX_ENVELOPE_BYTES {
            return Err(SdkError::InvalidInput(
                "envelope exceeds its size limit".into(),
            ));
        }
        check_context(source_ctx)?;
        check_context(dest_ctx)?;
        #[derive(Serialize)]
        struct Request<'a> {
            source_envelope_b64: Base64Ref<'a>,
            source_ctx: &'a EncryptionContext,
            dest_key_ref: &'a str,
            dest_ctx: &'a EncryptionContext,
        }
        let route = "/v1/re-encrypt";
        let payload = Request {
            source_envelope_b64: Base64Ref(source_envelope),
            source_ctx,
            dest_key_ref,
            dest_ctx,
        };
        let val = self
            .authenticated_with_step_up(
                "POST",
                route,
                step_up,
                request_body(&payload, rpc_request_body_limit(route))?,
                "application/json",
            )
            .await?;
        val.decode(|val| {
            let env_b64 = val["envelope_b64"]
                .as_str()
                .ok_or_else(|| SdkError::Http("missing envelope_b64".into()))?;
            Ok(B64.decode(env_b64)?)
        })
    }

    /// Requests a 256-bit ephemeral data encryption key (`POST /v1/generate-data-key`).
    pub async fn generate_data_key(
        &self,
        key_ref: &str,
        ctx: &EncryptionContext,
        step_up: Option<&str>,
    ) -> Result<(Zeroizing<[u8; 32]>, Vec<u8>), SdkError> {
        check_context(ctx)?;
        let payload = serde_json::json!({
            "key_ref": key_ref,
            "encryption_context": ctx.0,
        });
        let val = self
            .typed_post("/v1/generate-data-key", step_up, &payload)
            .await?;
        let issued: DataKeyReply = val.read()?;
        let dek = fixed_secret(&val, &issued.plaintext_dek_b64)?;
        let wrapped = B64
            .decode(issued.wrapped_dek_b64)
            .map_err(|_| val.decode_error())?;
        Ok((dek, wrapped))
    }

    /// Encrypts `plaintext` locally using a cached `LockedBuf<32>` DEK (5-min TTL / 10k-op cap)
    /// and returns `(wrapped_dek_envelope, nonce, ciphertext_and_tag)`.
    pub async fn seal_envelope(
        &self,
        key_ref: &str,
        ctx: &EncryptionContext,
        plaintext: &[u8],
    ) -> Result<(Vec<u8>, [u8; AEAD_NONCE_LEN], Vec<u8>), SdkError> {
        let cache_key = dek_cache_key(key_ref, ctx)?;
        let cached = {
            let mut guard = self
                .dek_cache
                .lock()
                .map_err(|_| SdkError::Http("DEK cache lock poisoned".into()))?;
            let expired = guard.get(&cache_key).is_some_and(|e| {
                e.created_at.elapsed() >= DEK_CACHE_TTL || e.ops_used >= DEK_CACHE_MAX_OPS
            });
            if expired {
                guard.remove(&cache_key);
            }
            if let Some(entry) = guard.get_mut(&cache_key) {
                entry.ops_used = entry.ops_used.saturating_add(1);
                let mut key_copy = Zeroizing::new([0u8; 32]);
                key_copy.copy_from_slice(entry.dek.as_bytes());
                Some((key_copy, entry.wrapped.clone()))
            } else {
                None
            }
        };

        let (dek_bytes, wrapped) = match cached {
            Some(pair) => pair,
            None => {
                let (fresh, wrapped) = self.generate_data_key(key_ref, ctx, None).await?;
                let mut locked = LockedBuf::<32>::zeroed()?;
                locked.as_bytes_mut().copy_from_slice(fresh.as_slice());
                let mut guard = self
                    .dek_cache
                    .lock()
                    .map_err(|_| SdkError::Http("DEK cache lock poisoned".into()))?;
                if guard.len() >= DEK_CACHE_MAX_ENTRIES {
                    // Purge expired/exhausted entries first; only then evict oldest single entry.
                    guard.retain(|_, e| {
                        e.created_at.elapsed() < DEK_CACHE_TTL && e.ops_used < DEK_CACHE_MAX_OPS
                    });
                    if guard.len() >= DEK_CACHE_MAX_ENTRIES
                        && let Some(oldest_key) = guard
                            .iter()
                            .min_by_key(|(_, e)| e.created_at)
                            .map(|(k, _)| *k)
                    {
                        guard.remove(&oldest_key);
                    }
                }
                guard.insert(
                    cache_key,
                    CachedDek {
                        dek: locked,
                        wrapped: wrapped.clone(),
                        created_at: Instant::now(),
                        ops_used: 1,
                    },
                );
                (fresh, wrapped)
            }
        };

        let mut nonce = [0u8; AEAD_NONCE_LEN];
        fill_random(&mut nonce)?;
        let aad = ctx.canonical_bytes()?;
        let ct = aes256_gcm_seal_raw(&dek_bytes, &nonce, &aad, plaintext)?;
        Ok((wrapped, nonce, ct))
    }

    /// Opens a payload sealed by [`Self::seal_envelope`] by unwrapping the DEK via KMS and
    /// decrypting locally inside a zeroizing buffer.
    pub async fn open_envelope(
        &self,
        wrapped_dek: &[u8],
        nonce: &[u8; AEAD_NONCE_LEN],
        ciphertext_and_tag: &[u8],
        ctx: &EncryptionContext,
        step_up: Option<&str>,
    ) -> Result<Zeroizing<Vec<u8>>, SdkError> {
        let dek_vec = self.decrypt(wrapped_dek, ctx, step_up).await?;
        if dek_vec.len() != 32 {
            return Err(SdkError::Http("unwrapped DEK length != 32".into()));
        }
        let mut dek = Zeroizing::new([0u8; 32]);
        dek.copy_from_slice(dek_vec.as_slice());
        let aad = ctx.canonical_bytes()?;
        Ok(aes256_gcm_open_raw(&dek, nonce, &aad, ciphertext_and_tag)?)
    }

    /// Signs `message` inside the KMS boundary (`POST /v1/sign`).
    pub async fn sign(
        &self,
        key_ref: &str,
        message: &[u8],
        step_up_token: Option<&str>,
    ) -> Result<(Vec<u8>, u32), SdkError> {
        #[derive(Serialize)]
        struct Request<'a> {
            key_ref: &'a str,
            message_b64: Base64Ref<'a>,
        }
        let payload = Request {
            key_ref,
            message_b64: Base64Ref(message),
        };
        let val = self.typed_post("/v1/sign", step_up_token, &payload).await?;
        val.decode(|val| {
            let sig = B64.decode(
                val["signature_b64"]
                    .as_str()
                    .ok_or_else(|| SdkError::Http("missing signature_b64".into()))?,
            )?;
            let ver = val["key_version"]
                .as_u64()
                .and_then(|v| u32::try_from(v).ok())
                .ok_or_else(|| SdkError::Http("missing or invalid key_version".into()))?;
            Ok((sig, ver))
        })
    }

    pub async fn verify(
        &self,
        key_ref: &str,
        key_version: u32,
        message: &[u8],
        signature: &[u8],
        step_up: Option<&str>,
    ) -> Result<bool, SdkError> {
        #[derive(Serialize)]
        struct Request<'a> {
            key_ref: &'a str,
            key_version: u32,
            message_b64: Base64Ref<'a>,
            signature_b64: Base64Ref<'a>,
        }
        let val = self
            .typed_post(
                "/v1/verify",
                step_up,
                &Request {
                    key_ref,
                    key_version,
                    message_b64: Base64Ref(message),
                    signature_b64: Base64Ref(signature),
                },
            )
            .await?;
        val.decode(|val| {
            val["valid"]
                .as_bool()
                .ok_or_else(|| SdkError::Http("missing valid field".into()))
        })
    }

    pub async fn encapsulate(
        &self,
        key_ref: &str,
        step_up: Option<&str>,
    ) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>, u32), SdkError> {
        let val = self
            .typed_post(
                "/v1/encapsulate",
                step_up,
                &serde_json::json!({ "key_ref": key_ref }),
            )
            .await?;
        let issued: EncapsulationReply = val.read()?;
        let secret = fixed_secret(&val, &issued.shared_secret_b64)?;
        let ciphertext = B64
            .decode(issued.kem_ciphertext_b64)
            .map_err(|_| val.decode_error())?;
        Ok((ciphertext, secret, issued.key_version))
    }

    pub async fn decapsulate(
        &self,
        key_ref: &str,
        key_version: u32,
        kem_ciphertext: &[u8],
        step_up: Option<&str>,
    ) -> Result<Zeroizing<[u8; 32]>, SdkError> {
        let val = self
            .typed_post(
                "/v1/decapsulate",
                step_up,
                &serde_json::json!({
                    "key_ref": key_ref,
                    "key_version": key_version,
                    "kem_ciphertext_b64": B64.encode(kem_ciphertext),
                }),
            )
            .await?;
        let issued: SharedSecretReply = val.read()?;
        fixed_secret(&val, &issued.shared_secret_b64)
    }

    pub async fn hpke_open(
        &self,
        envelope: &[u8],
        ctx: &EncryptionContext,
        psk: Option<(&[u8], &[u8])>,
        step_up: Option<&str>,
    ) -> Result<Zeroizing<Vec<u8>>, SdkError> {
        check_context(ctx)?;
        if envelope.len() > MAX_ENVELOPE_BYTES {
            return Err(SdkError::InvalidInput(
                "envelope exceeds its size limit".into(),
            ));
        }
        kms_core::hpke::validate_psk_inputs(psk)
            .map_err(|error| SdkError::InvalidInput(error.to_string()))?;
        #[derive(Serialize)]
        struct Request<'a> {
            envelope_b64: Base64Ref<'a>,
            encryption_context: &'a EncryptionContext,
            psk_b64: Option<Base64Ref<'a>>,
            psk_id_b64: Option<Base64Ref<'a>>,
        }
        let val = self
            .typed_post(
                "/v1/hpke-open",
                step_up,
                &Request {
                    envelope_b64: Base64Ref(envelope),
                    encryption_context: ctx,
                    psk_b64: psk.map(|(key, _)| Base64Ref(key)),
                    psk_id_b64: psk.map(|(_, id)| Base64Ref(id)),
                },
            )
            .await?;
        Ok(val.read::<PlaintextReply>()?.plaintext_b64)
    }

    pub async fn mac_generate(
        &self,
        key_ref: &str,
        message: &[u8],
        step_up: Option<&str>,
    ) -> Result<(Vec<u8>, u32), SdkError> {
        #[derive(Serialize)]
        struct Request<'a> {
            key_ref: &'a str,
            message_b64: Base64Ref<'a>,
        }
        let val = self
            .typed_post(
                "/v1/mac",
                step_up,
                &Request {
                    key_ref,
                    message_b64: Base64Ref(message),
                },
            )
            .await?;
        val.decode(|val| {
            let tag = B64.decode(
                val["mac_b64"]
                    .as_str()
                    .ok_or_else(|| SdkError::Http("missing mac_b64".into()))?,
            )?;
            let ver = val["key_version"]
                .as_u64()
                .and_then(|v| u32::try_from(v).ok())
                .ok_or_else(|| SdkError::Http("missing key_version".into()))?;
            Ok((tag, ver))
        })
    }

    pub async fn mac_verify(
        &self,
        key_ref: &str,
        key_version: u32,
        message: &[u8],
        mac: &[u8],
        step_up: Option<&str>,
    ) -> Result<bool, SdkError> {
        #[derive(Serialize)]
        struct Request<'a> {
            key_ref: &'a str,
            key_version: u32,
            message_b64: Base64Ref<'a>,
            mac_b64: Base64Ref<'a>,
        }
        let val = self
            .typed_post(
                "/v1/mac/verify",
                step_up,
                &Request {
                    key_ref,
                    key_version,
                    message_b64: Base64Ref(message),
                    mac_b64: Base64Ref(mac),
                },
            )
            .await?;
        val.decode(|val| {
            val["valid"]
                .as_bool()
                .ok_or_else(|| SdkError::Http("missing valid field".into()))
        })
    }

    pub async fn derive_key(
        &self,
        key_ref: &str,
        info: &[u8],
        out_len: usize,
        step_up: Option<&str>,
    ) -> Result<(Zeroizing<Vec<u8>>, u32), SdkError> {
        #[derive(Serialize)]
        struct Request<'a> {
            key_ref: &'a str,
            info_b64: Base64Ref<'a>,
            out_len: usize,
        }
        let val = self
            .typed_post(
                "/v1/derive-key",
                step_up,
                &Request {
                    key_ref,
                    info_b64: Base64Ref(info),
                    out_len,
                },
            )
            .await?;
        let derived: DerivationReply = val.read()?;
        Ok((derived.derived_key_b64, derived.key_version))
    }

    pub async fn rotate_key(
        &self,
        key_ref: &str,
        expected_active_version: u32,
        sample_ciphertext: Option<&[u8]>,
        step_up_token: Option<&str>,
    ) -> Result<serde_json::Value, SdkError> {
        if sample_ciphertext.is_some_and(|sample| sample.len() > MAX_ENVELOPE_BYTES) {
            return Err(SdkError::InvalidInput(
                "rotation sample exceeds its size limit".into(),
            ));
        }
        #[derive(Serialize)]
        struct Request<'a> {
            key_ref: &'a str,
            expected_active_version: u32,
            sample_ciphertext_b64: Option<Base64Ref<'a>>,
        }
        self.typed_post(
            "/v1/rotate",
            step_up_token,
            &Request {
                key_ref,
                expected_active_version,
                sample_ciphertext_b64: sample_ciphertext.map(Base64Ref),
            },
        )
        .await?
        .read()
    }

    pub async fn update_key_state(
        &self,
        payload: &serde_json::Value,
        step_up_token: Option<&str>,
    ) -> Result<serde_json::Value, SdkError> {
        self.post_json_with_stepup("/v1/key-state", step_up_token, payload)
            .await
    }

    pub async fn list_leases(
        &self,
        page_size: Option<usize>,
        cursor: Option<&str>,
        step_up: Option<&str>,
    ) -> Result<serde_json::Value, SdkError> {
        let path = collection_uri("/v1/leases", None, page_size, cursor);
        self.get_json(&path, step_up).await
    }

    pub async fn revoke_lease(
        &self,
        principal: &str,
        step_up: Option<&str>,
    ) -> Result<serde_json::Value, SdkError> {
        self.post_json_with_stepup(
            "/v1/lease/revoke",
            step_up,
            &serde_json::json!({ "principal": principal }),
        )
        .await
    }

    pub async fn revoke_lease_hash(
        &self,
        token_hash_hex: &str,
        step_up: Option<&str>,
    ) -> Result<serde_json::Value, SdkError> {
        self.post_json_with_stepup(
            "/v1/lease/revoke-hash",
            step_up,
            &serde_json::json!({ "token_hash_hex": token_hash_hex }),
        )
        .await
    }

    pub async fn backup(
        &self,
        output_path: &str,
        step_up: Option<&str>,
    ) -> Result<serde_json::Value, SdkError> {
        self.post_json_with_stepup(
            "/v1/backup",
            step_up,
            &serde_json::json!({ "output_path": output_path }),
        )
        .await
    }

    pub async fn record_backup_recovery(
        &self,
        payload: &[u8],
        signature: &[u8],
        step_up: Option<&str>,
    ) -> Result<serde_json::Value, SdkError> {
        self.post_json_with_stepup(
            "/v1/backup/evidence",
            step_up,
            &serde_json::json!({
                "payload_b64": B64.encode(payload),
                "signature_b64": B64.encode(signature),
            }),
        )
        .await
    }

    pub async fn policy_list(&self, step_up: Option<&str>) -> Result<serde_json::Value, SdkError> {
        self.authed_request("GET", "/v1/policy", step_up, None)
            .await
            .and_then(|reply| reply.read())
    }

    pub async fn policy_apply(
        &self,
        policies_toml: Vec<String>,
        step_up: Option<&str>,
    ) -> Result<serde_json::Value, SdkError> {
        self.post_json_with_stepup(
            "/v1/policy/apply",
            step_up,
            &serde_json::json!({ "policies_toml": policies_toml }),
        )
        .await
    }

    pub async fn get_pqc_preset(
        &self,
        step_up: Option<&str>,
    ) -> Result<serde_json::Value, SdkError> {
        self.authed_request("GET", "/v1/pqc-preset", step_up, None)
            .await
            .and_then(|reply| reply.read())
    }

    pub async fn set_pqc_preset(
        &self,
        preset: &str,
        step_up: Option<&str>,
    ) -> Result<serde_json::Value, SdkError> {
        self.authed_request(
            "PUT",
            "/v1/pqc-preset",
            step_up,
            Some(&serde_json::json!({ "pqc_preset": preset })),
        )
        .await
        .and_then(|reply| reply.read())
    }

    /// Fetches the latest (or specific `version`) KV secret into memory (`GET /v1/kv/{path}`).
    pub async fn kv_get(
        &self,
        path: &str,
        step_up: Option<&str>,
    ) -> Result<Zeroizing<Vec<u8>>, SdkError> {
        self.kv_get_version(path, None, step_up).await
    }

    pub async fn kv_get_version(
        &self,
        path: &str,
        version: Option<u32>,
        step_up: Option<&str>,
    ) -> Result<Zeroizing<Vec<u8>>, SdkError> {
        let p = Self::encode_segment_path(path)?;
        let uri = match version {
            Some(v) => format!("/v1/kv/{p}?version={v}"),
            None => format!("/v1/kv/{p}"),
        };
        let val = self.authed_request("GET", &uri, step_up, None).await?;
        Ok(val.read::<KvReply>()?.value_b64)
    }

    /// Appends a secret version. The server refuses writes at 1,024 versions per path.
    pub async fn kv_put(
        &self,
        path: &str,
        value: &[u8],
        step_up: Option<&str>,
    ) -> Result<serde_json::Value, SdkError> {
        let p = Self::encode_segment_path(path)?;
        let uri = Self::validate_uri_path(&format!("/v1/kv/{p}"))?;
        let mut body = SecretBuffer::new(MAX_RPC_REQUEST_BYTES);
        body.append(value)
            .map_err(|_| SdkError::InvalidInput("KV value exceeds body limit".into()))?;
        self.authenticated(
            "POST",
            &uri,
            step_up,
            Bytes::from_owner(body),
            "application/octet-stream",
        )
        .await?
        .read()
    }

    pub async fn kv_list(
        &self,
        page_size: Option<usize>,
        cursor: Option<&str>,
    ) -> Result<serde_json::Value, SdkError> {
        self.get_json(&collection_uri("/v1/kv", None, page_size, cursor), None)
            .await
    }

    pub async fn kv_delete(
        &self,
        path: &str,
        step_up: Option<&str>,
    ) -> Result<serde_json::Value, SdkError> {
        let p = Self::encode_segment_path(path)?;
        self.authed_request("DELETE", &format!("/v1/kv/{p}"), step_up, None)
            .await
            .and_then(|r| r.read())
    }

    async fn get_json<T: DeserializeOwned>(
        &self,
        path: &str,
        step_up: Option<&str>,
    ) -> Result<T, SdkError> {
        self.authed_request("GET", path, step_up, None)
            .await
            .and_then(|r| r.read())
    }

    async fn post_json_with_stepup(
        &self,
        path: &str,
        step_up: Option<&str>,
        payload: &serde_json::Value,
    ) -> Result<serde_json::Value, SdkError> {
        self.typed_post(path, step_up, payload)
            .await
            .and_then(|r| r.read())
    }

    async fn send_unauthenticated(
        &self,
        method: &str,
        path: &str,
        bytes: Bytes,
    ) -> Result<Reply, SdkError> {
        self.dispatch(
            method,
            path,
            None,
            &[],
            bytes,
            "application/json",
            Uuid::new_v4(),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn dispatch(
        &self,
        method: &str,
        path: &str,
        lease: Option<&HeaderValue>,
        step_up: &[HeaderValue],
        bytes: Bytes,
        content_type: &'static str,
        trace_id: Uuid,
    ) -> Result<Reply, SdkError> {
        let mut builder = hyper::Request::builder()
            .method(method)
            .uri(path)
            .header("host", "localhost")
            .header("content-type", content_type)
            .header("x-kms-trace-id", trace_id.to_string());
        if let Some(tok) = lease {
            builder = builder.header("x-kms-lease-token", tok.clone());
        }
        for su in step_up {
            builder = builder.header("x-kms-stepup-token", su.clone());
        }
        let mut req = builder
            .body(Full::new(bytes))
            .map_err(|_| SdkError::InvalidInput("invalid IPC request".into()))?;
        let deadline = tokio::time::Instant::now() + self.request_timeout;
        #[cfg(unix)]
        let pooled = {
            let mut pool = self.unix_pool.lock().await;
            pool.retain(|s| !s.is_closed());
            pool.pop()
        };
        #[cfg(not(unix))]
        let pooled: Option<Sender> = None;
        let mut reused = pooled.is_some();
        let connect = || async {
            tokio::time::timeout_at(deadline, self.connect_sender())
                .await
                .map_err(|_| SdkError::Timeout)?
        };
        let mut sender = match pooled {
            Some(s) => s,
            None => connect().await?,
        };
        let unknown = |phase, status| SdkError::OutcomeUnknown {
            trace_id,
            phase,
            status,
        };
        let resp = loop {
            let sent = tokio::time::timeout_at(deadline, sender.try_send_request(req))
                .await
                .map_err(|_| unknown(RequestPhase::Dispatch, None))?;
            match sent {
                Ok(r) => break r,
                Err(mut err) => {
                    // Hyper returns the request only before serialization was attempted.
                    req = err
                        .take_message()
                        .ok_or_else(|| unknown(RequestPhase::Dispatch, None))?;
                    if !reused {
                        return Err(SdkError::Http("request was not dispatched".into()));
                    }
                    reused = false;
                    sender = connect().await?;
                }
            }
        };
        let status = resp.status();
        let health_unavailable = method == "GET"
            && path == "/v1/health"
            && status.as_u16() == 503
            && resp
                .headers()
                .get("x-kms-trace-id")
                .and_then(|value| value.to_str().ok())
                .and_then(|value| Uuid::parse_str(value).ok())
                == Some(trace_id);
        let outcome = response_outcome(resp.headers(), trace_id);
        let code = Some(status.as_u16());
        let mut collected = SecretBuffer::new(MAX_RPC_RESPONSE_BYTES);
        let mut body = resp.into_body();
        let body_error = || unknown(RequestPhase::Body, code);
        while let Some(frame) = tokio::time::timeout_at(deadline, body.frame())
            .await
            .map_err(|_| body_error())?
        {
            if let Ok(data) = frame.map_err(|_| body_error())?.into_data() {
                collected.append(&data).map_err(|_| body_error())?;
            }
        }
        if health_unavailable
            && let Ok(value) = serde_json::from_slice::<serde_json::Value>(collected.as_ref())
            && value["sealed"].is_boolean()
            && value["backup"].is_object()
            && matches!(
                value["lifecycle"].as_str(),
                Some("sealed" | "sealing" | "unsealing" | "stopping" | "unavailable")
            )
        {
            return Ok(Reply {
                trace_id,
                status: status.as_u16(),
                body: collected,
            });
        }
        if !status.is_success() {
            #[derive(Deserialize)]
            struct Rejection {
                #[serde(default)]
                error: Option<SecretText>,
            }
            let decoded = serde_json::from_slice::<Rejection>(collected.as_ref());
            if decoded
                .as_ref()
                .ok()
                .and_then(|value| value.error.as_ref())
                .map(SecretText::as_str)
                == Some("RequestRejectedBeforeDispatch")
            {
                if matches!(status.as_u16(), 400 | 408 | 413 | 415 | 422)
                    && outcome
                        == Some((
                            MutationState::NotApplied,
                            AuditState::NotRecorded,
                            CredentialState::Unused,
                        ))
                {
                    return Err(SdkError::Remote {
                        trace_id,
                        status: status.as_u16(),
                        body: "RequestRejectedBeforeDispatch".into(),
                    });
                }
                return Err(unknown(RequestPhase::Server, code));
            }
            if let Some((mutation, audit, credential)) = outcome
                && decoded.as_ref().is_ok_and(|value| value.error.is_some())
                && (status.is_server_error()
                    || mutation != MutationState::NotApplied
                    || credential != CredentialState::Unused)
            {
                return Err(SdkError::OperationFailed {
                    trace_id,
                    status: status.as_u16(),
                    mutation,
                    audit,
                    credential,
                });
            }
            if status.is_server_error() || status.as_u16() == 408 {
                return Err(unknown(RequestPhase::Server, code));
            }
            if status.as_u16() == 401
                && lease.is_some()
                && method != "GET"
                && !matches!(
                    outcome,
                    Some((MutationState::NotApplied, _, CredentialState::Unused))
                )
            {
                return Err(unknown(RequestPhase::Server, code));
            }
            let rejection = decoded.map_err(|_| unknown(RequestPhase::Decode, code))?;
            let error = rejection
                .error
                .as_ref()
                .map(SecretText::as_str)
                .filter(|e| {
                    matches!(
                        *e,
                        "Unauthorized"
                            | "PolicyDenied"
                            | "BadRequest"
                            | "NotFound"
                            | "Conflict"
                            | "KvVersionCapacity"
                            | "RateLimited"
                            | "PayloadTooLarge"
                    )
                })
                .unwrap_or("Rejected");
            return Err(SdkError::Remote {
                trace_id,
                status: status.as_u16(),
                body: error.into(),
            });
        }
        #[cfg(unix)]
        if !sender.is_closed() {
            let mut pool = self.unix_pool.lock().await;
            if pool.len() < 8 {
                pool.push(sender);
            }
        }
        Ok(Reply {
            trace_id,
            status: status.as_u16(),
            body: collected,
        })
    }

    #[cfg(unix)]
    async fn connect_sender(&self) -> Result<Sender, SdkError> {
        let path = self.socket_path.clone();
        let expected_uid = self.unix_server_uid;
        let mut verify = tokio::task::spawn_blocking(move || {
            kms_os::verify_unix_socket_endpoint(&path, expected_uid)
        });
        let result = tokio::time::timeout(self.connect_timeout, async {
            (&mut verify)
                .await
                .map_err(|_| SdkError::Http("socket verification worker failed".into()))??;
            let stream = tokio::net::UnixStream::connect(&self.socket_path).await?;
            if let Some(uid) = expected_uid
                && stream.peer_cred()?.uid() != uid
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "Unix socket peer differs from the configured server UID",
                )
                .into());
            }
            hyper::client::conn::http1::handshake(TokioIo::new(stream))
                .await
                .map_err(|_| SdkError::Http("handshake failed".into()))
        })
        .await;
        if result.is_err() {
            // Abort removes queued checks. Running metadata reads finish independently.
            verify.abort();
        }
        let (sender, conn) = result.map_err(|_| SdkError::Timeout)??;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        Ok(sender)
    }

    #[cfg(target_os = "windows")]
    async fn connect_sender(&self) -> Result<Sender, SdkError> {
        use kms_os::windows_ipc::{
            PIPE_CLIENT_HELLO, PIPE_SERVER_ACK, canonical_sid, open_verified_pipe_client,
        };
        use std::os::windows::io::IntoRawHandle;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::windows::named_pipe::NamedPipeClient;

        let pipe_name = self.socket_path.to_str().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "invalid Windows pipe path",
            )
        })?;
        let sid = self.windows_server_sid.as_deref().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "trusted Windows server SID is required",
            )
        })?;
        let sid = canonical_sid(sid)?;
        let (sender, conn) = tokio::time::timeout(self.connect_timeout, async {
            let mut backoff = Duration::from_millis(1);
            let file = loop {
                match open_verified_pipe_client(pipe_name, &sid) {
                    Ok(file) => break file,
                    Err(e) if e.raw_os_error() == Some(231) => {
                        // ERROR_PIPE_BUSY: exponential backoff up to 25 ms.
                        tokio::time::sleep(backoff).await;
                        backoff = (backoff * 2).min(Duration::from_millis(25));
                    }
                    Err(e) => return Err(SdkError::Io(e)),
                }
            };
            // SAFETY: The checked File owns an overlapped client pipe handle. The
            // constructor takes ownership of that same handle, including on error.
            let mut client = unsafe { NamedPipeClient::from_raw_handle(file.into_raw_handle()) }?;
            client.write_all(PIPE_CLIENT_HELLO).await?;
            let mut ack = [0; PIPE_SERVER_ACK.len()];
            client.read_exact(&mut ack).await?;
            if ack != *PIPE_SERVER_ACK {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "invalid Windows pipe acknowledgement",
                )
                .into());
            }
            hyper::client::conn::http1::handshake(TokioIo::new(client))
                .await
                .map_err(|e| SdkError::Http(e.to_string()))
        })
        .await
        .map_err(|_| SdkError::Timeout)??;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        Ok(sender)
    }
    #[cfg(not(any(unix, target_os = "windows")))]
    async fn connect_sender(&self) -> Result<Sender, SdkError> {
        Err(SdkError::Http("unsupported platform IPC transport".into()))
    }
}

fn dek_cache_key(key_ref: &str, ctx: &EncryptionContext) -> Result<[u8; 48], SdkError> {
    let mut buf = Vec::with_capacity(key_ref.len() + 64);
    buf.extend_from_slice(&(key_ref.len() as u64).to_be_bytes());
    buf.extend_from_slice(key_ref.as_bytes());
    buf.extend_from_slice(&ctx.canonical_bytes()?);
    Ok(sha384(&buf))
}

fn collection_uri(
    route: &str,
    extra: Option<(&str, &str)>,
    page_size: Option<usize>,
    cursor: Option<&str>,
) -> String {
    let mut query = Vec::new();
    if let Some((name, value)) = extra {
        query.push(format!("{name}={}", url_encode_query(value)));
    }
    if let Some(page_size) = page_size {
        query.push(format!("page_size={page_size}"));
    }
    if let Some(cursor) = cursor {
        query.push(format!("cursor={}", url_encode_query(cursor)));
    }
    if query.is_empty() {
        route.to_owned()
    } else {
        format!("{route}?{}", query.join("&"))
    }
}

fn url_encode_query(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push_str(&format!("{b:02X}"));
        }
    }
    out
}

pub fn default_socket_path() -> PathBuf {
    #[cfg(unix)]
    {
        PathBuf::from(DEFAULT_UNIX_SOCKET)
    }
    #[cfg(not(unix))]
    {
        PathBuf::from(DEFAULT_WINDOWS_PIPE)
    }
}

#[cfg(all(test, unix))]
fn private_socket_test_dir() -> std::io::Result<tempfile::TempDir> {
    use std::os::unix::fs::PermissionsExt;

    tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "windows")]
    #[tokio::test]
    async fn windows_client_rejects_missing_or_mismatched_owner_pin()
    -> Result<(), Box<dyn std::error::Error>> {
        use tokio::io::AsyncReadExt;
        use tokio::net::windows::named_pipe::ServerOptions;

        let name = format!(r"\\.\pipe\rust-kms-sdk-test-{}", Uuid::new_v4());
        let mut pipe = ServerOptions::new()
            .first_pipe_instance(true)
            .create(&name)?;
        let client = KmsClient::with_socket(PathBuf::from(name));
        assert!(matches!(client.connect_sender().await,
            Err(SdkError::Io(error)) if error.kind() == std::io::ErrorKind::InvalidInput));

        let client = client.with_windows_server_sid("S-1-0-0".into());
        let receive = async {
            pipe.connect().await?;
            let mut byte = [0];
            pipe.read(&mut byte).await
        };
        let (received, rejected) = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(biased; receive, client.connect_sender())
        })
        .await?;
        assert!(matches!(rejected,
            Err(SdkError::Io(error)) if error.kind() == std::io::ErrorKind::PermissionDenied));
        assert!(matches!(received, Ok(0) | Err(_)));
        Ok(())
    }

    #[test]
    fn debug_output_redacts_cached_lease_token() -> Result<(), Box<dyn std::error::Error>> {
        let client = KmsClient::with_socket(PathBuf::from("/tmp/fake.sock"));
        {
            let mut g = client.lease.lock().map_err(|_| "lock poisoned")?;
            *g = Some(CachedLease {
                token: borrowed_credential_header("rkmst_super_secret_token_value_123456")?,
                expires_at_unix: kms_os::unix_now_secs() + 600,
            });
        }
        let dbg = format!("{client:?}");
        assert!(!dbg.contains("rkmst_super_secret_token_value_123456"));
        assert!(dbg.contains("[REDACTED]"));
        let header = client.current_valid_token()?.ok_or("missing token")?;
        let cloned = header.clone();
        assert!(cloned.is_sensitive());
        assert_eq!(header.as_bytes().as_ptr(), cloned.as_bytes().as_ptr());
        drop(header);
        drop(client);
        assert_eq!(cloned.to_str()?, "rkmst_super_secret_token_value_123456");
        assert!(!format!("{cloned:?}").contains("rkmst_super_secret_token_value_123456"));
        Ok(())
    }

    #[test]
    fn zero_expiry_is_treated_as_expired_not_immortal() -> Result<(), Box<dyn std::error::Error>> {
        let client = KmsClient::with_socket(PathBuf::from("/tmp/fake.sock"));
        {
            let mut g = client.lease.lock().map_err(|_| "lock poisoned")?;
            *g = Some(CachedLease {
                token: borrowed_credential_header("rkmst_old")?,
                expires_at_unix: 0,
            });
        }
        assert!(client.current_valid_token()?.is_none());
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_client_checks_socket_ancestry_before_connecting()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let temp = private_socket_test_dir()?;
        let socket = temp.path().join("kms.sock");
        let listener = tokio::net::UnixListener::bind(&socket)?;
        let alias = temp.path().join("alias.sock");
        symlink(&socket, &alias)?;
        assert!(
            matches!(KmsClient::with_socket(alias).connect_sender().await,
            Err(SdkError::Io(error)) if error.kind() == std::io::ErrorKind::InvalidInput)
        );

        std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o770))?;
        let client = KmsClient::with_socket(socket).with_unix_server_uid(kms_os::effective_uid());
        assert!(matches!(client.connect_sender().await,
            Err(SdkError::Io(error)) if error.kind() == std::io::ErrorKind::PermissionDenied));

        std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o700))?;
        let _sender = client.connect_sender().await?;
        let (peer, _) = tokio::time::timeout(Duration::from_secs(1), listener.accept()).await??;
        assert_eq!(peer.peer_cred()?.uid(), kms_os::effective_uid());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn socket_ancestry_uses_the_connect_deadline() -> Result<(), Box<dyn std::error::Error>> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()?;
        runtime.block_on(async {
            let temp = private_socket_test_dir()?;
            let client = KmsClient::with_socket(temp.path().join("missing.sock"))
                .with_timeouts(Duration::from_millis(25), Duration::from_secs(1));
            let (release, blocked) = std::sync::mpsc::channel::<()>();
            let (started, ready) = tokio::sync::oneshot::channel();
            let worker = tokio::task::spawn_blocking(move || {
                let _ = started.send(());
                let _ = blocked.recv();
            });
            ready.await?;
            let result = client.connect_sender().await;
            drop(release);
            worker.await?;
            assert!(matches!(result, Err(SdkError::Timeout)));
            Ok(())
        })
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn single_flight_login_deduplicates_concurrent_expiry()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let temp = private_socket_test_dir()?;
        let sock = temp.path().join("kms.sock");
        let listener = tokio::net::UnixListener::bind(&sock)?;
        let login_hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = login_hits.clone();
        let srv = tokio::spawn(async move {
            for _ in 0..8 {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                let hits = hits_bg.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let resp_body = if req.contains("/v1/auth/ipc-login") {
                            hits.fetch_add(1, Ordering::SeqCst);
                            tokio::time::sleep(Duration::from_millis(30)).await;
                            let exp = kms_os::unix_now_secs() + 600;
                            format!(
                                "{{\"lease_token\":\"rkmst_tok123\",\"expires_at_unix\":{exp}}}"
                            )
                        } else {
                            "{\"ok\":true}".to_string()
                        };
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{resp_body}",
                            resp_body.len()
                        );
                        if s.write_all(resp.as_bytes()).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let client = Arc::new(KmsClient::with_socket(sock.clone()));
        let mut tasks = Vec::new();
        for _ in 0..6 {
            let c = client.clone();
            tasks.push(tokio::spawn(async move { c.ensure_token().await }));
        }
        for t in tasks {
            let tok = t.await??;
            assert_eq!(tok.to_str()?, "rkmst_tok123");
        }
        assert_eq!(login_hits.load(Ordering::SeqCst), 1);
        srv.abort();
        let _ = std::fs::remove_file(&sock);
        Ok(())
    }
}

#[cfg(all(test, unix))]
mod replay_tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixStream;

    async fn read_request(stream: &mut BufReader<UnixStream>) -> std::io::Result<String> {
        read_request_with_proof(stream, None).await
    }

    async fn read_request_with_proof(
        stream: &mut BufReader<UnixStream>,
        expected: Option<&str>,
    ) -> std::io::Result<String> {
        let mut line = String::new();
        let mut len = 0;
        let mut trace = String::new();
        let mut proofs = Vec::new();
        loop {
            line.clear();
            if stream.read_line(&mut line).await? == 0 {
                return Err(std::io::ErrorKind::UnexpectedEof.into());
            }
            if line == "\r\n" {
                break;
            }
            let lower = line.to_ascii_lowercase();
            if let Some(n) = lower.strip_prefix("content-length: ") {
                len = n.trim().parse().map_err(std::io::Error::other)?;
            }
            if let Some(value) = line
                .split_once(": ")
                .filter(|(name, _)| name.eq_ignore_ascii_case("x-kms-stepup-token"))
            {
                proofs.push(value.1.trim().to_owned());
            }
            if let Some(id) = lower.strip_prefix("x-kms-trace-id: ") {
                trace = id.trim().into();
            }
        }
        assert!(proofs.iter().map(String::as_str).eq(expected));
        stream.read_exact(&mut vec![0; len]).await?;
        Ok(trace)
    }

    #[tokio::test]
    async fn sdk_accepts_maximum_envelope_requests_and_rejects_oversized_inputs_locally()
    -> Result<(), Box<dyn std::error::Error>> {
        let temp = private_socket_test_dir()?;
        let path = temp.path().join("kms.sock");
        let listener = tokio::net::UnixListener::bind(&path)?;
        let server = tokio::spawn(async move {
            for body in [
                r#"{"envelope_b64":"AA=="}"#,
                r#"{"plaintext_b64":"AA=="}"#,
                r#"{"envelope_b64":"AA=="}"#,
                r#"{"plaintext_b64":"AA=="}"#,
                r#"{"new_version":2}"#,
                r#"{"plaintext_dek_b64":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","wrapped_dek_b64":"AA=="}"#,
            ] {
                let mut socket = BufReader::new(listener.accept().await?.0);
                read_request(&mut socket).await?;
                socket.write_all(format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len(),
                ).as_bytes()).await?;
            }
            Ok::<_, std::io::Error>(())
        });
        let client = KmsClient::with_socket(path.clone());
        *client.lease.lock().map_err(|_| "lease lock")? = Some(CachedLease {
            token: borrowed_credential_header("synthetic")?,
            expires_at_unix: u64::MAX,
        });
        let context = EncryptionContext::new().insert(
            "label",
            "\0".repeat(kms_core::envelope::MAX_ENCRYPTION_CONTEXT_BYTES - 12 - "label".len()),
        );
        let envelope = vec![0; MAX_ENVELOPE_BYTES];
        assert_eq!(
            client
                .encrypt("prod/app/key", &vec![0; MAX_CIPHERTEXT_LEN], &context, None)
                .await?,
            [0]
        );
        assert_eq!(
            client.decrypt(&envelope, &context, None).await?.as_slice(),
            [0]
        );
        assert_eq!(
            client
                .re_encrypt(&envelope, &context, "prod/app/key", &context, &[])
                .await?,
            [0]
        );
        use kms_core::hpke::{HPKE_MAX_PSK_ID_LEN, HPKE_MAX_PSK_LEN};
        let psk = [0; HPKE_MAX_PSK_LEN];
        let psk_id = [0; HPKE_MAX_PSK_ID_LEN];
        assert_eq!(
            client
                .hpke_open(&envelope, &context, Some((&psk, &psk_id)), None)
                .await?
                .as_slice(),
            [0]
        );
        assert_eq!(
            client
                .rotate_key("prod/app/key", 1, Some(&envelope), None)
                .await?["new_version"],
            2
        );
        let (dek, wrapped) = client
            .generate_data_key("prod/app/key", &context, None)
            .await?;
        assert_eq!(*dek, [0; 32]);
        assert_eq!(wrapped, [0]);
        server.await??;
        std::fs::remove_file(path)?;
        assert!(matches!(
            client
                .encrypt(
                    "prod/app/key",
                    &vec![0; MAX_CIPHERTEXT_LEN + 1],
                    &context,
                    None
                )
                .await,
            Err(SdkError::InvalidInput(_)),
        ));
        let oversized_envelope = vec![0; MAX_ENVELOPE_BYTES + 1];
        assert!(matches!(
            client
                .hpke_open(&oversized_envelope, &context, None, None)
                .await,
            Err(SdkError::InvalidInput(_))
        ));
        assert!(matches!(
            client
                .rotate_key("prod/app/key", 1, Some(&oversized_envelope), None)
                .await,
            Err(SdkError::InvalidInput(_))
        ));
        for (key, id) in [
            (&[0; HPKE_MAX_PSK_LEN + 1][..], &psk_id[..]),
            (&psk[..], &[0; HPKE_MAX_PSK_ID_LEN + 1][..]),
        ] {
            assert!(matches!(
                client
                    .hpke_open(&envelope, &context, Some((key, id)), None)
                    .await,
                Err(SdkError::InvalidInput(_))
            ));
        }
        let oversized_context = context.insert("excess", "");
        assert!(matches!(
            client
                .generate_data_key("prod/app/key", &oversized_context, None)
                .await,
            Err(SdkError::InvalidInput(_))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn pre_dispatch_rejections_require_matching_trace_and_effect_metadata()
    -> Result<(), Box<dyn std::error::Error>> {
        for (code, correlated, applied) in [
            (408, true, false),
            (413, true, false),
            (422, true, false),
            (408, false, false),
            (413, false, false),
            (422, true, true),
        ] {
            let temp = private_socket_test_dir()?;
            let path = temp.path().join("kms.sock");
            let listener = tokio::net::UnixListener::bind(&path)?;
            let server = tokio::spawn(async move {
                let mut socket = BufReader::new(listener.accept().await?.0);
                let trace = read_request(&mut socket).await?;
                let echoed = if correlated {
                    trace.clone()
                } else {
                    Uuid::new_v4().to_string()
                };
                let mutation = if applied { "applied" } else { "not_applied" };
                let body =
                    r#"{"error":"RequestRejectedBeforeDispatch","message":"synthetic diagnostic"}"#;
                socket.write_all(format!(
                    "HTTP/1.1 {code} Rejected\r\nContent-Length: {}\r\nConnection: close\r\nx-kms-trace-id: {echoed}\r\nx-kms-mutation-state: {mutation}\r\nx-kms-audit-state: not_recorded\r\nx-kms-credential-state: unused\r\n\r\n{body}",
                    body.len(),
                ).as_bytes()).await?;
                Ok::<_, std::io::Error>(trace)
            });
            let client = KmsClient::with_socket(path.clone());
            *client.lease.lock().map_err(|_| "lease lock")? = Some(CachedLease {
                token: borrowed_credential_header("synthetic")?,
                expires_at_unix: u64::MAX,
            });
            let result = client.rotate_key("prod/app/key", 1, None, None).await;
            let trace = server.await??;
            std::fs::remove_file(path)?;
            if correlated && !applied {
                assert!(
                    matches!(result, Err(SdkError::Remote { trace_id, status, body })
                    if trace_id.to_string() == trace && status == code && body == "RequestRejectedBeforeDispatch")
                );
            } else {
                assert!(matches!(result, Err(SdkError::OutcomeUnknown {
                    trace_id, phase: RequestPhase::Server, status: Some(status),
                }) if trace_id.to_string() == trace && status == code));
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn malformed_secret_reply_reports_decode_without_response_data()
    -> Result<(), Box<dyn std::error::Error>> {
        let temp = private_socket_test_dir()?;
        let path = temp.path().join("kms.sock");
        let listener = tokio::net::UnixListener::bind(&path)?;
        let server = tokio::spawn(async move {
            let mut socket = BufReader::new(listener.accept().await?.0);
            let trace = read_request(&mut socket).await?;
            let payload = r#"{"plaintext_b64":"dGVz!synthetic-secret-marker"}"#;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                payload.len()
            );
            socket.write_all(response.as_bytes()).await?;
            Ok::<_, std::io::Error>(trace)
        });
        let client = KmsClient::with_socket(path.clone());
        *client.lease.lock().map_err(|_| "lease lock")? = Some(CachedLease {
            token: borrowed_credential_header("synthetic")?,
            expires_at_unix: u64::MAX,
        });
        let result = client
            .decrypt(b"synthetic envelope", &EncryptionContext::new(), None)
            .await;
        let trace = server.await??;
        std::fs::remove_file(path)?;
        let err = result.err().ok_or("accepted malformed secret reply")?;
        assert!(!format!("{err:?} {err}").contains("synthetic-secret-marker"));
        assert!(matches!(err, SdkError::OutcomeUnknown {
            trace_id,
            phase: RequestPhase::Decode,
            status: Some(200),
        } if trace_id.to_string() == trace));
        Ok(())
    }

    #[tokio::test]
    async fn mutation_401_requires_correlated_outcome_to_replay()
    -> Result<(), Box<dyn std::error::Error>> {
        let safe = "x-kms-mutation-state: not_applied\r\nx-kms-audit-state: confirmed\r\nx-kms-credential-state: unused\r\n";
        let used = "x-kms-mutation-state: not_applied\r\nx-kms-audit-state: confirmed\r\nx-kms-credential-state: consumed\r\n";
        let contradictory = format!("{safe}x-kms-credential-state: consumed\r\n");
        let applied = "x-kms-mutation-state: applied\r\nx-kms-audit-state: confirmed\r\nx-kms-credential-state: unused\r\n";
        for (correlation, fields, confirmed) in [
            (None, "", None),
            (Some(false), safe, None),
            (Some(true), "x-kms-mutation-state: not_applied\r\n", None),
            (Some(true), contradictory.as_str(), None),
            (
                Some(true),
                used,
                Some((MutationState::NotApplied, CredentialState::Consumed)),
            ),
            (
                Some(true),
                applied,
                Some((MutationState::Applied, CredentialState::Unused)),
            ),
        ] {
            let fields = fields.to_owned();
            let temp = private_socket_test_dir()?;
            let path = temp.path().join("kms.sock");
            let listener = tokio::net::UnixListener::bind(&path)?;
            let server = tokio::spawn(async move {
                let mut socket = BufReader::new(listener.accept().await?.0);
                let trace = read_request(&mut socket).await?;
                let metadata = match correlation {
                    Some(true) => format!("x-kms-trace-id: {trace}\r\n{fields}"),
                    Some(false) => format!("x-kms-trace-id: {}\r\n{fields}", Uuid::nil()),
                    None => fields,
                };
                let denial = r#"{"error":"Unauthorized"}"#;
                socket.write_all(format!(
                    "HTTP/1.1 401 Unauthorized\r\nContent-Length: {}\r\nConnection: close\r\n{metadata}\r\n{denial}",
                    denial.len(),
                ).as_bytes()).await?;
                drop(socket);
                let resubmitted =
                    tokio::time::timeout(Duration::from_millis(100), listener.accept())
                        .await
                        .is_ok();
                Ok::<_, std::io::Error>((trace, resubmitted))
            });
            let client = KmsClient::with_socket(path);
            *client.lease.lock().map_err(|_| "lease lock")? = Some(CachedLease {
                token: borrowed_credential_header("old")?,
                expires_at_unix: u64::MAX,
            });
            let result = client.kv_put("prod/app/db", b"value", None).await;
            let (trace, resubmitted) = server.await??;
            assert!(
                !resubmitted,
                "401 without safe metadata triggered another request"
            );
            if let Some((expected_mutation, expected_credential)) = confirmed {
                assert!(matches!(result, Err(SdkError::OperationFailed {
                    trace_id, status: 401, mutation, audit: AuditState::Confirmed, credential,
                }) if trace_id.to_string() == trace
                    && mutation == expected_mutation && credential == expected_credential));
            } else {
                assert!(matches!(result, Err(SdkError::OutcomeUnknown {
                    trace_id, phase: RequestPhase::Server, status: Some(401),
                }) if trace_id.to_string() == trace));
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn ambiguous_completion_refresh_once() -> Result<(), Box<dyn std::error::Error>> {
        for guarded in [false, true] {
            let temp = private_socket_test_dir()?;
            let path = temp.path().join("kms.sock");
            let listener = tokio::net::UnixListener::bind(&path)?;
            let server = tokio::spawn(async move {
                let mut first = BufReader::new(listener.accept().await?.0);
                let trace = read_request_with_proof(&mut first, guarded.then_some("bound")).await?;
                let denial = r#"{"error":"Unauthorized"}"#;
                first
                    .write_all(
                        format!(
                            "HTTP/1.1 401 Unauthorized\r\nContent-Length: {}\r\nx-kms-trace-id: {trace}\r\nx-kms-mutation-state: not_applied\r\nx-kms-audit-state: confirmed\r\nx-kms-credential-state: unused\r\n\r\n{denial}",
                            denial.len()
                        )
                        .as_bytes(),
                    )
                    .await?;
                drop(first);
                if !guarded {
                    let mut second = BufReader::new(listener.accept().await?.0);
                    assert_ne!(read_request(&mut second).await?, trace);
                    let login = r#"{"lease_token":"fresh","expires_at_unix":4102444800}"#;
                    second
                        .write_all(
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{login}",
                                login.len()
                            )
                            .as_bytes(),
                        )
                        .await?;
                    assert_eq!(read_request(&mut second).await?, trace);
                    second
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
                        .await?;
                }
                assert!(
                    tokio::time::timeout(Duration::from_millis(100), listener.accept())
                        .await
                        .is_err()
                );
                Ok::<_, std::io::Error>(())
            });
            let client = KmsClient::with_socket(path.clone());
            *client.lease.lock().map_err(|_| "lease lock")? = Some(CachedLease {
                token: borrowed_credential_header("old")?,
                expires_at_unix: u64::MAX,
            });
            if guarded {
                assert!(matches!(
                    client.kv_put("prod/app/db", b"value", Some("bound")).await,
                    Err(SdkError::Remote { status: 401, .. })
                ));
            } else {
                client.kv_put("prod/app/db", b"value", None).await?;
                client.invalidate_token(&borrowed_credential_header("old")?);
                assert_eq!(
                    client
                        .current_valid_token()?
                        .ok_or("missing lease")?
                        .to_str()?,
                    "fresh"
                );
            }
            server.await??;
            std::fs::remove_file(path)?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn ambiguous_completion() -> Result<(), Box<dyn std::error::Error>> {
        for (case, response) in [
            "",
            "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n{",
            "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n!",
            "HTTP/1.1 503 Busy\r\nContent-Length: 2\r\n\r\n{}",
            "stall",
            "oversize",
            "confirmed-commit",
            "foreign-trace",
            "malformed-typed",
        ]
        .into_iter()
        .enumerate()
        {
            let temp = private_socket_test_dir()?;
            let path = temp.path().join("kms.sock");
            let listener = tokio::net::UnixListener::bind(&path)?;
            let server = tokio::spawn(async move {
                let mut stream = BufReader::new(listener.accept().await?.0);
                read_request(&mut stream).await?;
                stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
                    .await?;
                let trace = read_request(&mut stream).await?;
                if response == "oversize" {
                    stream
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1048577\r\n\r\n")
                        .await?;
                    stream.write_all(&vec![0; 1048577]).await?;
                } else if matches!(
                    response,
                    "confirmed-commit" | "foreign-trace" | "malformed-typed"
                ) {
                    let echoed = if response != "foreign-trace" {
                        trace.clone()
                    } else {
                        Uuid::new_v4().to_string()
                    };
                    let body = if response == "malformed-typed" {
                        "!"
                    } else {
                        r#"{"error":"AuditUnavailable"}"#
                    };
                    let typed = format!(
                        "HTTP/1.1 503 Service Unavailable\r\nContent-Length: {}\r\nx-kms-trace-id: {echoed}\r\nx-kms-mutation-state: applied\r\nx-kms-audit-state: unconfirmed\r\nx-kms-credential-state: consumed\r\n\r\n{body}",
                        body.len()
                    );
                    stream.write_all(typed.as_bytes()).await?;
                } else if response == "stall" {
                    tokio::time::sleep(Duration::from_millis(250)).await;
                } else {
                    stream.write_all(response.as_bytes()).await?;
                }
                drop(stream);
                let replay = tokio::time::timeout(Duration::from_millis(100), listener.accept())
                    .await
                    .is_ok();
                Ok::<_, std::io::Error>((trace, replay))
            });
            let client = KmsClient::with_socket(path.clone())
                .with_timeouts(Duration::from_secs(1), Duration::from_millis(150));
            client.health().await?;
            *client.lease.lock().map_err(|_| "lease lock")? = Some(CachedLease {
                token: borrowed_credential_header("synthetic")?,
                expires_at_unix: u64::MAX,
            });
            let result = match case {
                0 => client.kv_put("prod/app/db", b"value", None).await,
                1 => client.rotate_key("prod/app/db", 1, None, None).await,
                2 => client.backup("/synthetic", None).await,
                _ => client.seal(None).await,
            };
            let (trace, replay) = server.await??;
            std::fs::remove_file(path)?;
            assert!(!replay, "replayed after dispatch");
            if response == "confirmed-commit" {
                assert!(matches!(
                    result,
                    Err(SdkError::OperationFailed {
                        trace_id,
                        status: 503,
                        mutation: MutationState::Applied,
                        audit: AuditState::Unconfirmed,
                        credential: CredentialState::Consumed,
                    }) if trace_id.to_string() == trace
                ));
            } else {
                assert!(
                    matches!(result,Err(SdkError::OutcomeUnknown{trace_id,..}) if trace_id.to_string()==trace)
                );
            }
            assert!(!trace.is_empty());
        }
        Ok(())
    }
}
