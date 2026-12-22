//! Thin ergonomic Rust SDK for co-located host application integration.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use kms_core::{AEAD_NONCE_LEN, aes256_gcm_open_raw, aes256_gcm_seal_raw, fill_random, sha384};
pub use kms_core::{EncryptionContext, KmsEnvelopeV1};
use kms_os::LockedBuf;
use thiserror::Error;
use uuid::Uuid;
use zeroize::Zeroizing;

pub const SDK_API_VERSION: &str = "v1";
pub const DEFAULT_UNIX_SOCKET: &str = "/run/rust-kms/kms.sock";
pub const DEFAULT_WINDOWS_PIPE: &str = r"\\.\pipe\rust-kms";

const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
const DEK_CACHE_TTL: Duration = Duration::from_secs(300);
const DEK_CACHE_MAX_OPS: u64 = 10_000;
const DEK_CACHE_MAX_ENTRIES: usize = 64;

/// Errors returned by [`KmsClient`].
#[derive(Debug, Error)]
pub enum SdkError {
    #[error("IPC connection failed: {0}")]
    Io(#[from] std::io::Error),

    #[error("HTTP/IPC protocol error: {0}")]
    Http(String),

    #[error("request timed out")]
    Timeout,

    #[error("invalid path or identifier: {0}")]
    InvalidInput(String),

    #[error("KMS returned error status {status}: {body}")]
    Remote { status: u16, body: String },

    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),

    #[error("base64 decode error: {0}")]
    Base64(#[from] base64::DecodeError),

    #[error("crypto error: {0}")]
    Crypto(#[from] kms_core::CoreError),

    #[error("OS memory error: {0}")]
    Os(#[from] kms_os::OsError),
}

struct CachedLease {
    token: Zeroizing<String>,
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
    connect_timeout: Duration,
    request_timeout: Duration,
    lease: Mutex<Option<CachedLease>>,
    /// Serializes lease refreshes so concurrent expiry produces 1 login and 0 cascading 401s.
    login_lock: tokio::sync::Mutex<()>,
    dek_cache: Mutex<HashMap<[u8; 48], CachedDek>>,
    #[cfg(unix)]
    unix_pool: tokio::sync::Mutex<Vec<hyper::client::conn::http1::SendRequest<Full<Bytes>>>>,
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
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            lease: Mutex::new(None),
            login_lock: tokio::sync::Mutex::new(()),
            dek_cache: Mutex::new(HashMap::new()),
            #[cfg(unix)]
            unix_pool: tokio::sync::Mutex::new(Vec::new()),
        }
    }

    /// Overrides connect and per-request timeouts.
    pub fn with_timeouts(mut self, connect: Duration, request: Duration) -> Self {
        self.connect_timeout = connect;
        self.request_timeout = request;
        self
    }

    /// Calls `POST /v1/auth/ipc-login` and caches the short-TTL lease handle + expiry in memory.
    pub async fn login(&self) -> Result<(), SdkError> {
        let val = self
            .send_raw(
                "POST",
                "/v1/auth/ipc-login",
                None,
                None,
                Some(&serde_json::json!({})),
            )
            .await?;
        let tok = val["lease_token"]
            .as_str()
            .ok_or_else(|| SdkError::Http("missing lease_token in login response".into()))?;
        // PERF-06: fail closed if server omits expiry instead of treating 0 as immortal.
        let exp = val["expires_at_unix"]
            .as_u64()
            .filter(|&e| e > 0)
            .ok_or_else(|| {
                SdkError::Http("missing or zero expires_at_unix in login response".into())
            })?;
        let mut guard = self
            .lease
            .lock()
            .map_err(|_| SdkError::Http("lease cache lock poisoned".into()))?;
        *guard = Some(CachedLease {
            token: Zeroizing::new(tok.to_string()),
            expires_at_unix: exp,
        });
        Ok(())
    }

    fn current_valid_token(&self) -> Result<Option<Zeroizing<String>>, SdkError> {
        let now = kms_os::unix_now_secs();
        let guard = self
            .lease
            .lock()
            .map_err(|_| SdkError::Http("lease cache lock poisoned".into()))?;
        Ok(guard.as_ref().and_then(|c| {
            // Refresh slightly early (15s skew).
            if c.expires_at_unix > now.saturating_add(15) {
                Some(Zeroizing::new(c.token.as_str().to_string()))
            } else {
                None
            }
        }))
    }

    async fn ensure_token(&self) -> Result<Zeroizing<String>, SdkError> {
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

    fn clear_cached_token(&self) {
        if let Ok(mut guard) = self.lease.lock() {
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

    /// Executes an authenticated JSON request with automatic lease acquisition and single `401`
    /// re-login retry (when caller did not explicitly supply an override token).
    async fn authed_request(
        &self,
        method: &str,
        path: &str,
        override_lease: Option<&str>,
        step_up: Option<&str>,
        payload: Option<&serde_json::Value>,
    ) -> Result<serde_json::Value, SdkError> {
        let validated = Self::validate_uri_path(path)?;
        if override_lease.is_some()
            || matches!(
                validated.as_str(),
                "/v1/health" | "/v1/auth/ipc-login" | "/v1/unseal"
            )
        {
            return self
                .send_raw(method, &validated, override_lease, step_up, payload)
                .await;
        }
        let tok = self.ensure_token().await?;
        match self
            .send_raw(method, &validated, Some(&tok), step_up, payload)
            .await
        {
            Err(SdkError::Remote { status: 401, .. }) => {
                self.clear_cached_token();
                self.login().await?;
                let retry_tok = self.ensure_token().await?;
                self.send_raw(method, &validated, Some(&retry_tok), step_up, payload)
                    .await
            }
            other => other,
        }
    }

    /// Checks daemon liveness & backup staleness (`GET /v1/health`).
    pub async fn health(&self) -> Result<serde_json::Value, SdkError> {
        self.send_raw("GET", "/v1/health", None, None, None).await
    }

    /// Requests daemon unseal over local IPC (`POST /v1/unseal`).
    pub async fn unseal(
        &self,
        shamir_shares: Option<Vec<String>>,
        passphrase: Option<Zeroizing<String>>,
        hardware: bool,
    ) -> Result<serde_json::Value, SdkError> {
        let body = serde_json::json!({
            "shamir_shares": shamir_shares,
            "passphrase": passphrase.as_deref(),
            "hardware": hardware,
        });
        self.send_raw("POST", "/v1/unseal", None, None, Some(&body))
            .await
    }

    /// Seals the running daemon in memory (`POST /v1/seal`).
    pub async fn seal(&self) -> Result<serde_json::Value, SdkError> {
        self.post_json("/v1/seal", None, &serde_json::json!({}))
            .await
    }

    /// Mints a bound single-use step-up MFA token (`POST /v1/auth/step-up`) using a signed
    /// distinct-approver MFA attestation (`approval_mac_hex`).
    pub async fn issue_step_up_with_approval(
        &self,
        action: &str,
        resource: &str,
        approver_principal: &str,
        approval_nonce: &str,
        approval_expires_at_unix: u64,
        approval_mac_hex: &str,
    ) -> Result<Zeroizing<String>, SdkError> {
        let val = self
            .post_json(
                "/v1/auth/step-up",
                None,
                &serde_json::json!({
                    "action": action,
                    "resource": resource,
                    "approver_principal": approver_principal,
                    "approval_nonce": approval_nonce,
                    "approval_expires_at_unix": approval_expires_at_unix,
                    "approval_mac_hex": approval_mac_hex,
                }),
            )
            .await?;
        let tok = val["step_up_token"]
            .as_str()
            .ok_or_else(|| SdkError::Http("missing step_up_token".into()))?;
        Ok(Zeroizing::new(tok.to_string()))
    }

    /// Calls `POST /v1/auth/step-up` without an approval attestation (fails closed on hardened
    /// daemons unless an external MFA verifier approves the request).
    pub async fn issue_step_up(
        &self,
        action: &str,
        resource: &str,
    ) -> Result<Zeroizing<String>, SdkError> {
        let val = self
            .post_json(
                "/v1/auth/step-up",
                None,
                &serde_json::json!({ "action": action, "resource": resource }),
            )
            .await?;
        let tok = val["step_up_token"]
            .as_str()
            .ok_or_else(|| SdkError::Http("missing step_up_token".into()))?;
        Ok(Zeroizing::new(tok.to_string()))
    }

    pub async fn create_key(
        &self,
        alias: &str,
        alg: &str,
        usage: &str,
    ) -> Result<serde_json::Value, SdkError> {
        self.post_json(
            "/v1/keys",
            None,
            &serde_json::json!({ "alias": alias, "alg": alg, "usage": usage }),
        )
        .await
    }

    pub async fn list_keys(&self, search: Option<&str>) -> Result<serde_json::Value, SdkError> {
        let path = match search {
            Some(s) if !s.is_empty() => format!("/v1/keys?search={}", url_encode_query(s)),
            _ => "/v1/keys".to_string(),
        };
        self.get_json(&path, None).await
    }

    pub async fn describe_key(&self, key_ref: &str) -> Result<serde_json::Value, SdkError> {
        let p = Self::encode_segment_path(key_ref)?;
        self.get_json(&format!("/v1/keys/{p}"), None).await
    }

    pub async fn get_public_key(
        &self,
        key_ref: &str,
        version: Option<u32>,
    ) -> Result<serde_json::Value, SdkError> {
        let p = Self::encode_segment_path(key_ref)?;
        let path = match version {
            Some(v) => format!("/v1/keys/{p}/public-key?version={v}"),
            None => format!("/v1/keys/{p}/public-key"),
        };
        self.get_json(&path, None).await
    }

    pub async fn get_usage(&self, key_ref: &str) -> Result<serde_json::Value, SdkError> {
        let p = Self::encode_segment_path(key_ref)?;
        self.get_json(&format!("/v1/keys/{p}/usage"), None).await
    }

    /// Envelope-encrypts a payload via KMS (`POST /v1/encrypt`).
    pub async fn encrypt(
        &self,
        key_ref: &str,
        plaintext: &[u8],
        ctx: &EncryptionContext,
    ) -> Result<Vec<u8>, SdkError> {
        let payload = serde_json::json!({
            "key_ref": key_ref,
            "plaintext_b64": B64.encode(plaintext),
            "encryption_context": ctx.0,
        });
        let val = self.post_json("/v1/encrypt", None, &payload).await?;
        let env_b64 = val["envelope_b64"]
            .as_str()
            .ok_or_else(|| SdkError::Http("missing envelope_b64".into()))?;
        Ok(B64.decode(env_b64)?)
    }

    /// Decrypts a `KmsEnvelopeV1` blob via KMS (`POST /v1/decrypt`).
    pub async fn decrypt(
        &self,
        envelope: &[u8],
        ctx: &EncryptionContext,
    ) -> Result<Zeroizing<Vec<u8>>, SdkError> {
        let payload = serde_json::json!({
            "envelope_b64": B64.encode(envelope),
            "encryption_context": ctx.0,
        });
        let val = self.post_json("/v1/decrypt", None, &payload).await?;
        let pt_b64 = val["plaintext_b64"]
            .as_str()
            .ok_or_else(|| SdkError::Http("missing plaintext_b64".into()))?;
        Ok(Zeroizing::new(B64.decode(pt_b64)?))
    }

    /// Re-encrypts an envelope from source key/context to destination key/context (`POST /v1/re-encrypt`).
    pub async fn re_encrypt(
        &self,
        source_envelope: &[u8],
        source_ctx: &EncryptionContext,
        dest_key_ref: &str,
        dest_ctx: &EncryptionContext,
    ) -> Result<Vec<u8>, SdkError> {
        let val = self
            .post_json(
                "/v1/re-encrypt",
                None,
                &serde_json::json!({
                    "source_envelope_b64": B64.encode(source_envelope),
                    "source_ctx": source_ctx.0,
                    "dest_key_ref": dest_key_ref,
                    "dest_ctx": dest_ctx.0,
                }),
            )
            .await?;
        let env_b64 = val["envelope_b64"]
            .as_str()
            .ok_or_else(|| SdkError::Http("missing envelope_b64".into()))?;
        Ok(B64.decode(env_b64)?)
    }

    /// Requests a 256-bit ephemeral data encryption key (`POST /v1/generate-data-key`).
    pub async fn generate_data_key(
        &self,
        key_ref: &str,
        ctx: &EncryptionContext,
    ) -> Result<(Zeroizing<[u8; 32]>, Vec<u8>), SdkError> {
        let payload = serde_json::json!({
            "key_ref": key_ref,
            "encryption_context": ctx.0,
        });
        let val = self
            .post_json("/v1/generate-data-key", None, &payload)
            .await?;
        let dek_vec = Zeroizing::new(
            B64.decode(
                val["plaintext_dek_b64"]
                    .as_str()
                    .ok_or_else(|| SdkError::Http("missing plaintext_dek_b64".into()))?,
            )?,
        );
        let mut dek = Zeroizing::new([0u8; 32]);
        if dek_vec.len() != 32 {
            return Err(SdkError::Http("DEK length != 32".into()));
        }
        dek.copy_from_slice(dek_vec.as_slice());
        let wrapped = B64.decode(
            val["wrapped_dek_b64"]
                .as_str()
                .ok_or_else(|| SdkError::Http("missing wrapped_dek_b64".into()))?,
        )?;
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
                let (fresh, wrapped) = self.generate_data_key(key_ref, ctx).await?;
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
    ) -> Result<Zeroizing<Vec<u8>>, SdkError> {
        let dek_vec = self.decrypt(wrapped_dek, ctx).await?;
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
        let payload = serde_json::json!({
            "key_ref": key_ref,
            "message_b64": B64.encode(message),
        });
        let val = self
            .post_json_with_stepup("/v1/sign", None, step_up_token, &payload)
            .await?;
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
    }

    pub async fn verify(
        &self,
        key_ref: &str,
        key_version: u32,
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, SdkError> {
        let val = self
            .post_json(
                "/v1/verify",
                None,
                &serde_json::json!({
                    "key_ref": key_ref,
                    "key_version": key_version,
                    "message_b64": B64.encode(message),
                    "signature_b64": B64.encode(signature),
                }),
            )
            .await?;
        val["valid"]
            .as_bool()
            .ok_or_else(|| SdkError::Http("missing valid field".into()))
    }

    pub async fn encapsulate(
        &self,
        key_ref: &str,
    ) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>, u32), SdkError> {
        let val = self
            .post_json(
                "/v1/encapsulate",
                None,
                &serde_json::json!({ "key_ref": key_ref }),
            )
            .await?;
        let ct = B64.decode(
            val["kem_ciphertext_b64"]
                .as_str()
                .ok_or_else(|| SdkError::Http("missing kem_ciphertext_b64".into()))?,
        )?;
        let ss_vec = Zeroizing::new(
            B64.decode(
                val["shared_secret_b64"]
                    .as_str()
                    .ok_or_else(|| SdkError::Http("missing shared_secret_b64".into()))?,
            )?,
        );
        if ss_vec.len() != 32 {
            return Err(SdkError::Http("shared secret length != 32".into()));
        }
        let mut ss = Zeroizing::new([0u8; 32]);
        ss.copy_from_slice(ss_vec.as_slice());
        let ver = val["key_version"]
            .as_u64()
            .and_then(|v| u32::try_from(v).ok())
            .ok_or_else(|| SdkError::Http("missing key_version".into()))?;
        Ok((ct, ss, ver))
    }

    pub async fn decapsulate(
        &self,
        key_ref: &str,
        key_version: u32,
        kem_ciphertext: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, SdkError> {
        let val = self
            .post_json(
                "/v1/decapsulate",
                None,
                &serde_json::json!({
                    "key_ref": key_ref,
                    "key_version": key_version,
                    "kem_ciphertext_b64": B64.encode(kem_ciphertext),
                }),
            )
            .await?;
        let ss_vec = Zeroizing::new(
            B64.decode(
                val["shared_secret_b64"]
                    .as_str()
                    .ok_or_else(|| SdkError::Http("missing shared_secret_b64".into()))?,
            )?,
        );
        if ss_vec.len() != 32 {
            return Err(SdkError::Http("shared secret length != 32".into()));
        }
        let mut ss = Zeroizing::new([0u8; 32]);
        ss.copy_from_slice(ss_vec.as_slice());
        Ok(ss)
    }

    pub async fn hpke_open(
        &self,
        envelope: &[u8],
        ctx: &EncryptionContext,
        psk: Option<(&[u8], &[u8])>,
    ) -> Result<Zeroizing<Vec<u8>>, SdkError> {
        let val = self
            .post_json(
                "/v1/hpke-open",
                None,
                &serde_json::json!({
                    "envelope_b64": B64.encode(envelope),
                    "encryption_context": ctx.0,
                    "psk_b64": psk.map(|(p, _)| B64.encode(p)),
                    "psk_id_b64": psk.map(|(_, id)| B64.encode(id)),
                }),
            )
            .await?;
        let pt_b64 = val["plaintext_b64"]
            .as_str()
            .ok_or_else(|| SdkError::Http("missing plaintext_b64".into()))?;
        Ok(Zeroizing::new(B64.decode(pt_b64)?))
    }

    pub async fn mac_generate(
        &self,
        key_ref: &str,
        message: &[u8],
    ) -> Result<(Vec<u8>, u32), SdkError> {
        let val = self
            .post_json(
                "/v1/mac",
                None,
                &serde_json::json!({
                    "key_ref": key_ref,
                    "message_b64": B64.encode(message),
                }),
            )
            .await?;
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
    }

    pub async fn mac_verify(
        &self,
        key_ref: &str,
        key_version: u32,
        message: &[u8],
        mac: &[u8],
    ) -> Result<bool, SdkError> {
        let val = self
            .post_json(
                "/v1/mac/verify",
                None,
                &serde_json::json!({
                    "key_ref": key_ref,
                    "key_version": key_version,
                    "message_b64": B64.encode(message),
                    "mac_b64": B64.encode(mac),
                }),
            )
            .await?;
        val["valid"]
            .as_bool()
            .ok_or_else(|| SdkError::Http("missing valid field".into()))
    }

    pub async fn derive_key(
        &self,
        key_ref: &str,
        info: &[u8],
        out_len: usize,
    ) -> Result<(Zeroizing<Vec<u8>>, u32), SdkError> {
        let val = self
            .post_json(
                "/v1/derive-key",
                None,
                &serde_json::json!({
                    "key_ref": key_ref,
                    "info_b64": B64.encode(info),
                    "out_len": out_len,
                }),
            )
            .await?;
        let out = Zeroizing::new(
            B64.decode(
                val["derived_key_b64"]
                    .as_str()
                    .ok_or_else(|| SdkError::Http("missing derived_key_b64".into()))?,
            )?,
        );
        let ver = val["key_version"]
            .as_u64()
            .and_then(|v| u32::try_from(v).ok())
            .ok_or_else(|| SdkError::Http("missing key_version".into()))?;
        Ok((out, ver))
    }

    pub async fn rotate_key(
        &self,
        key_ref: &str,
        sample_ciphertext: Option<&[u8]>,
    ) -> Result<serde_json::Value, SdkError> {
        self.post_json(
            "/v1/rotate",
            None,
            &serde_json::json!({
                "key_ref": key_ref,
                "sample_ciphertext_b64": sample_ciphertext.map(|b| B64.encode(b)),
            }),
        )
        .await
    }

    pub async fn update_key_state(
        &self,
        payload: &serde_json::Value,
        step_up_token: Option<&str>,
    ) -> Result<serde_json::Value, SdkError> {
        self.post_json_with_stepup("/v1/key-state", None, step_up_token, payload)
            .await
    }

    pub async fn list_leases(&self) -> Result<serde_json::Value, SdkError> {
        self.get_json("/v1/leases", None).await
    }

    pub async fn revoke_lease(&self, principal: &str) -> Result<serde_json::Value, SdkError> {
        self.post_json(
            "/v1/lease/revoke",
            None,
            &serde_json::json!({ "principal": principal }),
        )
        .await
    }

    pub async fn revoke_lease_hash(
        &self,
        token_hash_hex: &str,
    ) -> Result<serde_json::Value, SdkError> {
        self.post_json(
            "/v1/lease/revoke-hash",
            None,
            &serde_json::json!({ "token_hash_hex": token_hash_hex }),
        )
        .await
    }

    pub async fn backup(&self, output_path: &str) -> Result<serde_json::Value, SdkError> {
        self.post_json(
            "/v1/backup",
            None,
            &serde_json::json!({ "output_path": output_path }),
        )
        .await
    }

    pub async fn policy_list(&self) -> Result<serde_json::Value, SdkError> {
        self.get_json("/v1/policy", None).await
    }

    pub async fn policy_apply(
        &self,
        policies_toml: Vec<String>,
    ) -> Result<serde_json::Value, SdkError> {
        self.post_json(
            "/v1/policy/apply",
            None,
            &serde_json::json!({ "policies_toml": policies_toml }),
        )
        .await
    }

    pub async fn get_pqc_preset(&self) -> Result<serde_json::Value, SdkError> {
        self.get_json("/v1/pqc-preset", None).await
    }

    pub async fn set_pqc_preset(&self, preset: &str) -> Result<serde_json::Value, SdkError> {
        self.put_json(
            "/v1/pqc-preset",
            None,
            &serde_json::json!({ "pqc_preset": preset }),
        )
        .await
    }

    /// Fetches the latest (or specific `version`) KV secret into memory (`GET /v1/kv/{path}`).
    pub async fn kv_get(&self, path: &str) -> Result<Zeroizing<Vec<u8>>, SdkError> {
        self.kv_get_version(path, None).await
    }

    pub async fn kv_get_version(
        &self,
        path: &str,
        version: Option<u32>,
    ) -> Result<Zeroizing<Vec<u8>>, SdkError> {
        let p = Self::encode_segment_path(path)?;
        let uri = match version {
            Some(v) => format!("/v1/kv/{p}?version={v}"),
            None => format!("/v1/kv/{p}"),
        };
        let val = self.get_json(&uri, None).await?;
        let b64 = val["value_b64"]
            .as_str()
            .ok_or_else(|| SdkError::Http("missing value_b64".into()))?;
        Ok(Zeroizing::new(B64.decode(b64)?))
    }

    pub async fn kv_put(&self, path: &str, value: &[u8]) -> Result<serde_json::Value, SdkError> {
        let p = Self::encode_segment_path(path)?;
        let uri = Self::validate_uri_path(&format!("/v1/kv/{p}"))?;
        let body = Bytes::copy_from_slice(value);
        let tok = self.ensure_token().await?;
        match self
            .send_raw_bytes(
                "POST",
                &uri,
                Some(&tok),
                None,
                body.clone(),
                "application/octet-stream",
            )
            .await
        {
            Err(SdkError::Remote { status: 401, .. }) => {
                self.clear_cached_token();
                self.login().await?;
                let retry_tok = self.ensure_token().await?;
                self.send_raw_bytes(
                    "POST",
                    &uri,
                    Some(&retry_tok),
                    None,
                    body,
                    "application/octet-stream",
                )
                .await
            }
            other => other,
        }
    }

    pub async fn kv_list(&self) -> Result<serde_json::Value, SdkError> {
        self.get_json("/v1/kv", None).await
    }

    pub async fn kv_delete(&self, path: &str) -> Result<serde_json::Value, SdkError> {
        let p = Self::encode_segment_path(path)?;
        self.delete_json(&format!("/v1/kv/{p}"), None).await
    }

    pub async fn get_json(
        &self,
        path: &str,
        lease_token: Option<&str>,
    ) -> Result<serde_json::Value, SdkError> {
        self.authed_request("GET", path, lease_token, None, None)
            .await
    }

    pub async fn delete_json(
        &self,
        path: &str,
        lease_token: Option<&str>,
    ) -> Result<serde_json::Value, SdkError> {
        self.authed_request("DELETE", path, lease_token, None, None)
            .await
    }

    pub async fn put_json(
        &self,
        path: &str,
        lease_token: Option<&str>,
        payload: &serde_json::Value,
    ) -> Result<serde_json::Value, SdkError> {
        self.authed_request("PUT", path, lease_token, None, Some(payload))
            .await
    }

    pub async fn post_json(
        &self,
        path: &str,
        lease_token: Option<&str>,
        payload: &serde_json::Value,
    ) -> Result<serde_json::Value, SdkError> {
        self.post_json_with_stepup(path, lease_token, None, payload)
            .await
    }

    pub async fn post_json_with_stepup(
        &self,
        path: &str,
        lease_token: Option<&str>,
        step_up: Option<&str>,
        payload: &serde_json::Value,
    ) -> Result<serde_json::Value, SdkError> {
        self.authed_request("POST", path, lease_token, step_up, Some(payload))
            .await
    }

    async fn send_raw(
        &self,
        method: &str,
        path: &str,
        lease_token: Option<&str>,
        step_up: Option<&str>,
        payload: Option<&serde_json::Value>,
    ) -> Result<serde_json::Value, SdkError> {
        let body_bytes = match payload {
            Some(v) => Bytes::from(serde_json::to_vec(v)?),
            None => Bytes::new(),
        };
        self.send_raw_bytes(
            method,
            path,
            lease_token,
            step_up,
            body_bytes,
            "application/json",
        )
        .await
    }

    #[cfg(unix)]
    #[cfg(unix)]
    async fn send_raw_bytes(
        &self,
        method: &str,
        path: &str,
        lease_token: Option<&str>,
        step_up: Option<&str>,
        body_bytes: Bytes,
        content_type: &'static str,
    ) -> Result<serde_json::Value, SdkError> {
        // PERF-06: reuse pooled keep-alive HTTP/1.1 connection if still ready.
        let reused_sender = {
            let mut pool = self.unix_pool.lock().await;
            let mut picked = None;
            while let Some(cand) = pool.pop() {
                if !cand.is_closed() {
                    picked = Some(cand);
                    break;
                }
            }
            picked
        };
        if let Some(mut sender) = reused_sender {
            match self
                .send_on_sender(
                    &mut sender,
                    method,
                    path,
                    lease_token,
                    step_up,
                    body_bytes.clone(),
                    content_type,
                )
                .await
            {
                Ok(val) => {
                    if !sender.is_closed() {
                        let mut pool = self.unix_pool.lock().await;
                        if pool.len() < 8 {
                            pool.push(sender);
                        }
                    }
                    return Ok(val);
                }
                Err(SdkError::Remote { status, body }) => {
                    if !sender.is_closed() {
                        let mut pool = self.unix_pool.lock().await;
                        if pool.len() < 8 {
                            pool.push(sender);
                        }
                    }
                    return Err(SdkError::Remote { status, body });
                }
                Err(_) => {
                    // Connection died mid-reuse; fall through and open a fresh socket.
                }
            }
        }

        let stream = tokio::time::timeout(
            self.connect_timeout,
            tokio::net::UnixStream::connect(&self.socket_path),
        )
        .await
        .map_err(|_| SdkError::Timeout)??;

        let io = TokioIo::new(stream);
        let (mut sender, conn) = tokio::time::timeout(
            self.connect_timeout,
            hyper::client::conn::http1::handshake(io),
        )
        .await
        .map_err(|_| SdkError::Timeout)?
        .map_err(|e| SdkError::Http(e.to_string()))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let res = self
            .send_on_sender(
                &mut sender,
                method,
                path,
                lease_token,
                step_up,
                body_bytes,
                content_type,
            )
            .await;
        if !sender.is_closed() {
            let mut pool = self.unix_pool.lock().await;
            if pool.len() < 8 {
                pool.push(sender);
            }
        }
        res
    }

    #[cfg(target_os = "windows")]
    async fn send_raw_bytes(
        &self,
        method: &str,
        path: &str,
        lease_token: Option<&str>,
        step_up: Option<&str>,
        body_bytes: Bytes,
        content_type: &'static str,
    ) -> Result<serde_json::Value, SdkError> {
        let pipe_name = self.socket_path.to_string_lossy().to_string();
        let deadline = Instant::now() + self.connect_timeout;
        let mut backoff = Duration::from_millis(1);
        let client = loop {
            match tokio::net::windows::named_pipe::ClientOptions::new().open(&pipe_name) {
                Ok(c) => break c,
                Err(e) if e.raw_os_error() == Some(231) && Instant::now() < deadline => {
                    // ERROR_PIPE_BUSY (231): exponential backoff up to 25 ms.
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(Duration::from_millis(25));
                }
                Err(e) => return Err(SdkError::Io(e)),
            }
        };
        let io = TokioIo::new(client);
        let (mut sender, conn) = tokio::time::timeout(
            self.connect_timeout,
            hyper::client::conn::http1::handshake(io),
        )
        .await
        .map_err(|_| SdkError::Timeout)?
        .map_err(|e| SdkError::Http(e.to_string()))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        self.send_on_sender(
            &mut sender,
            method,
            path,
            lease_token,
            step_up,
            body_bytes,
            content_type,
        )
        .await
    }

    #[cfg(not(any(unix, target_os = "windows")))]
    async fn send_raw_bytes(
        &self,
        _method: &str,
        _path: &str,
        _lease_token: Option<&str>,
        _step_up: Option<&str>,
        _body_bytes: Bytes,
        _content_type: &'static str,
    ) -> Result<serde_json::Value, SdkError> {
        Err(SdkError::Http("unsupported platform IPC transport".into()))
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_on_sender(
        &self,
        sender: &mut hyper::client::conn::http1::SendRequest<Full<Bytes>>,
        method: &str,
        path: &str,
        lease_token: Option<&str>,
        step_up: Option<&str>,
        body_bytes: Bytes,
        content_type: &'static str,
    ) -> Result<serde_json::Value, SdkError> {
        let mut builder = hyper::Request::builder()
            .method(method)
            .uri(path)
            .header("host", "localhost")
            .header("content-type", content_type)
            .header("x-kms-trace-id", Uuid::new_v4().to_string());
        if let Some(tok) = lease_token {
            builder = builder.header("x-kms-lease-token", tok);
        }
        if let Some(su) = step_up {
            builder = builder.header("x-kms-stepup-token", su);
        }
        let req = builder
            .body(Full::new(body_bytes))
            .map_err(|e| SdkError::Http(e.to_string()))?;

        // PERF-22: single overall deadline covering request send + full body read.
        let deadline = tokio::time::Instant::now() + self.request_timeout;
        let resp = tokio::time::timeout_at(deadline, sender.send_request(req))
            .await
            .map_err(|_| SdkError::Timeout)?
            .map_err(|e| SdkError::Http(e.to_string()))?;
        let status = resp.status();
        let mut collected = Zeroizing::new(Vec::new());
        let mut body = resp.into_body();
        while let Some(frame) = tokio::time::timeout_at(deadline, body.frame())
            .await
            .map_err(|_| SdkError::Timeout)?
        {
            let frame = frame.map_err(|e| SdkError::Http(e.to_string()))?;
            if let Ok(data) = frame.into_data() {
                if collected.len().saturating_add(data.len()) > MAX_RESPONSE_BYTES {
                    return Err(SdkError::Http("response exceeded 1 MiB cap".into()));
                }
                collected.extend_from_slice(&data);
            }
        }
        if !status.is_success() {
            return Err(SdkError::Remote {
                status: status.as_u16(),
                body: String::from_utf8_lossy(&collected).to_string(),
            });
        }
        Ok(serde_json::from_slice(&collected)?)
    }
}

fn dek_cache_key(key_ref: &str, ctx: &EncryptionContext) -> Result<[u8; 48], SdkError> {
    let mut buf = Vec::with_capacity(key_ref.len() + 64);
    buf.extend_from_slice(&(key_ref.len() as u64).to_be_bytes());
    buf.extend_from_slice(key_ref.as_bytes());
    buf.extend_from_slice(&ctx.canonical_bytes()?);
    Ok(sha384(&buf))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_output_redacts_cached_lease_token() -> Result<(), Box<dyn std::error::Error>> {
        let client = KmsClient::with_socket(PathBuf::from("/tmp/fake.sock"));
        {
            let mut g = client.lease.lock().map_err(|_| "lock poisoned")?;
            *g = Some(CachedLease {
                token: Zeroizing::new("rkmst_super_secret_token_value_123456".into()),
                expires_at_unix: kms_os::unix_now_secs() + 600,
            });
        }
        let dbg = format!("{client:?}");
        assert!(!dbg.contains("rkmst_super_secret_token_value_123456"));
        assert!(dbg.contains("[REDACTED]"));
        Ok(())
    }

    #[test]
    fn zero_expiry_is_treated_as_expired_not_immortal() -> Result<(), Box<dyn std::error::Error>> {
        let client = KmsClient::with_socket(PathBuf::from("/tmp/fake.sock"));
        {
            let mut g = client.lease.lock().map_err(|_| "lock poisoned")?;
            *g = Some(CachedLease {
                token: Zeroizing::new("rkmst_old".into()),
                expires_at_unix: 0,
            });
        }
        assert!(client.current_valid_token()?.is_none());
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn single_flight_login_deduplicates_concurrent_expiry()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let sock = std::env::temp_dir().join(format!("rust-kms-sdk-test-{}.sock", Uuid::new_v4()));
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
            assert_eq!(tok.as_str(), "rkmst_tok123");
        }
        assert_eq!(login_hits.load(Ordering::SeqCst), 1);
        srv.abort();
        let _ = std::fs::remove_file(&sock);
        Ok(())
    }
}
