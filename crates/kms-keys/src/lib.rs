//! Key hierarchy, immediate ACID version state machine, aliases, reverse usage index, and verified rotation.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{Duration, Instant};

use dashmap::DashMap;
use kms_core::serde_zeroizing::SecretBuffer;
use kms_core::{
    AlgId, CoreError, EncryptionContext, KmsEnvelopeV1, StoredKemSecret, StoredSigningSecret,
    ct_eq, fill_random, generate_kem_keypair, generate_signing_keypair, hkdf_sha384_derive,
    hmac_sha384, hmac_sha384_verify, hmac_sha512, hmac_sha512_verify, hpke_open_secret,
    kem_decapsulate_secret, kem_encapsulate_public, open_aes128_legacy_envelope,
    open_direct_envelope, seal_aes128_legacy_envelope, seal_direct_envelope, sha384, sign_message,
    sp800_108_counter_kdf_sha384, verify_signature,
};
use kms_policy::{AlgCheck, CryptoOpKind, PqcPreset, evaluate_algorithm, validate_resource_path};
use kms_store::store::xor_digest_into;
use kms_store::{
    KmsStore, StoreError, T_ALIASES, T_KEY_VERSION_META, T_KEY_VERSIONS, T_KEYS, T_PUBLIC_KEYS,
    T_USAGE_INDEX, encode_usage_key, encode_uuid_version_key,
};
use redb::{Durability, ReadTransaction, ReadableDatabase, ReadableTable, WriteTransaction};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;
use zeroize::Zeroizing;

mod history;
mod lifecycle_purge;

pub use history::UsagePosition;
pub use lifecycle_purge::PurgeReceipt;

/// Default scheduled soft-deletion window (14 days, allowed 7..=30 days).
pub const DEFAULT_DELETION_WINDOW_SECS: u64 = 14 * 24 * 3600;
pub const MIN_DELETION_WINDOW_SECS: u64 = 7 * 24 * 3600;
pub const MAX_DELETION_WINDOW_SECS: u64 = 30 * 24 * 3600;
/// Default cooldown blocking deletion of recently used keys (7 days).
pub const DEFAULT_USAGE_COOLDOWN_SECS: u64 = 7 * 24 * 3600;
/// Default sliding-window rate limit for `ca-signing` and `release-signing` keys.
pub const DEFAULT_SIGNING_RATE_LIMIT: usize = 10;
/// Default sliding-window duration for `ca-signing` and `release-signing` rate limiting.
pub const DEFAULT_SIGNING_RATE_WINDOW_SECS: u64 = 60;
/// An internal usage-index row summarizing all principals of one version.
const VERSION_USAGE_PRINCIPAL: &str = "";
/// Covers the encoded provider key material, public key and verification canary.
const MAX_KEY_VERSION_BYTES: usize = 64 * 1024;

/// KDF algorithm selector for `POST /v1/derive-key` (`COMP-08`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DeriveKdf {
    #[default]
    HkdfSha384,
    #[serde(alias = "sp800-108r1", alias = "SP800-108r1")]
    Sp800108CounterSha384,
}

fn preset_to_u8(p: PqcPreset) -> u8 {
    match p {
        PqcPreset::PqStrict => 0,
        PqcPreset::PqHybrid => 1,
        PqcPreset::Cnsa2 => 2,
        PqcPreset::AuditWarn => 3,
    }
}

fn preset_from_u8(v: u8) -> PqcPreset {
    match v {
        0 => PqcPreset::PqStrict,
        1 => PqcPreset::PqHybrid,
        3 => PqcPreset::AuditWarn,
        _ => PqcPreset::Cnsa2,
    }
}

/// Strict key-version lifecycle states committed in single ACID `redb` transactions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyVersionState {
    Creating,
    Enabled,
    RetiredDecryptOnly,
    Disabled,
    PendingDeletion,
    Destroyed,
}

impl KeyVersionState {
    pub fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Creating, Self::Enabled | Self::Destroyed)
                | (Self::Enabled, Self::RetiredDecryptOnly | Self::Disabled)
                | (Self::RetiredDecryptOnly, Self::Enabled | Self::Disabled)
                | (
                    Self::Disabled,
                    Self::Enabled | Self::RetiredDecryptOnly | Self::PendingDeletion
                )
                | (Self::PendingDeletion, Self::Disabled | Self::Destroyed)
        )
    }

    pub fn allows_encrypt_or_sign(self) -> bool {
        self == Self::Enabled
    }

    pub fn allows_decrypt_or_verify(self) -> bool {
        matches!(self, Self::Enabled | Self::RetiredDecryptOnly)
    }
}

/// Logical key usage profile enforcing creation & runtime constraints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KeyUsage {
    EncryptDecrypt,
    Kem,
    SignVerify,
    Mac,
    CaSigning,
    ReleaseSigning,
}

/// Managed key requests whose eligibility can be checked before spending approval.
#[derive(Debug, Clone, Copy)]
pub enum KeyOperation {
    Encrypt,
    Decrypt(AlgId),
    Verify,
    Encapsulate,
    Decapsulate(usize),
    HpkeOpen(AlgId),
    GenerateMac,
    VerifyMac,
    Derive,
}

/// Stored metadata for a logical KMS key (`T_KEYS`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyRecord {
    pub key_uuid: Uuid,
    pub alias: String,
    pub alg_id: AlgId,
    pub usage: KeyUsage,
    pub active_version: u32,
    pub created_at_unix: u64,
    pub step_up_required: bool,
}

/// Lightweight key metadata summary (loaded from `T_KEYS` without touching secret material).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeySummary {
    pub key_uuid: Uuid,
    pub alias: String,
    pub alg_id: AlgId,
    pub usage: KeyUsage,
    pub active_version: u32,
    pub step_up_required: bool,
}

/// Per-version metadata persisted separately from the logical key.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyVersionMeta {
    pub version: u32,
    pub state: KeyVersionState,
    pub created_at_unix: u64,
    pub deletion_deadline_unix: Option<u64>,
    pub raw_public_key_sha384: Option<String>,
}

/// Secret material persisted encrypted inside `T_KEY_VERSIONS`.
#[derive(Serialize, Deserialize)]
enum KeyMaterialPayload {
    Symmetric(#[serde(with = "kms_core::serde_zeroizing")] Zeroizing<Vec<u8>>),
    Kem(StoredKemSecret),
    Signing(StoredSigningSecret),
    Mac(#[serde(with = "kms_core::serde_zeroizing")] Zeroizing<Vec<u8>>),
}

impl std::fmt::Debug for KeyMaterialPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KeyMaterialPayload([REDACTED])")
    }
}

#[derive(Serialize, Deserialize)]
struct KeyVersionRecord {
    alg_id: AlgId,
    material: KeyMaterialPayload,
    #[serde(skip_serializing_if = "Option::is_none")]
    canary: Option<VersionCanary>,
}

impl KeyVersionRecord {
    fn encode(&self) -> Result<SecretBuffer, serde_json::Error> {
        let mut encoded = SecretBuffer::new(MAX_KEY_VERSION_BYTES);
        serde_json::to_writer(&mut encoded, self)?;
        Ok(encoded)
    }
}

#[derive(Serialize, Deserialize)]
struct VersionCanary {
    blob: Vec<u8>,
    #[serde(with = "kms_core::serde_zeroizing::bytes48")]
    digest: [u8; 48],
}

type VersionTable<'txn> = redb::Table<'txn, (&'static [u8; 16], u32), &'static [u8]>;

/// Reverse usage index record (`T_USAGE_INDEX`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UsageEntry {
    pub key_uuid: Uuid,
    pub version: u32,
    pub principal: String,
    pub op_count: u64,
    pub last_used_unix: u64,
}

/// Returned public-key descriptor (never contains private material).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublicKeyInfo {
    pub key_uuid: Uuid,
    pub alias: String,
    pub version: u32,
    pub alg_id: AlgId,
    pub public_key: Vec<u8>,
    pub raw_public_key_sha384: String,
}

/// Outcome tuple aliases for concise clippy-clean signatures.
pub type EncapOutput = (Vec<u8>, kms_os::LockedBuf<32>, u32, Option<&'static str>);
pub type SignOutput = (Vec<u8>, u32, KeyRecord, Option<&'static str>);
pub type MacOutput = (Vec<u8>, u32, Option<&'static str>);
pub type DecryptOutput = (Zeroizing<Vec<u8>>, KeyRecord, Option<&'static str>);
pub type DataKeyOutput = (Zeroizing<[u8; 32]>, KmsEnvelopeV1, Option<&'static str>);
pub type DeriveOutput = (Zeroizing<Vec<u8>>, u32, Option<&'static str>);
pub type ReEncryptCheckedOutput = (
    KeyRecord,
    KmsEnvelopeV1,
    Option<&'static str>,
    Option<&'static str>,
);

/// Errors returned by key lifecycle and crypto dispatch operations.
#[derive(Debug, Error)]
pub enum KeyError {
    #[error("key `{0}` not found")]
    NotFound(String),

    #[error("key alias `{0}` already exists")]
    AlreadyExists(String),

    #[error("invalid key path: {0}")]
    InvalidPath(String),

    #[error("invalid key state transition from {from:?} to {to:?}")]
    InvalidTransition {
        from: KeyVersionState,
        to: KeyVersionState,
    },

    #[error("key version {version} is in state {state:?} and refuses `{op}`")]
    StateDenied {
        version: u32,
        state: KeyVersionState,
        op: &'static str,
    },

    #[error(
        "cannot transition active version `{alias}:v{version}` to {target:?} without explicit allow_active override"
    )]
    ActiveVersionDenied {
        alias: String,
        version: u32,
        target: KeyVersionState,
    },

    #[error("key `{0}` is in active use within cooldown window; pass force_with_approval")]
    KeyInActiveUse(String),

    #[error("key `{alias}:v{version}` deletion window is still active until unix {deadline_unix}")]
    DeletionWindowActive {
        alias: String,
        version: u32,
        deadline_unix: u64,
    },

    #[error(
        "deletion_window_secs {0} is outside allowed range {MIN_DELETION_WINDOW_SECS}..={MAX_DELETION_WINDOW_SECS}"
    )]
    InvalidDeletionWindow(u64),

    #[error("rate limit exceeded for key `{alias}` ({limit} ops per {window_secs}s)")]
    RateLimited {
        alias: String,
        limit: usize,
        window_secs: u64,
    },

    #[error("policy preset denied algorithm: {0}")]
    PqcDenied(String),

    #[error("invalid usage profile for algorithm: {0}")]
    UsageMismatch(String),

    #[error("rotation verification failed: {0}")]
    RotationVerifyFailed(String),

    #[error("active key version changed from v{expected} to v{actual}")]
    ActiveVersionChanged { expected: u32, actual: u32 },

    #[error("crypto error: {0}")]
    Crypto(#[from] CoreError),

    #[error("store error: {0}")]
    Store(#[from] StoreError),

    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),

    #[error("redb error: {0}")]
    Redb(String),

    #[error("key lifecycle lock poisoned")]
    LifecycleLockPoisoned,

    #[error("key usage requires a principal")]
    UsagePrincipalRequired,
}

fn checked_key_32(raw: &[u8]) -> Result<Zeroizing<[u8; 32]>, KeyError> {
    if raw.len() != 32 {
        return Err(KeyError::Crypto(CoreError::InvalidLength {
            expected: 32,
            got: raw.len(),
        }));
    }
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(raw);
    Ok(key)
}

fn checked_key_16(raw: &[u8]) -> Result<Zeroizing<[u8; 16]>, KeyError> {
    if raw.len() != 16 {
        return Err(KeyError::Crypto(CoreError::InvalidLength {
            expected: 16,
            got: raw.len(),
        }));
    }
    let mut key = Zeroizing::new([0u8; 16]);
    key.copy_from_slice(raw);
    Ok(key)
}

fn canary_bound_message(key_uuid: Uuid, version: u32, nonce_msg: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(16 + 4 + nonce_msg.len());
    buf.extend_from_slice(key_uuid.as_bytes());
    buf.extend_from_slice(&version.to_be_bytes());
    buf.extend_from_slice(nonce_msg);
    buf
}

#[derive(Debug, Default)]
struct SigningWindow {
    completed: VecDeque<Instant>,
    pending: usize,
}

impl SigningWindow {
    fn prune(&mut self, now: Instant) {
        let duration = Duration::from_secs(DEFAULT_SIGNING_RATE_WINDOW_SECS);
        while self
            .completed
            .front()
            .is_some_and(|ts| now.saturating_duration_since(*ts) >= duration)
        {
            self.completed.pop_front();
        }
    }
}

/// Counts against the live signing limit until signing finishes or the request is abandoned.
#[derive(Debug)]
pub struct SigningReservation {
    windows: Arc<DashMap<Uuid, SigningWindow>>,
    key_uuid: Uuid,
    tracked: bool,
    signed: bool,
}

impl Drop for SigningReservation {
    fn drop(&mut self) {
        if self.tracked
            && let Some(mut window) = self.windows.get_mut(&self.key_uuid)
        {
            window.pending -= 1;
            if self.signed {
                window.completed.push_back(Instant::now());
            }
        }
    }
}

/// Key manager coordinating durable lifecycle, PQC presets, usage recording, and rate limits.
///
/// Share one manager per live store so all managed key use and lifecycle writes are ordered together.
#[derive(Debug)]
pub struct KeyManager {
    store: Arc<KmsStore>,
    preset: AtomicU8,
    /// Monotonic sliding-window timestamps for `ca-signing` and `release-signing` keys.
    signing_rate_windows: Arc<DashMap<Uuid, SigningWindow>>,
    /// Covers eligibility, material use, and usage recording on the read side, and
    /// lifecycle commits on the write side. Acquire before the redb writer.
    lifecycle: RwLock<()>,
    purge_cursor: Mutex<Option<(Uuid, u32)>>,
    usage_cooldown_secs: u64,
}

impl KeyManager {
    pub fn new(store: Arc<KmsStore>, preset: PqcPreset) -> Self {
        Self {
            store,
            preset: AtomicU8::new(preset_to_u8(preset)),
            signing_rate_windows: Arc::new(DashMap::new()),
            lifecycle: RwLock::new(()),
            purge_cursor: Mutex::new(None),
            usage_cooldown_secs: DEFAULT_USAGE_COOLDOWN_SECS,
        }
    }

    pub fn with_usage_cooldown(mut self, secs: u64) -> Self {
        self.usage_cooldown_secs = secs;
        self
    }

    fn usage_history_cooling_down(&self, now: u64) -> bool {
        let since = self.store.usage_history_since_unix();
        since != 0 && now.saturating_sub(since) < self.usage_cooldown_secs
    }

    pub fn pqc_preset(&self) -> PqcPreset {
        preset_from_u8(self.preset.load(Ordering::Acquire))
    }

    pub fn set_pqc_preset(&self, preset: PqcPreset) {
        self.preset.store(preset_to_u8(preset), Ordering::Release);
    }

    fn lifecycle_read(&self) -> Result<RwLockReadGuard<'_, ()>, KeyError> {
        let guard = self
            .lifecycle
            .read()
            .map_err(|_| KeyError::LifecycleLockPoisoned)?;
        // A waiter behind an ambiguous commit must fail until the store is reopened.
        if self.store.needs_reopen() {
            return Err(StoreError::OutcomeUnknown.into());
        }
        Ok(guard)
    }

    fn lifecycle_write(&self) -> Result<RwLockWriteGuard<'_, ()>, KeyError> {
        self.lifecycle
            .write()
            .map_err(|_| KeyError::LifecycleLockPoisoned)
    }

    fn check_alg_policy(
        &self,
        alg_id: AlgId,
        op: CryptoOpKind,
    ) -> Result<Option<&'static str>, KeyError> {
        match evaluate_algorithm(self.pqc_preset(), alg_id, op) {
            AlgCheck::Allow => Ok(None),
            AlgCheck::AllowWithWarning(w) => Ok(Some(w)),
            AlgCheck::Deny(msg) => Err(KeyError::PqcDenied(msg)),
        }
    }

    pub fn check_operation(
        &self,
        key_ref: &str,
        version: Option<u32>,
        operation: KeyOperation,
    ) -> Result<(), KeyError> {
        let _lifecycle = self.lifecycle_read()?;
        let record = self.get_key_by_ref(key_ref)?;
        let alg = record.alg_id;
        let (supported, producing, op) = match operation {
            KeyOperation::Encrypt => (alg.is_symmetric(), true, "encrypt"),
            KeyOperation::Decrypt(expected) => {
                (alg.is_symmetric() && alg == expected, false, "decrypt")
            }
            KeyOperation::Verify => (alg.is_signature(), false, "verify"),
            KeyOperation::Encapsulate => (alg.is_kem(), true, "encapsulate"),
            KeyOperation::Decapsulate(_) => (alg.is_kem(), false, "decapsulate"),
            KeyOperation::HpkeOpen(expected) => {
                (alg.is_kem() && alg == expected, false, "hpke_open")
            }
            KeyOperation::GenerateMac => (alg.is_mac(), true, "mac_generate"),
            KeyOperation::VerifyMac => (alg.is_mac(), false, "mac_verify"),
            KeyOperation::Derive => (alg.is_symmetric() || alg.is_mac(), true, "derive_key"),
        };
        if !supported {
            return Err(KeyError::UsageMismatch(format!(
                "key algorithm cannot {op}"
            )));
        }
        if let KeyOperation::Decapsulate(length) = operation {
            kms_core::kem::validate_kem_ciphertext_len(alg, length)?;
        }
        let version = version.unwrap_or(record.active_version);
        let state = self.version_state(&record, version)?;
        let (eligible, kind) = if producing {
            (state.allows_encrypt_or_sign(), CryptoOpKind::EncryptOrSign)
        } else {
            (
                state.allows_decrypt_or_verify(),
                CryptoOpKind::DecryptOrVerify,
            )
        };
        if !eligible {
            return Err(KeyError::StateDenied { version, state, op });
        }
        self.check_alg_policy(alg, kind)?;
        Ok(())
    }

    pub fn check_create_key(
        &self,
        alias: &str,
        alg: AlgId,
        usage: KeyUsage,
    ) -> Result<(), KeyError> {
        validate_resource_path(alias).map_err(|error| KeyError::InvalidPath(error.to_string()))?;
        Self::validate_usage_profile(alg, usage)?;
        self.check_alg_policy(alg, CryptoOpKind::CreateKey)?;
        let read = self.store.db().begin_read().map_err(StoreError::from)?;
        if self.resolve_alias_opt(&read, alias)?.is_some() {
            return Err(KeyError::AlreadyExists(alias.to_string()));
        }
        Ok(())
    }

    /// Validate the current signing key and reserve capacity before awaiting approval.
    pub fn prepare_signing(
        &self,
        key_ref: &str,
    ) -> Result<(KeySummary, SigningReservation), KeyError> {
        let _lifecycle = self.lifecycle_read()?;
        let record = self.get_key_by_ref(key_ref)?;
        self.check_signing_key(&record)?;
        let reservation = self.reserve_signing(&record)?;
        let summary = KeySummary {
            key_uuid: record.key_uuid,
            alias: record.alias,
            alg_id: record.alg_id,
            usage: record.usage,
            active_version: record.active_version,
            step_up_required: record.step_up_required,
        };
        Ok((summary, reservation))
    }

    fn reserve_signing(&self, record: &KeyRecord) -> Result<SigningReservation, KeyError> {
        let tracked = matches!(record.usage, KeyUsage::CaSigning | KeyUsage::ReleaseSigning);
        if tracked {
            let mut window = self
                .signing_rate_windows
                .entry(record.key_uuid)
                .or_default();
            window.prune(Instant::now());
            if window.pending + window.completed.len() >= DEFAULT_SIGNING_RATE_LIMIT {
                return Err(KeyError::RateLimited {
                    alias: record.alias.clone(),
                    limit: DEFAULT_SIGNING_RATE_LIMIT,
                    window_secs: DEFAULT_SIGNING_RATE_WINDOW_SECS,
                });
            }
            window.pending += 1;
        }
        Ok(SigningReservation {
            windows: self.signing_rate_windows.clone(),
            key_uuid: record.key_uuid,
            tracked,
            signed: false,
        })
    }

    pub fn prune_signing_rate_windows(&self) {
        let now = Instant::now();
        self.signing_rate_windows.retain(|_, window| {
            window.prune(now);
            window.pending != 0 || !window.completed.is_empty()
        });
    }

    fn record_usage(&self, versions: &[(Uuid, u32)], principal: &str) -> Result<(), KeyError> {
        if principal == VERSION_USAGE_PRINCIPAL {
            return Err(KeyError::UsagePrincipalRequired);
        }
        let now = kms_os::unix_now_secs();
        let mut txn = self.store.db().begin_write().map_err(StoreError::from)?;
        txn.set_durability(Durability::Immediate)
            .map_err(StoreError::from)?;
        let mut delta = [0; 48];
        {
            let mut table = txn.open_table(T_USAGE_INDEX).map_err(StoreError::from)?;
            for &(key_uuid, version) in versions {
                for principal in [principal, VERSION_USAGE_PRINCIPAL] {
                    let digest = sha384(principal.as_bytes());
                    let key = (key_uuid.as_bytes(), version, &digest);
                    let encoded = encode_usage_key(key.0, key.1, key.2);
                    let mut usage =
                        if let Some(previous) = table.get(key).map_err(StoreError::from)? {
                            xor_digest_into(
                                &mut delta,
                                &self
                                    .store
                                    .row_mac("usage_index", &encoded, previous.value()),
                            );
                            let bytes =
                                self.store
                                    .open_value("usage_index", &encoded, previous.value())?;
                            let entry: UsageEntry = serde_json::from_slice(bytes.as_slice())?;
                            if entry.key_uuid != key_uuid
                                || entry.version != version
                                || entry.principal != principal
                            {
                                return Err(StoreError::StateRootMismatch.into());
                            }
                            entry
                        } else {
                            UsageEntry {
                                key_uuid,
                                version,
                                principal: principal.to_owned(),
                                op_count: 0,
                                last_used_unix: 0,
                            }
                        };
                    usage.op_count = usage.op_count.saturating_add(1);
                    usage.last_used_unix = usage.last_used_unix.max(now);
                    let record = self.store.seal_value(
                        "usage_index",
                        &encoded,
                        &serde_json::to_vec(&usage)?,
                    )?;
                    xor_digest_into(
                        &mut delta,
                        &self.store.row_mac("usage_index", &encoded, &record),
                    );
                    table
                        .insert(key, record.as_slice())
                        .map_err(StoreError::from)?;
                }
            }
        }
        self.store.commit_write_txn(txn, Some(delta))?;
        Ok(())
    }

    fn version_usage_cooling_down(
        &self,
        txn: &WriteTransaction,
        uuid: Uuid,
        version: u32,
        now: u64,
    ) -> Result<bool, KeyError> {
        let table = txn.open_table(T_USAGE_INDEX).map_err(StoreError::from)?;
        let digest = sha384(VERSION_USAGE_PRINCIPAL.as_bytes());
        let key = (uuid.as_bytes(), version, &digest);
        let Some(row) = table.get(key).map_err(StoreError::from)? else {
            return Ok(false);
        };
        let encoded = encode_usage_key(key.0, key.1, key.2);
        let bytes = self
            .store
            .open_value("usage_index", &encoded, row.value())?;
        let usage: UsageEntry = serde_json::from_slice(bytes.as_slice())?;
        if usage.key_uuid != uuid
            || usage.version != version
            || usage.principal != VERSION_USAGE_PRINCIPAL
        {
            return Err(StoreError::StateRootMismatch.into());
        }
        Ok(now.saturating_sub(usage.last_used_unix) < self.usage_cooldown_secs)
    }

    /// Generates private material and, for asymmetric keys, the authenticated public row.
    fn generate_version_record(
        store: &KmsStore,
        alg_id: AlgId,
        key_uuid: Uuid,
        version: u32,
    ) -> Result<(KeyVersionRecord, Option<Vec<u8>>), KeyError> {
        if alg_id.is_signature() {
            let signing = generate_signing_keypair(alg_id)?;
            let public = signing.public_key.clone();
            return Ok((
                KeyVersionRecord {
                    alg_id,
                    material: KeyMaterialPayload::Signing(signing),
                    canary: None,
                },
                Some(public),
            ));
        }
        let mut canary = Zeroizing::new([0u8; 32]);
        fill_random(canary.as_mut())?;
        let canary_digest = sha384(canary.as_slice());

        let (material, canary_blob, public_key) = match alg_id {
            AlgId::Aes256Gcm => {
                let mut raw = Zeroizing::new([0u8; 32]);
                fill_random(raw.as_mut())?;
                store.consume_aes_gcm_invocation(raw.as_slice())?;
                let env = seal_direct_envelope(
                    &raw,
                    key_uuid,
                    version,
                    canary.as_slice(),
                    &EncryptionContext::new().insert("__canary__", "1"),
                )?;
                (
                    KeyMaterialPayload::Symmetric(Zeroizing::new(raw.to_vec())),
                    env.encode()?,
                    None,
                )
            }
            AlgId::Aes128GcmLegacy => {
                let mut raw = Zeroizing::new([0u8; 16]);
                fill_random(raw.as_mut())?;
                store.consume_aes_gcm_invocation(raw.as_slice())?;
                let env = seal_aes128_legacy_envelope(
                    &raw,
                    key_uuid,
                    version,
                    canary.as_slice(),
                    &EncryptionContext::new().insert("__canary__", "1"),
                )?;
                (
                    KeyMaterialPayload::Symmetric(Zeroizing::new(raw.to_vec())),
                    env.encode()?,
                    None,
                )
            }
            a if a.is_kem() => {
                let kem_sk = generate_kem_keypair(a)?;
                let pk = kem_sk.public_key_bytes();
                let env = kms_core::hpke_seal_to_public(
                    a,
                    &pk,
                    key_uuid,
                    version,
                    canary.as_slice(),
                    &EncryptionContext::new().insert("__canary__", "1"),
                    None,
                )?;
                (KeyMaterialPayload::Kem(kem_sk), env.encode()?, Some(pk))
            }
            AlgId::HmacSha384 | AlgId::HmacSha512 => {
                let mut raw = Zeroizing::new([0u8; 48]);
                fill_random(raw.as_mut())?;
                let bound = canary_bound_message(key_uuid, version, canary.as_slice());
                let tag = if alg_id == AlgId::HmacSha384 {
                    hmac_sha384(raw.as_slice(), &bound).to_vec()
                } else {
                    hmac_sha512(raw.as_slice(), &bound).to_vec()
                };
                let mut bundle = Vec::with_capacity(32 + tag.len());
                bundle.extend_from_slice(canary.as_slice());
                bundle.extend_from_slice(&tag);
                (
                    KeyMaterialPayload::Mac(Zeroizing::new(raw.to_vec())),
                    bundle,
                    None,
                )
            }
            other => {
                return Err(KeyError::UsageMismatch(format!(
                    "unsupported algorithm {other:?}"
                )));
            }
        };

        Ok((
            KeyVersionRecord {
                alg_id,
                material,
                canary: Some(VersionCanary {
                    blob: canary_blob,
                    digest: canary_digest,
                }),
            },
            public_key,
        ))
    }

    fn verify_version_material(
        ver: &KeyVersionRecord,
        alg_id: AlgId,
        key_uuid: Uuid,
        version: u32,
        public_key: Option<&[u8]>,
    ) -> Result<(), KeyError> {
        if ver.alg_id != alg_id
            || matches!(&ver.material, KeyMaterialPayload::Signing(_)) != alg_id.is_signature()
        {
            return Err(KeyError::RotationVerifyFailed(
                "version algorithm mismatch".into(),
            ));
        }
        if let KeyMaterialPayload::Signing(secret) = &ver.material {
            let public_key = public_key.ok_or_else(|| {
                KeyError::RotationVerifyFailed("missing signing public key".into())
            })?;
            if secret.alg_id != alg_id || ver.canary.is_some() {
                return Err(KeyError::RotationVerifyFailed(
                    "invalid signing version metadata".into(),
                ));
            }
            const DOMAIN: &[u8] = b"rust-kms-signing-key-check-v1\0";
            let mut nonce = [0; 32];
            fill_random(&mut nonce)?;
            let mut challenge = Vec::with_capacity(DOMAIN.len() + 16 + 4 + nonce.len());
            challenge.extend_from_slice(DOMAIN);
            challenge.extend_from_slice(key_uuid.as_bytes());
            challenge.extend_from_slice(&version.to_be_bytes());
            challenge.extend_from_slice(&nonce);
            let signature = sign_message(secret, &challenge)?;
            if !verify_signature(alg_id, public_key, &challenge, &signature)? {
                return Err(KeyError::RotationVerifyFailed(
                    "signing challenge mismatch".into(),
                ));
            }
            return Ok(());
        }
        let canary = ver
            .canary
            .as_ref()
            .ok_or_else(|| KeyError::RotationVerifyFailed("missing version canary".into()))?;
        match &ver.material {
            KeyMaterialPayload::Symmetric(raw) if ver.alg_id == AlgId::Aes256Gcm => {
                let key = checked_key_32(raw.as_slice())?;
                let env = KmsEnvelopeV1::decode(&canary.blob)?;
                if env.key_uuid != key_uuid || env.key_version != version {
                    return Err(KeyError::RotationVerifyFailed(
                        "symmetric canary identity mismatch".into(),
                    ));
                }
                let pt = open_direct_envelope(
                    &key,
                    &env,
                    &EncryptionContext::new().insert("__canary__", "1"),
                )?;
                if !ct_eq(&sha384(pt.as_slice()), &canary.digest) {
                    return Err(KeyError::RotationVerifyFailed(
                        "symmetric canary mismatch".into(),
                    ));
                }
                Ok(())
            }
            KeyMaterialPayload::Kem(kem_sk) => {
                let env = KmsEnvelopeV1::decode(&canary.blob)?;
                if env.key_uuid != key_uuid || env.key_version != version {
                    return Err(KeyError::RotationVerifyFailed(
                        "KEM canary identity mismatch".into(),
                    ));
                }
                let pt = hpke_open_secret(
                    kem_sk,
                    &env,
                    &EncryptionContext::new().insert("__canary__", "1"),
                    None,
                )?;
                if !ct_eq(&sha384(pt.as_slice()), &canary.digest) {
                    return Err(KeyError::RotationVerifyFailed("KEM canary mismatch".into()));
                }
                Ok(())
            }
            KeyMaterialPayload::Mac(raw) => {
                if canary.blob.len() < 32 {
                    return Err(KeyError::RotationVerifyFailed(
                        "truncated mac canary".into(),
                    ));
                }
                let (msg, tag) = canary.blob.split_at(32);
                let bound = canary_bound_message(key_uuid, version, msg);
                if !ct_eq(&sha384(msg), &canary.digest) {
                    return Err(KeyError::RotationVerifyFailed(
                        "mac canary digest mismatch".into(),
                    ));
                }
                if ver.alg_id == AlgId::HmacSha384 {
                    hmac_sha384_verify(raw.as_slice(), &bound, tag)?;
                } else {
                    hmac_sha512_verify(raw.as_slice(), &bound, tag)?;
                }
                Ok(())
            }
            KeyMaterialPayload::Symmetric(raw) if ver.alg_id == AlgId::Aes128GcmLegacy => {
                let key = checked_key_16(raw.as_slice())?;
                let env = KmsEnvelopeV1::decode(&canary.blob)?;
                if env.key_uuid != key_uuid || env.key_version != version {
                    return Err(KeyError::RotationVerifyFailed(
                        "legacy symmetric canary identity mismatch".into(),
                    ));
                }
                let pt = open_aes128_legacy_envelope(
                    &key,
                    &env,
                    &EncryptionContext::new().insert("__canary__", "1"),
                )?;
                if !ct_eq(&sha384(pt.as_slice()), &canary.digest) {
                    return Err(KeyError::RotationVerifyFailed(
                        "legacy symmetric canary mismatch".into(),
                    ));
                }
                Ok(())
            }
            KeyMaterialPayload::Symmetric(_) | KeyMaterialPayload::Signing(_) => {
                Err(KeyError::UsageMismatch(format!(
                    "unsupported canary for algorithm {:?}",
                    ver.alg_id
                )))
            }
        }
    }

    fn validate_usage_profile(alg_id: AlgId, usage: KeyUsage) -> Result<bool, KeyError> {
        match usage {
            KeyUsage::EncryptDecrypt if alg_id.is_symmetric() => Ok(false),
            KeyUsage::Kem if alg_id.is_kem() => Ok(false),
            KeyUsage::SignVerify if alg_id.is_signature() => Ok(false),
            KeyUsage::Mac if alg_id.is_mac() => Ok(false),
            KeyUsage::CaSigning | KeyUsage::ReleaseSigning => {
                if !matches!(alg_id, AlgId::MlDsa65 | AlgId::MlDsa87) {
                    return Err(KeyError::UsageMismatch(
                        "ca-signing / release-signing require ML-DSA-65 or ML-DSA-87".into(),
                    ));
                }
                Ok(true) // always enforces step-up MFA
            }
            _ => Err(KeyError::UsageMismatch(format!(
                "algorithm {alg_id:?} incompatible with usage {usage:?}"
            ))),
        }
    }

    /// Creates version 1 of a new KMS key under a validated canonical path alias.
    pub fn create_key(
        &self,
        alias: &str,
        alg_id: AlgId,
        usage: KeyUsage,
    ) -> Result<KeyRecord, KeyError> {
        let (rec, _warn) = self.create_key_with_warning(alias, alg_id, usage)?;
        Ok(rec)
    }

    /// Creates version 1 of a new KMS key and surfaces any PQC preset audit warning.
    pub fn create_key_with_warning(
        &self,
        alias: &str,
        alg_id: AlgId,
        usage: KeyUsage,
    ) -> Result<(KeyRecord, Option<&'static str>), KeyError> {
        validate_resource_path(alias).map_err(|e| KeyError::InvalidPath(e.to_string()))?;
        let step_up_required = Self::validate_usage_profile(alg_id, usage)?;
        let warn = self.check_alg_policy(alg_id, CryptoOpKind::CreateKey)?;

        // Fast pre-check before expensive key generation; authoritative check runs inside `wtxn`.
        let _lifecycle = self.lifecycle_write()?;
        {
            let rtxn = self
                .store
                .db()
                .begin_read()
                .map_err(|e| KeyError::Redb(e.to_string()))?;
            if self.resolve_alias_opt(&rtxn, alias)?.is_some() {
                return Err(KeyError::AlreadyExists(alias.to_string()));
            }
        }

        let uuid = Uuid::new_v4();
        let (ver_rec, public_key) = Self::generate_version_record(&self.store, alg_id, uuid, 1)?;
        Self::verify_version_material(&ver_rec, alg_id, uuid, 1, public_key.as_deref())?;

        let now = kms_os::unix_now_secs();
        let key_rec = KeyRecord {
            key_uuid: uuid,
            alias: alias.to_string(),
            alg_id,
            usage,
            active_version: 1,
            created_at_unix: now,
            step_up_required,
        };
        let version_meta = KeyVersionMeta {
            version: 1,
            state: KeyVersionState::Enabled,
            created_at_unix: now,
            deletion_deadline_unix: None,
            raw_public_key_sha384: public_key.as_deref().map(|pk| hex::encode(sha384(pk))),
        };

        let key_pt = serde_json::to_vec(&key_rec)?;
        let key_blob = self.store.seal_value("keys", uuid.as_bytes(), &key_pt)?;
        let ver_key = encode_uuid_version_key(uuid.as_bytes(), 1);
        let ver_blob =
            self.store
                .seal_value("key_versions", &ver_key, ver_rec.encode()?.as_ref())?;
        let alias_blob = self
            .store
            .seal_value("aliases", alias.as_bytes(), uuid.as_bytes())?;

        let mut wtxn = self
            .store
            .db()
            .begin_write()
            .map_err(|e| KeyError::Redb(e.to_string()))?;
        wtxn.set_durability(Durability::Immediate)
            .map_err(|e| KeyError::Redb(e.to_string()))?;
        let mut delta = [0u8; 48];
        {
            let mut t_aliases = wtxn
                .open_table(T_ALIASES)
                .map_err(|e| KeyError::Redb(e.to_string()))?;
            if t_aliases
                .get(alias)
                .map_err(|e| KeyError::Redb(e.to_string()))?
                .is_some()
            {
                return Err(KeyError::AlreadyExists(alias.to_string()));
            }
            let mut t_keys = wtxn
                .open_table(T_KEYS)
                .map_err(|e| KeyError::Redb(e.to_string()))?;
            let mut t_vers = wtxn
                .open_table(T_KEY_VERSIONS)
                .map_err(|e| KeyError::Redb(e.to_string()))?;
            let mut metadata = wtxn
                .open_table(T_KEY_VERSION_META)
                .map_err(StoreError::from)?;
            self.write_version_meta(
                &mut metadata,
                uuid.as_bytes(),
                &version_meta,
                false,
                &mut delta,
            )?;
            t_keys
                .insert(uuid.as_bytes(), key_blob.as_slice())
                .map_err(|e| KeyError::Redb(e.to_string()))?;
            t_vers
                .insert((uuid.as_bytes(), 1u32), ver_blob.as_slice())
                .map_err(|e| KeyError::Redb(e.to_string()))?;
            t_aliases
                .insert(alias, alias_blob.as_slice())
                .map_err(|e| KeyError::Redb(e.to_string()))?;
            xor_digest_into(
                &mut delta,
                &self.store.row_mac("keys", uuid.as_bytes(), &key_blob),
            );
            xor_digest_into(
                &mut delta,
                &self.store.row_mac("key_versions", &ver_key, &ver_blob),
            );
            xor_digest_into(
                &mut delta,
                &self.store.row_mac("aliases", alias.as_bytes(), &alias_blob),
            );
        }
        if let Some(public_key) = public_key {
            self.insert_public_key(&wtxn, uuid, 1, &public_key, &mut delta)?;
        }
        self.store.commit_write_txn(wtxn, Some(delta))?;
        Ok((key_rec, warn))
    }

    fn resolve_alias_opt(
        &self,
        rtxn: &ReadTransaction,
        alias: &str,
    ) -> Result<Option<Uuid>, KeyError> {
        let t = rtxn
            .open_table(T_ALIASES)
            .map_err(|e| KeyError::Redb(e.to_string()))?;
        match t.get(alias).map_err(|e| KeyError::Redb(e.to_string()))? {
            Some(v) => {
                let pt = self
                    .store
                    .open_value("aliases", alias.as_bytes(), v.value())?;
                let bytes: [u8; 16] = pt
                    .as_slice()
                    .try_into()
                    .map_err(|_| KeyError::NotFound(alias.to_string()))?;
                Ok(Some(Uuid::from_bytes(bytes)))
            }
            None => Ok(None),
        }
    }

    /// Resolves either a UUID string or canonical human alias into its [`KeyRecord`].
    pub fn get_key_by_ref(&self, key_ref: &str) -> Result<KeyRecord, KeyError> {
        let rtxn = self
            .store
            .db()
            .begin_read()
            .map_err(|e| KeyError::Redb(e.to_string()))?;
        let uuid = self.resolve_key_ref(&rtxn, key_ref)?;
        self.read_key(&rtxn, uuid)
    }

    fn resolve_key_ref(&self, rtxn: &ReadTransaction, key_ref: &str) -> Result<Uuid, KeyError> {
        if let Ok(uuid) = Uuid::parse_str(key_ref) {
            Ok(uuid)
        } else {
            self.resolve_alias_opt(rtxn, key_ref)?
                .ok_or_else(|| KeyError::NotFound(key_ref.to_string()))
        }
    }

    /// Returns alias, step-up requirement, and usage metadata without loading secret key bytes.
    pub fn get_key_summary(&self, key_ref: &str) -> Result<KeySummary, KeyError> {
        let rec = self.get_key_by_ref(key_ref)?;
        Ok(KeySummary {
            key_uuid: rec.key_uuid,
            alias: rec.alias,
            alg_id: rec.alg_id,
            usage: rec.usage,
            active_version: rec.active_version,
            step_up_required: rec.step_up_required,
        })
    }

    pub fn get_key_by_uuid(&self, uuid: Uuid) -> Result<KeyRecord, KeyError> {
        let rtxn = self
            .store
            .db()
            .begin_read()
            .map_err(|e| KeyError::Redb(e.to_string()))?;
        self.read_key(&rtxn, uuid)
    }

    fn read_key(&self, rtxn: &ReadTransaction, uuid: Uuid) -> Result<KeyRecord, KeyError> {
        let t = rtxn
            .open_table(T_KEYS)
            .map_err(|e| KeyError::Redb(e.to_string()))?;
        let v = t
            .get(uuid.as_bytes())
            .map_err(|e| KeyError::Redb(e.to_string()))?
            .ok_or_else(|| KeyError::NotFound(uuid.to_string()))?;
        let pt = self.store.open_value("keys", uuid.as_bytes(), v.value())?;
        Ok(serde_json::from_slice(pt.as_slice())?)
    }

    fn load_version(&self, uuid: Uuid, version: u32) -> Result<KeyVersionRecord, KeyError> {
        let rtxn = self
            .store
            .db()
            .begin_read()
            .map_err(|e| KeyError::Redb(e.to_string()))?;
        let t = rtxn
            .open_table(T_KEY_VERSIONS)
            .map_err(|e| KeyError::Redb(e.to_string()))?;
        let v = t
            .get((uuid.as_bytes(), version))
            .map_err(|e| KeyError::Redb(e.to_string()))?
            .ok_or_else(|| KeyError::NotFound(format!("{uuid}:v{version}")))?;
        let enc_key = encode_uuid_version_key(uuid.as_bytes(), version);
        let pt = self.store.open_value("key_versions", &enc_key, v.value())?;
        Ok(serde_json::from_slice(pt.as_slice())?)
    }

    /// Scans at most 512 logical keys from one committed inventory snapshot.
    /// The continuation is the last scanned store key when additional rows exist.
    pub fn list_keys(
        &self,
        search: Option<&str>,
        after: Option<Uuid>,
        limit: usize,
        allowed: impl Fn(&str) -> bool,
    ) -> Result<(Vec<KeySummary>, Option<Uuid>), KeyError> {
        use std::ops::Bound::{Excluded, Unbounded};
        let rtxn = self
            .store
            .db()
            .begin_read()
            .map_err(|e| KeyError::Redb(e.to_string()))?;
        let t = rtxn
            .open_table(T_KEYS)
            .map_err(|e| KeyError::Redb(e.to_string()))?;
        let start = after
            .as_ref()
            .map_or(Unbounded, |uuid| Excluded(uuid.as_bytes()));
        let mut rows = t
            .range((start, Unbounded))
            .map_err(|e| KeyError::Redb(e.to_string()))?;
        let mut out = Vec::new();
        let mut last = None;
        for _ in 0..512 {
            let Some(item) = rows.next() else {
                return Ok((out, None));
            };
            let (k, v) = item.map_err(|e| KeyError::Redb(e.to_string()))?;
            last = Some(Uuid::from_bytes(*k.value()));
            let pt = self.store.open_value("keys", k.value(), v.value())?;
            let rec: KeySummary = serde_json::from_slice(pt.as_slice())?;
            if search.is_none_or(|s| rec.alias.contains(s)) && allowed(&rec.alias) {
                out.push(rec);
                if out.len() == limit {
                    break;
                }
            }
        }
        let more = rows
            .next()
            .transpose()
            .map_err(|e| KeyError::Redb(e.to_string()))?
            .is_some();
        Ok((out, last.filter(|_| more)))
    }

    /// Validates the expected active version before any approval is consumed.
    pub fn check_rotation(&self, key_ref: &str, expected: u32) -> Result<KeyRecord, KeyError> {
        let _lifecycle = self.lifecycle_read()?;
        let record = self.get_key_by_ref(key_ref)?;
        self.check_rotation_record(&record, expected)?;
        Ok(record)
    }

    fn check_rotation_record(
        &self,
        record: &KeyRecord,
        expected: u32,
    ) -> Result<Option<&'static str>, KeyError> {
        if record.active_version != expected {
            return Err(KeyError::ActiveVersionChanged {
                expected,
                actual: record.active_version,
            });
        }
        let state = self.version_state(record, expected)?;
        if state != KeyVersionState::Enabled {
            return Err(KeyError::StateDenied {
                version: expected,
                state,
                op: "rotate",
            });
        }
        self.check_alg_policy(record.alg_id, CryptoOpKind::CreateKey)
    }

    /// Canary-verified zero-downtime key rotation (`v -> RetiredDecryptOnly`, `v+1 -> Enabled`).
    pub fn rotate_key_verified(
        &self,
        key_ref: &str,
        expected_old_ver: u32,
    ) -> Result<(KeyRecord, u32, u32), KeyError> {
        let (rec, old_ver, new_ver, _warn) =
            self.rotate_key_verified_with_options(key_ref, expected_old_ver, None)?;
        Ok((rec, old_ver, new_ver))
    }

    /// Canary-verified rotation with optional `sample_ciphertext` roundtrip check and PQC warning.
    ///
    /// Reloads [`KeyRecord`] inside the `redb` write transaction and asserts
    /// `active_version == expected_old_ver && state == Enabled` before committing cutover.
    pub fn rotate_key_verified_with_options(
        &self,
        key_ref: &str,
        expected_old_ver: u32,
        sample_ciphertext: Option<&[u8]>,
    ) -> Result<(KeyRecord, u32, u32, Option<&'static str>), KeyError> {
        let planned = self.check_rotation(key_ref, expected_old_ver)?;
        let new_ver = expected_old_ver
            .checked_add(1)
            .ok_or_else(|| KeyError::RotationVerifyFailed("key version overflow".into()))?;
        let (candidate, public_key) =
            Self::generate_version_record(&self.store, planned.alg_id, planned.key_uuid, new_ver)?;
        Self::verify_version_material(
            &candidate,
            planned.alg_id,
            planned.key_uuid,
            new_ver,
            public_key.as_deref(),
        )
        .map_err(|e| {
            KeyError::RotationVerifyFailed(format!("candidate v{new_ver} verification failed: {e}"))
        })?;
        let ver_key = encode_uuid_version_key(planned.key_uuid.as_bytes(), new_ver);
        let ver_blob =
            self.store
                .seal_value("key_versions", &ver_key, candidate.encode()?.as_ref())?;
        drop(candidate);

        // The candidate may have lost a race with another rotation or transition.
        // Recheck under the lifecycle writer before loading or using outgoing material.
        let _lifecycle = self.lifecycle_write()?;
        let rec = self.get_key_by_ref(key_ref)?;
        let warn = self.check_rotation_record(&rec, expected_old_ver)?;
        if rec.key_uuid != planned.key_uuid || rec.alg_id != planned.alg_id {
            return Err(KeyError::RotationVerifyFailed(
                "rotation target changed while preparing candidate".into(),
            ));
        }

        // Verify the live outgoing private material before publishing the replacement.
        let old_ver_rec = self.load_version(rec.key_uuid, expected_old_ver)?;
        let outgoing_public = if rec.alg_id.is_signature() {
            Some(self.load_public_key(&rec, expected_old_ver)?.0)
        } else {
            None
        };
        Self::verify_version_material(
            &old_ver_rec,
            rec.alg_id,
            rec.key_uuid,
            expected_old_ver,
            outgoing_public.as_deref(),
        )
        .map_err(|e| {
            KeyError::RotationVerifyFailed(format!(
                "outgoing v{expected_old_ver} verification failed: {e}"
            ))
        })?;
        if let Some(sample_bytes) = sample_ciphertext {
            let env = KmsEnvelopeV1::decode(sample_bytes).map_err(|e| {
                KeyError::RotationVerifyFailed(format!("sample ciphertext decode failed: {e}"))
            })?;
            if env.key_uuid != rec.key_uuid || env.key_version != expected_old_ver {
                return Err(KeyError::RotationVerifyFailed(
                    "sample ciphertext does not match active key version".into(),
                ));
            }
            let empty_ctx = EncryptionContext::new();
            match &old_ver_rec.material {
                KeyMaterialPayload::Symmetric(raw) if old_ver_rec.alg_id == AlgId::Aes256Gcm => {
                    let key = checked_key_32(raw.as_slice())?;
                    let _ = open_direct_envelope(&key, &env, &empty_ctx).map_err(|e| {
                        KeyError::RotationVerifyFailed(format!(
                            "sample ciphertext open failed: {e}"
                        ))
                    })?;
                }
                KeyMaterialPayload::Symmetric(raw)
                    if old_ver_rec.alg_id == AlgId::Aes128GcmLegacy =>
                {
                    let key = checked_key_16(raw.as_slice())?;
                    let _ = open_aes128_legacy_envelope(&key, &env, &empty_ctx).map_err(|e| {
                        KeyError::RotationVerifyFailed(format!(
                            "legacy sample ciphertext open failed: {e}"
                        ))
                    })?;
                }
                KeyMaterialPayload::Kem(kem_sk) => {
                    let _ = hpke_open_secret(kem_sk, &env, &empty_ctx, None).map_err(|e| {
                        KeyError::RotationVerifyFailed(format!(
                            "sample ciphertext HPKE open failed: {e}"
                        ))
                    })?;
                }
                _ => {
                    return Err(KeyError::RotationVerifyFailed(
                        "sample ciphertext verification only supported for encrypt/KEM keys".into(),
                    ));
                }
            }
        }

        // Atomic cutover, with a live reload inside the redb writer.
        let mut wtxn = self
            .store
            .db()
            .begin_write()
            .map_err(|e| KeyError::Redb(e.to_string()))?;
        wtxn.set_durability(Durability::Immediate)
            .map_err(|e| KeyError::Redb(e.to_string()))?;
        let mut delta = [0u8; 48];
        let updated_rec = {
            let mut t_keys = wtxn
                .open_table(T_KEYS)
                .map_err(|e| KeyError::Redb(e.to_string()))?;
            let existing_blob = t_keys
                .get(rec.key_uuid.as_bytes())
                .map_err(|e| KeyError::Redb(e.to_string()))?
                .ok_or_else(|| KeyError::NotFound(rec.key_uuid.to_string()))?;
            let old_key_mac =
                self.store
                    .row_mac("keys", rec.key_uuid.as_bytes(), existing_blob.value());
            let existing_pt =
                self.store
                    .open_value("keys", rec.key_uuid.as_bytes(), existing_blob.value())?;
            drop(existing_blob);
            let mut live_rec: KeyRecord = serde_json::from_slice(existing_pt.as_slice())?;
            if live_rec.active_version != expected_old_ver {
                return Err(KeyError::ActiveVersionChanged {
                    expected: expected_old_ver,
                    actual: live_rec.active_version,
                });
            }
            let mut metadata = wtxn
                .open_table(T_KEY_VERSION_META)
                .map_err(StoreError::from)?;
            let mut outgoing = self.read_version_meta(&metadata, &live_rec, expected_old_ver)?;
            let live_state = outgoing.state;
            if live_state != KeyVersionState::Enabled {
                return Err(KeyError::StateDenied {
                    version: expected_old_ver,
                    state: live_state,
                    op: "rotate",
                });
            }
            outgoing.state = KeyVersionState::RetiredDecryptOnly;
            self.write_version_meta(
                &mut metadata,
                live_rec.key_uuid.as_bytes(),
                &outgoing,
                true,
                &mut delta,
            )?;
            live_rec.active_version = new_ver;
            let incoming = KeyVersionMeta {
                version: new_ver,
                state: KeyVersionState::Enabled,
                created_at_unix: kms_os::unix_now_secs(),
                deletion_deadline_unix: None,
                raw_public_key_sha384: public_key.as_deref().map(|pk| hex::encode(sha384(pk))),
            };
            self.write_version_meta(
                &mut metadata,
                live_rec.key_uuid.as_bytes(),
                &incoming,
                false,
                &mut delta,
            )?;
            let key_pt = serde_json::to_vec(&live_rec)?;
            let key_blob = self
                .store
                .seal_value("keys", live_rec.key_uuid.as_bytes(), &key_pt)?;
            let mut t_vers = wtxn
                .open_table(T_KEY_VERSIONS)
                .map_err(|e| KeyError::Redb(e.to_string()))?;
            t_keys
                .insert(live_rec.key_uuid.as_bytes(), key_blob.as_slice())
                .map_err(|e| KeyError::Redb(e.to_string()))?;
            t_vers
                .insert((live_rec.key_uuid.as_bytes(), new_ver), ver_blob.as_slice())
                .map_err(|e| KeyError::Redb(e.to_string()))?;
            xor_digest_into(&mut delta, &old_key_mac);
            xor_digest_into(
                &mut delta,
                &self
                    .store
                    .row_mac("keys", live_rec.key_uuid.as_bytes(), &key_blob),
            );
            xor_digest_into(
                &mut delta,
                &self.store.row_mac("key_versions", &ver_key, &ver_blob),
            );
            live_rec
        };
        if let Some(public_key) = public_key {
            self.insert_public_key(&wtxn, rec.key_uuid, new_ver, &public_key, &mut delta)?;
        }
        self.store.commit_write_txn(wtxn, Some(delta))?;
        Ok((updated_rec, expected_old_ver, new_ver, warn))
    }

    /// Commits a version transition after in-progress managed key use has finished.
    pub fn transition_version(
        &self,
        key_ref: &str,
        version: u32,
        target: KeyVersionState,
        deletion_window_secs: Option<u64>,
        force_with_approval: bool,
    ) -> Result<KeyRecord, KeyError> {
        self.transition_version_with_options(
            key_ref,
            version,
            target,
            deletion_window_secs,
            force_with_approval,
            false,
            false,
        )
    }

    /// Checks the transition against the same state and usage rules used by the writer.
    #[allow(clippy::too_many_arguments)]
    pub fn check_transition(
        &self,
        key_ref: &str,
        version: u32,
        target: KeyVersionState,
        deletion_window_secs: Option<u64>,
        force_with_approval: bool,
        allow_active: bool,
        emergency_destroy: bool,
    ) -> Result<(), KeyError> {
        Self::validate_deletion_window(target, deletion_window_secs)?;
        let _lifecycle = self.lifecycle_read()?;
        let record = self.get_key_by_ref(key_ref)?;
        let now = kms_os::unix_now_secs();
        let txn = self.store.db().begin_write().map_err(StoreError::from)?;
        self.check_transition_usage(&txn, &record, version, target, force_with_approval, now)?;
        let metadata = txn
            .open_table(T_KEY_VERSION_META)
            .map_err(StoreError::from)?;
        let version_meta = self.read_version_meta(&metadata, &record, version)?;
        Self::validate_transition(
            &record,
            &version_meta,
            target,
            allow_active,
            emergency_destroy,
            now,
        )?;
        Ok(())
    }

    fn validate_deletion_window(
        target: KeyVersionState,
        deletion_window_secs: Option<u64>,
    ) -> Result<(), KeyError> {
        if target == KeyVersionState::PendingDeletion
            && let Some(win) = deletion_window_secs
            && !(MIN_DELETION_WINDOW_SECS..=MAX_DELETION_WINDOW_SECS).contains(&win)
        {
            return Err(KeyError::InvalidDeletionWindow(win));
        }
        Ok(())
    }

    fn check_transition_usage(
        &self,
        txn: &WriteTransaction,
        record: &KeyRecord,
        version: u32,
        target: KeyVersionState,
        force_with_approval: bool,
        now: u64,
    ) -> Result<(), KeyError> {
        if target == KeyVersionState::PendingDeletion
            && !force_with_approval
            && (self.usage_history_cooling_down(now)
                || self.version_usage_cooling_down(txn, record.key_uuid, version, now)?)
        {
            return Err(KeyError::KeyInActiveUse(format!(
                "{}:v{version}",
                record.alias
            )));
        }
        Ok(())
    }

    fn validate_transition(
        rec: &KeyRecord,
        vmeta: &KeyVersionMeta,
        target: KeyVersionState,
        allow_active: bool,
        emergency_destroy: bool,
        now: u64,
    ) -> Result<(), KeyError> {
        let version = vmeta.version;
        if version == rec.active_version
            && matches!(
                target,
                KeyVersionState::RetiredDecryptOnly
                    | KeyVersionState::Disabled
                    | KeyVersionState::PendingDeletion
                    | KeyVersionState::Destroyed
            )
            && !allow_active
        {
            return Err(KeyError::ActiveVersionDenied {
                alias: rec.alias.clone(),
                version,
                target,
            });
        }
        if !vmeta.state.can_transition_to(target) {
            return Err(KeyError::InvalidTransition {
                from: vmeta.state,
                to: target,
            });
        }
        if vmeta.state == KeyVersionState::PendingDeletion
            && target == KeyVersionState::Destroyed
            && !emergency_destroy
        {
            let deadline = vmeta.deletion_deadline_unix.unwrap_or(u64::MAX);
            if now < deadline {
                return Err(KeyError::DeletionWindowActive {
                    alias: rec.alias.clone(),
                    version,
                    deadline_unix: deadline,
                });
            }
        }
        Ok(())
    }

    /// Transitions a key version with explicit emergency flags for `allow_active` and
    /// `emergency_destroy` (bypassing `deletion_deadline_unix`).
    #[allow(clippy::too_many_arguments)]
    pub fn transition_version_with_options(
        &self,
        key_ref: &str,
        version: u32,
        target: KeyVersionState,
        deletion_window_secs: Option<u64>,
        force_with_approval: bool,
        allow_active: bool,
        emergency_destroy: bool,
    ) -> Result<KeyRecord, KeyError> {
        Self::validate_deletion_window(target, deletion_window_secs)?;

        let _lifecycle = self.lifecycle_write()?;
        let initial_rec = self.get_key_by_ref(key_ref)?;
        let now = kms_os::unix_now_secs();
        let mut wtxn = self
            .store
            .db()
            .begin_write()
            .map_err(|e| KeyError::Redb(e.to_string()))?;
        wtxn.set_durability(Durability::Immediate)
            .map_err(|e| KeyError::Redb(e.to_string()))?;
        let mut delta = [0u8; 48];
        let updated_rec = {
            self.check_transition_usage(
                &wtxn,
                &initial_rec,
                version,
                target,
                force_with_approval,
                now,
            )?;
            let t_keys = wtxn
                .open_table(T_KEYS)
                .map_err(|e| KeyError::Redb(e.to_string()))?;
            let existing_blob = t_keys
                .get(initial_rec.key_uuid.as_bytes())
                .map_err(|e| KeyError::Redb(e.to_string()))?
                .ok_or_else(|| KeyError::NotFound(initial_rec.key_uuid.to_string()))?;
            let existing_pt = self.store.open_value(
                "keys",
                initial_rec.key_uuid.as_bytes(),
                existing_blob.value(),
            )?;
            let rec: KeyRecord = serde_json::from_slice(existing_pt.as_slice())?;

            let mut metadata = wtxn
                .open_table(T_KEY_VERSION_META)
                .map_err(StoreError::from)?;
            let mut vmeta = self.read_version_meta(&metadata, &rec, version)?;
            Self::validate_transition(&rec, &vmeta, target, allow_active, emergency_destroy, now)?;
            vmeta.state = target;
            if target == KeyVersionState::PendingDeletion {
                let win = deletion_window_secs.unwrap_or(DEFAULT_DELETION_WINDOW_SECS);
                vmeta.deletion_deadline_unix = Some(now.saturating_add(win));
            } else {
                vmeta.deletion_deadline_unix = None;
            }

            self.write_version_meta(
                &mut metadata,
                rec.key_uuid.as_bytes(),
                &vmeta,
                true,
                &mut delta,
            )?;
            if target == KeyVersionState::Destroyed {
                let mut versions = Self::open_version_material(&wtxn)?;
                self.remove_version_material(
                    &mut versions,
                    rec.key_uuid.as_bytes(),
                    version,
                    &mut delta,
                )?;
            }
            rec
        };
        self.store.commit_write_txn(wtxn, Some(delta))?;
        Ok(updated_rec)
    }

    fn insert_public_key(
        &self,
        txn: &WriteTransaction,
        uuid: Uuid,
        version: u32,
        public_key: &[u8],
        delta: &mut [u8; 48],
    ) -> Result<(), KeyError> {
        let mut table = txn.open_table(T_PUBLIC_KEYS).map_err(StoreError::from)?;
        if table
            .insert((uuid.as_bytes(), version), public_key)
            .map_err(StoreError::from)?
            .is_some()
        {
            return Err(StoreError::StateRootMismatch.into());
        }
        let key = encode_uuid_version_key(uuid.as_bytes(), version);
        xor_digest_into(delta, &self.store.row_mac("public_keys", &key, public_key));
        Ok(())
    }

    fn open_version_material(txn: &WriteTransaction) -> Result<[VersionTable<'_>; 2], KeyError> {
        Ok([
            txn.open_table(T_KEY_VERSIONS).map_err(StoreError::from)?,
            txn.open_table(T_PUBLIC_KEYS).map_err(StoreError::from)?,
        ])
    }

    fn remove_version_material(
        &self,
        tables: &mut [VersionTable<'_>; 2],
        uuid: &[u8; 16],
        version: u32,
        delta: &mut [u8; 48],
    ) -> Result<(), KeyError> {
        let encoded = encode_uuid_version_key(uuid, version);
        for (table, domain) in tables.iter_mut().zip(["key_versions", "public_keys"]) {
            if let Some(old) = table.remove((uuid, version)).map_err(StoreError::from)? {
                xor_digest_into(delta, &self.store.row_mac(domain, &encoded, old.value()));
            }
        }
        Ok(())
    }

    pub fn get_public_key(
        &self,
        key_ref: &str,
        version: Option<u32>,
    ) -> Result<PublicKeyInfo, KeyError> {
        let _lifecycle = self.lifecycle_read()?;
        let rec = self.get_key_by_ref(key_ref)?;
        let ver = version.unwrap_or(rec.active_version);
        let (public_key, raw_public_key_sha384) = self.load_public_key(&rec, ver)?;
        Ok(PublicKeyInfo {
            key_uuid: rec.key_uuid,
            alias: rec.alias,
            version: ver,
            alg_id: rec.alg_id,
            public_key,
            raw_public_key_sha384,
        })
    }

    fn load_public_key(
        &self,
        rec: &KeyRecord,
        version: u32,
    ) -> Result<(Vec<u8>, String), KeyError> {
        let meta = self.load_version_meta(rec, version)?;
        if meta.state == KeyVersionState::Destroyed {
            return Err(KeyError::NotFound(format!("{}:v{version}", rec.alias)));
        }
        if !rec.alg_id.is_kem() && !rec.alg_id.is_signature() {
            return Err(KeyError::UsageMismatch("key has no public key".into()));
        }
        let expected = meta
            .raw_public_key_sha384
            .as_ref()
            .ok_or(StoreError::StateRootMismatch)?;
        let txn = self.store.db().begin_read().map_err(StoreError::from)?;
        let table = txn.open_table(T_PUBLIC_KEYS).map_err(StoreError::from)?;
        let row = table
            .get((rec.key_uuid.as_bytes(), version))
            .map_err(StoreError::from)?
            .ok_or(StoreError::StateRootMismatch)?;
        let bytes = row.value();
        let digest = hex::encode(sha384(bytes));
        if !ct_eq(digest.as_bytes(), expected.as_bytes()) {
            return Err(StoreError::StateRootMismatch.into());
        }
        Ok((bytes.to_vec(), digest))
    }

    pub fn encrypt(
        &self,
        key_ref: &str,
        plaintext: &[u8],
        ctx: &EncryptionContext,
        principal: &str,
    ) -> Result<(KmsEnvelopeV1, Option<&'static str>), KeyError> {
        let _lifecycle = self.lifecycle_read()?;
        let (env, warn) = self.encrypt_inner(key_ref, plaintext, ctx)?;
        self.record_usage(&[(env.key_uuid, env.key_version)], principal)?;
        Ok((env, warn))
    }

    // The caller holds the lifecycle read lock through material use and usage recording.
    fn encrypt_inner(
        &self,
        key_ref: &str,
        plaintext: &[u8],
        ctx: &EncryptionContext,
    ) -> Result<(KmsEnvelopeV1, Option<&'static str>), KeyError> {
        let rec = self.get_key_by_ref(key_ref)?;
        let warn = self.check_alg_policy(rec.alg_id, CryptoOpKind::EncryptOrSign)?;
        let st = self.version_state(&rec, rec.active_version)?;
        if !st.allows_encrypt_or_sign() {
            return Err(KeyError::StateDenied {
                version: rec.active_version,
                state: st,
                op: "encrypt",
            });
        }
        let vr = self.load_version(rec.key_uuid, rec.active_version)?;
        let env = match vr.material {
            KeyMaterialPayload::Symmetric(r) if rec.alg_id == AlgId::Aes256Gcm => {
                let key = checked_key_32(r.as_slice())?;
                self.store.consume_aes_gcm_invocation(key.as_slice())?;
                seal_direct_envelope(&key, rec.key_uuid, rec.active_version, plaintext, ctx)?
            }
            KeyMaterialPayload::Symmetric(r) if rec.alg_id == AlgId::Aes128GcmLegacy => {
                let key = checked_key_16(r.as_slice())?;
                self.store.consume_aes_gcm_invocation(key.as_slice())?;
                seal_aes128_legacy_envelope(&key, rec.key_uuid, rec.active_version, plaintext, ctx)?
            }
            _ => {
                return Err(KeyError::UsageMismatch(
                    "encrypt requires AES-256-GCM or AES-128-GCM key".into(),
                ));
            }
        };
        Ok((env, warn))
    }

    // The caller holds the lifecycle read lock through material use and usage recording.
    fn decrypt_inner(
        &self,
        env: &KmsEnvelopeV1,
        ctx: &EncryptionContext,
        allow_hpke: bool,
    ) -> Result<DecryptOutput, KeyError> {
        let rec = self.get_key_by_uuid(env.key_uuid)?;
        let warn = self.check_alg_policy(rec.alg_id, CryptoOpKind::DecryptOrVerify)?;
        let st = self.version_state(&rec, env.key_version)?;
        if !st.allows_decrypt_or_verify() {
            return Err(KeyError::StateDenied {
                version: env.key_version,
                state: st,
                op: "decrypt",
            });
        }
        let vr = self.load_version(rec.key_uuid, env.key_version)?;
        let pt = match vr.material {
            KeyMaterialPayload::Symmetric(r) if rec.alg_id == AlgId::Aes256Gcm => {
                let key = checked_key_32(r.as_slice())?;
                open_direct_envelope(&key, env, ctx)?
            }
            KeyMaterialPayload::Symmetric(r) if rec.alg_id == AlgId::Aes128GcmLegacy => {
                let key = checked_key_16(r.as_slice())?;
                open_aes128_legacy_envelope(&key, env, ctx)?
            }
            KeyMaterialPayload::Kem(kem_sk) if allow_hpke => {
                hpke_open_secret(&kem_sk, env, ctx, None)?
            }
            KeyMaterialPayload::Kem(_) => {
                return Err(KeyError::UsageMismatch(
                    "HPKE envelope requires kms:HpkeOpen (POST /v1/hpke-open)".into(),
                ));
            }
            _ => {
                return Err(KeyError::UsageMismatch(
                    "key does not support decrypt".into(),
                ));
            }
        };
        Ok((pt, rec, warn))
    }

    fn decrypt_recorded(
        &self,
        env: &KmsEnvelopeV1,
        ctx: &EncryptionContext,
        principal: &str,
        allow_hpke: bool,
    ) -> Result<DecryptOutput, KeyError> {
        let _lifecycle = self.lifecycle_read()?;
        let result = self.decrypt_inner(env, ctx, allow_hpke)?;
        self.record_usage(&[(env.key_uuid, env.key_version)], principal)?;
        Ok(result)
    }

    pub fn decrypt(
        &self,
        env: &KmsEnvelopeV1,
        ctx: &EncryptionContext,
        principal: &str,
    ) -> Result<DecryptOutput, KeyError> {
        self.decrypt_recorded(env, ctx, principal, true)
    }

    /// Symmetric-only decrypt enforcing `SEC-03` (blocks HPKE envelopes from bypassing `kms:HpkeOpen`).
    pub fn decrypt_symmetric_only(
        &self,
        env: &KmsEnvelopeV1,
        ctx: &EncryptionContext,
        principal: &str,
    ) -> Result<DecryptOutput, KeyError> {
        self.decrypt_recorded(env, ctx, principal, false)
    }

    /// Opens an HPKE-sealed envelope (optionally with an RFC 9180 PSK `(psk, psk_id)`).
    pub fn hpke_open(
        &self,
        env: &KmsEnvelopeV1,
        ctx: &EncryptionContext,
        psk: Option<(&[u8], &[u8])>,
        principal: &str,
    ) -> Result<DecryptOutput, KeyError> {
        let _lifecycle = self.lifecycle_read()?;
        let rec = self.get_key_by_uuid(env.key_uuid)?;
        let warn = self.check_alg_policy(rec.alg_id, CryptoOpKind::DecryptOrVerify)?;
        let st = self.version_state(&rec, env.key_version)?;
        if !st.allows_decrypt_or_verify() {
            return Err(KeyError::StateDenied {
                version: env.key_version,
                state: st,
                op: "hpke_open",
            });
        }
        let vr = self.load_version(rec.key_uuid, env.key_version)?;
        let pt = match vr.material {
            KeyMaterialPayload::Kem(kem_sk) => hpke_open_secret(&kem_sk, env, ctx, psk)?,
            _ => {
                return Err(KeyError::UsageMismatch(
                    "hpke_open requires a KEM key".into(),
                ));
            }
        };
        self.record_usage(&[(rec.key_uuid, env.key_version)], principal)?;
        Ok((pt, rec, warn))
    }

    pub fn generate_data_key(
        &self,
        key_ref: &str,
        ctx: &EncryptionContext,
        principal: &str,
    ) -> Result<DataKeyOutput, KeyError> {
        let mut dek = Zeroizing::new([0u8; 32]);
        fill_random(dek.as_mut())?;
        let (wrapped, warn) = self.encrypt(key_ref, dek.as_slice(), ctx, principal)?;
        Ok((dek, wrapped, warn))
    }

    /// Re-encrypts `source` under `dest_key_ref`, returning `(source_rec, new_env, source_warn, dest_warn)`
    /// so transport can authorize and audit both source and destination keys plus PQC warnings.
    pub fn re_encrypt_checked(
        &self,
        source: &KmsEnvelopeV1,
        source_ctx: &EncryptionContext,
        dest_key_ref: &str,
        dest_ctx: &EncryptionContext,
        principal: &str,
    ) -> Result<ReEncryptCheckedOutput, KeyError> {
        let _lifecycle = self.lifecycle_read()?;
        // SEC-03: restrict /v1/re-encrypt to symmetric envelopes (HPKE requires kms:HpkeOpen).
        let (plain, src_rec, src_warn) = self.decrypt_inner(source, source_ctx, false)?;
        let (new_env, dst_warn) = self.encrypt_inner(dest_key_ref, plain.as_slice(), dest_ctx)?;
        self.record_usage(
            &[
                (src_rec.key_uuid, source.key_version),
                (new_env.key_uuid, new_env.key_version),
            ],
            principal,
        )?;
        Ok((src_rec, new_env, src_warn, dst_warn))
    }

    pub fn re_encrypt(
        &self,
        source: &KmsEnvelopeV1,
        source_ctx: &EncryptionContext,
        dest_key_ref: &str,
        dest_ctx: &EncryptionContext,
        principal: &str,
    ) -> Result<(KmsEnvelopeV1, Option<&'static str>), KeyError> {
        let (_, new_env, src_warn, dst_warn) =
            self.re_encrypt_checked(source, source_ctx, dest_key_ref, dest_ctx, principal)?;
        Ok((new_env, dst_warn.or(src_warn)))
    }

    pub fn encapsulate(&self, key_ref: &str, principal: &str) -> Result<EncapOutput, KeyError> {
        let _lifecycle = self.lifecycle_read()?;
        let rec = self.get_key_by_ref(key_ref)?;
        let warn = self.check_alg_policy(rec.alg_id, CryptoOpKind::EncryptOrSign)?;
        let st = self.version_state(&rec, rec.active_version)?;
        if !st.allows_encrypt_or_sign() {
            return Err(KeyError::StateDenied {
                version: rec.active_version,
                state: st,
                op: "encapsulate",
            });
        }
        let (public_key, _) = self.load_public_key(&rec, rec.active_version)?;
        let (ct, ss) = kem_encapsulate_public(rec.alg_id, &public_key)?;
        self.record_usage(&[(rec.key_uuid, rec.active_version)], principal)?;
        Ok((ct, ss, rec.active_version, warn))
    }

    pub fn decapsulate(
        &self,
        key_ref: &str,
        version: u32,
        kem_ct: &[u8],
        principal: &str,
    ) -> Result<(kms_os::LockedBuf<32>, Option<&'static str>), KeyError> {
        let _lifecycle = self.lifecycle_read()?;
        let rec = self.get_key_by_ref(key_ref)?;
        let warn = self.check_alg_policy(rec.alg_id, CryptoOpKind::DecryptOrVerify)?;
        let st = self.version_state(&rec, version)?;
        if !st.allows_decrypt_or_verify() {
            return Err(KeyError::StateDenied {
                version,
                state: st,
                op: "decapsulate",
            });
        }
        let vr = self.load_version(rec.key_uuid, version)?;
        let kem_sk = match vr.material {
            KeyMaterialPayload::Kem(k) => k,
            _ => return Err(KeyError::UsageMismatch("key is not a KEM key".into())),
        };
        let ss = kem_decapsulate_secret(&kem_sk, kem_ct)?;
        self.record_usage(&[(rec.key_uuid, version)], principal)?;
        Ok((ss, warn))
    }

    pub fn sign(
        &self,
        key_ref: &str,
        message: &[u8],
        principal: &str,
    ) -> Result<SignOutput, KeyError> {
        let _lifecycle = self.lifecycle_read()?;
        let record = self.get_key_by_ref(key_ref)?;
        let reservation = self.reserve_signing(&record)?;
        self.sign_record(record, message, principal, reservation)
    }

    /// Consumes the reservation from this manager and signs under current eligibility checks.
    pub fn sign_with_reservation(
        &self,
        reservation: SigningReservation,
        expected_version: Option<u32>,
        message: &[u8],
        principal: &str,
    ) -> Result<SignOutput, KeyError> {
        let _lifecycle = self.lifecycle_read()?;
        if !Arc::ptr_eq(&self.signing_rate_windows, &reservation.windows) {
            return Err(KeyError::UsageMismatch(
                "signing reservation belongs to another generation".into(),
            ));
        }
        let record = self.get_key_by_uuid(reservation.key_uuid)?;
        if let Some(expected) = expected_version
            && record.active_version != expected
        {
            return Err(KeyError::ActiveVersionChanged {
                expected,
                actual: record.active_version,
            });
        }
        self.sign_record(record, message, principal, reservation)
    }

    fn check_signing_key(&self, record: &KeyRecord) -> Result<Option<&'static str>, KeyError> {
        if !record.alg_id.is_signature() {
            return Err(KeyError::UsageMismatch("key is not a signing key".into()));
        }
        let warn = self.check_alg_policy(record.alg_id, CryptoOpKind::EncryptOrSign)?;
        let state = self.version_state(record, record.active_version)?;
        if !state.allows_encrypt_or_sign() {
            return Err(KeyError::StateDenied {
                version: record.active_version,
                state,
                op: "sign",
            });
        }
        Ok(warn)
    }

    // The caller holds the lifecycle read lock until signing and usage recording complete.
    fn sign_record(
        &self,
        rec: KeyRecord,
        message: &[u8],
        principal: &str,
        mut reservation: SigningReservation,
    ) -> Result<SignOutput, KeyError> {
        let warn = self.check_signing_key(&rec)?;
        let vr = self.load_version(rec.key_uuid, rec.active_version)?;
        let KeyMaterialPayload::Signing(secret) = vr.material else {
            return Err(KeyError::UsageMismatch("key is not a signing key".into()));
        };
        let signature = sign_message(&secret, message)?;
        reservation.signed = true;
        self.record_usage(&[(rec.key_uuid, rec.active_version)], principal)?;
        let version = rec.active_version;
        Ok((signature, version, rec, warn))
    }

    pub fn verify(
        &self,
        key_ref: &str,
        version: u32,
        message: &[u8],
        signature: &[u8],
        principal: &str,
    ) -> Result<(bool, Option<&'static str>), KeyError> {
        let _lifecycle = self.lifecycle_read()?;
        let rec = self.get_key_by_ref(key_ref)?;
        let warn = self.check_alg_policy(rec.alg_id, CryptoOpKind::DecryptOrVerify)?;
        let st = self.version_state(&rec, version)?;
        if !st.allows_decrypt_or_verify() {
            return Err(KeyError::StateDenied {
                version,
                state: st,
                op: "verify",
            });
        }
        let (public_key, _) = self.load_public_key(&rec, version)?;
        let valid = verify_signature(rec.alg_id, &public_key, message, signature)?;
        self.record_usage(&[(rec.key_uuid, version)], principal)?;
        Ok((valid, warn))
    }

    pub fn mac_generate(
        &self,
        key_ref: &str,
        message: &[u8],
        principal: &str,
    ) -> Result<MacOutput, KeyError> {
        let _lifecycle = self.lifecycle_read()?;
        let rec = self.get_key_by_ref(key_ref)?;
        let warn = self.check_alg_policy(rec.alg_id, CryptoOpKind::EncryptOrSign)?;
        let st = self.version_state(&rec, rec.active_version)?;
        if !st.allows_encrypt_or_sign() {
            return Err(KeyError::StateDenied {
                version: rec.active_version,
                state: st,
                op: "mac_generate",
            });
        }
        let vr = self.load_version(rec.key_uuid, rec.active_version)?;
        let raw = match vr.material {
            KeyMaterialPayload::Mac(r) => r,
            _ => return Err(KeyError::UsageMismatch("key is not a MAC key".into())),
        };
        let tag = match rec.alg_id {
            AlgId::HmacSha384 => hmac_sha384(raw.as_slice(), message).to_vec(),
            AlgId::HmacSha512 => hmac_sha512(raw.as_slice(), message).to_vec(),
            _ => return Err(KeyError::UsageMismatch("unsupported MAC alg".into())),
        };
        self.record_usage(&[(rec.key_uuid, rec.active_version)], principal)?;
        Ok((tag, rec.active_version, warn))
    }

    pub fn mac_verify(
        &self,
        key_ref: &str,
        version: u32,
        message: &[u8],
        tag: &[u8],
        principal: &str,
    ) -> Result<(bool, Option<&'static str>), KeyError> {
        let _lifecycle = self.lifecycle_read()?;
        let rec = self.get_key_by_ref(key_ref)?;
        let warn = self.check_alg_policy(rec.alg_id, CryptoOpKind::DecryptOrVerify)?;
        let st = self.version_state(&rec, version)?;
        if !st.allows_decrypt_or_verify() {
            return Err(KeyError::StateDenied {
                version,
                state: st,
                op: "mac_verify",
            });
        }
        let vr = self.load_version(rec.key_uuid, version)?;
        let raw = match vr.material {
            KeyMaterialPayload::Mac(r) => r,
            _ => return Err(KeyError::UsageMismatch("key is not a MAC key".into())),
        };
        let ok = match rec.alg_id {
            AlgId::HmacSha384 => hmac_sha384_verify(raw.as_slice(), message, tag).is_ok(),
            AlgId::HmacSha512 => hmac_sha512_verify(raw.as_slice(), message, tag).is_ok(),
            _ => return Err(KeyError::UsageMismatch("unsupported MAC alg".into())),
        };
        self.record_usage(&[(rec.key_uuid, version)], principal)?;
        Ok((ok, warn))
    }

    pub fn derive_key(
        &self,
        key_ref: &str,
        info: &[u8],
        out_len: usize,
        principal: &str,
    ) -> Result<(Zeroizing<Vec<u8>>, u32), KeyError> {
        let (out, ver, _warn) = self.derive_key_with_warning(key_ref, info, out_len, principal)?;
        Ok((out, ver))
    }

    pub fn derive_key_with_warning(
        &self,
        key_ref: &str,
        info: &[u8],
        out_len: usize,
        principal: &str,
    ) -> Result<DeriveOutput, KeyError> {
        self.derive_key_with_kdf(key_ref, DeriveKdf::HkdfSha384, info, out_len, principal)
    }

    /// Derives domain-separated bytes using `HKDF-SHA-384` (default) or `SP 800-108r1 Counter Mode`.
    pub fn derive_key_with_kdf(
        &self,
        key_ref: &str,
        kdf: DeriveKdf,
        info: &[u8],
        out_len: usize,
        principal: &str,
    ) -> Result<DeriveOutput, KeyError> {
        if out_len == 0 || out_len > 1024 {
            return Err(KeyError::UsageMismatch(
                "out_len must be in 1..=1024".into(),
            ));
        }
        let _lifecycle = self.lifecycle_read()?;
        let rec = self.get_key_by_ref(key_ref)?;
        let warn = self.check_alg_policy(rec.alg_id, CryptoOpKind::EncryptOrSign)?;
        let st = self.version_state(&rec, rec.active_version)?;
        if !st.allows_encrypt_or_sign() {
            return Err(KeyError::StateDenied {
                version: rec.active_version,
                state: st,
                op: "derive_key",
            });
        }
        let vr = self.load_version(rec.key_uuid, rec.active_version)?;
        let raw = match vr.material {
            KeyMaterialPayload::Symmetric(r) | KeyMaterialPayload::Mac(r) => r,
            _ => {
                return Err(KeyError::UsageMismatch(
                    "derive requires symmetric/MAC key".into(),
                ));
            }
        };
        let mut out = Zeroizing::new(vec![0u8; out_len]);
        match kdf {
            DeriveKdf::HkdfSha384 => hkdf_sha384_derive(
                raw.as_slice(),
                rec.key_uuid.as_bytes(),
                info,
                out.as_mut_slice(),
            )?,
            DeriveKdf::Sp800108CounterSha384 => sp800_108_counter_kdf_sha384(
                raw.as_slice(),
                info,
                rec.key_uuid.as_bytes(),
                out.as_mut_slice(),
            )?,
        }
        self.record_usage(&[(rec.key_uuid, rec.active_version)], principal)?;
        Ok((out, rec.active_version, warn))
    }
}

#[cfg(test)]
mod purge_scale;

#[cfg(test)]
mod public_key_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use kms_core::{derive_mek_subkeys, random_locked};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    #[test]
    fn key_version_encoding_preserves_bytes_and_bounds_output()
    -> Result<(), Box<dyn std::error::Error>> {
        let (path, store) = temp_store()?;
        for algorithm in [
            AlgId::Aes256Gcm,
            AlgId::HmacSha512,
            AlgId::MlKem1024P384,
            AlgId::MlDsa87,
        ] {
            let (record, _) =
                KeyManager::generate_version_record(&store, algorithm, Uuid::new_v4(), 1)?;
            let expected = Zeroizing::new(serde_json::to_vec(&record)?);
            assert!(record.encode()?.as_ref() == expected.as_slice());
        }
        let oversized = KeyVersionRecord {
            alg_id: AlgId::Aes256Gcm,
            material: KeyMaterialPayload::Symmetric(Zeroizing::new(vec![0; 32])),
            canary: Some(VersionCanary {
                blob: vec![0; MAX_KEY_VERSION_BYTES],
                digest: [0; 48],
            }),
        };
        let Some(error) = oversized.encode().err() else {
            return Err("serialization accepted an oversized key version".into());
        };
        assert_eq!(error.io_error_kind(), Some(std::io::ErrorKind::InvalidData));
        drop(store);
        std::fs::remove_dir_all(path)?;
        Ok(())
    }

    pub(super) fn temp_store()
    -> Result<(std::path::PathBuf, Arc<KmsStore>), Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!("rust-kms-keys-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir)?;
        kms_os::set_private_path_permissions(&dir, 0o700)?;
        let path = dir.join("state.redb");
        let mek = random_locked::<32>(true)?;
        let uuid = Uuid::new_v4();
        let store = Arc::new(KmsStore::create(
            &path,
            &path.with_extension("invocations.redb"),
            uuid,
            derive_mek_subkeys(&mek, uuid.as_bytes())?,
            "pq-hybrid",
        )?);
        Ok((dir, store))
    }

    #[test]
    fn managed_aes_canaries_and_seals_share_one_invocation_limit()
    -> Result<(), Box<dyn std::error::Error>> {
        let (path, store) = temp_store()?;
        store.set_managed_aes_gcm_limit_for_test(2);
        let keys = KeyManager::new(store.clone(), PqcPreset::AuditWarn);
        let context = EncryptionContext::new();
        for (alias, alg) in [
            ("prod/ledger/aes256", AlgId::Aes256Gcm),
            ("prod/ledger/aes128", AlgId::Aes128GcmLegacy),
        ] {
            keys.create_key(alias, alg, KeyUsage::EncryptDecrypt)?;
            let (envelope, _) =
                keys.encrypt(alias, b"covered by the limit", &context, "svc:fixture")?;
            assert!(matches!(
                keys.encrypt(alias, b"refused", &context, "svc:fixture"),
                Err(KeyError::Store(StoreError::AesGcmInvocationLimit))
            ));
            assert_eq!(
                keys.decrypt(&envelope, &context, "svc:fixture")?
                    .0
                    .as_slice(),
                b"covered by the limit"
            );
            assert_eq!(keys.rotate_key_verified(alias, 1)?.2, 2);
            keys.encrypt(alias, b"new key budget", &context, "svc:fixture")?;
            assert!(matches!(
                keys.encrypt(alias, b"refused again", &context, "svc:fixture"),
                Err(KeyError::Store(StoreError::AesGcmInvocationLimit))
            ));
        }
        drop(keys);
        drop(store);
        std::fs::remove_dir_all(path)?;
        Ok(())
    }

    #[test]
    fn rotation_usage_gate_and_pq_strict_refusal() -> Result<(), Box<dyn std::error::Error>> {
        let (path, store) = temp_store()?;
        let mgr = KeyManager::new(store, PqcPreset::PqHybrid);

        let _ = mgr.create_key(
            "prod/payments/db-kek",
            AlgId::Aes256Gcm,
            KeyUsage::EncryptDecrypt,
        )?;
        let ctx = EncryptionContext::new().insert("tenant_id", "acme");
        let (env_v1, _) = mgr.encrypt("prod/payments/db-kek", b"v1-data", &ctx, "svc:app")?;
        assert_eq!(env_v1.key_version, 1);

        // Verified zero-downtime rotation v1 -> v2 (also test sample_ciphertext verification).
        let (env_empty_ctx, _) = mgr.encrypt(
            "prod/payments/db-kek",
            b"sample",
            &EncryptionContext::new(),
            "svc:app",
        )?;
        let sample_bytes = env_empty_ctx.encode()?;
        let (_, old_v, new_v, _) =
            mgr.rotate_key_verified_with_options("prod/payments/db-kek", 1, Some(&sample_bytes))?;
        assert_eq!((old_v, new_v), (1, 2));
        // Historical v1 still decrypts
        let (pt, _, _) = mgr.decrypt(&env_v1, &ctx, "svc:app")?;
        assert_eq!(pt.as_slice(), b"v1-data");
        // New encryptions use v2
        let (env_v2, _) = mgr.encrypt("prod/payments/db-kek", b"v2-data", &ctx, "svc:app")?;
        assert_eq!(env_v2.key_version, 2);

        // Disabling active version v2 is rejected without allow_active override.
        assert!(matches!(
            mgr.transition_version(
                "prod/payments/db-kek",
                2,
                KeyVersionState::Disabled,
                None,
                false
            ),
            Err(KeyError::ActiveVersionDenied { .. })
        ));

        // Disabling retired v1 takes effect immediately; scheduling deletion is blocked by active usage.
        let _ = mgr.transition_version(
            "prod/payments/db-kek",
            1,
            KeyVersionState::Disabled,
            None,
            false,
        )?;
        assert!(mgr.decrypt(&env_v1, &ctx, "svc:app").is_err());
        assert!(matches!(
            mgr.transition_version(
                "prod/payments/db-kek",
                1,
                KeyVersionState::PendingDeletion,
                None,
                false
            ),
            Err(KeyError::KeyInActiveUse(_))
        ));
        // Force with approval succeeds
        let _ = mgr.transition_version(
            "prod/payments/db-kek",
            1,
            KeyVersionState::PendingDeletion,
            None,
            true,
        )?;

        // Premature PendingDeletion -> Destroyed refused until deadline passes.
        assert!(matches!(
            mgr.transition_version(
                "prod/payments/db-kek",
                1,
                KeyVersionState::Destroyed,
                None,
                true
            ),
            Err(KeyError::DeletionWindowActive { .. })
        ));

        // Audit-warn allows creating classical Ed25519 and surfaces warning.
        mgr.set_pqc_preset(PqcPreset::AuditWarn);
        let (_, create_warn) =
            mgr.create_key_with_warning("dev/legacy/sig", AlgId::Ed25519, KeyUsage::SignVerify)?;
        assert_eq!(create_warn, Some("NON_PQC_KEY_USED"));
        let summary = mgr.get_key_summary("dev/legacy/sig")?;
        assert!(!summary.step_up_required);
        assert_eq!(summary.alias, "dev/legacy/sig");
        let (sig, ver, _, warn) = mgr.sign("dev/legacy/sig", b"hi", "svc:legacy")?;
        assert_eq!(warn, Some("NON_PQC_KEY_USED"));
        mgr.set_pqc_preset(PqcPreset::PqStrict);
        assert!(matches!(
            mgr.sign("dev/legacy/sig", b"hi", "svc:legacy"),
            Err(KeyError::PqcDenied(_))
        ));
        assert!(matches!(
            mgr.verify("dev/legacy/sig", ver, b"hi", &sig, "svc:legacy"),
            Err(KeyError::PqcDenied(_))
        ));

        let _ = std::fs::remove_file(&path);
        Ok(())
    }

    #[test]
    fn invalid_deletion_window_rejected_and_purge_expired_deletions_wipes_secret()
    -> Result<(), Box<dyn std::error::Error>> {
        let path = std::env::temp_dir().join(format!("kms-keys-restore-{}", Uuid::new_v4()));
        kms_os::offline::private_dir(&path)?;
        let mek = random_locked::<32>(true)?;
        let uuid = Uuid::new_v4();
        let derive = || derive_mek_subkeys(&mek, uuid.as_bytes());
        let db_path = path.join("state.redb");
        let store = Arc::new(KmsStore::create(
            &db_path,
            &db_path.with_extension("invocations.redb"),
            uuid,
            derive()?,
            "pq-hybrid",
        )?);
        let mgr = KeyManager::new(store.clone(), PqcPreset::PqHybrid);
        let rec = mgr.create_key(
            "prod/payments/window-key",
            AlgId::Aes256Gcm,
            KeyUsage::EncryptDecrypt,
        )?;
        let _ = mgr.rotate_key_verified("prod/payments/window-key", 1)?;
        let _ = mgr.transition_version(
            "prod/payments/window-key",
            1,
            KeyVersionState::Disabled,
            None,
            false,
        )?;

        assert!(matches!(
            mgr.transition_version(
                "prod/payments/window-key",
                1,
                KeyVersionState::PendingDeletion,
                Some(MIN_DELETION_WINDOW_SECS - 1),
                true
            ),
            Err(KeyError::InvalidDeletionWindow(_))
        ));
        assert!(matches!(
            mgr.transition_version(
                "prod/payments/window-key",
                1,
                KeyVersionState::PendingDeletion,
                Some(MAX_DELETION_WINDOW_SECS + 1),
                true
            ),
            Err(KeyError::InvalidDeletionWindow(_))
        ));

        let pending = mgr.transition_version(
            "prod/payments/window-key",
            1,
            KeyVersionState::PendingDeletion,
            Some(MIN_DELETION_WINDOW_SECS),
            true,
        )?;
        assert_eq!(
            mgr.version_state(&pending, 1)?,
            KeyVersionState::PendingDeletion
        );
        assert!(mgr.purge_expired_deletions()?.is_empty());

        // Backdate deletion deadline to the past to exercise purge_expired_deletions().
        let mut expired = mgr.load_version_meta(&pending, 1)?;
        expired.deletion_deadline_unix = Some(kms_os::unix_now_secs().saturating_sub(1));
        {
            let wtxn = store.db().begin_write()?;
            let mut t = wtxn.open_table(T_KEY_VERSION_META)?;
            let mut delta = [0; 48];
            mgr.write_version_meta(&mut t, rec.key_uuid.as_bytes(), &expired, true, &mut delta)?;
            drop(t);
            store.commit_write_txn(wtxn, Some(delta))?;
        }

        let seal = path.join("sealed.mek");
        kms_os::offline::create_private(&seal, b"synthetic seal")?;
        let archive = path.join("fixture.rkmsbak");
        let target = path.join("restored");
        kms_os::offline::private_dir(&target)?;
        let created = kms_store::create_encrypted_backup_with_options(
            &store,
            &db_path,
            &seal,
            &archive,
            1,
            "00".repeat(48),
            kms_store::BackupOptions::default(),
        )?;
        let ledger_path = db_path.with_extension("invocations.redb");
        drop(mgr);
        drop(store);
        let (_, restored) = kms_store::restore_encrypted_backup_verified(
            &archive,
            derive()?,
            &target,
            None,
            &created.identity,
            &ledger_path,
        )?;
        let restored = KeyManager::new(Arc::new(restored), PqcPreset::PqHybrid);
        assert!(restored.purge_expired_deletions()?.is_empty());
        restored.transition_version(
            "prod/payments/window-key",
            1,
            KeyVersionState::Disabled,
            None,
            false,
        )?;
        assert!(matches!(
            restored.transition_version(
                "prod/payments/window-key",
                1,
                KeyVersionState::PendingDeletion,
                None,
                false
            ),
            Err(KeyError::KeyInActiveUse(_))
        ));
        drop(restored);

        let store = Arc::new(KmsStore::open(&db_path, &ledger_path, derive()?)?);
        let mgr = KeyManager::new(store.clone(), PqcPreset::PqHybrid);
        let receipts = mgr.purge_expired_deletions()?;
        assert_eq!(receipts.len(), 1);
        assert_eq!(
            (receipts[0].key_uuid, receipts[0].version),
            (rec.key_uuid, 1)
        );
        assert_eq!(mgr.pending_purge_receipts()?, receipts);
        let archive_with_receipt = path.join("fixture-with-receipt.rkmsbak");
        let target_with_receipt = path.join("restored-with-receipt");
        kms_os::offline::private_dir(&target_with_receipt)?;
        let created = kms_store::create_encrypted_backup_with_options(
            &store,
            &db_path,
            &seal,
            &archive_with_receipt,
            1,
            "00".repeat(48),
            kms_store::BackupOptions::default(),
        )?;
        drop(mgr);
        drop(store);
        let (_, restored) = kms_store::restore_encrypted_backup_verified(
            &archive_with_receipt,
            derive()?,
            &target_with_receipt,
            None,
            &created.identity,
            &ledger_path,
        )?;
        let restored = KeyManager::new(Arc::new(restored), PqcPreset::PqHybrid);
        assert_eq!(restored.pending_purge_receipts()?, receipts);
        drop(restored);
        let store = Arc::new(KmsStore::open(&db_path, &ledger_path, derive()?)?);
        let mgr = KeyManager::new(store.clone(), PqcPreset::PqHybrid);
        let after = mgr.get_key_by_uuid(rec.key_uuid)?;
        let meta = mgr.load_version_meta(&after, 1)?;
        assert_eq!(meta.state, KeyVersionState::Destroyed);
        assert!(meta.deletion_deadline_unix.is_none());
        {
            let rtxn = store.db().begin_read()?;
            let t_vers = rtxn.open_table(T_KEY_VERSIONS)?;
            assert!(t_vers.get((rec.key_uuid.as_bytes(), 1u32))?.is_none());
            assert!(t_vers.get((rec.key_uuid.as_bytes(), 2u32))?.is_some());
        }
        drop(mgr);
        let keys = Arc::try_unwrap(store)
            .map_err(|_| "store still shared")?
            .into_subkeys();
        let mut reopened = KmsStore::open(
            &path.join("state.redb"),
            &path.join("state.redb").with_extension("invocations.redb"),
            keys,
        )?;
        assert!(reopened.check_integrity()?);
        let mgr = KeyManager::new(Arc::new(reopened), PqcPreset::PqHybrid);
        assert_eq!(
            mgr.version_state(&mgr.get_key_by_ref(&rec.alias)?, 1)?,
            KeyVersionState::Destroyed,
        );
        assert_eq!(mgr.pending_purge_receipts()?, receipts);
        mgr.acknowledge_purge_receipts(&receipts)?;
        assert!(mgr.pending_purge_receipts()?.is_empty());

        drop(mgr);
        std::fs::remove_dir_all(path)?;
        Ok(())
    }

    #[test]
    fn backup_signing_rejects_rotation_after_public_key_selection()
    -> Result<(), Box<dyn std::error::Error>> {
        let (path, store) = temp_store()?;
        let keys = KeyManager::new(store, PqcPreset::PqHybrid);
        let alias = "prod/backup/signer";
        keys.create_key(alias, AlgId::MlDsa65, KeyUsage::SignVerify)?;
        let (before, reservation) = keys.prepare_signing(alias)?;
        keys.rotate_key_verified(alias, 1)?;
        let header = b"synthetic backup header";
        assert!(matches!(
            keys.sign_with_reservation(
                reservation,
                Some(before.active_version),
                header,
                "system:backup"
            ),
            Err(KeyError::ActiveVersionChanged {
                expected: 1,
                actual: 2
            })
        ));
        let after = keys.get_public_key(alias, None)?;
        let (_, reservation) = keys.prepare_signing(alias)?;
        let (signature, ..) =
            keys.sign_with_reservation(reservation, Some(after.version), header, "system:backup")?;
        assert!(kms_core::verify_signature(
            after.alg_id,
            &after.public_key,
            header,
            &signature,
        )?);
        drop(keys);
        std::fs::remove_dir_all(path)?;
        Ok(())
    }

    #[test]
    fn ca_signing_rate_limits_eleventh_signature() -> Result<(), Box<dyn std::error::Error>> {
        let (path, store) = temp_store()?;
        let mgr = KeyManager::new(store, PqcPreset::PqHybrid);
        let _ = mgr.create_key("prod/ca/root-signing", AlgId::MlDsa65, KeyUsage::CaSigning)?;
        let summary = mgr.get_key_summary("prod/ca/root-signing")?;
        assert!(summary.step_up_required);

        let mut pending = Vec::new();
        for _ in 0..DEFAULT_SIGNING_RATE_LIMIT {
            pending.push(mgr.prepare_signing(&summary.key_uuid.to_string())?.1);
        }
        mgr.prune_signing_rate_windows();
        assert!(matches!(
            mgr.prepare_signing(&summary.alias),
            Err(KeyError::RateLimited { .. })
        ));
        drop(pending);
        for i in 0..DEFAULT_SIGNING_RATE_LIMIT {
            let msg = format!("cert-{i}");
            let _ = mgr.sign("prod/ca/root-signing", msg.as_bytes(), "svc:ca")?;
        }
        assert!(matches!(
            mgr.prepare_signing(&summary.alias),
            Err(KeyError::RateLimited { .. })
        ));
        assert!(matches!(
            mgr.sign("prod/ca/root-signing", b"cert-11", "svc:ca"),
            Err(KeyError::RateLimited { .. })
        ));

        mgr.rotate_key_verified_with_options(&summary.alias, 1, None)?;
        assert!(matches!(
            mgr.prepare_signing(&summary.alias),
            Err(KeyError::RateLimited { .. })
        ));
        let next_generation = KeyManager::new(mgr.store.clone(), PqcPreset::PqHybrid);
        next_generation.prepare_signing(&summary.alias)?;
        let _ = std::fs::remove_file(&path);
        Ok(())
    }

    #[test]
    fn conflicting_rotations_publish_only_one_candidate() -> Result<(), Box<dyn std::error::Error>>
    {
        let (path, store) = temp_store()?;
        let keys = KeyManager::new(store, PqcPreset::PqHybrid);
        let alias = "prod/payments/rotation-race";
        keys.create_key(alias, AlgId::MlDsa65, KeyUsage::SignVerify)?;
        let start = std::sync::Barrier::new(2);
        let outcomes = std::thread::scope(|scope| {
            let rotate = || {
                start.wait();
                keys.rotate_key_verified(alias, 1).map(|(_, _, new)| new)
            };
            [scope.spawn(rotate), scope.spawn(rotate)].map(|worker| worker.join())
        });
        let mut committed = 0;
        for outcome in outcomes {
            match outcome.map_err(|_| "rotation worker panicked")? {
                Ok(2) => committed += 1,
                Err(KeyError::ActiveVersionChanged {
                    expected: 1,
                    actual: 2,
                }) => {}
                other => return Err(format!("unexpected rotation result {other:?}").into()),
            }
        }
        assert_eq!(committed, 1);
        let public = keys.get_public_key(alias, None)?;
        assert_eq!(public.version, 2);
        let message = b"winning candidate";
        let (signature, ..) = keys.sign(alias, message, "svc:app")?;
        assert!(kms_core::verify_signature(
            public.alg_id,
            &public.public_key,
            message,
            &signature,
        )?);
        drop(keys);
        std::fs::remove_dir_all(path)?;
        Ok(())
    }

    #[test]
    fn concurrent_live_rotation_v1_to_v2_stress_test() -> Result<(), Box<dyn std::error::Error>> {
        let (path, store) = temp_store()?;
        let mgr = Arc::new(KeyManager::new(store, PqcPreset::PqHybrid));
        let alias = "prod/payments/live-rotate";
        let _ = mgr.create_key(alias, AlgId::Aes256Gcm, KeyUsage::EncryptDecrypt)?;
        let ctx = EncryptionContext::new().insert("tenant_id", "acme");
        let (env_v1, _) = mgr.encrypt(alias, b"historical-v1", &ctx, "svc:app")?;
        let env_v1 = Arc::new(env_v1);

        let rotated = Arc::new(AtomicBool::new(false));
        let mut handles = Vec::new();
        for t in 0..4usize {
            let mgr_c = mgr.clone();
            let env_c = env_v1.clone();
            let ctx_c = ctx.clone();
            let rotated_c = rotated.clone();
            handles.push(std::thread::spawn(move || -> Result<(), String> {
                let mut i = 0usize;
                while !rotated_c.load(Ordering::Acquire) || i < 50 {
                    let payload = format!("t{t}-m{i}");
                    let (env, _) = mgr_c
                        .encrypt(alias, payload.as_bytes(), &ctx_c, "svc:app")
                        .map_err(|e| format!("encrypt failed: {e}"))?;
                    let (pt, _, _) = mgr_c
                        .decrypt(&env, &ctx_c, "svc:app")
                        .map_err(|e| format!("decrypt new failed: {e}"))?;
                    if pt.as_slice() != payload.as_bytes() {
                        return Err("roundtrip mismatch".into());
                    }
                    let (pt_v1, _, _) = mgr_c
                        .decrypt(&env_c, &ctx_c, "svc:app")
                        .map_err(|e| format!("decrypt v1 failed: {e}"))?;
                    if pt_v1.as_slice() != b"historical-v1" {
                        return Err("v1 mismatch".into());
                    }
                    i += 1;
                }
                Ok(())
            }));
        }

        let (_, old_v, new_v) = mgr.rotate_key_verified(alias, 1)?;
        assert_eq!((old_v, new_v), (1, 2));
        rotated.store(true, Ordering::Release);

        for h in handles {
            h.join()
                .map_err(|_| "rotation stress thread panicked".to_string())??;
        }
        let (env_post, _) = mgr.encrypt(alias, b"after", &ctx, "svc:app")?;
        assert_eq!(env_post.key_version, 2);

        let _ = std::fs::remove_file(&path);
        Ok(())
    }

    #[test]
    fn disable_waits_for_admitted_use_and_preserves_cooldown()
    -> Result<(), Box<dyn std::error::Error>> {
        let (path, store) = temp_store()?;
        let mgr = KeyManager::new(store, PqcPreset::PqHybrid);
        let alias = "prod/payments/admitted-use";
        let rec = mgr.create_key(alias, AlgId::Aes256Gcm, KeyUsage::EncryptDecrypt)?;
        let ctx = EncryptionContext::new();
        let (historical, _) = mgr.encrypt(alias, b"historical", &ctx, "svc:fixture")?;
        mgr.rotate_key_verified(alias, 1)?;

        std::thread::scope(|scope| -> Result<(), Box<dyn std::error::Error>> {
            // Hold the redb writer so the admitted decrypt must wait to persist usage.
            let usage = mgr.store.db().begin_write()?;
            let decrypt = scope.spawn(|| mgr.decrypt(&historical, &ctx, "svc:reader"));
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                match mgr.lifecycle.try_write() {
                    Err(std::sync::TryLockError::WouldBlock) => break,
                    result if Instant::now() >= deadline => {
                        drop(result);
                        drop(usage);
                        return Err("decrypt did not acquire the lifecycle guard".into());
                    }
                    _ => std::thread::yield_now(),
                }
            }
            let (started, running) = std::sync::mpsc::channel();
            let manager = &mgr;
            let disable = scope.spawn(move || {
                let _ = started.send(());
                manager.transition_version(alias, 1, KeyVersionState::Disabled, None, false)
            });
            let running = running.recv_timeout(Duration::from_secs(5));
            drop(usage);
            running?;
            let (plaintext, _, _) = decrypt.join().map_err(|_| "decrypt panicked")??;
            assert_eq!(plaintext.as_slice(), b"historical");
            let disabled = disable.join().map_err(|_| "disable panicked")??;
            assert_eq!(mgr.version_state(&disabled, 1)?, KeyVersionState::Disabled);
            Ok(())
        })?;

        let uuid = rec.key_uuid.to_string();
        for key_ref in [alias, uuid.as_str()] {
            assert_eq!(
                mgr.version_state(&mgr.get_key_by_ref(key_ref)?, 1)?,
                KeyVersionState::Disabled
            );
        }
        assert!(matches!(
            mgr.decrypt(&historical, &ctx, "svc:reader"),
            Err(KeyError::StateDenied {
                version: 1,
                state: KeyVersionState::Disabled,
                ..
            })
        ));
        assert!(matches!(
            mgr.transition_version(alias, 1, KeyVersionState::PendingDeletion, None, false),
            Err(KeyError::KeyInActiveUse(_))
        ));
        let usage = mgr.get_usage(alias, None, 128)?.0;
        assert_eq!(usage.len(), 2);
        let reader = usage
            .iter()
            .find(|usage| usage.principal == "svc:reader")
            .ok_or("missing decrypt usage")?;
        assert_eq!((reader.version, reader.op_count), (1, 1));
        drop(mgr);
        std::fs::remove_dir_all(path)?;
        Ok(())
    }

    #[test]
    fn competing_rotation_samples_do_not_commit_a_second_rotation()
    -> Result<(), Box<dyn std::error::Error>> {
        let (path, store) = temp_store()?;
        let mgr = KeyManager::new(store.clone(), PqcPreset::PqHybrid);
        let alias = "prod/payments/competing-rotation";
        let key = mgr.create_key(alias, AlgId::Aes256Gcm, KeyUsage::EncryptDecrypt)?;
        let ctx = EncryptionContext::new();
        let (historical, _) = mgr.encrypt(alias, b"rotation sample", &ctx, "svc:fixture")?;
        let sample = historical.encode()?;
        let earlier_snapshot = store.db().begin_read()?;
        let start = std::sync::Barrier::new(2);
        let (first, second) = std::thread::scope(|scope| {
            let rotate = || {
                start.wait();
                mgr.rotate_key_verified_with_options(alias, 1, Some(sample.as_slice()))
            };
            let first = scope.spawn(rotate);
            let second = scope.spawn(rotate);
            (first.join(), second.join())
        });
        let first = first.map_err(|_| "rotation panicked")?;
        let second = second.map_err(|_| "rotation panicked")?;
        match (first, second) {
            (
                Ok((_, old, new, _)),
                Err(KeyError::ActiveVersionChanged {
                    expected: 1,
                    actual: 2,
                }),
            )
            | (
                Err(KeyError::ActiveVersionChanged {
                    expected: 1,
                    actual: 2,
                }),
                Ok((_, old, new, _)),
            ) => {
                assert_eq!((old, new), (1, 2));
            }
            _ => return Err("expected one committed rotation and one stale precondition".into()),
        }
        assert_eq!(
            mgr.read_key(&earlier_snapshot, key.key_uuid)?
                .active_version,
            1
        );
        assert_eq!(mgr.get_key_by_uuid(key.key_uuid)?.active_version, 2);
        assert_eq!(mgr.get_key_by_ref(alias)?.active_version, 2);
        drop(earlier_snapshot);

        drop(mgr);
        let keys = Arc::try_unwrap(store)
            .map_err(|_| "store still shared")?
            .into_subkeys();
        let mut reopened = KmsStore::open(
            &path.join("state.redb"),
            &path.join("state.redb").with_extension("invocations.redb"),
            keys,
        )?;
        assert!(reopened.check_integrity()?);
        let mgr = KeyManager::new(Arc::new(reopened), PqcPreset::PqHybrid);
        for key_ref in [alias, key.key_uuid.to_string().as_str()] {
            let (rec, versions, next) = mgr.describe_versions(key_ref, None, 128)?;
            assert_eq!(rec.active_version, 2);
            assert_eq!(versions.len(), 2);
            assert!(next.is_none());
            assert_eq!(
                mgr.version_state(&rec, 1)?,
                KeyVersionState::RetiredDecryptOnly
            );
        }
        let (plaintext, _, _) = mgr.decrypt(&historical, &ctx, "svc:reader")?;
        assert_eq!(plaintext.as_slice(), b"rotation sample");
        drop(mgr);
        std::fs::remove_dir_all(path)?;
        Ok(())
    }

    #[test]
    fn alias_double_create_race_and_re_encrypt_checked() -> Result<(), Box<dyn std::error::Error>> {
        let (path, store) = temp_store()?;
        let mgr = Arc::new(KeyManager::new(store, PqcPreset::PqHybrid));
        let alias = "prod/payments/race-key";
        let successes = Arc::new(AtomicUsize::new(0));
        let conflicts = Arc::new(AtomicUsize::new(0));

        let mut handles = Vec::new();
        for _ in 0..8usize {
            let mgr_c = mgr.clone();
            let ok_c = successes.clone();
            let err_c = conflicts.clone();
            handles.push(std::thread::spawn(move || -> Result<(), String> {
                match mgr_c.create_key(alias, AlgId::Aes256Gcm, KeyUsage::EncryptDecrypt) {
                    Ok(_) => {
                        ok_c.fetch_add(1, Ordering::Relaxed);
                        Ok(())
                    }
                    Err(KeyError::AlreadyExists(_)) => {
                        err_c.fetch_add(1, Ordering::Relaxed);
                        Ok(())
                    }
                    Err(e) => Err(format!("unexpected create error: {e}")),
                }
            }));
        }
        for h in handles {
            h.join()
                .map_err(|_| "alias race thread panicked".to_string())??;
        }
        assert_eq!(successes.load(Ordering::Relaxed), 1);
        assert_eq!(conflicts.load(Ordering::Relaxed), 7);

        let _ = mgr.create_key(
            "prod/payments/dest-key",
            AlgId::Aes256Gcm,
            KeyUsage::EncryptDecrypt,
        )?;
        let ctx = EncryptionContext::new().insert("tenant_id", "acme");
        let (src_env, _) = mgr.encrypt(alias, b"secret", &ctx, "svc:app")?;
        let (src_rec, dst_env, src_warn, dst_warn) =
            mgr.re_encrypt_checked(&src_env, &ctx, "prod/payments/dest-key", &ctx, "svc:app")?;
        assert_eq!(src_rec.alias, alias);
        assert!(src_warn.is_none());
        assert!(dst_warn.is_none());
        let (pt, dst_rec, _) = mgr.decrypt(&dst_env, &ctx, "svc:app")?;
        assert_eq!(dst_rec.alias, "prod/payments/dest-key");
        assert_eq!(pt.as_slice(), b"secret");

        // Checked key length rejects short symmetric material without panicking.
        assert!(matches!(
            checked_key_32(&[1u8; 16]),
            Err(KeyError::Crypto(CoreError::InvalidLength {
                expected: 32,
                got: 16
            }))
        ));

        let _ = std::fs::remove_file(&path);
        Ok(())
    }

    #[test]
    fn acknowledged_usage_survives_process_exit() -> Result<(), Box<dyn std::error::Error>> {
        const CHILD_DB: &str = "KMS_USAGE_EXIT_TEST_DATABASE";
        const ALIAS: &str = "prod/payments/abrupt-usage";
        let instance = Uuid::from_u128(4506);
        let mek = kms_os::LockedBuf::from_slice_secret_mem(&[21; 32])?;
        let subkeys = || derive_mek_subkeys(&mek, instance.as_bytes());
        if let Some(path) = std::env::var_os(CHILD_DB) {
            let store = Arc::new(KmsStore::open(
                std::path::Path::new(&path),
                &std::path::Path::new(&path).with_extension("invocations.redb"),
                subkeys()?,
            )?);
            let manager = KeyManager::new(store, PqcPreset::PqHybrid);
            manager.encrypt(ALIAS, b"fixture", &EncryptionContext::new(), "svc:child")?;
            std::process::exit(0);
        }

        let dir = std::env::temp_dir().join(format!("kms-usage-exit-{}", Uuid::new_v4()));
        kms_os::offline::private_dir(&dir)?;
        let path = dir.join("state.redb");
        let store = Arc::new(KmsStore::create(
            &path,
            &path.with_extension("invocations.redb"),
            instance,
            subkeys()?,
            "pq-hybrid",
        )?);
        let manager = KeyManager::new(store, PqcPreset::PqHybrid);
        manager.create_key(ALIAS, AlgId::Aes256Gcm, KeyUsage::EncryptDecrypt)?;
        drop(manager);
        let output = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", "tests::acknowledged_usage_survives_process_exit"])
            .env(CHILD_DB, &path)
            .output()?;
        assert!(
            output.status.success(),
            "usage child failed: {:?}",
            output.status
        );
        let store = Arc::new(KmsStore::open(
            &path,
            &path.with_extension("invocations.redb"),
            subkeys()?,
        )?);
        let manager = KeyManager::new(store, PqcPreset::PqHybrid);
        let usage = manager.get_usage(ALIAS, None, 128)?.0;
        assert_eq!(usage.len(), 1);
        assert_eq!(
            (
                usage[0].version,
                usage[0].op_count,
                usage[0].principal.as_str()
            ),
            (1, 1, "svc:child")
        );
        manager.rotate_key_verified(ALIAS, 1)?;
        manager.transition_version(ALIAS, 1, KeyVersionState::Disabled, None, false)?;
        assert!(matches!(
            manager.transition_version(ALIAS, 1, KeyVersionState::PendingDeletion, None, false),
            Err(KeyError::KeyInActiveUse(_))
        ));
        drop(manager);
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn concurrent_encryptions_preserve_all_durable_usage() -> Result<(), Box<dyn std::error::Error>>
    {
        let (path, store) = temp_store()?;
        let mgr = KeyManager::new(store, PqcPreset::PqHybrid);
        let alias = "prod/payments/usage-key";
        mgr.create_key(alias, AlgId::Aes256Gcm, KeyUsage::EncryptDecrypt)?;
        std::thread::scope(|scope| -> Result<(), Box<dyn std::error::Error>> {
            let mut writers = Vec::new();
            for _ in 0..4 {
                writers.push(scope.spawn(|| -> Result<(), KeyError> {
                    for _ in 0..16 {
                        mgr.encrypt(alias, b"usage", &EncryptionContext::new(), "svc:worker")?;
                    }
                    Ok(())
                }));
            }
            for writer in writers {
                writer.join().map_err(|_| "writer thread panicked")??;
            }
            Ok(())
        })?;
        let keys = Arc::try_unwrap(mgr.store)
            .map_err(|_| "store still shared")?
            .into_subkeys();
        let store = KmsStore::open(
            &path.join("state.redb"),
            &path.join("state.redb").with_extension("invocations.redb"),
            keys,
        )?;
        let mgr = KeyManager::new(Arc::new(store), PqcPreset::PqHybrid);
        let entries = mgr.get_usage(alias, None, 128)?.0;
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].op_count, 64);
        drop(mgr);
        std::fs::remove_dir_all(path)?;
        Ok(())
    }

    #[test]
    fn re_encrypt_accounts_for_both_versions_in_one_durable_commit()
    -> Result<(), Box<dyn std::error::Error>> {
        let (path, store) = temp_store()?;
        let mgr = KeyManager::new(store, PqcPreset::PqHybrid);
        let source = "prod/payments/source";
        let destination = "prod/payments/destination";
        let ctx = EncryptionContext::new();
        mgr.create_key(source, AlgId::Aes256Gcm, KeyUsage::EncryptDecrypt)?;
        mgr.create_key(destination, AlgId::Aes256Gcm, KeyUsage::EncryptDecrypt)?;
        let (envelope, _) = mgr.encrypt(source, b"initial", &ctx, "svc:source")?;
        assert!(
            mgr.re_encrypt(&envelope, &ctx, "prod/payments/absent", &ctx, "svc:migrate")
                .is_err()
        );
        assert_eq!(mgr.get_usage(source, None, 128)?.0.len(), 1);
        assert!(mgr.get_usage(destination, None, 128)?.0.is_empty());

        mgr.store.lose_next_commit_ack_for_test();
        assert!(matches!(
            mgr.re_encrypt(&envelope, &ctx, destination, &ctx, "svc:migrate"),
            Err(KeyError::Store(StoreError::OutcomeUnknown))
        ));
        let subkeys = Arc::try_unwrap(mgr.store)
            .map_err(|_| "store still shared")?
            .into_subkeys();
        let mgr = KeyManager::new(
            Arc::new(KmsStore::open(
                &path.join("state.redb"),
                &path.join("state.redb").with_extension("invocations.redb"),
                subkeys,
            )?),
            PqcPreset::PqHybrid,
        );
        for key in [source, destination] {
            let rows = mgr.get_usage(key, None, 128)?.0;
            let migration = rows
                .iter()
                .find(|row| row.principal == "svc:migrate")
                .ok_or("missing migration usage")?;
            assert_eq!((migration.version, migration.op_count), (1, 1));
        }
        drop(mgr);
        std::fs::remove_dir_all(path)?;
        Ok(())
    }

    #[test]
    fn durable_usage_reports_exact_uuid_prefix_at_final_version()
    -> Result<(), Box<dyn std::error::Error>> {
        let (path, store) = temp_store()?;
        let mgr = KeyManager::new(store, PqcPreset::PqHybrid);
        let alias = "prod/payments/usage-key";
        let key = mgr.create_key(alias, AlgId::Aes256Gcm, KeyUsage::EncryptDecrypt)?;
        let other = mgr.create_key(
            "prod/payments/other",
            AlgId::Aes256Gcm,
            KeyUsage::EncryptDecrypt,
        )?;
        // Write a representative final-version row directly without rotating 2^32 times.
        let principal = "\u{10ffff}tail";
        mgr.record_usage(&[(key.key_uuid, 1), (key.key_uuid, u32::MAX)], principal)?;
        mgr.record_usage(&[(other.key_uuid, u32::MAX)], principal)?;
        let rows = mgr.get_usage(alias, None, 128)?.0;
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].version, 1);
        assert_eq!(rows[1].version, u32::MAX);
        assert!(rows.iter().all(|entry| entry.key_uuid == key.key_uuid
            && entry.principal == principal
            && entry.op_count == 1));
        drop(mgr);
        std::fs::remove_dir_all(path)?;
        Ok(())
    }

    #[test]
    fn usage_commit_loss_withholds_crypto_result_and_requires_verified_reopen()
    -> Result<(), Box<dyn std::error::Error>> {
        let (path, store) = temp_store()?;
        let mgr = KeyManager::new(store, PqcPreset::PqHybrid);
        let alias = "prod/payments/unconfirmed-usage";
        mgr.create_key(alias, AlgId::Aes256Gcm, KeyUsage::EncryptDecrypt)?;
        mgr.store.lose_next_commit_ack_for_test();
        assert!(matches!(
            mgr.encrypt(alias, b"data", &EncryptionContext::new(), "svc:writer"),
            Err(KeyError::Store(StoreError::OutcomeUnknown))
        ));
        assert!(mgr.store.needs_reopen());
        assert!(matches!(
            mgr.get_usage(alias, None, 128),
            Err(KeyError::Store(StoreError::OutcomeUnknown))
        ));
        let keys = Arc::try_unwrap(mgr.store)
            .map_err(|_| "store still shared")?
            .into_subkeys();
        let store = KmsStore::open(
            &path.join("state.redb"),
            &path.join("state.redb").with_extension("invocations.redb"),
            keys,
        )?;
        let mgr = KeyManager::new(Arc::new(store), PqcPreset::PqHybrid);
        let entries = mgr.get_usage(alias, None, 128)?.0;
        assert_eq!(entries.len(), 1);
        assert_eq!(
            (entries[0].principal.as_str(), entries[0].op_count),
            ("svc:writer", 1)
        );
        mgr.rotate_key_verified(alias, 1)?;
        mgr.transition_version(alias, 1, KeyVersionState::Disabled, None, false)?;
        assert!(matches!(
            mgr.transition_version(alias, 1, KeyVersionState::PendingDeletion, None, false),
            Err(KeyError::KeyInActiveUse(_))
        ));
        mgr.transition_version(alias, 1, KeyVersionState::PendingDeletion, None, true)?;
        drop(mgr);
        std::fs::remove_dir_all(path)?;
        Ok(())
    }

    #[test]
    fn aes128_legacy_roundtrip_audit_warn_and_pq_strict_refusal()
    -> Result<(), Box<dyn std::error::Error>> {
        let (path, store) = temp_store()?;
        let mgr = KeyManager::new(store, PqcPreset::AuditWarn);
        let (rec, warn) = mgr.create_key_with_warning(
            "prod/legacy/aes128-key",
            AlgId::Aes128GcmLegacy,
            KeyUsage::EncryptDecrypt,
        )?;
        assert_eq!(warn, Some("NON_PQC_KEY_USED"));

        let ctx = EncryptionContext::new().insert("app", "migration");
        let (env, e_warn) = mgr.encrypt("prod/legacy/aes128-key", b"legacy-data", &ctx, "svc:m")?;
        assert_eq!(e_warn, Some("NON_PQC_KEY_USED"));
        let (pt, _, d_warn) = mgr.decrypt(&env, &ctx, "svc:m")?;
        assert_eq!(pt.as_slice(), b"legacy-data");
        assert_eq!(d_warn, Some("NON_PQC_KEY_USED"));

        // Rotate with empty-context sample ciphertext verification on AES-128-GCM legacy key!
        let (sample_env, _) = mgr.encrypt(
            "prod/legacy/aes128-key",
            b"rotation-probe",
            &EncryptionContext::new(),
            "svc:m",
        )?;
        let env_bytes = sample_env.encode()?;
        let (rot, old_v, new_v, _) =
            mgr.rotate_key_verified_with_options(&rec.alias, 1, Some(&env_bytes))?;
        assert_eq!((old_v, new_v), (1, 2));
        assert_eq!(rot.active_version, 2);
        let (pt_after, _, _) = mgr.decrypt(&env, &ctx, "svc:m")?;
        assert_eq!(pt_after.as_slice(), b"legacy-data");

        // Switching to pq-strict must refuse even decrypting stored AES-128-GCM key.
        mgr.set_pqc_preset(PqcPreset::PqStrict);
        assert!(matches!(
            mgr.decrypt(&env, &ctx, "svc:m"),
            Err(KeyError::PqcDenied(_))
        ));
        let _ = std::fs::remove_file(&path);
        Ok(())
    }
}
