//! OS peer-credential/mTLS authentication and bounded, deduplicated short-TTL leases.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use dashmap::DashMap;
use kms_core::{fill_random, sha384};
use kms_store::store::xor_digest_into;
use kms_store::{KmsStore, StoreError, T_LEASES, T_USED_NONCES};
use redb::{Durability, ReadableDatabase, ReadableTable, ReadableTableMetadata, WriteTransaction};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;
use zeroize::Zeroizing;

/// Hard server-side default machine/app lease TTL (10 minutes).
pub const DEFAULT_MACHINE_LEASE_TTL_SECS: u64 = 600;
/// Hard server-side ceiling for machine/app leases (60 minutes).
pub const MAX_MACHINE_LEASE_TTL_SECS: u64 = 3600;
/// Hard server-side default admin CLI lease TTL (15 minutes).
pub const DEFAULT_ADMIN_LEASE_TTL_SECS: u64 = 900;
/// Step-up MFA approval token TTL (5 minutes).
pub const STEP_UP_TTL_SECS: u64 = 300;
/// Minimum caller-requested session lease TTL (prevents 1s DB churn DoS).
pub const MIN_MACHINE_LEASE_TTL_SECS: u64 = 30;
/// Maximum concurrent active leases allowed per principal.
pub const MAX_CONCURRENT_LEASES_PER_PRINCIPAL: usize = 16;
/// Separate cap for concurrent unconsumed step-up MFA tokens per principal.
pub const MAX_STEP_UP_TOKENS_PER_PRINCIPAL: usize = 16;
/// Global hard ceiling on total concurrent active leases across all principals.
pub const MAX_TOTAL_ACTIVE_LEASES: usize = 4096;
/// Maximum retained step-up approval nonce hashes in `T_USED_NONCES`.
pub const MAX_PERSISTED_STEP_UP_NONCES: usize = 100_000;
const MAX_NONCES_PRUNED_PER_ISSUANCE: usize = 256;
type NonceExpirations = BTreeSet<(u64, [u8; 48])>;
type LeaseRemoval = ([u8; 48], [u8; 48]);
/// Maximum allowed length for a lease scope string.
pub const MAX_LEASE_SCOPE_LEN: usize = 64;
const LEASE_TOKEN_PREFIX: &str = "rkmst_";
const LEASE_TOKEN_RANDOM_BYTES: usize = 32;
pub const LEASE_TOKEN_LEN: usize = LEASE_TOKEN_PREFIX.len() + LEASE_TOKEN_RANDOM_BYTES * 2;

/// Errors raised by authentication and lease management.
#[derive(Debug, Error)]
pub enum AuthError {
    #[error("unauthorized principal or missing binding")]
    Unauthorized,

    #[error("invalid lease scope: {0}")]
    InvalidScope(String),

    #[error("lease invalid, expired, or revoked")]
    InvalidLease,

    #[error(
        "too many concurrent leases for principal `{0}` (cap {MAX_CONCURRENT_LEASES_PER_PRINCIPAL})"
    )]
    LeaseCapExceeded(String),

    #[error("storage error: {0}")]
    Store(#[from] StoreError),

    #[error("crypto error: {0}")]
    Crypto(#[from] kms_core::CoreError),

    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),

    #[error("redb error: {0}")]
    Redb(String),
}

/// Attestation identity and bound target retained with a single-use credential.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StepUpApproval {
    pub action: String,
    pub approval_id: Uuid,
    pub approver_principal: String,
    pub resource: String,
}

impl StepUpApproval {
    pub fn new(approver_principal: &str, action: &str, resource: &str) -> Self {
        Self {
            action: action.to_string(),
            approval_id: Uuid::new_v4(),
            approver_principal: approver_principal.to_string(),
            resource: resource.to_string(),
        }
    }
}

/// Persisted lease metadata (keyed in `T_LEASES` by `SHA-384(lease_token)`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeaseRecord {
    #[serde(with = "kms_core::serde_zeroizing::bytes48")]
    pub token_hash: [u8; 48],
    #[serde(with = "kms_core::serde_zeroizing::bytes48")]
    pub dedup_key: [u8; 48],
    pub principal: String,
    pub scope: String,
    pub peer_endpoint: String,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub is_step_up: bool,
    pub is_admin: bool,
    pub approval: Option<StepUpApproval>,
}

/// Lease handle returned to caller after authentication (raw token shown once).
pub struct IssuedLease {
    pub token: Zeroizing<String>,
    pub record: LeaseRecord,
    pub deduplicated: bool,
}

impl std::fmt::Debug for IssuedLease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "IssuedLease(principal={}, expires_at={}, dedup={}, token=[REDACTED])",
            self.record.principal, self.record.expires_at_unix, self.deduplicated
        )
    }
}

/// Strips ephemeral `,pid=<digits>`, `,pid=Some(<digits>)`, or `,pid=None` components strictly
/// on `unix:` / `win:` OS-peer labels so short-lived CLI processes reuse 1 lease instead of
/// exhausting [`MAX_CONCURRENT_LEASES_PER_PRINCIPAL`]. mTLS labels are never modified.
pub fn normalize_peer_for_dedup(peer_endpoint: &str) -> String {
    if !peer_endpoint.starts_with("unix:") && !peer_endpoint.starts_with("win:") {
        return peer_endpoint.to_string();
    }
    peer_endpoint
        .split(',')
        .filter(|part| {
            let Some(rest) = part.strip_prefix("pid=") else {
                return true;
            };
            if rest == "None" {
                return false;
            }
            let digits = rest
                .strip_prefix("Some(")
                .and_then(|s| s.strip_suffix(')'))
                .unwrap_or(rest);
            if digits == "-1" {
                return false;
            }
            !(!digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
        })
        .collect::<Vec<_>>()
        .join(",")
}

fn validate_scope(scope: &str) -> Result<(), AuthError> {
    if scope.is_empty() || scope.len() > MAX_LEASE_SCOPE_LEN || scope.contains('\0') {
        return Err(AuthError::InvalidScope(
            "scope must be 1..=64 bytes and must not contain NUL".to_string(),
        ));
    }
    Ok(())
}

fn escape_prom_label(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

/// Bounded lease manager with deterministic deduplication and a revocation target of `< 10 ms`.
#[derive(Debug)]
pub struct LeaseManager {
    store: Arc<KmsStore>,
    /// Serializes all mutating lease operations so cap checks, dedup rotations, revocations,
    /// step-up consumption, sweeps, and `redb` persistence are strictly linearizable.
    /// Acquire before a redb writer and keep through commit and cache publication.
    write_guard: Mutex<NonceExpirations>,
    /// Active lease lookup: `token_hash -> LeaseRecord`.
    active: DashMap<[u8; 48], LeaseRecord>,
    /// Deduplication index: `dedup_key -> token_hash`.
    dedup: DashMap<[u8; 48], [u8; 48]>,
    /// Expiry already observed while loading. Swept under `write_guard`.
    expired_at_load: Mutex<Vec<LeaseRemoval>>,
    dedup_hits: AtomicU64,
    revocations: AtomicU64,
    expirations: AtomicU64,
    cap_rejections: AtomicU64,
    corrupted_rows: AtomicU64,
    #[cfg(test)]
    fail_next_lease_deletion: std::sync::atomic::AtomicBool,
    #[cfg(test)]
    fail_next_step_up_redemption: std::sync::atomic::AtomicBool,
}

impl LeaseManager {
    /// Hydrates leases and retained nonces from the verified store without writing.
    /// Expired leases are ineligible and remain indexed for the first authorized sweep.
    pub fn load(store: Arc<KmsStore>) -> Result<Self, AuthError> {
        if store.needs_reopen() {
            return Err(StoreError::OutcomeUnknown.into());
        }
        let active: DashMap<[u8; 48], LeaseRecord> = DashMap::new();
        let dedup: DashMap<[u8; 48], [u8; 48]> = DashMap::new();
        let now = kms_os::unix_now_secs();
        let mut corrupted_count: u64 = 0;
        let mut expired_at_load = Vec::new();
        let mut nonce_expirations = NonceExpirations::new();

        {
            let rtxn = store
                .db()
                .begin_read()
                .map_err(|e| AuthError::Redb(e.to_string()))?;
            let nonces = rtxn
                .open_table(T_USED_NONCES)
                .map_err(|e| AuthError::Redb(e.to_string()))?;
            if nonces.len().map_err(|e| AuthError::Redb(e.to_string()))?
                > MAX_PERSISTED_STEP_UP_NONCES as u64
            {
                return Err(StoreError::StateRootMismatch.into());
            }
            for row in nonces.iter().map_err(|e| AuthError::Redb(e.to_string()))? {
                let (hash, expires) = row.map_err(|e| AuthError::Redb(e.to_string()))?;
                nonce_expirations.insert((expires.value(), *hash.value()));
            }
            let table = rtxn
                .open_table(T_LEASES)
                .map_err(|e| AuthError::Redb(e.to_string()))?;
            for item in table.iter().map_err(|e| AuthError::Redb(e.to_string()))? {
                let (k, v) = item.map_err(|e| AuthError::Redb(e.to_string()))?;
                let key_bytes: [u8; 48] = *k.value();
                let pt = match store.open_value("leases", &key_bytes, v.value()) {
                    Ok(pt) => pt,
                    Err(err) => {
                        corrupted_count = corrupted_count.saturating_add(1);
                        tracing::warn!(
                            key_prefix = %hex::encode(&key_bytes[..8]),
                            error = %err,
                            "corrupted lease row (AEAD open failed)"
                        );
                        continue;
                    }
                };
                let rec = match serde_json::from_slice::<LeaseRecord>(pt.as_slice()) {
                    Ok(rec) => rec,
                    Err(err) => {
                        corrupted_count = corrupted_count.saturating_add(1);
                        tracing::warn!(
                            key_prefix = %hex::encode(&key_bytes[..8]),
                            error = %err,
                            "corrupted lease row (JSON decode failed)"
                        );
                        continue;
                    }
                };
                if rec.is_step_up != rec.approval.is_some() || rec.token_hash != key_bytes {
                    return Err(StoreError::StateRootMismatch.into());
                }
                if rec.expires_at_unix <= now {
                    expired_at_load.push((key_bytes, rec.dedup_key));
                } else {
                    if !rec.is_step_up {
                        dedup.insert(rec.dedup_key, rec.token_hash);
                    }
                    active.insert(rec.token_hash, rec);
                }
            }
        }

        Ok(Self {
            store,
            write_guard: Mutex::new(nonce_expirations),
            active,
            dedup,
            expired_at_load: Mutex::new(expired_at_load),
            dedup_hits: AtomicU64::new(0),
            revocations: AtomicU64::new(0),
            expirations: AtomicU64::new(0),
            cap_rejections: AtomicU64::new(0),
            corrupted_rows: AtomicU64::new(corrupted_count),
            #[cfg(test)]
            fail_next_lease_deletion: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            fail_next_step_up_redemption: std::sync::atomic::AtomicBool::new(false),
        })
    }

    fn lock_write(&self) -> Result<MutexGuard<'_, NonceExpirations>, AuthError> {
        self.write_guard
            .lock()
            .map_err(|_| AuthError::Redb("lease write mutex poisoned".to_string()))
    }

    fn compute_dedup_key(
        principal: &str,
        scope: &str,
        peer_endpoint: &str,
        is_admin: bool,
    ) -> [u8; 48] {
        let normalized_peer = normalize_peer_for_dedup(peer_endpoint);
        let mut buf =
            Vec::with_capacity(principal.len() + scope.len() + normalized_peer.len() + 25);
        buf.extend_from_slice(&(principal.len() as u64).to_be_bytes());
        buf.extend_from_slice(principal.as_bytes());
        buf.extend_from_slice(&(scope.len() as u64).to_be_bytes());
        buf.extend_from_slice(scope.as_bytes());
        buf.extend_from_slice(&(normalized_peer.len() as u64).to_be_bytes());
        buf.extend_from_slice(normalized_peer.as_bytes());
        buf.push(u8::from(is_admin));
        sha384(&buf)
    }

    fn mint_token(is_step_up: bool) -> Result<(Zeroizing<String>, [u8; 48]), AuthError> {
        let mut raw_bytes = Zeroizing::new([0u8; LEASE_TOKEN_RANDOM_BYTES]);
        fill_random(raw_bytes.as_mut())?;
        let prefix = if is_step_up {
            "rkms_su_"
        } else {
            LEASE_TOKEN_PREFIX
        };
        let alphabet = b"0123456789abcdef";
        let mut token = Zeroizing::new(String::with_capacity(prefix.len() + raw_bytes.len() * 2));
        token.push_str(prefix);
        for &byte in raw_bytes.as_slice() {
            token.push(char::from(alphabet[usize::from(byte >> 4)]));
            token.push(char::from(alphabet[usize::from(byte & 0xf)]));
        }
        let token_hash = sha384(token.as_bytes());
        Ok((token, token_hash))
    }

    fn seal_lease(&self, record: &LeaseRecord) -> Result<Vec<u8>, AuthError> {
        let plain = Zeroizing::new(serde_json::to_vec(record)?);
        Ok(self
            .store
            .seal_value("leases", &record.token_hash, &plain)?)
    }

    fn stage_lease(
        &self,
        txn: &WriteTransaction,
        remove_hash: Option<&[u8; 48]>,
        insert_hash: &[u8; 48],
        blob: &[u8],
        delta: &mut [u8; 48],
    ) -> Result<(), AuthError> {
        let mut table = txn
            .open_table(T_LEASES)
            .map_err(|e| AuthError::Redb(e.to_string()))?;
        if let Some(old_hash) = remove_hash
            && let Some(prev) = table
                .remove(old_hash)
                .map_err(|e| AuthError::Redb(e.to_string()))?
        {
            xor_digest_into(delta, &self.store.row_mac("leases", old_hash, prev.value()));
        }
        if table
            .insert(insert_hash, blob)
            .map_err(|e| AuthError::Redb(e.to_string()))?
            .is_some()
        {
            return Err(StoreError::StateRootMismatch.into());
        }
        xor_digest_into(delta, &self.store.row_mac("leases", insert_hash, blob));
        Ok(())
    }

    fn replace_lease_in_db(
        &self,
        remove_hash: Option<&[u8; 48]>,
        insert_rec: &LeaseRecord,
    ) -> Result<(), AuthError> {
        let blob = self.seal_lease(insert_rec)?;
        let mut txn = self
            .store
            .db()
            .begin_write()
            .map_err(|e| AuthError::Redb(e.to_string()))?;
        txn.set_durability(Durability::Immediate)
            .map_err(|e| AuthError::Redb(e.to_string()))?;
        let mut delta = [0u8; 48];
        self.stage_lease(&txn, remove_hash, &insert_rec.token_hash, &blob, &mut delta)?;
        self.store.commit_write_txn(txn, Some(delta))?;
        Ok(())
    }

    // Called under write_guard, which serializes cap accounting and cache publication.
    fn check_issuance_capacity(
        &self,
        principal: &str,
        is_step_up: bool,
        now: u64,
    ) -> Result<(), AuthError> {
        let principal_cap = if is_step_up {
            MAX_STEP_UP_TOKENS_PER_PRINCIPAL
        } else {
            MAX_CONCURRENT_LEASES_PER_PRINCIPAL
        };
        let mut total_live = 0;
        let mut principal_live = 0;
        for entry in &self.active {
            let record = entry.value();
            if record.expires_at_unix > now {
                total_live += 1;
                if record.principal == principal && record.is_step_up == is_step_up {
                    principal_live += 1;
                }
            }
        }
        if total_live >= MAX_TOTAL_ACTIVE_LEASES || principal_live >= principal_cap {
            self.cap_rejections.fetch_add(1, Ordering::Relaxed);
            return Err(AuthError::LeaseCapExceeded(principal.to_string()));
        }
        Ok(())
    }

    /// Issues (or deterministically refreshes with a fresh random token) a bounded short-TTL lease.
    pub fn issue_lease(
        &self,
        principal: &str,
        scope: &str,
        peer_endpoint: &str,
        requested_ttl_secs: Option<u64>,
        is_admin: bool,
    ) -> Result<IssuedLease, AuthError> {
        if principal.trim().is_empty() || principal.contains('\0') {
            return Err(AuthError::Unauthorized);
        }
        validate_scope(scope)?;

        let _guard = self.lock_write()?;
        if self.store.needs_reopen() {
            return Err(StoreError::OutcomeUnknown.into());
        }
        let now = kms_os::unix_now_secs();
        let (default_ttl, max_ttl) = if is_admin {
            (DEFAULT_ADMIN_LEASE_TTL_SECS, MAX_MACHINE_LEASE_TTL_SECS)
        } else {
            (DEFAULT_MACHINE_LEASE_TTL_SECS, MAX_MACHINE_LEASE_TTL_SECS)
        };
        let ttl = requested_ttl_secs
            .unwrap_or(default_ttl)
            .clamp(MIN_MACHINE_LEASE_TTL_SECS, max_ttl);
        let dedup_key = Self::compute_dedup_key(principal, scope, peer_endpoint, is_admin);

        // Deterministic deduplication: atomically rotate to a fresh random token on hit,
        // deleting the old hash and inserting the new hash in one ACID redb transaction.
        let mut stale_hash: Option<[u8; 48]> = None;
        if let Some(existing_hash) = self.dedup.get(&dedup_key).map(|r| *r.value())
            && let Some(existing_rec) = self.active.get(&existing_hash).map(|r| r.value().clone())
        {
            if existing_rec.expires_at_unix > now {
                let (token, new_hash) = Self::mint_token(false)?;
                let updated = LeaseRecord {
                    token_hash: new_hash,
                    dedup_key,
                    principal: existing_rec.principal,
                    scope: existing_rec.scope,
                    peer_endpoint: peer_endpoint.to_string(),
                    issued_at_unix: now,
                    expires_at_unix: now.saturating_add(ttl),
                    is_step_up: false,
                    is_admin,
                    approval: None,
                };
                self.replace_lease_in_db(Some(&existing_hash), &updated)?;
                self.active.remove(&existing_hash);
                self.active.insert(new_hash, updated.clone());
                self.dedup.insert(dedup_key, new_hash);
                self.dedup_hits.fetch_add(1, Ordering::Relaxed);
                return Ok(IssuedLease {
                    token,
                    record: updated,
                    deduplicated: true,
                });
            }
            stale_hash = Some(existing_hash);
        }

        self.check_issuance_capacity(principal, false, now)?;

        let (token, token_hash) = Self::mint_token(false)?;
        let rec = LeaseRecord {
            token_hash,
            dedup_key,
            principal: principal.to_string(),
            scope: scope.to_string(),
            peer_endpoint: peer_endpoint.to_string(),
            issued_at_unix: now,
            expires_at_unix: now.saturating_add(ttl),
            is_step_up: false,
            is_admin,
            approval: None,
        };
        self.replace_lease_in_db(stale_hash.as_ref(), &rec)?;
        if let Some(old_hash) = stale_hash {
            self.active.remove(&old_hash);
            self.expirations.fetch_add(1, Ordering::Relaxed);
        }
        self.active.insert(token_hash, rec.clone());
        self.dedup.insert(dedup_key, token_hash);
        Ok(IssuedLease {
            token,
            record: rec,
            deduplicated: false,
        })
    }

    /// Redeems a verified, peer-bound approval attestation and issues its single-use token.
    ///
    /// The caller verifies the attestation and its authorization before calling this method. Its
    /// nonce is retained until at least `attestation_expires_at_unix`, the exclusive redemption deadline.
    /// The issued token has its own deadline, `STEP_UP_TTL_SECS` after issuance.
    /// Returns `None` for an expired or replayed attestation or a full nonce table.
    pub fn redeem_step_up(
        &self,
        principal: &str,
        approval: StepUpApproval,
        peer_endpoint: &str,
        nonce: &str,
        attestation_expires_at_unix: u64,
    ) -> Result<Option<IssuedLease>, AuthError> {
        self.redeem_step_up_with_clock(
            principal,
            approval,
            peer_endpoint,
            nonce,
            attestation_expires_at_unix,
            kms_os::unix_now_secs,
        )
    }

    fn redeem_step_up_with_clock(
        &self,
        principal: &str,
        approval: StepUpApproval,
        peer_endpoint: &str,
        nonce: &str,
        attestation_expires_at_unix: u64,
        clock: impl FnOnce() -> u64,
    ) -> Result<Option<IssuedLease>, AuthError> {
        let approver = approval.approver_principal.trim();
        if principal.trim().is_empty()
            || principal.contains('\0')
            || approver.is_empty()
            || approver == principal.trim()
            || approval.approver_principal.chars().any(char::is_control)
            || approval.approval_id.is_nil()
            || approval.action.trim().is_empty()
            || approval.action.contains('\0')
            || approval.resource.trim().is_empty()
            || approval.resource.contains('\0')
        {
            return Err(AuthError::Unauthorized);
        }

        let mut expirations = self.lock_write()?;
        if self.store.needs_reopen() {
            return Err(StoreError::OutcomeUnknown.into());
        }
        let nonce_hash = sha384(nonce.as_bytes());
        let mut wtxn = self
            .store
            .db()
            .begin_write()
            .map_err(|e| AuthError::Redb(e.to_string()))?;
        wtxn.set_durability(Durability::Immediate)
            .map_err(|e| AuthError::Redb(e.to_string()))?;
        let now = clock();
        if attestation_expires_at_unix <= now {
            return Ok(None);
        }
        self.check_issuance_capacity(principal, true, now)?;

        let expired: Vec<_> = expirations
            .iter()
            .take_while(|(expires, _)| *expires <= now)
            .take(MAX_NONCES_PRUNED_PER_ISSUANCE)
            .copied()
            .collect();
        let mut delta = [0u8; 48];
        let accepted = {
            let mut t = wtxn
                .open_table(T_USED_NONCES)
                .map_err(|e| AuthError::Redb(e.to_string()))?;
            let count = t.len().map_err(|e| AuthError::Redb(e.to_string()))?;
            if count != expirations.len() as u64 {
                return Err(StoreError::StateRootMismatch.into());
            }
            for &(expiry, hash) in &expired {
                let old = t
                    .remove(&hash)
                    .map_err(|e| AuthError::Redb(e.to_string()))?
                    .ok_or(StoreError::StateRootMismatch)?;
                if old.value() != expiry {
                    return Err(StoreError::StateRootMismatch.into());
                }
                xor_digest_into(
                    &mut delta,
                    &self
                        .store
                        .row_mac("used_nonces", &hash, &expiry.to_be_bytes()),
                );
            }
            let previous = t
                .get(&nonce_hash)
                .map_err(|e| AuthError::Redb(e.to_string()))?
                .map(|row| row.value());
            if let Some(expiry) = previous
                && !expirations.contains(&(expiry, nonce_hash))
            {
                return Err(StoreError::StateRootMismatch.into());
            }
            if previous.is_some()
                || count - expired.len() as u64 >= MAX_PERSISTED_STEP_UP_NONCES as u64
            {
                false
            } else {
                t.insert(&nonce_hash, attestation_expires_at_unix)
                    .map_err(|e| AuthError::Redb(e.to_string()))?;
                xor_digest_into(
                    &mut delta,
                    &self.store.row_mac(
                        "used_nonces",
                        &nonce_hash,
                        &attestation_expires_at_unix.to_be_bytes(),
                    ),
                );
                true
            }
        };
        let issued = if accepted {
            let (token, token_hash) = Self::mint_token(true)?;
            let record = LeaseRecord {
                token_hash,
                dedup_key: Self::compute_dedup_key(principal, "step-up", peer_endpoint, false),
                principal: principal.to_string(),
                scope: "step-up".to_string(),
                peer_endpoint: peer_endpoint.to_string(),
                issued_at_unix: now,
                expires_at_unix: now.saturating_add(STEP_UP_TTL_SECS),
                is_step_up: true,
                is_admin: false,
                approval: Some(approval),
            };
            let blob = self.seal_lease(&record)?;
            self.stage_lease(&wtxn, None, &token_hash, &blob, &mut delta)?;
            Some(IssuedLease {
                token,
                record,
                deduplicated: false,
            })
        } else {
            None
        };
        if expired.is_empty() && issued.is_none() {
            return Ok(None);
        }
        #[cfg(test)]
        if self
            .fail_next_step_up_redemption
            .swap(false, Ordering::AcqRel)
        {
            return Err(AuthError::Redb(
                "injected abort after staging redemption".into(),
            ));
        }
        self.store.commit_write_txn(wtxn, Some(delta))?;
        // A lost acknowledgement leaves both caches unchanged. The store gates later use until
        // verified reopen hydrates a new manager from the durable result.
        for entry in expired {
            expirations.remove(&entry);
        }
        if let Some(issued) = &issued {
            expirations.insert((attestation_expires_at_unix, nonce_hash));
            self.active
                .insert(issued.record.token_hash, issued.record.clone());
        }
        Ok(issued)
    }

    /// Validates an incoming session lease token against the live cache (`< 1 us`).
    ///
    /// Strictly rejects step-up MFA tokens (`is_step_up == true`) so single-use step-up tokens
    /// can never be replayed as reusable session leases.
    pub fn validate_token(&self, token: &str) -> Result<LeaseRecord, AuthError> {
        if self.store.needs_reopen() {
            return Err(StoreError::OutcomeUnknown.into());
        }
        let now = kms_os::unix_now_secs();
        let hash = sha384(token.as_bytes());
        let entry = self.active.get(&hash).ok_or(AuthError::InvalidLease)?;
        if entry.is_step_up || entry.expires_at_unix <= now {
            return Err(AuthError::InvalidLease);
        }
        Ok(entry.clone())
    }

    /// Verifies a bound step-up MFA token against `(expected_principal, expected_action,
    /// expected_resource, expected_peer)` and atomically deletes it for single-use enforcement.
    pub fn consume_step_up(
        &self,
        token: &str,
        expected_principal: &str,
        expected_action: &str,
        expected_resource: &str,
        expected_peer: &str,
    ) -> Result<LeaseRecord, AuthError> {
        self.consume_step_up_set(
            &[token],
            expected_principal,
            &[(expected_action, expected_resource)],
            expected_peer,
        )?
        .pop()
        .ok_or(AuthError::InvalidLease)
    }

    /// Atomically consumes one or two credentials after matching every token to its distinct target.
    pub fn consume_step_up_set(
        &self,
        tokens: &[&str],
        principal: &str,
        targets: &[(&str, &str)],
        peer: &str,
    ) -> Result<Vec<LeaseRecord>, AuthError> {
        let _guard = self.lock_write()?;
        let records =
            self.match_step_up_set(tokens, principal, targets, peer, kms_os::unix_now_secs())?;
        self.delete_step_up_set_locked(&records)?;
        Ok(records)
    }

    /// Retrieves verified attribution for audit before any attempted consumption.
    pub fn inspect_step_up_set(
        &self,
        tokens: &[&str],
        principal: &str,
        targets: &[(&str, &str)],
        peer: &str,
    ) -> Result<Vec<LeaseRecord>, AuthError> {
        let _guard = self.lock_write()?;
        self.match_step_up_set(tokens, principal, targets, peer, kms_os::unix_now_secs())
    }

    fn match_step_up_set(
        &self,
        tokens: &[&str],
        principal: &str,
        targets: &[(&str, &str)],
        peer: &str,
        now: u64,
    ) -> Result<Vec<LeaseRecord>, AuthError> {
        if !(1..=2).contains(&tokens.len()) || tokens.len() != targets.len() {
            return Err(AuthError::InvalidLease);
        }
        if self.store.needs_reopen() {
            return Err(StoreError::OutcomeUnknown.into());
        }
        let peer = normalize_peer_for_dedup(peer);
        let mut matched = [false; 2];
        let mut records = Vec::with_capacity(tokens.len());
        for token in tokens {
            let hash = sha384(token.as_bytes());
            let record = self.active.get(&hash).ok_or(AuthError::InvalidLease)?;
            let record_peer = normalize_peer_for_dedup(&record.peer_endpoint);
            if !record.is_step_up
                || record.expires_at_unix <= now
                || record.principal != principal
                || !kms_core::ct_eq(record_peer.as_bytes(), peer.as_bytes())
            {
                return Err(AuthError::InvalidLease);
            }
            let approval = record.approval.as_ref().ok_or(AuthError::InvalidLease)?;
            let target = targets
                .iter()
                .position(|(action, resource)| {
                    approval.action == *action && approval.resource == *resource
                })
                .ok_or(AuthError::InvalidLease)?;
            if std::mem::replace(&mut matched[target], true) {
                return Err(AuthError::InvalidLease);
            }
            records.push(record.value().clone());
        }

        Ok(records)
    }

    fn delete_step_up_set_locked(&self, records: &[LeaseRecord]) -> Result<(), AuthError> {
        // Step-up tokens have no lock-free validator. Keep them indexed until the single commit.
        let mut delta = [0u8; 48];
        let mut wtxn = self
            .store
            .db()
            .begin_write()
            .map_err(|e| AuthError::Redb(e.to_string()))?;
        wtxn.set_durability(Durability::Immediate)
            .map_err(|e| AuthError::Redb(e.to_string()))?;
        {
            let mut t = wtxn
                .open_table(T_LEASES)
                .map_err(|e| AuthError::Redb(e.to_string()))?;
            for record in records {
                let hash = &record.token_hash;
                let prev = t
                    .remove(hash)
                    .map_err(|e| AuthError::Redb(e.to_string()))?
                    .ok_or(StoreError::StateRootMismatch)?;
                xor_digest_into(
                    &mut delta,
                    &self.store.row_mac("leases", hash, prev.value()),
                );
            }
        }
        self.store.commit_write_txn(wtxn, Some(delta))?;
        for record in records {
            self.active.remove(&record.token_hash);
        }
        Ok(())
    }

    /// Seek by token hash in a committed snapshot, scanning at most 512 rows per call.
    pub fn list_active_page(
        &self,
        after: Option<[u8; 48]>,
        limit: usize,
    ) -> Result<(Vec<LeaseRecord>, Option<[u8; 48]>), AuthError> {
        use std::ops::Bound::{Excluded, Unbounded};

        if self.store.needs_reopen() {
            return Err(StoreError::OutcomeUnknown.into());
        }
        let now = kms_os::unix_now_secs();
        let txn = self.store.db().begin_read().map_err(StoreError::from)?;
        let table = txn.open_table(T_LEASES).map_err(StoreError::from)?;
        let start = after.as_ref().map_or(Unbounded, Excluded);
        let mut rows = table.range((start, Unbounded)).map_err(StoreError::from)?;
        let mut leases = Vec::new();
        let mut last = None;
        let limit = limit.clamp(1, 128);
        for _ in 0..512 {
            let Some(row) = rows.next() else {
                return Ok((leases, None));
            };
            let (key, value) = row.map_err(StoreError::from)?;
            let hash = key.value();
            let bytes = self.store.open_value("leases", hash, value.value())?;
            let lease: LeaseRecord = serde_json::from_slice(bytes.as_slice())?;
            if lease.token_hash != *hash {
                return Err(StoreError::StateRootMismatch.into());
            }
            if lease.expires_at_unix > now {
                if leases.len() == limit {
                    return Ok((leases, last));
                }
                leases.push(lease);
            }
            last = Some(*hash);
        }
        let more = rows.next().transpose().map_err(StoreError::from)?.is_some();
        Ok((leases, last.filter(|_| more)))
    }

    #[cfg(test)]
    fn list_active(&self) -> Vec<LeaseRecord> {
        let now = kms_os::unix_now_secs();
        self.active
            .iter()
            .filter(|entry| entry.expires_at_unix > now)
            .map(|entry| entry.value().clone())
            .collect()
    }

    /// Immediately revokes all active leases belonging to `principal` in one ACID txn.
    pub fn revoke_principal(&self, principal: &str) -> Result<usize, AuthError> {
        let _guard = self.lock_write()?;
        let targets: Vec<LeaseRemoval> = self
            .active
            .iter()
            .filter(|e| e.value().principal == principal)
            .map(|e| (e.value().token_hash, e.value().dedup_key))
            .collect();
        self.delete_leases_locked(&targets, false)
    }

    /// Immediately revokes a single lease identified by its token hash.
    pub fn revoke_by_hash(&self, token_hash: &[u8; 48]) -> Result<usize, AuthError> {
        let _guard = self.lock_write()?;
        let targets = match self.active.get(token_hash) {
            Some(e) => vec![(*token_hash, e.value().dedup_key)],
            None => Vec::new(),
        };
        self.delete_leases_locked(&targets, false)
    }

    /// Purges expired leases from `T_LEASES`, `active`, and `dedup`.
    pub fn sweep_expired(&self) -> Result<usize, AuthError> {
        let _guard = self.lock_write()?;
        let now = kms_os::unix_now_secs();
        let mut loaded = self
            .expired_at_load
            .lock()
            .map_err(|_| AuthError::Redb("expiry load index poisoned".into()))?;
        let mut expired: Vec<LeaseRemoval> = self
            .active
            .iter()
            .filter(|e| e.value().expires_at_unix <= now)
            .map(|e| (e.value().token_hash, e.value().dedup_key))
            .collect();
        expired.extend_from_slice(&loaded);
        let count = self.delete_leases_locked(&expired, true)?;
        loaded.clear();
        Ok(count)
    }

    fn delete_leases_locked(
        &self,
        targets: &[LeaseRemoval],
        is_expiration: bool,
    ) -> Result<usize, AuthError> {
        if self.store.needs_reopen() {
            return Err(StoreError::OutcomeUnknown.into());
        }
        if targets.is_empty() {
            return Ok(0);
        }
        // PERF-10: remove revoked entries from in-memory lookup immediately so concurrent requests
        // fail closed while durable commit runs; restore only if durable commit fails.
        let mut evicted: Vec<([u8; 48], LeaseRecord)> = Vec::new();
        if !is_expiration {
            for (hash, _) in targets {
                if let Some((_, rec)) = self.active.remove(hash) {
                    evicted.push((*hash, rec));
                }
            }
        }

        let deleted = (|| -> Result<(), AuthError> {
            #[cfg(test)]
            if self.fail_next_lease_deletion.swap(false, Ordering::AcqRel) {
                return Err(AuthError::Redb(
                    "injected failure before transaction".into(),
                ));
            }
            let mut delta = [0u8; 48];
            let mut wtxn = self
                .store
                .db()
                .begin_write()
                .map_err(|e| AuthError::Redb(e.to_string()))?;
            wtxn.set_durability(Durability::Immediate)
                .map_err(|e| AuthError::Redb(e.to_string()))?;
            {
                let mut t = wtxn
                    .open_table(T_LEASES)
                    .map_err(|e| AuthError::Redb(e.to_string()))?;
                for (hash, _) in targets {
                    if let Some(prev) =
                        t.remove(hash).map_err(|e| AuthError::Redb(e.to_string()))?
                    {
                        xor_digest_into(
                            &mut delta,
                            &self.store.row_mac("leases", hash, prev.value()),
                        );
                    }
                }
            }
            self.store.commit_write_txn(wtxn, Some(delta))?;
            Ok(())
        })();
        if let Err(error) = deleted {
            if !self.store.needs_reopen() {
                for (hash, rec) in evicted {
                    self.active.insert(hash, rec);
                }
            }
            return Err(error);
        }
        for (hash, dk) in targets {
            if is_expiration {
                self.active.remove(hash);
            }
            self.dedup.remove_if(dk, |_, cur_hash| cur_hash == hash);
        }
        if is_expiration {
            self.expirations
                .fetch_add(targets.len() as u64, Ordering::Relaxed);
        } else {
            self.revocations
                .fetch_add(targets.len() as u64, Ordering::Relaxed);
        }
        Ok(targets.len())
    }

    pub fn dedup_hits(&self) -> u64 {
        self.dedup_hits.load(Ordering::Relaxed)
    }

    pub fn revocations(&self) -> u64 {
        self.revocations.load(Ordering::Relaxed)
    }

    pub fn expirations(&self) -> u64 {
        self.expirations.load(Ordering::Relaxed)
    }

    pub fn cap_rejections(&self) -> u64 {
        self.cap_rejections.load(Ordering::Relaxed)
    }

    pub fn corrupted_rows(&self) -> u64 {
        self.corrupted_rows.load(Ordering::Relaxed)
    }

    /// Renders loopback Prometheus text metrics without cloning full `LeaseRecord` structs.
    pub fn render_metrics(&self) -> String {
        let now = kms_os::unix_now_secs();
        let mut by_principal: BTreeMap<String, usize> = BTreeMap::new();
        let mut total_active = 0usize;
        for entry in self.active.iter() {
            let rec = entry.value();
            if rec.expires_at_unix > now {
                total_active += 1;
                *by_principal.entry(rec.principal.clone()).or_insert(0) += 1;
            }
        }

        let mut out = String::new();
        out.push_str("# HELP kms_active_leases Active unexpired leases per principal\n");
        out.push_str("# TYPE kms_active_leases gauge\n");
        for (principal, count) in &by_principal {
            out.push_str(&format!(
                "kms_active_leases{{principal=\"{}\"}} {count}\n",
                escape_prom_label(principal)
            ));
        }
        out.push_str("# HELP kms_active_leases_total Total active unexpired leases\n");
        out.push_str("# TYPE kms_active_leases_total gauge\n");
        out.push_str(&format!("kms_active_leases_total {total_active}\n"));
        out.push_str("# HELP kms_lease_dedup_hits_total Deterministic lease dedup hits\n");
        out.push_str("# TYPE kms_lease_dedup_hits_total counter\n");
        out.push_str(&format!(
            "kms_lease_dedup_hits_total {}\n",
            self.dedup_hits.load(Ordering::Relaxed)
        ));
        out.push_str("# HELP kms_lease_revocations_total Revoked leases\n");
        out.push_str("# TYPE kms_lease_revocations_total counter\n");
        out.push_str(&format!(
            "kms_lease_revocations_total {}\n",
            self.revocations.load(Ordering::Relaxed)
        ));
        out.push_str("# HELP kms_lease_expirations_total Expired leases purged\n");
        out.push_str("# TYPE kms_lease_expirations_total counter\n");
        out.push_str(&format!(
            "kms_lease_expirations_total {}\n",
            self.expirations.load(Ordering::Relaxed)
        ));
        out.push_str(
            "# HELP kms_lease_cap_rejections_total Lease requests rejected due to per-principal cap\n",
        );
        out.push_str("# TYPE kms_lease_cap_rejections_total counter\n");
        out.push_str(&format!(
            "kms_lease_cap_rejections_total {}\n",
            self.cap_rejections.load(Ordering::Relaxed)
        ));
        out.push_str(
            "# HELP kms_lease_corrupted_rows_total Corrupted lease rows skipped during boot load\n",
        );
        out.push_str("# TYPE kms_lease_corrupted_rows_total counter\n");
        out.push_str(&format!(
            "kms_lease_corrupted_rows_total {}\n",
            self.corrupted_rows.load(Ordering::Relaxed)
        ));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kms_core::{derive_mek_subkeys, random_locked};
    use uuid::Uuid;

    fn temp_store() -> Result<(std::path::PathBuf, Arc<KmsStore>), Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!("rust-kms-auth-test-{}", Uuid::new_v4()));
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

    fn issue_test_step_up(
        manager: &LeaseManager,
        principal: &str,
        approval: StepUpApproval,
        peer: &str,
    ) -> Result<IssuedLease, Box<dyn std::error::Error>> {
        let nonce = approval.approval_id.to_string();
        manager
            .redeem_step_up(
                principal,
                approval,
                peer,
                &nonce,
                kms_os::unix_now_secs() + STEP_UP_TTL_SECS,
            )?
            .ok_or_else(|| "synthetic attestation rejected".into())
    }

    #[test]
    fn lease_pages_skip_expired_rows_after_the_cursor() -> Result<(), Box<dyn std::error::Error>> {
        let (path, store) = temp_store()?;
        let manager = LeaseManager::load(store.clone())?;
        let mut records = ["one", "two", "three"]
            .map(|scope| {
                manager
                    .issue_lease("svc:page", scope, "unix:uid=5", None, false)
                    .map(|lease| lease.record)
            })
            .into_iter()
            .collect::<Result<Vec<_>, _>>()?;
        records.sort_unstable_by_key(|record| record.token_hash);
        let (page, cursor) = manager.list_active_page(None, 1)?;
        assert_eq!(page[0].token_hash, records[0].token_hash);
        assert_eq!(cursor, Some(records[0].token_hash));

        let expired = &mut records[1];
        expired.expires_at_unix = kms_os::unix_now_secs().saturating_sub(1);
        manager.replace_lease_in_db(Some(&expired.token_hash), expired)?;
        let (page, cursor) = manager.list_active_page(cursor, 1)?;
        assert_eq!(page.len(), 1);
        assert_eq!(page[0].token_hash, records[2].token_hash);
        assert!(cursor.is_none());

        drop(manager);
        drop(store);
        std::fs::remove_dir_all(path)?;
        Ok(())
    }

    fn redeem_test_nonce(
        manager: &LeaseManager,
        nonce: &str,
        expires: u64,
    ) -> Result<bool, AuthError> {
        manager
            .redeem_step_up(
                "svc:nonce-test",
                StepUpApproval::new("svc:fixture-approver", "kms:Sign", "prod/app/key"),
                "unix:uid=1",
                nonce,
                expires,
            )
            .map(|issued| issued.is_some())
    }

    #[test]
    fn lease_dedup_returns_real_tokens_and_normalizes_pid() -> Result<(), Box<dyn std::error::Error>>
    {
        let (path, store) = temp_store()?;
        let mgr = LeaseManager::load(store)?;

        assert_eq!(
            normalize_peer_for_dedup("unix:uid=1001,pid=4242"),
            "unix:uid=1001"
        );
        assert_eq!(
            normalize_peer_for_dedup("unix:uid=1001,pid=4242,gid=1001"),
            "unix:uid=1001,gid=1001"
        );
        assert_eq!(
            normalize_peer_for_dedup("unix:uid=1001,gid=1001,pid=Some(4242)"),
            "unix:uid=1001,gid=1001"
        );
        assert_eq!(
            normalize_peer_for_dedup("unix:uid=1001,gid=1001,pid=None"),
            "unix:uid=1001,gid=1001"
        );
        assert_eq!(normalize_peer_for_dedup("mtls:cn=worker"), "mtls:cn=worker");

        // Step-up tokens MUST be rejected by validate_token (cannot act as session leases).
        let su = issue_test_step_up(
            &mgr,
            "svc:cli",
            StepUpApproval::new("svc:fixture-approver", "kms:Sign", "prod/app/key"),
            "unix:uid=1001,gid=1001,pid=Some(9)",
        )?;
        assert!(!su.record.is_admin);
        assert!(mgr.validate_token(su.token.as_str()).is_err());
        let _ = mgr.consume_step_up(
            su.token.as_str(),
            "svc:cli",
            "kms:Sign",
            "prod/app/key",
            "unix:uid=1001,gid=1001,pid=Some(99)",
        )?;

        let first = mgr.issue_lease("svc:cli", "default", "unix:uid=1001,pid=100", None, false)?;
        assert!(!first.deduplicated);
        assert!(first.token.starts_with("rkmst_"));
        assert!(!first.token.starts_with("rkmst_dedup_"));
        assert!(mgr.validate_token(&first.token).is_ok());

        // Different ephemeral PID shares the same dedup key and rotates to a fresh working token.
        let second = mgr.issue_lease(
            "svc:cli",
            "default",
            "unix:uid=1001,pid=999",
            Some(999_999),
            false,
        )?;
        assert!(second.deduplicated);
        assert!(second.token.starts_with("rkmst_"));
        assert!(!second.token.starts_with("rkmst_dedup_"));
        assert_ne!(first.token.as_str(), second.token.as_str());
        assert!(mgr.validate_token(&first.token).is_err());
        assert!(mgr.validate_token(&second.token).is_ok());
        assert!(
            second.record.expires_at_unix - kms_os::unix_now_secs() <= MAX_MACHINE_LEASE_TTL_SECS
        );
        assert_eq!(mgr.list_active().len(), 1);

        // `is_admin` is part of dedup_key so admin and non-admin leases never collide.
        let admin = mgr.issue_lease("svc:cli", "default", "unix:uid=1001,pid=999", None, true)?;
        assert!(!admin.deduplicated);
        assert_eq!(mgr.list_active().len(), 2);

        // Scope validation rejects empty, NUL, and >64 bytes.
        assert!(matches!(
            mgr.issue_lease("svc:cli", "", "unix:uid=1", None, false),
            Err(AuthError::InvalidScope(_))
        ));
        assert!(matches!(
            mgr.issue_lease("svc:cli", "a\0b", "unix:uid=1", None, false),
            Err(AuthError::InvalidScope(_))
        ));
        let too_long = "s".repeat(MAX_LEASE_SCOPE_LEN + 1);
        assert!(matches!(
            mgr.issue_lease("svc:cli", &too_long, "unix:uid=1", None, false),
            Err(AuthError::InvalidScope(_))
        ));

        let _ = std::fs::remove_file(&path);
        Ok(())
    }

    #[test]
    fn mixed_lease_capacity_preserves_attestation() -> Result<(), Box<dyn std::error::Error>> {
        let (path, store) = temp_store()?;
        let manager = LeaseManager::load(store.clone())?;
        let principal = "svc:capacity";
        let peer = "unix:uid=1001";
        let action = "kms:Sign";
        let resource = "prod/app/key";
        let held = issue_test_step_up(
            &manager,
            principal,
            StepUpApproval::new("svc:fixture-approver", action, resource),
            peer,
        )?;
        let now = kms_os::unix_now_secs();
        let txn = store.db().begin_write()?;
        let mut delta = [0; 48];
        {
            let mut leases = txn.open_table(T_LEASES)?;
            for i in 0..MAX_TOTAL_ACTIVE_LEASES - 1 {
                let owner = format!("svc:session-{i}");
                let hash = sha384(owner.as_bytes());
                let record = LeaseRecord {
                    token_hash: hash,
                    dedup_key: LeaseManager::compute_dedup_key(&owner, "default", peer, false),
                    principal: owner,
                    scope: "default".into(),
                    peer_endpoint: peer.into(),
                    issued_at_unix: now,
                    expires_at_unix: now + MAX_MACHINE_LEASE_TTL_SECS,
                    is_step_up: false,
                    is_admin: false,
                    approval: None,
                };
                let plain = Zeroizing::new(serde_json::to_vec(&record)?);
                let blob = store.seal_value("leases", &hash, &plain)?;
                leases.insert(&hash, blob.as_slice())?;
                xor_digest_into(&mut delta, &store.row_mac("leases", &hash, &blob));
            }
        }
        store.commit_write_txn(txn, Some(delta))?;
        drop(manager);
        let manager = LeaseManager::load(store.clone())?;
        assert_eq!(manager.list_active().len(), MAX_TOTAL_ACTIVE_LEASES);
        assert!(matches!(
            manager.issue_lease(principal, "default", peer, None, false),
            Err(AuthError::LeaseCapExceeded(_))
        ));
        let expiry = now + STEP_UP_TTL_SECS;
        let nonce = "synthetic-capacity-nonce";
        let approval = StepUpApproval::new("svc:fixture-approver", action, resource);
        assert!(matches!(
            manager.redeem_step_up(principal, approval.clone(), peer, nonce, expiry),
            Err(AuthError::LeaseCapExceeded(_))
        ));
        {
            let txn = store.db().begin_read()?;
            assert!(
                txn.open_table(T_USED_NONCES)?
                    .get(&sha384(nonce.as_bytes()))?
                    .is_none()
            );
            assert_eq!(
                txn.open_table(T_LEASES)?.len()?,
                MAX_TOTAL_ACTIVE_LEASES as u64
            );
        }
        let refreshed = manager.issue_lease("svc:session-0", "default", peer, None, false)?;
        assert!(refreshed.deduplicated);
        assert_eq!(manager.list_active().len(), MAX_TOTAL_ACTIVE_LEASES);
        manager.consume_step_up(&held.token, principal, action, resource, peer)?;
        let issued = manager
            .redeem_step_up(principal, approval, peer, nonce, expiry)?
            .ok_or("attestation rejected after releasing a lease")?;
        assert_eq!(manager.list_active().len(), MAX_TOTAL_ACTIVE_LEASES);
        manager.consume_step_up(&issued.token, principal, action, resource, peer)?;
        drop(manager);
        drop(store);
        std::fs::remove_dir_all(path)?;
        Ok(())
    }

    #[test]
    fn concurrent_attestation_redemption_issues_one_lease() -> Result<(), Box<dyn std::error::Error>>
    {
        let (path, store) = temp_store()?;
        let manager = LeaseManager::load(store.clone())?;
        let principal = "svc:consumer";
        let peer = "unix:uid=1001";
        let action = "kms:Sign";
        let resource = "prod/app/key";
        let nonce = "synthetic-racing-nonce";
        let expiry = kms_os::unix_now_secs() + STEP_UP_TTL_SECS;
        let approval = StepUpApproval::new("svc:fixture-approver", action, resource);
        let barrier = std::sync::Barrier::new(2);
        let redeem = || {
            barrier.wait();
            manager.redeem_step_up(principal, approval.clone(), peer, nonce, expiry)
        };
        let (first, second) = std::thread::scope(|scope| {
            let first = scope.spawn(redeem);
            let second = scope.spawn(redeem);
            Ok::<_, Box<dyn std::error::Error>>((
                first.join().map_err(|_| "redemption thread panicked")??,
                second.join().map_err(|_| "redemption thread panicked")??,
            ))
        })?;
        let issued = match (first, second) {
            (Some(issued), None) | (None, Some(issued)) => issued,
            _ => return Err("expected exactly one successful redemption".into()),
        };
        assert_eq!(manager.list_active().len(), 1);
        {
            let txn = store.db().begin_read()?;
            let nonces = txn.open_table(T_USED_NONCES)?;
            assert_eq!(nonces.len()?, 1);
            assert_eq!(
                nonces
                    .get(&sha384(nonce.as_bytes()))?
                    .map(|row| row.value()),
                Some(expiry)
            );
            let leases = txn.open_table(T_LEASES)?;
            assert_eq!(leases.len()?, 1);
            assert!(leases.get(&issued.record.token_hash)?.is_some());
        }
        manager.consume_step_up(&issued.token, principal, action, resource, peer)?;
        assert!(
            manager
                .redeem_step_up(principal, approval, peer, nonce, expiry)?
                .is_none()
        );
        drop(manager);
        drop(store);
        std::fs::remove_dir_all(path)?;
        Ok(())
    }

    #[test]
    fn attestation_redemption_and_token_use_have_separate_deadlines()
    -> Result<(), Box<dyn std::error::Error>> {
        let (path, store) = temp_store()?;
        let manager = LeaseManager::load(store.clone())?;
        let principal = "svc:consumer";
        let peer = "unix:uid=1001";
        let action = "kms:Sign";
        let resource = "prod/app/key";
        let deadline = 10_000;
        let approval = || StepUpApproval::new("svc:fixture-approver", action, resource);
        let issued = manager
            .redeem_step_up_with_clock(principal, approval(), peer, "timely", deadline, || {
                deadline - 1
            })?
            .ok_or("redemption before deadline rejected")?;
        assert!(
            manager
                .redeem_step_up_with_clock(principal, approval(), peer, "late", deadline, || {
                    deadline
                })?
                .is_none()
        );
        let token_deadline = deadline - 1 + STEP_UP_TTL_SECS;
        assert_eq!(issued.record.expires_at_unix, token_deadline);
        let targets = [(action, resource)];
        {
            let expirations = manager.lock_write()?;
            assert_eq!(
                *expirations,
                NonceExpirations::from([(deadline, sha384(b"timely"))])
            );
            for now in [deadline, token_deadline - 1] {
                let matched =
                    manager.match_step_up_set(&[&issued.token], principal, &targets, peer, now)?;
                assert_eq!(matched[0].token_hash, issued.record.token_hash);
            }
            assert!(matches!(
                manager.match_step_up_set(
                    &[&issued.token],
                    principal,
                    &targets,
                    peer,
                    token_deadline
                ),
                Err(AuthError::InvalidLease)
            ));
        }
        drop(manager);
        drop(store);
        std::fs::remove_dir_all(path)?;
        Ok(())
    }

    #[test]
    fn proven_redemption_abort_preserves_attestation_and_lease_state()
    -> Result<(), Box<dyn std::error::Error>> {
        let (path, store) = temp_store()?;
        let manager = LeaseManager::load(store.clone())?;
        let nonce = "synthetic-aborted-nonce";
        let expiry = kms_os::unix_now_secs() + STEP_UP_TTL_SECS;
        manager
            .fail_next_step_up_redemption
            .store(true, Ordering::Release);
        assert!(matches!(
            redeem_test_nonce(&manager, nonce, expiry),
            Err(AuthError::Redb(_))
        ));
        assert!(!store.needs_reopen());
        assert!(manager.list_active().is_empty());
        assert!(manager.lock_write()?.is_empty());
        {
            let txn = store.db().begin_read()?;
            assert_eq!(txn.open_table(T_USED_NONCES)?.len()?, 0);
            assert_eq!(txn.open_table(T_LEASES)?.len()?, 0);
        }
        drop(manager);
        let keys = Arc::try_unwrap(store)
            .map_err(|_| "shared fixture store")?
            .into_subkeys();
        let reopened = LeaseManager::load(Arc::new(KmsStore::open(
            &path.join("state.redb"),
            &path.join("state.redb").with_extension("invocations.redb"),
            keys,
        )?))?;
        assert!(redeem_test_nonce(&reopened, nonce, expiry)?);
        assert_eq!(reopened.list_active().len(), 1);
        assert!(!redeem_test_nonce(&reopened, nonce, expiry)?);
        drop(reopened);
        std::fs::remove_dir_all(path)?;
        Ok(())
    }

    #[test]
    fn expired_nonce_pruning_preserves_authenticated_history()
    -> Result<(), Box<dyn std::error::Error>> {
        let (path, store) = temp_store()?;
        let expired = sha384(b"expired-nonce-test");
        let txn = store.db().begin_write()?;
        txn.open_table(T_USED_NONCES)?.insert(&expired, 1)?;
        store.commit_write_txn(
            txn,
            Some(store.row_mac("used_nonces", &expired, &1u64.to_be_bytes())),
        )?;
        let manager = LeaseManager::load(store.clone())?;
        let expires = kms_os::unix_now_secs() + STEP_UP_TTL_SECS;
        assert!(redeem_test_nonce(&manager, "fresh-nonce-test", expires)?);
        assert!(!redeem_test_nonce(&manager, "expired-nonce-test", 1)?);
        {
            let txn = store.db().begin_read()?;
            assert!(txn.open_table(T_USED_NONCES)?.get(&expired)?.is_none());
        }
        let instance = store.instance_uuid();
        drop(manager);
        let keys = Arc::try_unwrap(store)
            .map_err(|_| "shared fixture store")?
            .into_subkeys();
        let store = KmsStore::open(
            &path.join("state.redb"),
            &path.join("state.redb").with_extension("invocations.redb"),
            keys,
        )?;
        assert_eq!(store.instance_uuid(), instance);
        let manager = LeaseManager::load(Arc::new(store))?;
        assert!(!redeem_test_nonce(&manager, "fresh-nonce-test", expires)?);
        drop(manager);
        std::fs::remove_dir_all(path)?;
        Ok(())
    }

    #[test]
    fn nonce_issuance_is_bounded_at_capacity() -> Result<(), Box<dyn std::error::Error>> {
        use std::time::Instant;

        let live_expiry = kms_os::unix_now_secs() + 3600;
        let expired_total = 2 * MAX_NONCES_PRUNED_PER_ISSUANCE + 1;
        for expired in [0, expired_total] {
            let (path, store) = temp_store()?;
            let txn = store.db().begin_write()?;
            let mut delta = [0; 48];
            {
                let mut table = txn.open_table(T_USED_NONCES)?;
                for i in 0..MAX_PERSISTED_STEP_UP_NONCES {
                    let hash = sha384(&i.to_be_bytes());
                    let expiry = if i < expired { 1 } else { live_expiry };
                    table.insert(&hash, expiry)?;
                    xor_digest_into(
                        &mut delta,
                        &store.row_mac("used_nonces", &hash, &expiry.to_be_bytes()),
                    );
                }
            }
            store.commit_write_txn(txn, Some(delta))?;
            let keys = Arc::try_unwrap(store)
                .map_err(|_| "shared fixture store")?
                .into_subkeys();
            let store = Arc::new(KmsStore::open(
                &path.join("state.redb"),
                &path.join("state.redb").with_extension("invocations.redb"),
                keys,
            )?);
            let manager = LeaseManager::load(store.clone())?;
            let rounds = if expired == 0 { 16 } else { 3 };
            let mut durations = Vec::new();
            let mut retained = Vec::new();
            for i in 0..rounds {
                let nonce = format!("synthetic-incoming-{i}");
                let start = Instant::now();
                let accepted = redeem_test_nonce(&manager, &nonce, live_expiry)?;
                durations.push(start.elapsed().as_micros());
                assert_eq!(accepted, expired > 0);
                let txn = store.db().begin_read()?;
                let table = txn.open_table(T_USED_NONCES)?;
                let pruned = expired.min((i + 1) * MAX_NONCES_PRUNED_PER_ISSUANCE);
                let expected =
                    MAX_PERSISTED_STEP_UP_NONCES - pruned + if accepted { i + 1 } else { 0 };
                assert_eq!(table.len()?, expected as u64);
                assert_eq!(manager.lock_write()?.len(), expected);
                retained.push(expected);
            }
            assert!(!redeem_test_nonce(
                &manager,
                "synthetic-incoming-0",
                live_expiry
            )?);
            eprintln!(
                "nonce fixture expired={expired} retained={retained:?} issuance_us={durations:?}"
            );
            drop(manager);
            drop(store);
            std::fs::remove_dir_all(path)?;
        }
        Ok(())
    }

    #[test]
    fn redemption_requires_verified_reopen_after_lost_ack() -> Result<(), Box<dyn std::error::Error>>
    {
        let (path, store) = temp_store()?;
        let expired = sha384(b"expired-nonce");
        let txn = store.db().begin_write()?;
        txn.open_table(T_USED_NONCES)?.insert(&expired, 1)?;
        store.commit_write_txn(
            txn,
            Some(store.row_mac("used_nonces", &expired, &1u64.to_be_bytes())),
        )?;
        let manager = LeaseManager::load(store.clone())?;
        let expires = kms_os::unix_now_secs() + STEP_UP_TTL_SECS;
        let approval = StepUpApproval::new("svc:fixture-approver", "kms:Sign", "prod/app/key");
        let redeem = |manager: &LeaseManager, nonce| {
            manager.redeem_step_up("svc:test", approval.clone(), "unix:uid=1", nonce, expires)
        };
        store.lose_next_commit_ack_for_test();
        for nonce in ["unconfirmed", "another"] {
            assert!(matches!(
                redeem(&manager, nonce),
                Err(AuthError::Store(StoreError::OutcomeUnknown))
            ));
        }
        assert_eq!(
            *manager.lock_write()?,
            NonceExpirations::from([(1, expired)])
        );
        assert!(store.needs_reopen());
        assert!(manager.list_active().is_empty());
        assert!(matches!(
            LeaseManager::load(store.clone()),
            Err(AuthError::Store(StoreError::OutcomeUnknown))
        ));
        drop(manager);
        let keys = Arc::try_unwrap(store)
            .map_err(|_| "shared fixture store")?
            .into_subkeys();
        let store = Arc::new(KmsStore::open(
            &path.join("state.redb"),
            &path.join("state.redb").with_extension("invocations.redb"),
            keys,
        )?);
        let manager = LeaseManager::load(store)?;
        assert_eq!(
            *manager.lock_write()?,
            NonceExpirations::from([(expires, sha384(b"unconfirmed"))])
        );
        let records = manager.list_active();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].approval.as_ref(), Some(&approval));
        assert!(redeem(&manager, "unconfirmed")?.is_none());
        assert!(redeem(&manager, "another")?.is_some());
        drop(manager);
        std::fs::remove_dir_all(path)?;
        Ok(())
    }

    #[test]
    fn nonce_pruning_aborts_if_durable_expiry_differs() -> Result<(), Box<dyn std::error::Error>> {
        let (path, store) = temp_store()?;
        let first = [1; 48];
        let second = [2; 48];
        let txn = store.db().begin_write()?;
        {
            let mut table = txn.open_table(T_USED_NONCES)?;
            table.insert(&first, 1)?;
            table.insert(&second, 1)?;
        }
        let mut delta = store.row_mac("used_nonces", &first, &1u64.to_be_bytes());
        xor_digest_into(
            &mut delta,
            &store.row_mac("used_nonces", &second, &1u64.to_be_bytes()),
        );
        store.commit_write_txn(txn, Some(delta))?;
        let manager = LeaseManager::load(store.clone())?;
        let expires = kms_os::unix_now_secs() + STEP_UP_TTL_SECS;
        // Simulate a same-count durable change outside the only production writer.
        let txn = store.db().begin_write()?;
        txn.open_table(T_USED_NONCES)?.insert(&second, expires)?;
        let mut delta = store.row_mac("used_nonces", &second, &1u64.to_be_bytes());
        xor_digest_into(
            &mut delta,
            &store.row_mac("used_nonces", &second, &expires.to_be_bytes()),
        );
        store.commit_write_txn(txn, Some(delta))?;
        assert!(matches!(
            redeem_test_nonce(&manager, "new", expires),
            Err(AuthError::Store(StoreError::StateRootMismatch))
        ));
        {
            let txn = store.db().begin_read()?;
            let table = txn.open_table(T_USED_NONCES)?;
            assert_eq!(table.get(&first)?.map(|row| row.value()), Some(1));
            assert_eq!(table.get(&second)?.map(|row| row.value()), Some(expires));
            assert_eq!(table.len()?, 2);
        }
        assert_eq!(
            *manager.lock_write()?,
            NonceExpirations::from([(1, first), (1, second)])
        );
        drop(manager);
        drop(store);
        std::fs::remove_dir_all(path)?;
        Ok(())
    }

    #[test]
    fn backup_restore_invalidates_authentication() -> Result<(), Box<dyn std::error::Error>> {
        struct Scratch(std::path::PathBuf);
        impl Drop for Scratch {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let root =
            Scratch(std::env::temp_dir().join(format!("kms-auth-restore-{}", Uuid::new_v4())));
        kms_os::offline::private_dir(&root.0)?;
        let source = root.0.join("source");
        let target = root.0.join("target");
        for dir in [&source, &target] {
            kms_os::offline::private_dir(dir)?;
        }
        let db = source.join("state.redb");
        let sealed = source.join("sealed.mek");
        let archive = source.join("backup.rkmsbak");
        kms_os::offline::create_private(&sealed, b"synthetic seal")?;
        let uuid = uuid::Uuid::new_v4();
        let mek = kms_core::random_locked::<32>(true)?;
        let derive = || kms_core::derive_mek_subkeys(&mek, uuid.as_bytes());
        let store = Arc::new(KmsStore::create(
            &db,
            &db.with_extension("invocations.redb"),
            uuid,
            derive()?,
            "pq-hybrid",
        )?);
        let leases = LeaseManager::load(store.clone())?;
        let (principal, action, resource, peer) =
            ("svc:test", "kms:Sign", "prod/app/key", "unix:uid=1");
        let lease = leases.issue_lease(principal, "test", peer, None, false)?;
        let active = issue_test_step_up(
            &leases,
            principal,
            StepUpApproval::new("svc:fixture-approver", action, resource),
            peer,
        )?;
        let expires = kms_os::unix_now_secs() + STEP_UP_TTL_SECS;
        assert!(redeem_test_nonce(&leases, "before-backup-test", expires)?);
        let generation = store.approval_generation();
        let created = kms_store::create_encrypted_backup_with_options(
            &store,
            &db,
            &sealed,
            &archive,
            1,
            "00".repeat(48),
            kms_store::BackupOptions::default(),
        )?;
        leases.revoke_by_hash(&sha384(lease.token.as_bytes()))?;
        leases.consume_step_up(&active.token, principal, action, resource, peer)?;
        assert!(redeem_test_nonce(&leases, "after-backup-test", expires)?);
        drop(leases);
        drop(store);
        let store = Arc::new(KmsStore::open(
            &db,
            &db.with_extension("invocations.redb"),
            derive()?,
        )?);
        assert_eq!(store.approval_generation(), generation);
        let leases = LeaseManager::load(store)?;
        assert!(!redeem_test_nonce(&leases, "before-backup-test", expires)?);
        assert!(!redeem_test_nonce(&leases, "after-backup-test", expires)?);
        drop(leases);
        let ledger_path = db.with_extension("invocations.redb");
        let (_, restored) = kms_store::restore_encrypted_backup_verified(
            &archive,
            derive()?,
            &target,
            None,
            &created.identity,
            &ledger_path,
        )?;
        let fresh_generation = restored.approval_generation();
        assert_ne!(fresh_generation, generation);
        let restored = LeaseManager::load(Arc::new(restored))?;
        assert!(restored.lock_write()?.is_empty());
        assert!(redeem_test_nonce(&restored, "before-backup-test", expires)?);
        assert!(redeem_test_nonce(&restored, "after-backup-test", expires)?);
        assert!(restored.validate_token(&lease.token).is_err());
        assert!(
            restored
                .consume_step_up(&active.token, principal, action, resource, peer)
                .is_err()
        );
        let fresh = restored.issue_lease(principal, "test", peer, None, false)?;
        restored.validate_token(&fresh.token)?;
        drop(restored);
        let restored = KmsStore::open(&target.join("state.redb"), &ledger_path, derive()?)?;
        assert_eq!(restored.approval_generation(), fresh_generation);
        Ok(())
    }

    #[test]
    fn revoke_by_hash_and_step_up_binding() -> Result<(), Box<dyn std::error::Error>> {
        let (path, store) = temp_store()?;
        let mgr = LeaseManager::load(store)?;

        let l1 = mgr.issue_lease("svc:a", "s1", "unix:uid=1", None, false)?;
        let l2 = mgr.issue_lease("svc:a", "s2", "unix:uid=1", None, false)?;
        assert_eq!(mgr.list_active().len(), 2);

        let revoked = mgr.revoke_by_hash(&l1.record.token_hash)?;
        assert_eq!(revoked, 1);
        assert_eq!(mgr.revocations(), 1);
        assert!(mgr.validate_token(&l1.token).is_err());
        assert!(mgr.validate_token(&l2.token).is_ok());
        assert_eq!(mgr.revoke_by_hash(&l1.record.token_hash)?, 0);

        // Step-up token is bound to (principal, action, resource) and single-use.
        let su = issue_test_step_up(
            &mgr,
            "svc:admin",
            StepUpApproval::new("svc:fixture-approver", "kms:Sign", "prod/ca/root-signing"),
            "unix:uid=0",
        )?;
        assert!(
            mgr.consume_step_up(
                &su.token,
                "svc:other",
                "kms:Sign",
                "prod/ca/root-signing",
                "unix:uid=0"
            )
            .is_err()
        );
        assert!(
            mgr.consume_step_up(
                &su.token,
                "svc:admin",
                "kms:Decrypt",
                "prod/ca/root-signing",
                "unix:uid=0"
            )
            .is_err()
        );
        assert!(
            mgr.consume_step_up(
                &su.token,
                "svc:admin",
                "kms:Sign",
                "prod/ca/other-key",
                "unix:uid=0"
            )
            .is_err()
        );
        // Cross-peer mismatch must fail closed.
        assert!(
            mgr.consume_step_up(
                &su.token,
                "svc:admin",
                "kms:Sign",
                "prod/ca/root-signing",
                "unix:uid=999"
            )
            .is_err()
        );
        // Correct binding succeeds once and atomically consumes the token.
        let consumed = mgr.consume_step_up(
            &su.token,
            "svc:admin",
            "kms:Sign",
            "prod/ca/root-signing",
            "unix:uid=0,pid=Some(42)",
        )?;
        assert_eq!(
            consumed
                .approval
                .as_ref()
                .map(|approval| approval.action.as_str()),
            Some("kms:Sign")
        );
        assert!(
            mgr.consume_step_up(
                &su.token,
                "svc:admin",
                "kms:Sign",
                "prod/ca/root-signing",
                "unix:uid=0"
            )
            .is_err()
        );

        let _ = std::fs::remove_file(&path);
        Ok(())
    }

    fn concurrent_logins(
        mgr: &Arc<LeaseManager>,
    ) -> Result<Vec<Zeroizing<String>>, Box<dyn std::error::Error>> {
        // Five callers each log in 200 times.
        let mut handles = Vec::new();
        for worker in 0..5usize {
            let mgr_c = mgr.clone();
            handles.push(std::thread::spawn(move || -> Result<_, String> {
                let principal = format!("svc:app-{worker}");
                let base_peer = format!("unix:uid={}", 1000 + worker);
                let mut last_token = None;
                for iter in 0..200usize {
                    let peer = format!("{base_peer},pid={}", 10_000 + iter);
                    let issued = mgr_c
                        .issue_lease(&principal, "default", &peer, Some(999_999), false)
                        .map_err(|e| format!("issue failed: {e}"))?;
                    if issued.token.starts_with("rkmst_dedup_") {
                        return Err("saw forbidden synthetic dedup token".into());
                    }
                    if !issued.token.starts_with("rkmst_") {
                        return Err("unexpected token prefix".into());
                    }
                    mgr_c
                        .validate_token(&issued.token)
                        .map_err(|e| format!("returned dedup token invalid: {e}"))?;
                    if iter > 0 && !issued.deduplicated {
                        return Err("expected deduplicated=true on repeat login".into());
                    }
                    last_token = Some(issued.token);
                }
                last_token.ok_or_else(|| "no login attempts".to_string())
            }));
        }
        let mut tokens = Vec::new();
        for h in handles {
            tokens.push(h.join().map_err(|_| "worker thread panicked")??);
        }
        assert_eq!(mgr.list_active().len(), 5);
        assert_eq!(mgr.dedup_hits(), 995);
        Ok(tokens)
    }

    #[test]
    #[ignore = "requires dedicated storage for the 10 ms durable revocation target"]
    fn durable_revocation_latency() -> Result<(), Box<dyn std::error::Error>> {
        let (path, store) = temp_store()?;
        let mgr = Arc::new(LeaseManager::load(store)?);
        let _tokens = concurrent_logins(&mgr)?;
        let start = std::time::Instant::now();
        let revoked = mgr.revoke_principal("svc:app-0")?;
        let elapsed = start.elapsed();
        drop(mgr);
        std::fs::remove_dir_all(path)?;
        assert_eq!(revoked, 1);
        assert!(
            elapsed < std::time::Duration::from_millis(10),
            "expected revocation < 10 ms, got {elapsed:?}"
        );
        Ok(())
    }

    #[test]
    fn concurrent_ipc_login_dedup_revocation_and_cap() -> Result<(), Box<dyn std::error::Error>> {
        let (path, store) = temp_store()?;
        let mgr = Arc::new(LeaseManager::load(store.clone())?);

        let tokens = concurrent_logins(&mgr)?;

        // Hold redb's only writer so we can observe denial before durable commit.
        // The timeout guards against a stuck worker, independent of disk latency.
        let writer = store.db().begin_write()?;
        let revoker = mgr.clone();
        let handle = std::thread::spawn(move || revoker.revoke_principal("svc:app-0"));
        let start = std::time::Instant::now();
        while mgr.validate_token(&tokens[0]).is_ok()
            && start.elapsed() < std::time::Duration::from_secs(5)
        {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        let pending = mgr.validate_token(&tokens[0]);
        drop(writer);
        let revoked = handle.join().map_err(|_| "revocation thread panicked")??;
        assert!(matches!(pending, Err(AuthError::InvalidLease)));
        assert_eq!(revoked, 1);
        assert!(matches!(
            mgr.validate_token(&tokens[0]),
            Err(AuthError::InvalidLease)
        ));
        for token in &tokens[1..] {
            mgr.validate_token(token)?;
        }
        assert_eq!(mgr.list_active().len(), 4);

        // Concurrent cap enforcement: 24 distinct peers racing for one principal never exceed 16.
        let mut cap_handles = Vec::new();
        for i in 0..24usize {
            let mgr_c = mgr.clone();
            cap_handles.push(std::thread::spawn(move || {
                let peer = format!("mtls:cn=node-{i}");
                mgr_c.issue_lease("svc:capped", "default", &peer, None, false)
            }));
        }
        let mut ok_count = 0usize;
        let mut cap_err_count = 0usize;
        for h in cap_handles {
            match h.join().map_err(|_| "cap thread panicked".to_string())? {
                Ok(_) => ok_count += 1,
                Err(AuthError::LeaseCapExceeded(_)) => cap_err_count += 1,
                Err(e) => return Err(Box::new(e)),
            }
        }
        assert_eq!(ok_count, MAX_CONCURRENT_LEASES_PER_PRINCIPAL);
        assert_eq!(cap_err_count, 8);
        assert_eq!(mgr.cap_rejections(), 8);

        drop(mgr);
        drop(store);
        std::fs::remove_dir_all(path)?;
        Ok(())
    }

    #[test]
    fn lease_revocation_recovers_proven_abort_and_requires_reopen_on_lost_ack()
    -> Result<(), Box<dyn std::error::Error>> {
        let instance = Uuid::new_v4();
        let directory = std::env::temp_dir().join(format!("kms-revoke-test-{instance}"));
        std::fs::create_dir(&directory)?;
        kms_os::set_private_path_permissions(&directory, 0o700)?;
        let mek = random_locked::<32>(true)?;
        let derive = || derive_mek_subkeys(&mek, instance.as_bytes());
        let path = directory.join("state.redb");
        let store = Arc::new(KmsStore::create(
            &path,
            &path.with_extension("invocations.redb"),
            instance,
            derive()?,
            "pq-hybrid",
        )?);
        let manager = LeaseManager::load(store.clone())?;
        let lease = manager.issue_lease("svc:app", "default", "unix:uid=1", None, false)?;
        let hash = lease.record.token_hash;
        let dedup = lease.record.dedup_key;
        manager
            .fail_next_lease_deletion
            .store(true, Ordering::Release);
        assert!(matches!(
            manager.revoke_by_hash(&hash),
            Err(AuthError::Redb(_))
        ));
        manager.validate_token(&lease.token)?;
        assert_eq!(manager.dedup.get(&dedup).as_deref(), Some(&hash));
        assert_eq!(manager.revocations(), 0);
        drop(manager);
        drop(store);

        let store = Arc::new(KmsStore::open(
            &path,
            &path.with_extension("invocations.redb"),
            derive()?,
        )?);
        let manager = LeaseManager::load(store.clone())?;
        manager.validate_token(&lease.token)?;
        assert_eq!(manager.dedup.get(&dedup).as_deref(), Some(&hash));
        store.lose_next_commit_ack_for_test();
        assert!(matches!(
            manager.revoke_principal("svc:app"),
            Err(AuthError::Store(StoreError::OutcomeUnknown))
        ));
        assert!(store.needs_reopen());
        assert!(matches!(
            manager.validate_token(&lease.token),
            Err(AuthError::Store(StoreError::OutcomeUnknown))
        ));
        drop(manager);
        drop(store);

        let reopened = LeaseManager::load(Arc::new(KmsStore::open(
            &path,
            &path.with_extension("invocations.redb"),
            derive()?,
        )?))?;
        assert!(matches!(
            reopened.validate_token(&lease.token),
            Err(AuthError::InvalidLease)
        ));
        assert!(!reopened.dedup.contains_key(&dedup));
        drop(reopened);
        std::fs::remove_dir_all(directory)?;
        Ok(())
    }

    #[test]
    fn step_up_set_requires_verified_reopen_when_commit_ack_is_lost()
    -> Result<(), Box<dyn std::error::Error>> {
        let instance = Uuid::new_v4();
        let directory = std::env::temp_dir().join(format!("kms-step-up-test-{instance}"));
        kms_os::offline::private_dir(&directory)?;
        let mek = random_locked::<32>(true)?;
        let derive = || derive_mek_subkeys(&mek, instance.as_bytes());
        let path = directory.join("state.redb");
        let store = Arc::new(KmsStore::create(
            &path,
            &path.with_extension("invocations.redb"),
            instance,
            derive()?,
            "pq-hybrid",
        )?);
        let manager = LeaseManager::load(store.clone())?;
        let principal = "svc:app";
        let peer = "unix:uid=1";
        let targets = [
            ("kms:Decrypt", "prod/app/src"),
            ("kms:ReEncrypt", "prod/app/dst"),
        ];
        let src = issue_test_step_up(
            &manager,
            principal,
            StepUpApproval::new("svc:fixture-approver", targets[0].0, targets[0].1),
            peer,
        )?;
        let dst = issue_test_step_up(
            &manager,
            principal,
            StepUpApproval::new("svc:fixture-approver", targets[1].0, targets[1].1),
            peer,
        )?;
        let tokens = [src.token.as_str(), dst.token.as_str()];
        store.lose_next_commit_ack_for_test();
        for _ in 0..2 {
            assert!(matches!(
                manager.consume_step_up_set(&tokens, principal, &targets, peer),
                Err(AuthError::Store(StoreError::OutcomeUnknown))
            ));
        }
        drop(manager);
        drop(store);
        let reopened = LeaseManager::load(Arc::new(KmsStore::open(
            &path,
            &path.with_extension("invocations.redb"),
            derive()?,
        )?))?;
        for (token, (action, resource)) in tokens.into_iter().zip(targets) {
            assert!(matches!(
                reopened.consume_step_up(token, principal, action, resource, peer),
                Err(AuthError::InvalidLease)
            ));
        }
        drop(reopened);
        std::fs::remove_dir_all(directory)?;
        Ok(())
    }

    #[test]
    fn sweep_boot_purge_corruption_and_escaped_metrics() -> Result<(), Box<dyn std::error::Error>> {
        let (path, store) = temp_store()?;
        let mgr = LeaseManager::load(store.clone())?;

        // Insert a lease with an escaped-character principal name to check Prometheus escaping.
        let _ = mgr.issue_lease(
            "svc:\"quoted\"\\dir\nline",
            "default",
            "unix:uid=2000",
            None,
            false,
        )?;
        let metrics = mgr.render_metrics();
        assert!(metrics.contains(r#"kms_active_leases{principal="svc:\"quoted\"\\dir\nline"} 1"#));
        assert!(metrics.contains("kms_lease_expirations_total 0"));
        assert!(metrics.contains("kms_lease_cap_rejections_total 0"));

        // Insert an already-expired row and a corrupted row directly into T_LEASES.
        let expired_hash = sha384(b"expired-tok");
        let expired_dk = sha384(b"expired-dk");
        let expired_rec = LeaseRecord {
            token_hash: expired_hash,
            dedup_key: expired_dk,
            principal: "svc:old".into(),
            scope: "default".into(),
            peer_endpoint: "unix:uid=1".into(),
            issued_at_unix: 1,
            expires_at_unix: 2,
            is_step_up: false,
            is_admin: false,
            approval: None,
        };
        let expired_blob =
            store.seal_value("leases", &expired_hash, &serde_json::to_vec(&expired_rec)?)?;
        let bad_hash = sha384(b"corrupt-tok");
        {
            let wtxn = store.db().begin_write()?;
            let mut t = wtxn.open_table(T_LEASES)?;
            t.insert(&expired_hash, expired_blob.as_slice())?;
            t.insert(&bad_hash, b"not-valid-aead-ciphertext".as_slice())?;
            drop(t);
            wtxn.commit()?;
        }

        // Loading keeps the expired row for the authorized sweep and denies its token.
        drop(mgr);
        let reloaded = LeaseManager::load(store.clone())?;
        // The load decision holds even if the wall clock moves backwards.
        assert!(!reloaded.active.contains_key(&expired_hash));
        assert!(matches!(
            reloaded.validate_token("expired-tok"),
            Err(AuthError::InvalidLease)
        ));
        assert_eq!(reloaded.expirations(), 0);
        assert_eq!(reloaded.revocations(), 0);
        assert_eq!(reloaded.corrupted_rows(), 1);
        assert!(
            reloaded
                .render_metrics()
                .contains("kms_lease_corrupted_rows_total 1")
        );
        {
            let rtxn = store.db().begin_read()?;
            let t = rtxn.open_table(T_LEASES)?;
            assert!(t.get(&expired_hash)?.is_some());
        }
        assert_eq!(reloaded.sweep_expired()?, 1);
        assert_eq!(reloaded.expirations(), 1);

        // Also verify `sweep_expired` removes from `T_LEASES`, `active`, and `dedup` and counts expirations.
        let active_rec = LeaseRecord {
            token_hash: expired_hash,
            dedup_key: expired_dk,
            principal: "svc:sweep".into(),
            scope: "default".into(),
            peer_endpoint: "unix:uid=9".into(),
            issued_at_unix: 1,
            expires_at_unix: 2,
            is_step_up: false,
            is_admin: false,
            approval: None,
        };
        reloaded.replace_lease_in_db(None, &active_rec)?;
        reloaded.active.insert(expired_hash, active_rec);
        reloaded.dedup.insert(expired_dk, expired_hash);
        assert_eq!(reloaded.sweep_expired()?, 1);
        assert!(!reloaded.active.contains_key(&expired_hash));
        assert!(!reloaded.dedup.contains_key(&expired_dk));
        assert_eq!(reloaded.expirations(), 2);
        assert_eq!(reloaded.revocations(), 0);
        {
            let rtxn = store.db().begin_read()?;
            let t = rtxn.open_table(T_LEASES)?;
            assert!(t.get(&expired_hash)?.is_none());
        }

        let _ = std::fs::remove_file(&path);
        Ok(())
    }
}
