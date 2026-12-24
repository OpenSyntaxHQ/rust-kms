use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use kms_core::HmacSha384Key;
use kms_os::format_rfc3339_utc;
use std::sync::Arc;
use thiserror::Error;
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;

use crate::event::{
    AuditEventInput, AuditRecord, SERVER_AUDIT_PRINCIPAL, canonical_event_json, compute_entry_hash,
    genesis_hash,
};
use crate::verify::verify_audit_dir_internal;

/// Default segment rotation threshold (64 MiB).
pub const DEFAULT_SEGMENT_MAX_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum serialized NDJSON byte length per audit record (shared with verifier).
pub const MAX_AUDIT_LINE_BYTES: usize = 1024 * 1024;
const AUDIT_LOCK_FILE: &str = "audit.lock";

/// Errors raised by fail-closed hash-chained audit logging.
#[derive(Debug, Error)]
pub enum AuditError {
    #[error("audit I/O failure (fail-closed): {0}")]
    Io(#[from] std::io::Error),

    #[error("audit serialization failure: {0}")]
    Serde(#[from] serde_json::Error),

    #[error("audit writer channel closed (fail-closed)")]
    ChannelClosed,

    #[error("audit writer is poisoned after durable sync failure (fail-closed)")]
    Poisoned,

    #[error("audit directory `{0}` is already locked by another AuditWriter")]
    AlreadyLocked(String),

    #[error("audit chain integrity violation at seq {seq:?} in `{file}`: {reason}")]
    IntegrityViolation {
        file: String,
        seq: Option<u64>,
        reason: String,
    },
}

struct WriteReq {
    event: AuditEventInput,
    reply: oneshot::Sender<Result<(u64, String), AuditError>>,
}

struct AuditWriterInner {
    tx: Option<mpsc::Sender<WriteReq>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for AuditWriterInner {
    fn drop(&mut self) {
        // Close the channel sender before joining so the writer thread drains any queued
        // writes, exits cleanly, and releases `_lock_file` before the caller proceeds.
        drop(self.tx.take());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Handle to the single serialized `AuditWriter` actor (cloneable across async handlers).
///
/// Coalesces queued events into group-committed `write_all` + `file.sync_data()` (`fdatasync`)
/// batches so concurrent callers share a single fsync while strictly preserving fail-closed
/// durability and hash-chain ordering. Dropping the last clone closes the queue and joins the
/// background writer thread so the directory lock is released synchronously.
#[derive(Clone)]
pub struct AuditWriter {
    inner: Arc<AuditWriterInner>,
}

impl std::fmt::Debug for AuditWriter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditWriter")
            .field(
                "capacity",
                &self.inner.tx.as_ref().map_or(0, mpsc::Sender::max_capacity),
            )
            .finish()
    }
}

impl AuditWriter {
    /// Opens/creates the audit directory, resumes from the verified chain tip (or genesis),
    /// acquires an exclusive advisory lock, and starts the dedicated `fdatasync` writer thread.
    pub fn open(
        dir: PathBuf,
        instance_uuid: Uuid,
        max_segment_bytes: u64,
    ) -> Result<Self, AuditError> {
        Self::open_with_options(dir, instance_uuid, max_segment_bytes, false, None)
    }

    /// Opens an [`AuditWriter`] computing keyed HMAC-SHA-384 checkpoints on every record.
    pub fn open_with_hmac_key(
        dir: PathBuf,
        instance_uuid: Uuid,
        max_segment_bytes: u64,
        audit_hmac_key: &[u8; 48],
    ) -> Result<Self, AuditError> {
        Self::open_with_options(
            dir,
            instance_uuid,
            max_segment_bytes,
            false,
            Some(audit_hmac_key),
        )
    }

    /// Opens an [`AuditWriter`] with optional UTC daily rotation and optional keyed checkpoint MAC.
    pub fn open_with_options(
        dir: PathBuf,
        instance_uuid: Uuid,
        max_segment_bytes: u64,
        daily_rotation: bool,
        raw_audit_hmac_key: Option<&[u8; 48]>,
    ) -> Result<Self, AuditError> {
        let audit_hmac_key = raw_audit_hmac_key.map(|k| HmacSha384Key::new(k.as_slice()));
        if std::fs::symlink_metadata(&dir).is_ok() {
            kms_os::verify_private_dir_mode(&dir, 0o027).map_err(|e| {
                AuditError::IntegrityViolation {
                    file: dir.display().to_string(),
                    seq: None,
                    reason: format!("insecure audit directory: {e}"),
                }
            })?;
        } else {
            std::fs::create_dir_all(&dir)?;
            kms_os::set_private_path_permissions(&dir, 0o750).map_err(|e| {
                AuditError::IntegrityViolation {
                    file: dir.display().to_string(),
                    seq: None,
                    reason: format!("failed to restrict audit directory: {e}"),
                }
            })?;
            kms_os::verify_private_dir_mode(&dir, 0o027).map_err(|e| {
                AuditError::IntegrityViolation {
                    file: dir.display().to_string(),
                    seq: None,
                    reason: format!("insecure audit directory: {e}"),
                }
            })?;
        }

        let lock_file = acquire_exclusive_lock(&dir)?;
        let (next_seq, prev_hash, segment_id, need_segment_open) =
            load_resume_state(&dir, instance_uuid, raw_audit_hmac_key)?;
        let current_utc_day = utc_day_string(SystemTime::now());
        // Sized to absorb bursts from both local UDS (256) and PQ mTLS (256) listeners.
        let (tx, mut rx) = mpsc::channel::<WriteReq>(1024);
        let instance_uuid_str = instance_uuid.to_string();

        let mut actor = WriterState {
            dir,
            instance_uuid,
            instance_uuid_str,
            max_segment_bytes: max_segment_bytes.max(1024),
            daily_rotation,
            audit_hmac_key,
            current_utc_day,
            next_seq,
            prev_hash,
            segment_id,
            current_size: 0,
            file: None,
            poisoned: false,
            _lock_file: lock_file,
        };
        actor.open_segment_file()?;
        if need_segment_open {
            actor.emit_segment_open(segment_id)?;
        }

        let handle = std::thread::Builder::new()
            .name("kms-audit-writer".to_string())
            .spawn(move || {
                while let Some(first) = rx.blocking_recv() {
                    let mut batch = Vec::with_capacity(64);
                    batch.push(first);
                    // Immediate non-blocking drain coalesces concurrent requests into one fdatasync
                    // with zero added latency for single callers.
                    while batch.len() < 64 {
                        match rx.try_recv() {
                            Ok(req) => batch.push(req),
                            Err(_) => break,
                        }
                    }
                    actor.append_batch(batch);
                }
            })?;

        Ok(Self {
            inner: Arc::new(AuditWriterInner {
                tx: Some(tx),
                thread: Some(handle),
            }),
        })
    }

    /// Appends an audit event and awaits durable `fdatasync` confirmation.
    ///
    /// Rejects reserved internal `audit:*` actions (such as `audit:SegmentClose` /
    /// `audit:SegmentOpen`) to protect segment-linkage invariants.
    pub async fn append(&self, event: AuditEventInput) -> Result<(u64, String), AuditError> {
        if event.action.starts_with("audit:") {
            return Err(AuditError::IntegrityViolation {
                file: "<append>".into(),
                seq: None,
                reason: format!(
                    "reserved audit action `{}` cannot be emitted by callers",
                    event.action
                ),
            });
        }
        let (reply_tx, reply_rx) = oneshot::channel();
        let tx = self.inner.tx.as_ref().ok_or(AuditError::ChannelClosed)?;
        tx.send(WriteReq {
            event,
            reply: reply_tx,
        })
        .await
        .map_err(|_| AuditError::ChannelClosed)?;
        reply_rx.await.map_err(|_| AuditError::ChannelClosed)?
    }

    /// Convenience helper for daemon-initiated operational events (`user = "server"`).
    pub async fn append_server(
        &self,
        action: &str,
        resource: &str,
        outcome: &str,
        error_code: Option<String>,
    ) -> Result<(u64, String), AuditError> {
        self.append(AuditEventInput {
            trace_id: Uuid::new_v4().to_string(),
            user: SERVER_AUDIT_PRINCIPAL.to_string(),
            peer: "internal:daemon".to_string(),
            action: action.to_string(),
            resource: resource.to_string(),
            key_uuid: None,
            key_version: None,
            alg_id: None,
            outcome: outcome.to_string(),
            error_code,
            policy_warning: None,
        })
        .await
    }
}

struct WriterState {
    dir: PathBuf,
    #[allow(dead_code)]
    instance_uuid: Uuid,
    instance_uuid_str: String,
    max_segment_bytes: u64,
    daily_rotation: bool,
    audit_hmac_key: Option<HmacSha384Key>,
    current_utc_day: String,
    next_seq: u64,
    prev_hash: [u8; 48],
    segment_id: u64,
    current_size: u64,
    file: Option<File>,
    poisoned: bool,
    _lock_file: File,
}

fn utc_day_string(ts: SystemTime) -> String {
    let rfc = format_rfc3339_utc(ts);
    rfc.get(..10).unwrap_or("1970-01-01").to_string()
}

fn sync_dir(dir: &Path) -> Result<(), AuditError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        if let Ok(d) = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(dir)
        {
            d.sync_all()?;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    Ok(())
}

fn acquire_exclusive_lock(dir: &Path) -> Result<File, AuditError> {
    let lock_path = dir.join(AUDIT_LOCK_FILE);
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        use std::os::unix::io::AsRawFd;
        opts.mode(0o640);
        let f = kms_os::open_file_nofollow(&lock_path, &mut opts)
            .map_err(|e| AuditError::Io(std::io::Error::other(e.to_string())))?;
        // SAFETY: `f.as_raw_fd()` is a valid open file descriptor owned by `f`.
        let rc = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EWOULDBLOCK)
                || err.raw_os_error() == Some(libc::EAGAIN)
            {
                return Err(AuditError::AlreadyLocked(dir.display().to_string()));
            }
            return Err(AuditError::Io(err));
        }
        f
    };
    #[cfg(not(unix))]
    let file = {
        let f = opts.open(&lock_path)?;
        match f.try_lock() {
            Ok(()) => f,
            Err(std::fs::TryLockError::WouldBlock) => {
                return Err(AuditError::AlreadyLocked(dir.display().to_string()));
            }
            Err(std::fs::TryLockError::Error(err)) => return Err(AuditError::Io(err)),
        }
    };
    Ok(file)
}

fn segment_path(dir: &Path, segment_id: u64) -> PathBuf {
    dir.join(format!("audit-{segment_id:08}.ndjson"))
}

fn load_resume_state(
    dir: &Path,
    instance_uuid: Uuid,
    audit_hmac_key: Option<&[u8; 48]>,
) -> Result<(u64, [u8; 48], u64, bool), AuditError> {
    let entries = list_segments(dir)?;
    if entries.is_empty() {
        return Ok((0, genesis_hash(instance_uuid), 1, false));
    }
    let last_seg = entries.last().map(|(id, _)| *id).unwrap_or(1);
    let (tip, last_action) = verify_audit_dir_internal(dir, instance_uuid, None, audit_hmac_key)?;
    if tip.total_records == 0 {
        return Ok((0, genesis_hash(instance_uuid), last_seg, false));
    }
    let mut hash = [0u8; 48];
    let decoded = hex::decode(&tip.tip_hash).map_err(|_| AuditError::IntegrityViolation {
        file: dir.display().to_string(),
        seq: Some(tip.tip_seq),
        reason: "invalid tip hash hex".into(),
    })?;
    if decoded.len() != 48 {
        return Err(AuditError::IntegrityViolation {
            file: dir.display().to_string(),
            seq: Some(tip.tip_seq),
            reason: "tip hash length != 48".into(),
        });
    }
    hash.copy_from_slice(&decoded);
    if last_action == "audit:SegmentClose" {
        let last_len = entries
            .last()
            .and_then(|(_, p)| std::fs::symlink_metadata(p).ok())
            .map(|m| m.len())
            .unwrap_or(1);
        // If a crash created an empty trailing segment N+1 after SegmentClose in N,
        // resume directly into N+1 (instead of skipping to N+2 and leaving an empty gap).
        let resume_seg = if last_len == 0 {
            last_seg
        } else {
            last_seg + 1
        };
        return Ok((tip.tip_seq + 1, hash, resume_seg, true));
    }
    Ok((tip.tip_seq + 1, hash, last_seg, false))
}

pub(crate) fn list_segments(dir: &Path) -> Result<Vec<(u64, PathBuf)>, AuditError> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let s = name.to_string_lossy();
        if let Some(rest) = s
            .strip_prefix("audit-")
            .and_then(|x| x.strip_suffix(".ndjson"))
        {
            if rest.len() != 8 || !rest.bytes().all(|b| b.is_ascii_digit()) {
                return Err(AuditError::IntegrityViolation {
                    file: entry.path().display().to_string(),
                    seq: None,
                    reason: format!("non-canonical audit segment filename `{s}`"),
                });
            }
            let id = rest
                .parse::<u64>()
                .map_err(|_| AuditError::IntegrityViolation {
                    file: entry.path().display().to_string(),
                    seq: None,
                    reason: format!("invalid audit segment ID in `{s}`"),
                })?;
            if id == 0 {
                return Err(AuditError::IntegrityViolation {
                    file: entry.path().display().to_string(),
                    seq: None,
                    reason: "audit segment ID must be >= 1".into(),
                });
            }
            out.push((id, entry.path()));
        }
    }
    out.sort_by_key(|(id, _)| *id);
    Ok(out)
}

impl WriterState {
    fn open_segment_file(&mut self) -> Result<(), AuditError> {
        let path = segment_path(&self.dir, self.segment_id);
        let existed = std::fs::symlink_metadata(&path).is_ok();
        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        let file = {
            use std::os::unix::fs::OpenOptionsExt;
            use std::os::unix::io::AsRawFd;
            opts.mode(0o640);
            let f = kms_os::open_file_nofollow(&path, &mut opts)
                .map_err(|e| AuditError::Io(std::io::Error::other(e.to_string())))?;
            // Explicitly override restrictive process `umask(0o077)` so `kms-audit` reader
            // group can read logs (`0640`).
            // SAFETY: `f.as_raw_fd()` is a valid open file descriptor owned by `f`.
            if unsafe { libc::fchmod(f.as_raw_fd(), 0o640) } != 0 {
                return Err(AuditError::Io(std::io::Error::last_os_error()));
            }
            f
        };
        #[cfg(not(unix))]
        let file = opts.open(&path)?;

        if !existed {
            sync_dir(&self.dir)?;
        }
        self.current_size = file.metadata()?.len();
        self.file = Some(file);
        Ok(())
    }

    fn emit_segment_open(&mut self, seg_id: u64) -> Result<(), AuditError> {
        let res = self.write_record_raw(AuditEventInput {
            trace_id: Uuid::new_v4().to_string(),
            user: SERVER_AUDIT_PRINCIPAL.to_string(),
            peer: "internal:daemon".to_string(),
            action: "audit:SegmentOpen".to_string(),
            resource: format!("audit-{seg_id:08}.ndjson"),
            key_uuid: None,
            key_version: None,
            alg_id: None,
            outcome: "OK".to_string(),
            error_code: None,
            policy_warning: None,
        });
        if res.is_err() {
            self.poisoned = true;
        }
        res.map(|_| ())
    }

    fn format_record_line(
        &self,
        event: AuditEventInput,
        seq: u64,
        prev_hash: &[u8; 48],
        now: SystemTime,
    ) -> Result<(String, [u8; 48], String, String), AuditError> {
        let ts_utc_secs = now
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let ts_utc = format_rfc3339_utc(now);
        let day = ts_utc.get(..10).unwrap_or("1970-01-01").to_string();
        let prev_hex = hex::encode(prev_hash);
        let mut rec = AuditRecord {
            seq,
            ts_utc_secs,
            ts_utc,
            instance_uuid: self.instance_uuid_str.clone(),
            trace_id: event.trace_id,
            user: event.user,
            peer: event.peer,
            action: event.action,
            resource: event.resource,
            key_uuid: event.key_uuid,
            key_version: event.key_version,
            alg_id: event.alg_id,
            outcome: event.outcome,
            error_code: event.error_code,
            policy_warning: event.policy_warning,
            prev_hash: prev_hex,
            entry_hash: String::new(),
            checkpoint_mac: None,
        };
        let canonical = canonical_event_json(&rec)?;
        let digest = compute_entry_hash(prev_hash, &canonical);
        let hash_hex = hex::encode(digest);
        rec.entry_hash = hash_hex.clone();
        if let Some(mac_key) = &self.audit_hmac_key {
            rec.checkpoint_mac = Some(hex::encode(mac_key.sign(&digest)));
        }
        let mut line = serde_json::to_string(&rec)?;
        line.push('\n');
        if line.len() > MAX_AUDIT_LINE_BYTES {
            return Err(AuditError::IntegrityViolation {
                file: segment_path(&self.dir, self.segment_id)
                    .display()
                    .to_string(),
                seq: Some(seq),
                reason: format!(
                    "audit record size {} bytes exceeds MAX_AUDIT_LINE_BYTES ({MAX_AUDIT_LINE_BYTES})",
                    line.len()
                ),
            });
        }
        Ok((line, digest, hash_hex, day))
    }

    fn flush_chunk(
        &mut self,
        buf: &[u8],
        new_prev_hash: [u8; 48],
        new_next_seq: u64,
        new_day: String,
    ) -> Result<(), AuditError> {
        if buf.is_empty() {
            return Ok(());
        }
        let old_size = self.current_size;
        let f = self
            .file
            .as_mut()
            .ok_or_else(|| AuditError::Io(std::io::Error::other("audit file handle missing")))?;
        if let Err(e) = f.write_all(buf) {
            if f.set_len(old_size).is_err() || f.sync_data().is_err() {
                self.poisoned = true;
            }
            return Err(AuditError::Io(e));
        }
        if let Err(e) = f.sync_data() {
            self.poisoned = true;
            return Err(AuditError::Io(e));
        }
        self.current_size = old_size.saturating_add(buf.len() as u64);
        self.prev_hash = new_prev_hash;
        self.next_seq = new_next_seq;
        self.current_utc_day = new_day;
        Ok(())
    }

    fn write_record_raw(&mut self, event: AuditEventInput) -> Result<(u64, String), AuditError> {
        if self.poisoned {
            return Err(AuditError::Poisoned);
        }
        let seq = self.next_seq;
        let now = SystemTime::now();
        let (line, digest, hash_hex, day) =
            self.format_record_line(event, seq, &self.prev_hash, now)?;
        self.flush_chunk(line.as_bytes(), digest, seq.saturating_add(1), day)?;
        Ok((seq, hash_hex))
    }

    fn rotate_segment(&mut self) -> Result<(), AuditError> {
        let next_id = self.segment_id + 1;
        let _ = self.write_record_raw(AuditEventInput {
            trace_id: Uuid::new_v4().to_string(),
            user: SERVER_AUDIT_PRINCIPAL.to_string(),
            peer: "internal:daemon".to_string(),
            action: "audit:SegmentClose".to_string(),
            resource: format!("audit-{next_id:08}.ndjson"),
            key_uuid: None,
            key_version: None,
            alg_id: None,
            outcome: "OK".to_string(),
            error_code: None,
            policy_warning: None,
        })?;
        // SegmentClose is now durable on disk; any subsequent failure must poison the writer.
        self.segment_id = next_id;
        if let Err(e) = self.open_segment_file() {
            self.poisoned = true;
            return Err(e);
        }
        self.emit_segment_open(next_id)?;
        Ok(())
    }

    fn should_rotate(&self, now: SystemTime, pending_bytes: u64, active_day: &str) -> bool {
        let projected = self.current_size.saturating_add(pending_bytes);
        if projected >= self.max_segment_bytes {
            return true;
        }
        if self.daily_rotation {
            let today = utc_day_string(now);
            return today != active_day && projected > 0;
        }
        false
    }

    fn append_batch(&mut self, batch: Vec<WriteReq>) {
        if batch.is_empty() {
            return;
        }
        if self.poisoned {
            for req in batch {
                let _ = req.reply.send(Err(AuditError::Poisoned));
            }
            return;
        }

        type StagedWaiter = (
            oneshot::Sender<Result<(u64, String), AuditError>>,
            (u64, String),
        );
        let mut buf = String::new();
        let mut staged_waiters: Vec<StagedWaiter> = Vec::with_capacity(batch.len());
        let mut staged_seq = self.next_seq;
        let mut staged_prev = self.prev_hash;
        let mut staged_day = self.current_utc_day.clone();

        for req in batch {
            let now = SystemTime::now();
            if self.should_rotate(now, buf.len() as u64, &staged_day) {
                if !buf.is_empty() {
                    let res = self.flush_chunk(
                        buf.as_bytes(),
                        staged_prev,
                        staged_seq,
                        staged_day.clone(),
                    );
                    buf.clear();
                    match res {
                        Ok(()) => {
                            for (reply, ok) in staged_waiters.drain(..) {
                                let _ = reply.send(Ok(ok));
                            }
                        }
                        Err(_) => {
                            for (reply, _) in staged_waiters.drain(..) {
                                let _ = reply.send(Err(if self.poisoned {
                                    AuditError::Poisoned
                                } else {
                                    AuditError::Io(std::io::Error::other(
                                        "audit batch write failed",
                                    ))
                                }));
                            }
                            let _ = req.reply.send(Err(if self.poisoned {
                                AuditError::Poisoned
                            } else {
                                AuditError::Io(std::io::Error::other("audit batch write failed"))
                            }));
                            continue;
                        }
                    }
                }
                if let Err(e) = self.rotate_segment() {
                    let _ = req.reply.send(Err(e));
                    continue;
                }
                staged_seq = self.next_seq;
                staged_prev = self.prev_hash;
                staged_day = self.current_utc_day.clone();
            }

            if self.poisoned {
                let _ = req.reply.send(Err(AuditError::Poisoned));
                continue;
            }
            match self.format_record_line(req.event, staged_seq, &staged_prev, now) {
                Ok((line, digest, hash_hex, day)) => {
                    buf.push_str(&line);
                    staged_waiters.push((req.reply, (staged_seq, hash_hex)));
                    staged_seq = staged_seq.saturating_add(1);
                    staged_prev = digest;
                    staged_day = day;
                }
                Err(e) => {
                    let _ = req.reply.send(Err(e));
                }
            }
        }

        if !buf.is_empty() {
            match self.flush_chunk(buf.as_bytes(), staged_prev, staged_seq, staged_day) {
                Ok(()) => {
                    for (reply, ok) in staged_waiters {
                        let _ = reply.send(Ok(ok));
                    }
                }
                Err(e) => {
                    let msg = e.to_string();
                    for (reply, _) in staged_waiters {
                        let _ = reply.send(Err(if self.poisoned {
                            AuditError::Poisoned
                        } else {
                            AuditError::Io(std::io::Error::other(msg.clone()))
                        }));
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify_audit_dir_with_hmac_key;

    #[tokio::test]
    async fn final_owner_drains_queue_and_releases_audit_lock()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let dir = tmp.path().join("audit");
        let instance = Uuid::new_v4();
        let hmac_key = [0x42; 48];
        let open =
            || AuditWriter::open_with_hmac_key(dir.clone(), instance, 1024 * 1024, &hmac_key);
        let writer = open()?;
        let surviving = writer.clone();
        drop(writer);
        assert!(matches!(open(), Err(AuditError::AlreadyLocked(_))));

        let (mut seq, mut tip) = surviving
            .append_server("kms:Test", "fixture/first", "ALLOW", None)
            .await?;
        let first = verify_audit_dir_with_hmac_key(&dir, instance, Some(&tip), &hmac_key)?;
        assert_eq!(first.tip_seq, seq);

        let tx = surviving
            .inner
            .tx
            .as_ref()
            .ok_or(AuditError::ChannelClosed)?;
        let mut replies = Vec::new();
        for index in 0..8 {
            let (reply, receive) = oneshot::channel();
            tx.try_send(WriteReq {
                event: AuditEventInput {
                    trace_id: Uuid::new_v4().to_string(),
                    user: SERVER_AUDIT_PRINCIPAL.into(),
                    peer: "internal:daemon".into(),
                    action: "kms:Test".into(),
                    resource: format!("fixture/queued-{index}"),
                    key_uuid: None,
                    key_version: None,
                    alg_id: None,
                    outcome: "ALLOW".into(),
                    error_code: None,
                    policy_warning: None,
                },
                reply,
            })
            .map_err(|_| "failed to queue audit fixture")?;
            replies.push(receive);
        }
        tokio::task::spawn_blocking(move || drop(surviving)).await?;
        for reply in replies {
            let (committed_seq, committed_tip) = reply.await??;
            assert_eq!(committed_seq, seq + 1);
            seq = committed_seq;
            tip = committed_tip;
        }
        let drained = verify_audit_dir_with_hmac_key(&dir, instance, Some(&tip), &hmac_key)?;
        assert_eq!(drained.tip_seq, seq);
        assert_eq!(drained.total_records, first.total_records + 8);

        let reopened = open()?;
        let (resumed_seq, resumed_tip) = reopened
            .append_server("kms:Test", "fixture/reopened", "ALLOW", None)
            .await?;
        tokio::task::spawn_blocking(move || drop(reopened)).await?;
        let verified =
            verify_audit_dir_with_hmac_key(&dir, instance, Some(&resumed_tip), &hmac_key)?;
        assert_eq!(resumed_seq, seq + 1);
        assert_eq!(verified.tip_seq, resumed_seq);
        assert_eq!(verified.total_records, drained.total_records + 1);
        Ok(())
    }
}
