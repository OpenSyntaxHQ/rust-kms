use std::ops::Bound::{Excluded, Unbounded};

use kms_store::{T_KEY_VERSION_META, T_PURGE_OUTBOX};

use super::{
    AlgId, Durability, KeyError, KeyManager, KeyRecord, KeyVersionMeta, KeyVersionState,
    ReadableDatabase, ReadableTable, StoreError, T_KEY_VERSIONS, T_KEYS, T_PUBLIC_KEYS, Uuid,
    encode_uuid_version_key, xor_digest_into,
};
use serde::{Deserialize, Serialize};

pub(super) const PURGE_BATCH_SIZE: usize = 128;
type Candidate = (Uuid, u32);

/// Durable evidence of one automatically destroyed version, awaiting audit publication.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PurgeReceipt {
    pub trace_id: Uuid,
    pub key_uuid: Uuid,
    pub version: u32,
    pub alias: String,
    pub alg_id: AlgId,
}

fn due(version: &KeyVersionMeta, now: u64) -> bool {
    version.state == KeyVersionState::PendingDeletion
        && version
            .deletion_deadline_unix
            .is_some_and(|deadline| now >= deadline)
}

impl KeyManager {
    /// Scans at most one page, then rechecks the selected versions under the lifecycle writer.
    /// The cursor lock orders purge passes. Foreground operations never acquire it.
    pub fn purge_expired_deletions(&self) -> Result<Vec<PurgeReceipt>, KeyError> {
        if self.store.needs_reopen() {
            return Err(StoreError::OutcomeUnknown.into());
        }
        let now = kms_os::unix_now_secs();
        if self.usage_history_cooling_down(now) {
            return Ok(Vec::new());
        }
        let mut cursor = self
            .purge_cursor
            .lock()
            .map_err(|_| KeyError::LifecycleLockPoisoned)?;
        let (next, candidates) = self.scan_deletions(*cursor, now)?;
        if candidates.is_empty() {
            *cursor = next;
            return Ok(Vec::new());
        }
        let lifecycle = self.lifecycle_write()?;
        #[cfg(test)]
        let started = std::time::Instant::now();
        let receipts = self.destroy_expired_candidates(&candidates)?;
        drop(lifecycle);
        #[cfg(test)]
        super::purge_scale::LOCK_HELD.set(started.elapsed());
        *cursor = next;
        Ok(receipts)
    }

    pub(super) fn scan_deletions(
        &self,
        cursor: Option<Candidate>,
        now: u64,
    ) -> Result<(Option<Candidate>, Vec<Candidate>), KeyError> {
        let txn = self.store.db().begin_read().map_err(StoreError::from)?;
        let table = txn
            .open_table(T_KEY_VERSION_META)
            .map_err(StoreError::from)?;
        let start = cursor.as_ref().map_or(Unbounded, |(uuid, version)| {
            Excluded((uuid.as_bytes(), *version))
        });
        let mut last = None;
        let mut candidates = Vec::new();
        let mut rows = table.range((start, Unbounded)).map_err(StoreError::from)?;
        for _ in 0..PURGE_BATCH_SIZE {
            let Some(item) = rows.next() else {
                return Ok((None, candidates));
            };
            let (key, value) = item.map_err(StoreError::from)?;
            let (uuid, version) = key.value();
            let meta = self.decode_version_meta(uuid, version, value.value())?;
            let candidate = (Uuid::from_bytes(*uuid), version);
            last = Some(candidate);
            if due(&meta, now) {
                candidates.push(candidate);
            }
        }
        Ok((last, candidates))
    }

    pub(super) fn destroy_expired_candidates(
        &self,
        candidates: &[Candidate],
    ) -> Result<Vec<PurgeReceipt>, KeyError> {
        let now = kms_os::unix_now_secs();
        if self.store.needs_reopen() {
            return Err(StoreError::OutcomeUnknown.into());
        }
        if self.usage_history_cooling_down(now) {
            return Ok(Vec::new());
        }
        let mut txn = self.store.db().begin_write().map_err(StoreError::from)?;
        txn.set_durability(Durability::Immediate)
            .map_err(StoreError::from)?;
        let mut delta = [0; 48];
        let mut receipts = Vec::new();
        {
            let keys = txn.open_table(T_KEYS).map_err(StoreError::from)?;
            let mut metadata = txn
                .open_table(T_KEY_VERSION_META)
                .map_err(StoreError::from)?;
            let mut material = Self::open_version_material(&txn)?;
            let mut outbox = txn.open_table(T_PURGE_OUTBOX).map_err(StoreError::from)?;
            for group in candidates.chunk_by(|a, b| a.0 == b.0) {
                let uuid = group[0].0;
                let previous = keys
                    .get(uuid.as_bytes())
                    .map_err(StoreError::from)?
                    .ok_or(StoreError::StateRootMismatch)?;
                let bytes = self
                    .store
                    .open_value("keys", uuid.as_bytes(), previous.value())?;
                let record: KeyRecord = serde_json::from_slice(bytes.as_slice())?;
                for &(_, version) in group {
                    let mut meta = self.read_version_meta(&metadata, &record, version)?;
                    if !due(&meta, now)
                        || self.version_usage_cooling_down(&txn, uuid, version, now)?
                    {
                        continue;
                    }
                    self.remove_version_material(
                        &mut material,
                        uuid.as_bytes(),
                        version,
                        &mut delta,
                    )?;
                    meta.state = KeyVersionState::Destroyed;
                    meta.deletion_deadline_unix = None;
                    self.write_version_meta(
                        &mut metadata,
                        uuid.as_bytes(),
                        &meta,
                        true,
                        &mut delta,
                    )?;

                    let receipt = PurgeReceipt {
                        trace_id: Uuid::new_v4(),
                        key_uuid: uuid,
                        version,
                        alias: record.alias.clone(),
                        alg_id: record.alg_id,
                    };
                    let encoded = encode_uuid_version_key(uuid.as_bytes(), version);
                    let blob = self.store.seal_value(
                        "purge_outbox",
                        &encoded,
                        &serde_json::to_vec(&receipt)?,
                    )?;
                    if outbox
                        .insert((uuid.as_bytes(), version), blob.as_slice())
                        .map_err(StoreError::from)?
                        .is_some()
                    {
                        return Err(StoreError::StateRootMismatch.into());
                    }
                    xor_digest_into(
                        &mut delta,
                        &self.store.row_mac("purge_outbox", &encoded, &blob),
                    );
                    receipts.push(receipt);
                }
            }
        }
        if !receipts.is_empty() {
            self.store.commit_write_txn(txn, Some(delta))?;
        }
        Ok(receipts)
    }

    /// Reads one page of durable receipts and checks their referenced state in the same snapshot.
    pub fn pending_purge_receipts(&self) -> Result<Vec<PurgeReceipt>, KeyError> {
        let _lifecycle = self.lifecycle_read()?;
        if self.store.needs_reopen() {
            return Err(StoreError::OutcomeUnknown.into());
        }
        let txn = self.store.db().begin_read().map_err(StoreError::from)?;
        let outbox = txn.open_table(T_PURGE_OUTBOX).map_err(StoreError::from)?;
        let private = txn.open_table(T_KEY_VERSIONS).map_err(StoreError::from)?;
        let public = txn.open_table(T_PUBLIC_KEYS).map_err(StoreError::from)?;
        let metadata = txn
            .open_table(T_KEY_VERSION_META)
            .map_err(StoreError::from)?;
        let mut pending = Vec::new();
        for item in outbox
            .iter()
            .map_err(StoreError::from)?
            .take(PURGE_BATCH_SIZE)
        {
            let (key, value) = item.map_err(StoreError::from)?;
            let (uuid, version) = key.value();
            let encoded = encode_uuid_version_key(uuid, version);
            let bytes = self
                .store
                .open_value("purge_outbox", &encoded, value.value())?;
            let receipt: PurgeReceipt = serde_json::from_slice(bytes.as_slice())?;
            let record = self.read_key(&txn, Uuid::from_bytes(*uuid))?;
            if receipt.key_uuid != record.key_uuid
                || receipt.version != version
                || receipt.alias != record.alias
                || receipt.alg_id != record.alg_id
                || self.read_version_meta(&metadata, &record, version)?.state
                    != KeyVersionState::Destroyed
                || private
                    .get((uuid, version))
                    .map_err(StoreError::from)?
                    .is_some()
                || public
                    .get((uuid, version))
                    .map_err(StoreError::from)?
                    .is_some()
            {
                return Err(StoreError::StateRootMismatch.into());
            }
            pending.push(receipt);
        }
        if self.store.needs_reopen() {
            return Err(StoreError::OutcomeUnknown.into());
        }
        Ok(pending)
    }

    /// Retires receipts only after the caller has confirmed matching durable audit records.
    pub fn acknowledge_purge_receipts(&self, receipts: &[PurgeReceipt]) -> Result<(), KeyError> {
        let _lifecycle = self.lifecycle_read()?;
        let mut txn = self.store.db().begin_write().map_err(StoreError::from)?;
        txn.set_durability(Durability::Immediate)
            .map_err(StoreError::from)?;
        let mut delta = [0; 48];
        {
            let mut outbox = txn.open_table(T_PURGE_OUTBOX).map_err(StoreError::from)?;
            for receipt in receipts {
                let key = (receipt.key_uuid.as_bytes(), receipt.version);
                let value = outbox
                    .remove(key)
                    .map_err(StoreError::from)?
                    .ok_or(StoreError::StateRootMismatch)?;
                let encoded = encode_uuid_version_key(key.0, key.1);
                let bytes = self
                    .store
                    .open_value("purge_outbox", &encoded, value.value())?;
                if serde_json::from_slice::<PurgeReceipt>(bytes.as_slice())? != *receipt {
                    return Err(StoreError::StateRootMismatch.into());
                }
                xor_digest_into(
                    &mut delta,
                    &self.store.row_mac("purge_outbox", &encoded, value.value()),
                );
            }
        }
        self.store.commit_write_txn(txn, Some(delta))?;
        Ok(())
    }
}
