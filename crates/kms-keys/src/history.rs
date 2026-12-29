use std::ops::Bound::{Excluded, Included};

use kms_store::{T_KEY_VERSION_META, T_USAGE_INDEX, encode_usage_key};

use super::{
    KeyError, KeyManager, KeyRecord, KeyVersionMeta, KeyVersionState, ReadableDatabase,
    ReadableTable, StoreError, UsageEntry, VERSION_USAGE_PRINCIPAL, VersionTable,
    encode_uuid_version_key, sha384, xor_digest_into,
};

/// Fixed-width seek position for usage ordered by version and principal digest.
pub type UsagePosition = (u32, [u8; 48]);

impl UsageEntry {
    pub fn position(&self) -> UsagePosition {
        (self.version, sha384(self.principal.as_bytes()))
    }
}

impl KeyManager {
    pub(super) fn decode_version_meta(
        &self,
        uuid: &[u8; 16],
        version: u32,
        blob: &[u8],
    ) -> Result<KeyVersionMeta, KeyError> {
        let key = encode_uuid_version_key(uuid, version);
        let bytes = self.store.open_value("key_version_meta", &key, blob)?;
        let meta: KeyVersionMeta = serde_json::from_slice(bytes.as_slice())?;
        if meta.version != version {
            return Err(StoreError::StateRootMismatch.into());
        }
        Ok(meta)
    }

    pub(super) fn read_version_meta(
        &self,
        table: &impl ReadableTable<(&'static [u8; 16], u32), &'static [u8]>,
        record: &KeyRecord,
        version: u32,
    ) -> Result<KeyVersionMeta, KeyError> {
        let uuid = record.key_uuid.as_bytes();
        if !(1..=record.active_version).contains(&version) {
            return Err(KeyError::NotFound(format!("{}:v{version}", record.alias)));
        }
        let row = table
            .get((uuid, version))
            .map_err(StoreError::from)?
            .ok_or(StoreError::StateRootMismatch)?;
        self.decode_version_meta(uuid, version, row.value())
    }

    pub(super) fn load_version_meta(
        &self,
        record: &KeyRecord,
        version: u32,
    ) -> Result<KeyVersionMeta, KeyError> {
        let txn = self.store.db().begin_read().map_err(StoreError::from)?;
        let table = txn
            .open_table(T_KEY_VERSION_META)
            .map_err(StoreError::from)?;
        self.read_version_meta(&table, record, version)
    }

    pub(super) fn version_state(
        &self,
        record: &KeyRecord,
        version: u32,
    ) -> Result<KeyVersionState, KeyError> {
        Ok(self.load_version_meta(record, version)?.state)
    }

    pub(super) fn write_version_meta(
        &self,
        table: &mut VersionTable<'_>,
        uuid: &[u8; 16],
        meta: &KeyVersionMeta,
        replace: bool,
        delta: &mut [u8; 48],
    ) -> Result<(), KeyError> {
        let key = encode_uuid_version_key(uuid, meta.version);
        let blob = self
            .store
            .seal_value("key_version_meta", &key, &serde_json::to_vec(meta)?)?;
        let previous = table
            .insert((uuid, meta.version), blob.as_slice())
            .map_err(StoreError::from)?;
        if previous.is_some() != replace {
            return Err(StoreError::StateRootMismatch.into());
        }
        if let Some(previous) = previous {
            xor_digest_into(
                delta,
                &self
                    .store
                    .row_mac("key_version_meta", &key, previous.value()),
            );
        }
        xor_digest_into(delta, &self.store.row_mac("key_version_meta", &key, &blob));
        Ok(())
    }

    /// Describe one snapshot, with versions in ascending order.
    pub fn describe_versions(
        &self,
        key_ref: &str,
        after: Option<u32>,
        limit: usize,
    ) -> Result<(KeyRecord, Vec<KeyVersionMeta>, Option<u32>), KeyError> {
        let _lifecycle = self.lifecycle_read()?;
        let txn = self.store.db().begin_read().map_err(StoreError::from)?;
        let uuid = self.resolve_key_ref(&txn, key_ref)?;
        let record = self.read_key(&txn, uuid)?;
        let table = txn
            .open_table(T_KEY_VERSION_META)
            .map_err(StoreError::from)?;
        let mut versions = Vec::new();
        let last = after.unwrap_or(0).min(record.active_version);
        for item in table
            .range((
                Excluded((uuid.as_bytes(), last)),
                Included((uuid.as_bytes(), record.active_version)),
            ))
            .map_err(StoreError::from)?
            .take(limit.min(128))
        {
            let (key, row) = item.map_err(StoreError::from)?;
            let (_, version) = key.value();
            if Some(version)
                != last
                    .checked_add(1)
                    .and_then(|start| start.checked_add(versions.len() as u32))
            {
                return Err(StoreError::StateRootMismatch.into());
            }
            versions.push(self.decode_version_meta(uuid.as_bytes(), version, row.value())?);
        }
        if versions.len() != (record.active_version - last).min(limit.min(128) as u32) as usize {
            return Err(StoreError::StateRootMismatch.into());
        }
        let next = versions
            .last()
            .map(|meta| meta.version)
            .filter(|version| *version < record.active_version);
        Ok((record, versions, next))
    }

    /// Seek within a single key's per-principal usage history.
    pub fn get_usage(
        &self,
        key_ref: &str,
        after: Option<UsagePosition>,
        limit: usize,
    ) -> Result<(Vec<UsageEntry>, Option<UsagePosition>), KeyError> {
        let _lifecycle = self.lifecycle_read()?;
        let txn = self.store.db().begin_read().map_err(StoreError::from)?;
        let uuid = self.resolve_key_ref(&txn, key_ref)?;
        self.read_key(&txn, uuid)?;
        let table = txn.open_table(T_USAGE_INDEX).map_err(StoreError::from)?;
        let first = (uuid.as_bytes(), 0, &[0; 48]);
        let start = after.as_ref().map_or(Included(first), |(version, digest)| {
            Excluded((uuid.as_bytes(), *version, digest))
        });
        let end = Included((uuid.as_bytes(), u32::MAX, &[u8::MAX; 48]));
        let limit = limit.clamp(1, 128);
        let total = sha384(VERSION_USAGE_PRINCIPAL.as_bytes());
        let mut entries = Vec::new();
        let mut last = None;
        let mut rows = table.range((start, end)).map_err(StoreError::from)?;
        for _ in 0..(limit * 2 + 1) {
            let Some(item) = rows.next() else {
                return Ok((entries, None));
            };
            let (key, row) = item.map_err(StoreError::from)?;
            let (_, version, digest) = key.value();
            if digest != &total {
                if entries.len() == limit {
                    return Ok((entries, last));
                }
                let encoded = encode_usage_key(uuid.as_bytes(), version, digest);
                let bytes = self
                    .store
                    .open_value("usage_index", &encoded, row.value())?;
                let entry: UsageEntry = serde_json::from_slice(bytes.as_slice())?;
                if entry.key_uuid != uuid || entry.position() != (version, *digest) {
                    return Err(StoreError::StateRootMismatch.into());
                }
                entries.push(entry);
            }
            last = Some((version, *digest));
        }
        let more = rows.next().transpose().map_err(StoreError::from)?.is_some();
        Ok((entries, last.filter(|_| more)))
    }
}
