//! Durable reservation accounting for randomized AES-GCM writes.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use kms_core::{CoreError, DerivedSubkeys, HmacSha384Key, hkdf_sha384_locked};
use redb::{
    ConcurrencyMode, Database, Durability, ReadableDatabase, ReadableTable, ReadableTableMetadata,
    TableDefinition,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::store::{StoreError, xor_digest_into};

const INVOCATION_LIMIT: u64 = 1u64 << 32;
const RESERVATION_SIZE: u64 = 1024;
const CACHED_KEYS: usize = 1024;
const COUNTS: TableDefinition<&[u8; 48], u64> = TableDefinition::new("gcm_reservations");
const STATE: TableDefinition<u8, &[u8; 88]> = TableDefinition::new("ledger_v1");
const STATE_KEY: u8 = 0;
const ROOT_DOMAIN: &[u8] = b"rust-kms-invocation-root-v1\0";
const COUNT_DOMAIN: &[u8] = b"rust-kms-invocation-count-v1\0";

/// Authenticated lower bound for the independently retained invocation ledger.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LedgerWatermark {
    pub ledger_id: Uuid,
    pub reservation: u64,
}

impl LedgerWatermark {
    pub(crate) fn encode(self) -> [u8; 24] {
        let mut bytes = [0; 24];
        bytes[..16].copy_from_slice(self.ledger_id.as_bytes());
        bytes[16..].copy_from_slice(&self.reservation.to_be_bytes());
        bytes
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, StoreError> {
        let bytes: &[u8; 24] = bytes
            .try_into()
            .map_err(|_| StoreError::InvocationLedgerMismatch)?;
        let (id, reservation) = bytes.split_at(16);
        let ledger_id = Uuid::from_slice(id).map_err(|_| StoreError::InvocationLedgerMismatch)?;
        let reservation = u64::from_be_bytes(
            reservation
                .try_into()
                .map_err(|_| StoreError::InvocationLedgerMismatch)?,
        );
        if ledger_id.is_nil() {
            return Err(StoreError::InvocationLedgerMismatch);
        }
        Ok(Self {
            ledger_id,
            reservation,
        })
    }
}

struct Reservations {
    watermark: LedgerWatermark,
    counts_xor: [u8; 48],
    remaining: HashMap<[u8; 48], u64>,
    failed: bool,
}

struct LedgerKeys {
    identities: HmacSha384Key,
    state: HmacSha384Key,
}

impl LedgerKeys {
    fn derive(instance: Uuid, subkeys: &DerivedSubkeys) -> Result<Self, StoreError> {
        let identities = hkdf_sha384_locked::<48>(
            subkeys.meta_mac_key.as_bytes(),
            instance.as_bytes(),
            b"rust-kms-invocation-key-identity-v1",
            true,
        )?;
        let state = hkdf_sha384_locked::<48>(
            subkeys.meta_mac_key.as_bytes(),
            instance.as_bytes(),
            b"rust-kms-invocation-state-authentication-v1",
            true,
        )?;
        Ok(Self {
            identities: HmacSha384Key::new(identities.as_bytes()),
            state: HmacSha384Key::new(state.as_bytes()),
        })
    }

    fn count_mac(&self, identity: &[u8; 48], count: u64) -> [u8; 48] {
        let mut input = [0; COUNT_DOMAIN.len() + 48 + 8];
        let (domain, rest) = input.split_at_mut(COUNT_DOMAIN.len());
        let (encoded_identity, encoded_count) = rest.split_at_mut(48);
        domain.copy_from_slice(COUNT_DOMAIN);
        encoded_identity.copy_from_slice(identity);
        encoded_count.copy_from_slice(&count.to_be_bytes());
        self.state.sign(&input)
    }

    fn encode_root(
        &self,
        instance: Uuid,
        watermark: LedgerWatermark,
        counts_xor: &[u8; 48],
    ) -> [u8; 88] {
        let mut root = [0; 88];
        let (encoded_instance, rest) = root.split_at_mut(16);
        let (encoded_watermark, tag) = rest.split_at_mut(24);
        encoded_instance.copy_from_slice(instance.as_bytes());
        encoded_watermark.copy_from_slice(&watermark.encode());
        let mut input = [0; ROOT_DOMAIN.len() + 16 + 24 + 48];
        let (domain, rest) = input.split_at_mut(ROOT_DOMAIN.len());
        let (encoded_state, encoded_counts) = rest.split_at_mut(40);
        domain.copy_from_slice(ROOT_DOMAIN);
        encoded_state[..16].copy_from_slice(encoded_instance);
        encoded_state[16..].copy_from_slice(encoded_watermark);
        encoded_counts.copy_from_slice(counts_xor);
        tag.copy_from_slice(&self.state.sign(&input));
        root
    }
}

/// Holds the exclusive writer lock on the independent invocation ledger for the entire session.
/// All users of a given key must share this ledger and fence access to any copies.
pub struct InvocationLedger {
    db: Database,
    instance: Uuid,
    keys: LedgerKeys,
    reservations: Mutex<Reservations>,
    #[cfg(test)]
    lose_next_ack: std::sync::atomic::AtomicBool,
}

impl std::fmt::Debug for InvocationLedger {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InvocationLedger")
            .field("instance", &self.instance)
            .finish_non_exhaustive()
    }
}

impl InvocationLedger {
    pub(crate) fn create(
        path: &Path,
        instance: Uuid,
        subkeys: &DerivedSubkeys,
    ) -> Result<Arc<Self>, StoreError> {
        let parent = verify_parent(path)?;
        let keys = LedgerKeys::derive(instance, subkeys)?;
        let file = kms_os::offline::create_private_file(path)
            .map_err(|error| unavailable(error.into()))?;
        let db = builder()
            .create_with_backend(redb::backends::FileBackend::new(file))
            .map_err(|error| unavailable(error.into()))?;
        let watermark = LedgerWatermark {
            ledger_id: Uuid::new_v4(),
            reservation: 0,
        };
        let counts_xor = [0; 48];
        let initialize = || -> Result<(), StoreError> {
            let mut txn = db.begin_write()?;
            txn.set_durability(Durability::Immediate)?;
            txn.set_two_phase_commit(true);
            let _ = txn.open_table(COUNTS)?;
            txn.open_table(STATE)?.insert(
                STATE_KEY,
                &keys.encode_root(instance, watermark, &counts_xor),
            )?;
            txn.commit()?;
            kms_os::offline::sync_dir(parent)?;
            Ok(())
        };
        initialize().map_err(unavailable)?;
        Ok(Arc::new(Self::from_verified(
            db, instance, keys, watermark, counts_xor,
        )))
    }

    /// Opens an existing ledger and authenticates its instance and all reservation counters.
    pub fn open(
        path: &Path,
        instance: Uuid,
        subkeys: &DerivedSubkeys,
    ) -> Result<Arc<Self>, StoreError> {
        verify_parent(path)?;
        let keys = LedgerKeys::derive(instance, subkeys)?;
        let file = open_verified_for_update(path).map_err(|error| unavailable(error.into()))?;
        // create_with_backend may initialize an empty file. Reject an empty pre-existing
        // ledger before passing the verified handle to redb.
        if file
            .metadata()
            .map_err(|error| unavailable(error.into()))?
            .len()
            == 0
        {
            return Err(StoreError::InvocationLedgerMismatch);
        }
        let db = builder()
            .create_with_backend(redb::backends::FileBackend::new(file))
            .map_err(|error| unavailable(error.into()))?;
        let read = || -> Result<_, StoreError> {
            let txn = db.begin_read()?;
            let state = txn.open_table(STATE)?;
            let root = state
                .get(STATE_KEY)?
                .ok_or(StoreError::InvocationLedgerMismatch)?;
            let root = root.value();
            let watermark = LedgerWatermark::decode(&root[16..40])?;
            let mut counts_xor = [0; 48];
            for entry in txn.open_table(COUNTS)?.iter()? {
                let (id, count) = entry?;
                let count = count.value();
                if count == 0 || count > INVOCATION_LIMIT {
                    return Err(StoreError::InvocationLedgerMismatch);
                }
                xor_digest_into(&mut counts_xor, &keys.count_mac(id.value(), count));
            }
            let expected = keys.encode_root(instance, watermark, &counts_xor);
            if !kms_core::ct_eq(root, &expected) || state.len()? != 1 {
                return Err(StoreError::InvocationLedgerMismatch);
            }
            Ok((watermark, counts_xor))
        };
        let (watermark, counts_xor) = match read() {
            Err(StoreError::InvocationLedgerMismatch) => {
                return Err(StoreError::InvocationLedgerMismatch);
            }
            other => other.map_err(unavailable)?,
        };
        Ok(Arc::new(Self::from_verified(
            db, instance, keys, watermark, counts_xor,
        )))
    }

    fn from_verified(
        db: Database,
        instance: Uuid,
        keys: LedgerKeys,
        watermark: LedgerWatermark,
        counts_xor: [u8; 48],
    ) -> Self {
        Self {
            db,
            instance,
            keys,
            reservations: Mutex::new(Reservations {
                watermark,
                counts_xor,
                remaining: HashMap::new(),
                failed: false,
            }),
            #[cfg(test)]
            lose_next_ack: std::sync::atomic::AtomicBool::new(false),
        }
    }

    pub(crate) fn watermark(&self) -> Result<LedgerWatermark, StoreError> {
        let state = self
            .reservations
            .lock()
            .map_err(|_| StoreError::InvocationLedgerUncertain)?;
        if state.failed {
            return Err(StoreError::InvocationLedgerUncertain);
        }
        Ok(state.watermark)
    }

    pub(crate) fn require(
        &self,
        instance: Uuid,
        floor: LedgerWatermark,
    ) -> Result<LedgerWatermark, StoreError> {
        let current = self.watermark()?;
        if self.instance != instance || floor.ledger_id != current.ledger_id {
            return Err(StoreError::InvocationLedgerMismatch);
        }
        if current.reservation < floor.reservation {
            return Err(StoreError::InvocationLedgerTooOld);
        }
        Ok(current)
    }

    pub(crate) fn consume(&self, key_bytes: &[u8]) -> Result<(), StoreError> {
        self.consume_with_budget(key_bytes, INVOCATION_LIMIT, RESERVATION_SIZE)
    }

    #[cfg(feature = "test-fault-injection")]
    pub(crate) fn consume_with_test_limit(
        &self,
        key_bytes: &[u8],
        limit: u64,
    ) -> Result<(), StoreError> {
        self.consume_with_budget(key_bytes, limit.min(INVOCATION_LIMIT), RESERVATION_SIZE)
    }

    fn consume_with_budget(
        &self,
        key_bytes: &[u8],
        limit: u64,
        block: u64,
    ) -> Result<(), StoreError> {
        if !matches!(key_bytes.len(), 16 | 32) {
            return Err(CoreError::InvalidLength {
                expected: 32,
                got: key_bytes.len(),
            }
            .into());
        }
        let identity = self.keys.identities.sign(key_bytes);
        // The store may already hold its own writer. Every operation here takes
        // the ledger mutex first and touches only the independent ledger.
        let mut state = self
            .reservations
            .lock()
            .map_err(|_| StoreError::InvocationLedgerUncertain)?;
        if state.failed {
            return Err(StoreError::InvocationLedgerUncertain);
        }
        if let Some(remaining) = state.remaining.get_mut(&identity)
            && *remaining != 0
        {
            *remaining -= 1;
            return Ok(());
        }

        match self.reserve(&mut state, &identity, limit, block) {
            Ok(()) => Ok(()),
            Err(StoreError::AesGcmInvocationLimit) => Err(StoreError::AesGcmInvocationLimit),
            Err(error) => {
                state.failed = true;
                Err(error)
            }
        }
    }

    fn reserve(
        &self,
        state: &mut Reservations,
        identity: &[u8; 48],
        limit: u64,
        block: u64,
    ) -> Result<(), StoreError> {
        let mut txn = self
            .db
            .begin_write()
            .map_err(|error| unavailable(error.into()))?;
        txn.set_durability(Durability::Immediate)
            .map_err(|error| unavailable(error.into()))?;
        txn.set_two_phase_commit(true);
        let (allocated, counts_xor) = {
            let mut counts = txn
                .open_table(COUNTS)
                .map_err(|error| unavailable(error.into()))?;
            let prior = counts
                .get(identity)
                .map_err(|error| unavailable(error.into()))?
                .map_or(0, |value| value.value());
            let available = limit
                .checked_sub(prior)
                .ok_or(StoreError::InvocationLedgerMismatch)?;
            let allocated = available.min(block);
            if allocated == 0 {
                return Err(StoreError::AesGcmInvocationLimit);
            }
            let next = prior
                .checked_add(allocated)
                .ok_or(StoreError::InvocationLedgerMismatch)?;
            let mut counts_xor = state.counts_xor;
            if prior != 0 {
                xor_digest_into(&mut counts_xor, &self.keys.count_mac(identity, prior));
            }
            xor_digest_into(&mut counts_xor, &self.keys.count_mac(identity, next));
            counts
                .insert(identity, next)
                .map_err(|error| unavailable(error.into()))?;
            (allocated, counts_xor)
        };
        let watermark = LedgerWatermark {
            reservation: state
                .watermark
                .reservation
                .checked_add(1)
                .ok_or(StoreError::InvocationLedgerUncertain)?,
            ..state.watermark
        };
        let root = self.keys.encode_root(self.instance, watermark, &counts_xor);
        txn.open_table(STATE)
            .map_err(|error| unavailable(error.into()))?
            .insert(STATE_KEY, &root)
            .map_err(|error| unavailable(error.into()))?;
        txn.commit()
            .map_err(|_| StoreError::InvocationLedgerUncertain)?;
        #[cfg(test)]
        if self
            .lose_next_ack
            .swap(false, std::sync::atomic::Ordering::AcqRel)
        {
            return Err(StoreError::InvocationLedgerUncertain);
        }

        // Any unused credits lost to shutdown, eviction or an indeterminate commit stay debited.
        if state.remaining.len() == CACHED_KEYS {
            state.remaining.clear();
        }
        state.watermark = watermark;
        state.counts_xor = counts_xor;
        state.remaining.insert(*identity, allocated - 1);
        Ok(())
    }
}

fn unavailable(error: StoreError) -> StoreError {
    StoreError::InvocationLedgerUnavailable(Box::new(error))
}

fn builder() -> redb::Builder {
    let mut builder = Database::builder();
    builder
        .set_cache_size(4 * 1024 * 1024)
        .set_concurrency_mode(ConcurrencyMode::ExclusiveWriter)
        .set_check_integrity_on_open(true);
    builder
}

fn verify_parent(path: &Path) -> Result<&Path, StoreError> {
    let parent = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    kms_os::verify_private_directory(parent)
        .map_err(|error| unavailable(std::io::Error::other(error).into()))?;
    Ok(parent)
}

#[cfg(unix)]
fn open_verified_for_update(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::MetadataExt;

    let verified = kms_os::open_verified_private_file(path).map_err(std::io::Error::other)?;
    let writable =
        kms_os::open_file_nofollow(path, std::fs::OpenOptions::new().read(true).write(true))
            .map_err(std::io::Error::other)?;
    let a = verified.metadata()?;
    let b = writable.metadata()?;
    if (a.dev(), a.ino(), a.uid()) != (b.dev(), b.ino(), b.uid()) || (b.mode() & 0o6077) != 0 {
        return Err(std::io::Error::other(
            "invocation ledger changed during open",
        ));
    }
    Ok(writable)
}

#[cfg(windows)]
fn open_verified_for_update(path: &Path) -> std::io::Result<std::fs::File> {
    kms_os::offline::open_private_file_for_update(path)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use kms_core::{derive_mek_subkeys, random_locked};

    use super::*;

    #[test]
    fn bounded_blocks_are_shared_by_concurrent_writers() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        kms_os::set_private_path_permissions(dir.path(), 0o700)?;
        let path = dir.path().join("ledger.redb");
        let instance = Uuid::new_v4();
        let keys = derive_mek_subkeys(&random_locked::<32>(true)?, instance.as_bytes())?;
        let ledger = InvocationLedger::create(&path, instance, &keys)?;
        assert!(matches!(
            InvocationLedger::open(&path, instance, &keys),
            Err(StoreError::InvocationLedgerUnavailable(_))
        ));

        let allowed = AtomicUsize::new(0);
        let exhausted = AtomicUsize::new(0);
        std::thread::scope(|scope| -> Result<(), Box<dyn std::error::Error>> {
            let mut writers = Vec::new();
            for _ in 0..8 {
                writers.push(scope.spawn(|| -> Result<(), StoreError> {
                    // Each writer supplies a distinct copy of the same actual key.
                    let key = [7; 16];
                    for _ in 0..4 {
                        match ledger.consume_with_budget(&key, 17, 4) {
                            Ok(()) => {
                                allowed.fetch_add(1, Ordering::Relaxed);
                            }
                            Err(StoreError::AesGcmInvocationLimit) => {
                                exhausted.fetch_add(1, Ordering::Relaxed);
                            }
                            Err(error) => return Err(error),
                        }
                    }
                    Ok(())
                }));
            }
            for writer in writers {
                writer.join().map_err(|_| "ledger writer panicked")??;
            }
            Ok(())
        })?;
        assert_eq!(allowed.load(Ordering::Relaxed), 17);
        assert_eq!(exhausted.load(Ordering::Relaxed), 15);
        assert_eq!(ledger.watermark()?.reservation, 5);

        let distinct_key = [7; 32];
        ledger.consume_with_budget(&distinct_key, 17, 4)?;
        let watermark = ledger.watermark()?;
        assert_eq!(watermark.reservation, 6);
        drop(ledger);
        let ledger = InvocationLedger::open(&path, instance, &keys)?;
        assert_eq!(ledger.watermark()?, watermark);
        assert!(matches!(
            ledger.consume_with_budget(&[7; 16], 17, 4),
            Err(StoreError::AesGcmInvocationLimit)
        ));
        for _ in 0..13 {
            ledger.consume_with_budget(&distinct_key, 17, 4)?;
        }
        assert!(matches!(
            ledger.consume_with_budget(&distinct_key, 17, 4),
            Err(StoreError::AesGcmInvocationLimit)
        ));
        Ok(())
    }

    #[test]
    fn lost_acknowledgement_discards_credits_across_restart()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        kms_os::set_private_path_permissions(dir.path(), 0o700)?;
        let path = dir.path().join("ledger.redb");
        let instance = Uuid::new_v4();
        let keys = derive_mek_subkeys(&random_locked::<32>(true)?, instance.as_bytes())?;
        let ledger = InvocationLedger::create(&path, instance, &keys)?;
        let before = ledger.watermark()?;
        let key = [1; 32];
        ledger.lose_next_ack.store(true, Ordering::Release);
        assert!(matches!(
            ledger.consume_with_budget(&key, 5, 4),
            Err(StoreError::InvocationLedgerUncertain)
        ));
        assert!(matches!(
            ledger.consume(&[2; 32]),
            Err(StoreError::InvocationLedgerUncertain)
        ));
        drop(ledger);

        let reopened = InvocationLedger::open(&path, instance, &keys)?;
        assert_eq!(reopened.watermark()?.reservation, before.reservation + 1);
        reopened.consume_with_budget(&key, 5, 4)?;
        assert!(matches!(
            reopened.consume_with_budget(&key, 5, 4),
            Err(StoreError::AesGcmInvocationLimit)
        ));
        Ok(())
    }

    #[test]
    fn altered_counter_or_wrong_instance_refuses_open() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        kms_os::set_private_path_permissions(dir.path(), 0o700)?;
        let path = dir.path().join("ledger.redb");
        let instance = Uuid::new_v4();
        let keys = derive_mek_subkeys(&random_locked::<32>(true)?, instance.as_bytes())?;
        let ledger = InvocationLedger::create(&path, instance, &keys)?;
        let key = [1; 32];
        let identity = ledger.keys.identities.sign(&key);
        ledger.consume(&key)?;
        drop(ledger);
        assert!(matches!(
            InvocationLedger::open(&path, Uuid::new_v4(), &keys),
            Err(StoreError::InvocationLedgerMismatch)
        ));

        let raw = Database::open(&path)?;
        let txn = raw.begin_write()?;
        txn.open_table(COUNTS)?.insert(&identity, 1)?;
        txn.commit()?;
        raw.close()?;
        assert!(matches!(
            InvocationLedger::open(&path, instance, &keys),
            Err(StoreError::InvocationLedgerMismatch)
        ));
        Ok(())
    }
}
