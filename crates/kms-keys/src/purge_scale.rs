use super::*;
use kms_core::{derive_mek_subkeys, random_locked};
use redb::ReadableTableMetadata;
use std::cell::Cell;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;

thread_local! {
    pub(super) static LOCK_HELD: Cell<Duration> = const { Cell::new(Duration::ZERO) };
}

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone, Copy, Debug)]
enum Workload {
    Idle,
    Late,
    HalfDue,
    AllDue,
}

impl Workload {
    fn due(self, index: usize, count: usize) -> bool {
        match self {
            Self::Idle => false,
            Self::Late => index == count,
            Self::HalfDue => index.is_multiple_of(2),
            Self::AllDue => true,
        }
    }
}

fn seed(
    store: &KmsStore,
    count: usize,
    workload: Workload,
) -> Result<(), Box<dyn std::error::Error>> {
    let now = kms_os::unix_now_secs();
    let mut txn = store.db().begin_write()?;
    txn.set_durability(Durability::Immediate)?;
    let mut delta = [0; 48];
    {
        let mut keys = txn.open_table(T_KEYS)?;
        let mut versions = txn.open_table(T_KEY_VERSIONS)?;
        let mut metadata = txn.open_table(T_KEY_VERSION_META)?;
        let mut aliases = txn.open_table(T_ALIASES)?;
        for index in 1..=count {
            let uuid = Uuid::from_u128(index as u128);
            let due = workload.due(index, count);
            let record = KeyRecord {
                key_uuid: uuid,
                alias: format!("synthetic/purge/key-{index}"),
                alg_id: AlgId::Aes256Gcm,
                usage: KeyUsage::EncryptDecrypt,
                active_version: 2,
                created_at_unix: now,
                step_up_required: false,
            };
            let lifecycle = [
                KeyVersionMeta {
                    version: 1,
                    state: if due {
                        KeyVersionState::PendingDeletion
                    } else {
                        KeyVersionState::Disabled
                    },
                    created_at_unix: now,
                    deletion_deadline_unix: due.then(|| now.saturating_sub(1)),
                    raw_public_key_sha384: None,
                },
                KeyVersionMeta {
                    version: 2,
                    state: KeyVersionState::Enabled,
                    created_at_unix: now,
                    deletion_deadline_unix: None,
                    raw_public_key_sha384: None,
                },
            ];
            let blob = store.seal_value("keys", uuid.as_bytes(), &serde_json::to_vec(&record)?)?;
            keys.insert(uuid.as_bytes(), blob.as_slice())?;
            xor_digest_into(&mut delta, &store.row_mac("keys", uuid.as_bytes(), &blob));
            let alias_blob =
                store.seal_value("aliases", record.alias.as_bytes(), uuid.as_bytes())?;
            aliases.insert(record.alias.as_str(), alias_blob.as_slice())?;
            xor_digest_into(
                &mut delta,
                &store.row_mac("aliases", record.alias.as_bytes(), &alias_blob),
            );
            for meta in lifecycle {
                let version = meta.version;
                let key = encode_uuid_version_key(uuid.as_bytes(), version);
                let blob =
                    store.seal_value("key_version_meta", &key, &serde_json::to_vec(&meta)?)?;
                metadata.insert((uuid.as_bytes(), version), blob.as_slice())?;
                xor_digest_into(&mut delta, &store.row_mac("key_version_meta", &key, &blob));
                let (record, _) =
                    KeyManager::generate_version_record(store, AlgId::Aes256Gcm, uuid, version)?;
                let bytes = Zeroizing::new(serde_json::to_vec(&record)?);
                let blob = store.seal_value("key_versions", &key, &bytes)?;
                versions.insert((uuid.as_bytes(), version), blob.as_slice())?;
                xor_digest_into(&mut delta, &store.row_mac("key_versions", &key, &blob));
            }
        }
    }
    store.commit_write_txn(txn, Some(delta))?;
    Ok(())
}

fn foreground(keys: &KeyManager) -> Result<Duration, KeyError> {
    let start = Instant::now();
    let (envelope, _) = keys.encrypt(
        "synthetic/purge/key-1",
        b"live probe",
        &EncryptionContext::new(),
        "synthetic:foreground",
    )?;
    assert_eq!(envelope.key_version, 2);
    Ok(start.elapsed())
}

fn latency_summary(samples: &[Duration]) -> [u128; 3] {
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    [50, 95, 100].map(|p| sorted[(sorted.len() * p).div_ceil(100) - 1].as_micros())
}

#[test]
fn purge_seeks_to_the_next_page_within_a_single_key() -> Result<(), Box<dyn std::error::Error>> {
    let (path, store) = super::tests::temp_store()?;
    let manager = KeyManager::new(store.clone(), PqcPreset::PqHybrid);
    let key = manager.create_key(
        "dev/purge/history",
        AlgId::Aes256Gcm,
        KeyUsage::EncryptDecrypt,
    )?;
    let uuid = key.key_uuid;
    let now = kms_os::unix_now_secs();
    let page = super::lifecycle_purge::PURGE_BATCH_SIZE as u32;
    let txn = store.db().begin_write()?;
    let mut delta = [0; 48];
    {
        let mut table = txn.open_table(T_KEY_VERSION_META)?;
        for version in 2..=2 * page {
            manager.write_version_meta(
                &mut table,
                uuid.as_bytes(),
                &KeyVersionMeta {
                    version,
                    state: KeyVersionState::PendingDeletion,
                    created_at_unix: now,
                    deletion_deadline_unix: Some(now),
                    raw_public_key_sha384: None,
                },
                false,
                &mut delta,
            )?;
        }
        // The malformed row lives beyond the first two pages. Reaching it proves
        // that the cursor resumed at this key's next version rather than its start.
        let invalid = b"invalid record";
        table.insert((uuid.as_bytes(), 2 * page + 1), invalid.as_slice())?;
        xor_digest_into(
            &mut delta,
            &store.row_mac(
                "key_version_meta",
                &encode_uuid_version_key(uuid.as_bytes(), 2 * page + 1),
                invalid,
            ),
        );
    }
    store.commit_write_txn(txn, Some(delta))?;
    let (after, first) = manager.scan_deletions(None, now)?;
    assert_eq!(after, Some((uuid, page)));
    assert_eq!(first, (2..=page).map(|v| (uuid, v)).collect::<Vec<_>>());
    let (after, second) = manager.scan_deletions(after, now)?;
    assert_eq!(after, Some((uuid, 2 * page)));
    assert_eq!(
        second,
        (page + 1..=2 * page).map(|v| (uuid, v)).collect::<Vec<_>>()
    );
    assert!(manager.scan_deletions(after, now).is_err());
    drop(manager);
    drop(store);
    std::fs::remove_dir_all(path)?;
    Ok(())
}

#[test]
fn bounded_pages_recheck_and_recover_unconfirmed_destruction()
-> Result<(), Box<dyn std::error::Error>> {
    let path = Scratch(std::env::temp_dir().join(format!("kms-purge-{}", Uuid::new_v4())));
    kms_os::offline::private_dir(&path.0)?;
    let db = path.0.join("state.redb");
    let uuid = Uuid::new_v4();
    let mek = random_locked::<32>(true)?;
    let derive = || derive_mek_subkeys(&mek, uuid.as_bytes());
    let store = Arc::new(KmsStore::create(
        &db,
        &db.with_extension("invocations.redb"),
        uuid,
        derive()?,
        "pq-hybrid",
    )?);
    seed(&store, 129, Workload::AllDue)?;
    let mgr = KeyManager::new(store.clone(), PqcPreset::PqHybrid);
    let (next, candidates) = mgr.scan_deletions(None, kms_os::unix_now_secs())?;
    assert!(next.is_some());
    assert_eq!(candidates.len(), 64);

    let recent = Uuid::from_u128(1);
    let cancelled = Uuid::from_u128(2);
    mgr.record_usage(&[(recent, 1)], "svc:recent")?;
    mgr.transition_version(
        &cancelled.to_string(),
        1,
        KeyVersionState::Disabled,
        None,
        false,
    )?;
    let lifecycle = mgr.lifecycle_write()?;
    store.lose_next_commit_ack_for_test();
    assert!(matches!(
        mgr.destroy_expired_candidates(&candidates),
        Err(KeyError::Store(StoreError::OutcomeUnknown))
    ));
    drop(lifecycle);
    assert!(mgr.pending_purge_receipts().is_err());
    drop(mgr);
    drop(store);

    let store = Arc::new(KmsStore::open(
        &db,
        &db.with_extension("invocations.redb"),
        derive()?,
    )?);
    let mgr = KeyManager::new(store.clone(), PqcPreset::PqHybrid);
    let receipts = mgr.pending_purge_receipts()?;
    assert_eq!(receipts.len(), 62);
    assert!(
        receipts
            .iter()
            .all(|receipt| receipt.key_uuid != recent && receipt.key_uuid != cancelled)
    );
    assert!(mgr.purge_expired_deletions()?.is_empty());
    let following = mgr.purge_expired_deletions()?;
    assert_eq!(following.len(), 64);
    let final_page = mgr.purge_expired_deletions()?;
    assert_eq!(final_page.len(), 1);
    assert_eq!(mgr.pending_purge_receipts()?.len(), 127);

    let all = mgr.pending_purge_receipts()?;
    store.lose_next_commit_ack_for_test();
    assert!(matches!(
        mgr.acknowledge_purge_receipts(&all),
        Err(KeyError::Store(StoreError::OutcomeUnknown))
    ));
    drop(mgr);
    drop(store);
    let mgr = KeyManager::new(
        Arc::new(KmsStore::open(
            &db,
            &db.with_extension("invocations.redb"),
            derive()?,
        )?),
        PqcPreset::PqHybrid,
    );
    assert!(mgr.pending_purge_receipts()?.is_empty());
    assert_eq!(
        mgr.version_state(&mgr.get_key_by_uuid(recent)?, 1)?,
        KeyVersionState::PendingDeletion
    );
    assert_eq!(
        mgr.version_state(&mgr.get_key_by_uuid(cancelled)?, 1)?,
        KeyVersionState::Disabled
    );
    assert_eq!(
        mgr.version_state(&mgr.get_key_by_uuid(Uuid::from_u128(129))?, 1)?,
        KeyVersionState::Destroyed
    );
    Ok(())
}

#[test]
#[ignore = "synthetic scale measurement with up to 200,000 version records per fixture"]
fn measure_bounded_deletion_purge() -> Result<(), Box<dyn std::error::Error>> {
    for keys in [1_000, 10_000, 100_000] {
        for workload in [Workload::Idle, Workload::Late, Workload::HalfDue] {
            let scratch =
                Scratch(std::env::temp_dir().join(format!("kms-purge-{}", Uuid::new_v4())));
            kms_os::offline::private_dir(&scratch.0)?;
            let db = scratch.0.join("state.redb");
            let uuid = Uuid::new_v4();
            let mek = random_locked::<32>(true)?;
            let derive = || derive_mek_subkeys(&mek, uuid.as_bytes());
            let store = KmsStore::create(
                &db,
                &db.with_extension("invocations.redb"),
                uuid,
                derive()?,
                "pq-hybrid",
            )?;
            seed(&store, keys, workload)?;
            drop(store);
            let store = Arc::new(KmsStore::open(
                &db,
                &db.with_extension("invocations.redb"),
                derive()?,
            )?);
            let mgr = KeyManager::new(store.clone(), PqcPreset::PqHybrid);
            let baseline: Vec<_> = (0..64)
                .map(|_| foreground(&mgr))
                .collect::<Result<_, _>>()?;
            let finished = AtomicBool::new(false);
            let ready = std::sync::Barrier::new(2);
            LOCK_HELD.set(Duration::ZERO);
            let (purged, elapsed, samples) = std::thread::scope(|scope| {
                let client = scope.spawn(|| -> Result<Vec<Duration>, KeyError> {
                    ready.wait();
                    let mut samples = Vec::new();
                    loop {
                        samples.push(foreground(&mgr)?);
                        if finished.load(Ordering::Acquire) {
                            return Ok(samples);
                        }
                        std::thread::sleep(Duration::from_micros(500));
                    }
                });
                ready.wait();
                let start = Instant::now();
                let mut purged = 0;
                let mut held = Duration::ZERO;
                let result = (|| -> Result<usize, KeyError> {
                    for _ in 0..(2 * keys).div_ceil(super::lifecycle_purge::PURGE_BATCH_SIZE) {
                        LOCK_HELD.set(Duration::ZERO);
                        let receipts = mgr.purge_expired_deletions()?;
                        purged += receipts.len();
                        held = held.max(LOCK_HELD.get());
                    }
                    Ok(purged)
                })();
                LOCK_HELD.set(held);
                let elapsed = start.elapsed();
                finished.store(true, Ordering::Release);
                let samples = client.join().map_err(|_| "foreground worker panicked")??;
                Ok::<_, Box<dyn std::error::Error>>((result?, elapsed, samples))
            })?;
            let held = LOCK_HELD.get();
            assert!(held <= elapsed);
            let expected = (1..=keys)
                .filter(|index| workload.due(*index, keys))
                .count();
            assert_eq!(purged, expected);
            assert_eq!(held.is_zero(), expected == 0);
            let ctx = EncryptionContext::new();
            let (env, _) = mgr.encrypt(
                "synthetic/purge/key-1",
                b"after purge",
                &ctx,
                "synthetic:foreground",
            )?;
            let (plain, _, _) = mgr.decrypt(&env, &ctx, "synthetic:foreground")?;
            assert_eq!(plain.as_slice(), b"after purge");
            {
                let read = store.db().begin_read()?;
                let versions = read.open_table(T_KEY_VERSIONS)?;
                assert_eq!(versions.len()?, (2 * keys - expected) as u64);
                for index in 1..=keys {
                    let uuid = Uuid::from_u128(index as u128);
                    assert_eq!(
                        versions.get((uuid.as_bytes(), 1))?.is_none(),
                        workload.due(index, keys)
                    );
                    assert!(versions.get((uuid.as_bytes(), 2))?.is_some());
                }
            }
            drop(mgr);
            drop(store);
            drop(KmsStore::open(
                &db,
                &db.with_extension("invocations.redb"),
                derive()?,
            )?);
            eprintln!(
                "keys={keys} workload={workload:?} purged={purged} total_us={} guard_us={} requests={} baseline_us={:?} concurrent_us={:?}",
                elapsed.as_micros(),
                held.as_micros(),
                samples.len(),
                latency_summary(&baseline),
                latency_summary(&samples),
            );
            eprintln!(
                "keys={keys} workload={workload:?} request_samples_us={:?}",
                samples.iter().map(Duration::as_micros).collect::<Vec<_>>(),
            );
        }
    }
    Ok(())
}
