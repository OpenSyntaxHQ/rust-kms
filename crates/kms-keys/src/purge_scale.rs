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
}

impl Workload {
    fn due(self, index: usize, count: usize) -> bool {
        match self {
            Self::Idle => false,
            Self::Late => index == count,
            Self::HalfDue => index.is_multiple_of(2),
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
                versions: vec![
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
                ],
            };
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
            for version in [1, 2] {
                let (record, _) =
                    KeyManager::generate_version_record(AlgId::Aes256Gcm, uuid, version)?;
                let key = encode_uuid_version_key(uuid.as_bytes(), version);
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
#[ignore = "synthetic scale measurement with up to 200,000 version records per fixture"]
fn measure_existing_deletion_purge() -> Result<(), Box<dyn std::error::Error>> {
    for keys in [1_000, 10_000, 100_000] {
        for workload in [Workload::Idle, Workload::Late, Workload::HalfDue] {
            let scratch =
                Scratch(std::env::temp_dir().join(format!("kms-purge-{}", Uuid::new_v4())));
            kms_os::offline::private_dir(&scratch.0)?;
            let db = scratch.0.join("state.redb");
            let uuid = Uuid::new_v4();
            let mek = random_locked::<32>(true)?;
            let derive = || derive_mek_subkeys(&mek, uuid.as_bytes());
            let store = KmsStore::create(&db, uuid, derive()?, "pq-hybrid")?;
            seed(&store, keys, workload)?;
            drop(store);
            let store = Arc::new(KmsStore::open(&db, derive()?)?);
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
                let result = mgr.purge_expired_deletions();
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
            drop(KmsStore::open(&db, derive()?)?);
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
