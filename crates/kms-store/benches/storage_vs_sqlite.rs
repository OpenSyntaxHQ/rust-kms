use criterion::{Criterion, criterion_group, criterion_main};
use kms_core::{EncryptionContext, derive_mek_subkeys, random_locked};
use kms_store::{KmsStore, T_KV_SECRETS, encode_kv_key};
use redb::{Durability, ReadableTable};
use rusqlite::{Connection, params};
use tempfile::tempdir;
use uuid::Uuid;

fn bench_redb_vs_sqlite(c: &mut Criterion) {
    let dir = match tempdir() {
        Ok(d) => d,
        Err(_) => return,
    };

    // 1. Setup encrypted redb 5.0.1 store (Durability::Immediate)
    let redb_path = dir.path().join("bench.redb");
    let uuid = Uuid::new_v4();
    let Ok(mek) = random_locked::<32>(true) else {
        return;
    };
    let Ok(subkeys) = derive_mek_subkeys(&mek, uuid.as_bytes()) else {
        return;
    };
    let Ok(store) = KmsStore::create(&redb_path, uuid, subkeys, "pq-hybrid") else {
        return;
    };

    // 2. Setup SQLite WAL synchronous=FULL (matched fsync durability tier)
    let sqlite_path = dir.path().join("bench.sqlite");
    let Ok(conn) = Connection::open(&sqlite_path) else {
        return;
    };
    let _ = conn.execute_batch(
        "PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v BLOB NOT NULL);",
    );

    let payload = [0x42u8; 256];
    let mut i = 0u64;
    c.bench_function("redb_v5_encrypted_write_immediate", |b| {
        b.iter(|| {
            i = i.wrapping_add(1) % 10_000;
            let k = format!("prod/bench/k-{i}");
            let ek = encode_kv_key(&k, 1);
            if let Ok(blob) = store.seal_value("kv_secrets", &ek, &payload)
                && let Ok(mut wtxn) = store.db().begin_write()
            {
                let _ = wtxn.set_durability(Durability::Immediate);
                let mut delta = [0u8; 48];
                if let Ok(mut t) = wtxn.open_table(T_KV_SECRETS) {
                    if let Ok(Some(prev)) = t.get((k.as_str(), 1u32)) {
                        kms_store::store::xor_digest_into(
                            &mut delta,
                            &store.row_mac("kv_secrets", &ek, prev.value()),
                        );
                    }
                    let _ = t.insert((k.as_str(), 1u32), blob.as_slice());
                    kms_store::store::xor_digest_into(
                        &mut delta,
                        &store.row_mac("kv_secrets", &ek, &blob),
                    );
                }
                let _ = store.commit_write_txn(wtxn, Some(delta));
            }
        });
    });

    let mut j = 0u64;
    c.bench_function("sqlite_wal_full_write", |b| {
        b.iter(|| {
            j = j.wrapping_add(1) % 10_000;
            let k = format!("prod/bench/k-{j}");
            if let Ok(mut stmt) =
                conn.prepare_cached("INSERT OR REPLACE INTO kv (k, v) VALUES (?1, ?2)")
            {
                let _ = stmt.execute(params![k, &payload[..]]);
            }
        });
    });

    let ctx = EncryptionContext::new().insert("bench", "1");
    let key = [0x11u8; 32];
    c.bench_function("aws_lc_aes256gcm_seal_envelope", |b| {
        b.iter(|| {
            let _ = kms_core::seal_direct_envelope(&key, uuid, 1, &payload, &ctx);
        });
    });

    if let Ok(sk) = kms_core::generate_signing_keypair(kms_core::AlgId::MlDsa65) {
        c.bench_function("aws_lc_mldsa65_sign", |b| {
            b.iter(|| {
                let _ = kms_core::sign_message(&sk, &payload);
            });
        });
    }
}

criterion_group!(benches, bench_redb_vs_sqlite);
criterion_main!(benches);
