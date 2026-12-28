use criterion::{Criterion, criterion_group, criterion_main};
use kms_core::{EncryptionContext, derive_mek_subkeys, random_locked};
use kms_store::{KmsStore, T_KV_SECRETS, encode_kv_key, store::xor_digest_into};
use redb::{Durability, ReadableTable};
use rusqlite::{Connection, params};
use tempfile::tempdir;
use uuid::Uuid;

#[allow(
    clippy::panic,
    reason = "Abort Criterion on failure and unwind the fixture"
)]
fn require_success<T>(operation: &str, result: Result<T, impl std::fmt::Display>) -> T {
    match result {
        Ok(value) => value,
        Err(error) => panic!("benchmark {operation} failed ({error})"),
    }
}

fn bench_redb_vs_sqlite(c: &mut Criterion) {
    let dir = require_success("create temporary directory", tempdir());
    require_success(
        "restrict temporary directory permissions",
        kms_os::set_private_path_permissions(dir.path(), 0o700),
    );

    // 1. Setup encrypted redb 5.0.1 store (Durability::Immediate)
    let redb_path = dir.path().join("bench.redb");
    let uuid = Uuid::new_v4();
    let mek = require_success("generate storage MEK", random_locked::<32>(true));
    let subkeys = require_success(
        "derive storage subkeys",
        derive_mek_subkeys(&mek, uuid.as_bytes()),
    );
    let store = require_success(
        "create redb store",
        KmsStore::create(
            &redb_path,
            &redb_path.with_extension("invocation.redb"),
            uuid,
            subkeys,
            "pq-hybrid",
        ),
    );

    // 2. Setup SQLite WAL synchronous=FULL (matched fsync durability tier)
    let sqlite_path = dir.path().join("bench.sqlite");
    let conn = require_success("open SQLite database", Connection::open(&sqlite_path));
    let journal: String = require_success(
        "enable SQLite WAL",
        conn.query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0)),
    );
    assert!(
        journal.eq_ignore_ascii_case("wal"),
        "SQLite did not enable WAL ({journal})"
    );
    require_success(
        "configure SQLite database",
        conn.execute_batch(
            "PRAGMA synchronous = FULL; CREATE TABLE kv (k TEXT PRIMARY KEY, v BLOB NOT NULL);",
        ),
    );
    let synchronous: i64 = require_success(
        "read SQLite synchronous setting",
        conn.pragma_query_value(None, "synchronous", |row| row.get(0)),
    );
    assert_eq!(synchronous, 2, "SQLite did not enable synchronous=FULL");

    // Fault injection for a real SQLite write error after successful setup.
    if std::env::var_os("KMS_BENCH_SQLITE_QUERY_ONLY").as_deref() == Some(std::ffi::OsStr::new("1"))
    {
        require_success(
            "inject SQLite write failure",
            conn.pragma_update(None, "query_only", true),
        );
    }

    let sk = require_success(
        "generate ML-DSA-65 signing key",
        kms_core::generate_signing_keypair(kms_core::AlgId::MlDsa65),
    );

    let payload = [0x42u8; 256];
    let mut i = 0u64;
    c.bench_function("redb_v5_encrypted_write_immediate", |b| {
        b.iter(|| {
            i = i.wrapping_add(1) % 10_000;
            let k = format!("prod/bench/k-{i}");
            let ek = encode_kv_key(&k, 1);
            let blob = require_success(
                "seal redb value",
                store.seal_value("kv_secrets", &ek, &payload),
            );
            let mut wtxn = require_success("begin redb write", store.db().begin_write());
            require_success(
                "set redb immediate durability",
                wtxn.set_durability(Durability::Immediate),
            );
            let mut delta = [0u8; 48];
            {
                let mut t = require_success("open redb KV table", wtxn.open_table(T_KV_SECRETS));
                if let Some(prev) =
                    require_success("read previous redb value", t.get((k.as_str(), 1u32)))
                {
                    xor_digest_into(&mut delta, &store.row_mac("kv_secrets", &ek, prev.value()));
                }
                require_success(
                    "insert redb value",
                    t.insert((k.as_str(), 1u32), blob.as_slice()),
                );
                xor_digest_into(&mut delta, &store.row_mac("kv_secrets", &ek, &blob));
            }
            require_success(
                "commit redb write",
                store.commit_write_txn(wtxn, Some(delta)),
            );
        });
    });

    let mut j = 0u64;
    c.bench_function("sqlite_wal_full_write", |b| {
        b.iter(|| {
            j = j.wrapping_add(1) % 10_000;
            let k = format!("prod/bench/k-{j}");
            let mut stmt = require_success(
                "prepare SQLite write",
                conn.prepare_cached("INSERT OR REPLACE INTO kv (k, v) VALUES (?1, ?2)"),
            );
            // This statement runs in autocommit mode, with one commit per upsert.
            require_success(
                "execute and commit SQLite write",
                stmt.execute(params![k, &payload[..]]),
            );
        });
    });

    let ctx = EncryptionContext::new().insert("bench", "1");
    let key = [0x11u8; 32];
    c.bench_function("aws_lc_aes256gcm_seal_envelope", |b| {
        b.iter(|| {
            require_success(
                "seal AES-256-GCM envelope",
                kms_core::seal_direct_envelope(&key, uuid, 1, &payload, &ctx),
            )
        });
    });

    c.bench_function("aws_lc_mldsa65_sign", |b| {
        b.iter(|| require_success("sign with ML-DSA-65", kms_core::sign_message(&sk, &payload)));
    });
}

criterion_group!(benches, bench_redb_vs_sqlite);
criterion_main!(benches);
