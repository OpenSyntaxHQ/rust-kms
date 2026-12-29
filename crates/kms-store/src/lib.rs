//! Crash-safe AEAD-encrypted embedded state persistence backed by `redb` v5.0.1.

pub mod aead;
pub mod backup;
pub mod install;
mod invocation;
mod recovery_evidence;
pub mod schema;
pub mod store;

pub use aead::{
    RECORD_BLOB_VERSION, build_record_aad, build_record_aad_v, encode_kv_key, encode_usage_key,
    encode_uuid_version_key, open_record,
};
pub use backup::{
    BACKUP_MAGIC_V3, BACKUP_MODE_MEK_SEED, BACKUP_MODE_PQ_HPKE, BackupHeaderSigner, BackupManifest,
    BackupOptions, BackupReader, CreatedBackup, create_encrypted_backup_with_options,
    restore_encrypted_backup_pq_hpke_verified, restore_encrypted_backup_verified,
};
pub use invocation::{InvocationLedger, LedgerWatermark};
pub use recovery_evidence::{
    BackupHealth, BackupIdentity, MAX_RECOVERY_EVIDENCE_BYTES, RecoveryEvidence, RecoveryReceipt,
    RecoveryVerifier,
};
pub use schema::{
    META_CANARY_BLOB, META_CANARY_DIGEST, META_INSTANCE_UUID, META_POLICIES_MANAGED,
    META_PQC_PRESET, META_RECORD_EPOCH, META_SCHEMA_VERSION, META_STATE_ROOT, SCHEMA_VERSION,
    T_ALIASES, T_KEY_VERSION_META, T_KEY_VERSIONS, T_KEYS, T_KV_SECRETS, T_LEASES, T_META,
    T_POLICIES, T_PUBLIC_KEYS, T_PURGE_OUTBOX, T_USAGE_INDEX, T_USED_NONCES,
};
pub use store::{KmsStore, StoreError};

#[cfg(test)]
mod tests {
    use super::*;
    use kms_core::{
        AlgId, derive_mek_subkeys, generate_kem_keypair, generate_signing_keypair, random_locked,
    };
    use proptest::prelude::*;
    use redb::{Database, ReadableTable};
    use tempfile::tempdir;
    use uuid::Uuid;

    #[test]
    fn bit_flip_and_cross_key_swap_rejected() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempdir()?;
        kms_os::set_private_path_permissions(dir.path(), 0o700)?;
        let path = dir.path().join("state.redb");
        let mek = random_locked::<32>(true)?;
        let uuid = Uuid::new_v4();
        let subkeys = derive_mek_subkeys(&mek, uuid.as_bytes())?;
        let store = KmsStore::create(
            &path,
            &path.with_extension("invocation.redb"),
            uuid,
            subkeys,
            "pq-hybrid",
        )?;

        // create() must refuse to overwrite an existing DB
        let subkeys_dup = derive_mek_subkeys(&mek, uuid.as_bytes())?;
        assert!(matches!(
            KmsStore::create(
                &path,
                &path.with_extension("invocation.redb"),
                uuid,
                subkeys_dup,
                "pq-hybrid"
            ),
            Err(StoreError::AlreadyExists(_))
        ));

        let key_a = uuid.into_bytes();
        let key_b = Uuid::new_v4().into_bytes();
        let blob_a = store.seal_value("keys", &key_a, b"super-secret-kek-a")?;
        let blob_b = store.seal_value("keys", &key_b, b"super-secret-kek-b")?;
        {
            let mut delta = [0u8; 48];
            let wtxn = store.db().begin_write()?;
            {
                let mut t = wtxn.open_table(T_KEYS)?;
                t.insert(&key_a, blob_a.as_slice())?;
                t.insert(&key_b, blob_b.as_slice())?;
            }
            crate::store::xor_digest_into(&mut delta, &store.row_mac("keys", &key_a, &blob_a));
            crate::store::xor_digest_into(&mut delta, &store.row_mac("keys", &key_b, &blob_b));
            store.commit_write_txn(wtxn, Some(delta))?;
        }
        assert_eq!(
            store.open_value("keys", &key_a, &blob_a)?.as_slice(),
            b"super-secret-kek-a"
        );
        assert!(store.open_value("keys", &key_b, &blob_a).is_err());
        assert!(store.open_value("policies", &key_a, &blob_a).is_err());

        // Drop store and verify clean reopen passes table-state root verification
        let persisted_epoch = store.current_epoch();
        drop(store);
        {
            let subkeys_ok = derive_mek_subkeys(&mek, uuid.as_bytes())?;
            let reopened_ok =
                KmsStore::open(&path, &path.with_extension("invocation.redb"), subkeys_ok)?;
            assert_eq!(reopened_ok.current_epoch(), persisted_epoch);
            drop(reopened_ok);
        }

        // Tamper directly with on-disk redb rows (1-bit flip + cross-key swap)
        {
            let raw_db = Database::open(&path)?;
            let wtxn = raw_db.begin_write()?;
            {
                let mut t = wtxn.open_table(T_KEYS)?;
                let mut flipped = t.get(&key_a)?.ok_or("missing key_a")?.value().to_vec();
                let last = flipped.len() - 1;
                flipped[last] ^= 0x01;
                t.insert(&key_a, flipped.as_slice())?;
                // Swap key_a's original blob into key_b on disk
                t.insert(&key_b, blob_a.as_slice())?;
            }
            wtxn.commit()?;
        }

        // SEC-01: table-state integrity root rejects offline tampering at KmsStore::open()!
        let subkeys2 = derive_mek_subkeys(&mek, uuid.as_bytes())?;
        assert!(matches!(
            KmsStore::open(&path, &path.with_extension("invocation.redb"), subkeys2),
            Err(StoreError::StateRootMismatch)
        ));
        Ok(())
    }

    #[test]
    fn integrity_root_metadata_and_concurrent_writers() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempdir()?;
        kms_os::set_private_path_permissions(dir.path(), 0o700)?;
        let path = dir.path().join("state.redb");
        let mek = random_locked::<32>(true)?;
        let uuid = Uuid::new_v4();
        let derive = || derive_mek_subkeys(&mek, uuid.as_bytes());
        let store = KmsStore::create(
            &path,
            &path.with_extension("invocation.redb"),
            uuid,
            derive()?,
            "pq-hybrid",
        )?;
        let _discarded = store.seal_value("policies", b"aborted", b"value")?;
        store.put_meta(META_PQC_PRESET, b"pq-strict")?;
        drop(store);
        let store = KmsStore::open(&path, &path.with_extension("invocation.redb"), derive()?)?;
        assert_eq!(store.current_epoch(), 1);
        std::thread::scope(|scope| -> Result<(), StoreError> {
            let mut writers = Vec::new();
            for id in 0..4 {
                let store = &store;
                writers.push(scope.spawn(move || -> Result<(), StoreError> {
                    for n in 0u64..16 {
                        store.put_str_encrypted(
                            T_POLICIES,
                            "policies",
                            &format!("p{id}"),
                            &n.to_be_bytes(),
                        )?;
                        store.put_meta(META_PQC_PRESET, b"pq-hybrid")?;
                    }
                    Ok(())
                }));
            }
            for writer in writers {
                writer.join().map_err(|_| StoreError::StateRootMismatch)??;
            }
            Ok(())
        })?;
        drop(store);
        let store = KmsStore::open(&path, &path.with_extension("invocation.redb"), derive()?)?;
        assert_eq!(store.current_epoch(), 65);
        for id in 0..4 {
            assert_eq!(
                store
                    .get_str_encrypted(T_POLICIES, "policies", &format!("p{id}"))?
                    .ok_or("missing policy")?
                    .as_slice(),
                &15u64.to_be_bytes()
            );
        }
        assert!(!store.policies_managed()?);
        let txn = store.db().begin_write()?;
        let blob = store.seal_value("policies", b"new", b"managed")?;
        txn.open_table(T_POLICIES)?.insert("new", blob.as_slice())?;
        store.commit_managed_policies(txn, store.row_mac("policies", b"new", &blob))?;
        drop(store);
        let store = KmsStore::open(&path, &path.with_extension("invocation.redb"), derive()?)?;
        assert!(store.policies_managed()?);
        assert_eq!(
            store
                .get_str_encrypted(T_POLICIES, "policies", "new")?
                .ok_or("missing managed policy")?
                .as_slice(),
            b"managed"
        );
        Ok(())
    }

    #[test]
    fn persistent_savepoint_rollback_and_delete() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempdir()?;
        kms_os::set_private_path_permissions(dir.path(), 0o700)?;
        let path = dir.path().join("state.redb");
        let mek = random_locked::<32>(true)?;
        let uuid = Uuid::new_v4();
        let mut store = KmsStore::create(
            &path,
            &path.with_extension("invocation.redb"),
            uuid,
            derive_mek_subkeys(&mek, uuid.as_bytes())?,
            "pq-hybrid",
        )?;

        store.put_str_encrypted(T_POLICIES, "policies", "p1", b"v1")?;
        let sp_id = store.create_migration_savepoint()?;
        let epoch_at_sp = store.current_epoch();

        store.put_str_encrypted(T_POLICIES, "policies", "p1", b"v2")?;
        assert_eq!(
            store
                .get_str_encrypted(T_POLICIES, "policies", "p1")?
                .ok_or("missing p1")?
                .as_slice(),
            b"v2"
        );
        assert!(store.current_epoch() > epoch_at_sp);

        store.restore_persistent_savepoint(sp_id)?;
        assert_eq!(
            store
                .get_str_encrypted(T_POLICIES, "policies", "p1")?
                .ok_or("missing p1 after restore")?
                .as_slice(),
            b"v1"
        );
        assert_eq!(store.current_epoch(), epoch_at_sp);
        assert!(store.delete_persistent_savepoint(sp_id)?);
        store.put_str_encrypted(T_POLICIES, "policies", "p2", b"next")?;
        drop(store);
        let reopened = KmsStore::open(
            &path,
            &path.with_extension("invocation.redb"),
            derive_mek_subkeys(&mek, uuid.as_bytes())?,
        )?;
        for (key, value) in [("p1", "v1"), ("p2", "next")] {
            assert_eq!(
                reopened
                    .get_str_encrypted(T_POLICIES, "policies", key)?
                    .ok_or("missing policy")?
                    .as_slice(),
                value.as_bytes()
            );
        }
        Ok(())
    }

    #[test]
    fn backup_v3_drill_a_tamper_schema_and_pq_hpke() -> Result<(), Box<dyn std::error::Error>> {
        let src_dir = tempdir()?;
        let bak_dir = tempdir()?;
        let dst_dir = tempdir()?;
        kms_os::set_private_path_permissions(bak_dir.path(), 0o700)?;
        kms_os::set_private_path_permissions(dst_dir.path(), 0o700)?;
        let db_path = src_dir.path().join("state.redb");
        let ledger_dir = tempdir()?;
        kms_os::set_private_path_permissions(ledger_dir.path(), 0o700)?;
        let ledger_path = ledger_dir.path().join("invocations.redb");
        let mek_path = src_dir.path().join("sealed.mek");
        let bak_path = bak_dir.path().join("kms.rkmsbak");
        let mek = random_locked::<32>(true)?;
        let uuid = Uuid::new_v4();
        let fake_sealed_mek = b"RKMSSEAL-placeholder-shamir-header-bytes";
        std::fs::write(&mek_path, fake_sealed_mek)?;
        kms_os::set_private_path_permissions(src_dir.path(), 0o700)?;
        kms_os::set_private_path_permissions(&mek_path, 0o600)?;

        let store = KmsStore::create(
            &db_path,
            &ledger_path,
            uuid,
            derive_mek_subkeys(&mek, uuid.as_bytes())?,
            "pq-hybrid",
        )?;
        store.put_str_encrypted(T_POLICIES, "policies", "ops", b"allow-sign")?;
        let manifest = create_encrypted_backup_with_options(
            &store,
            &db_path,
            &mek_path,
            &bak_path,
            42,
            "aa".repeat(48),
            BackupOptions::default(),
        )?;
        assert_eq!(manifest.manifest.backup_mode, BACKUP_MODE_MEK_SEED);
        drop(store);

        // Simulate Drill A: wipe source directory completely, extract sealed.mek from backup first
        std::fs::remove_file(&db_path)?;
        std::fs::remove_file(&mek_path)?;
        let reader = BackupReader::open(&bak_path, None)?;
        reader.verify_identity(&manifest.identity)?;
        assert_eq!(reader.sealed_mek(), fake_sealed_mek);
        assert_eq!(reader.manifest().instance_uuid, uuid);

        // Restore into a blank private directory and check the origin status was cleared.
        let (_, reopened) = restore_encrypted_backup_verified(
            &bak_path,
            derive_mek_subkeys(&mek, uuid.as_bytes())?,
            dst_dir.path(),
            None,
            &manifest.identity,
            &ledger_path,
        )?;
        assert_eq!(
            reopened
                .get_str_encrypted(T_POLICIES, "policies", "ops")?
                .ok_or("missing ops")?
                .as_slice(),
            b"allow-sign"
        );
        assert_eq!(reopened.backup_health(None, 24)?.status, "missing");
        drop(reopened);

        // Tamper 1 byte in backup ciphertext -> must fail into empty dir without leaving files
        let empty_tamper_dst = tempdir()?;
        kms_os::set_private_path_permissions(empty_tamper_dst.path(), 0o700)?;
        let mut tampered = std::fs::read(&bak_path)?;
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        let bad_path = bak_dir.path().join("bad.rkmsbak");
        std::fs::write(&bad_path, &tampered)?;
        assert!(
            restore_encrypted_backup_verified(
                &bad_path,
                derive_mek_subkeys(&mek, uuid.as_bytes())?,
                empty_tamper_dst.path(),
                None,
                &manifest.identity,
                &ledger_path,
            )
            .is_err()
        );
        // Even with matching outer identity, a bad AEAD tag cannot publish plaintext.
        let mut tampered_identity = manifest.identity.clone();
        tampered_identity.archive_sha384 = hex::encode(kms_core::sha384(&tampered));
        assert!(matches!(
            restore_encrypted_backup_verified(
                &bad_path,
                derive_mek_subkeys(&mek, uuid.as_bytes())?,
                empty_tamper_dst.path(),
                None,
                &tampered_identity,
                &ledger_path,
            ),
            Err(StoreError::Crypto(kms_core::CoreError::AuthTagMismatch))
        ));
        let truncated = bak_dir.path().join("truncated.rkmsbak");
        std::fs::write(&truncated, &tampered[..last])?;
        assert!(matches!(
            BackupReader::open(&truncated, None),
            Err(StoreError::MetaMacMismatch(_))
        ));
        for entry in std::fs::read_dir(empty_tamper_dst.path())? {
            assert_eq!(entry?.file_name(), kms_os::offline::LOCK);
        }

        // Non-empty target dir must be refused
        assert!(
            restore_encrypted_backup_verified(
                &bak_path,
                derive_mek_subkeys(&mek, uuid.as_bytes())?,
                dst_dir.path(),
                None,
                &manifest.identity,
                &ledger_path,
            )
            .is_err()
        );

        // World-readable target dir must be rejected
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let open_dir = tempdir()?;
            std::fs::set_permissions(open_dir.path(), std::fs::Permissions::from_mode(0o755))?;
            assert!(
                restore_encrypted_backup_verified(
                    &bak_path,
                    derive_mek_subkeys(&mek, uuid.as_bytes())?,
                    open_dir.path(),
                    None,
                    &manifest.identity,
                    &ledger_path,
                )
                .is_err()
            );
        }

        // Schema mismatch rejection (rewrite manifest schema_version to 99)
        let raw = std::fs::read(&bak_path)?;
        let m_len = u32::from_be_bytes([raw[8], raw[9], raw[10], raw[11]]) as usize;
        let replace_manifest = |path: &std::path::Path, bytes: &[u8]| -> std::io::Result<()> {
            let mut rebuilt = BACKUP_MAGIC_V3.to_vec();
            rebuilt.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
            rebuilt.extend_from_slice(bytes);
            rebuilt.extend_from_slice(&raw[12 + m_len..]);
            std::fs::write(path, rebuilt)
        };
        let mut bad_manifest: BackupManifest = serde_json::from_slice(&raw[12..12 + m_len])?;
        bad_manifest.schema_version = 99;
        let schema_bad = bak_dir.path().join("schema_bad.rkmsbak");
        replace_manifest(&schema_bad, &serde_json::to_vec(&bad_manifest)?)?;
        assert!(matches!(
            BackupReader::open(&schema_bad, None),
            Err(StoreError::SchemaMismatch { found: 99, .. })
        ));
        let obsolete = bak_dir.path().join("archive-v2.rkmsbak");
        let mut old_framing = raw.clone();
        old_framing[..8].copy_from_slice(b"RKMSBAK2");
        std::fs::write(&obsolete, &old_framing)?;
        assert!(BackupReader::open(&obsolete, None).is_err());
        assert_eq!(std::fs::read(&obsolete)?, old_framing);
        let seed = serde_json::to_value(&manifest.manifest)?;
        for field in [
            "backup_mode",
            "hkdf_salt_hex",
            "audit_hmac_enabled",
            "ledger_watermark",
        ] {
            let mut incomplete = seed.clone();
            incomplete
                .as_object_mut()
                .ok_or("expected manifest object")?
                .remove(field);
            let path = bak_dir.path().join(field);
            replace_manifest(&path, &serde_json::to_vec(&incomplete)?)?;
            assert!(
                BackupReader::open(&path, None).is_err(),
                "accepted manifest without {field}"
            );
        }

        // PQ-HPKE + ML-DSA-65 signed backup/restore roundtrip
        let kem_sk = generate_kem_keypair(AlgId::MlKem768)?;
        let kem_pk = kem_sk.public_key_bytes();
        let sign_sk = generate_signing_keypair(AlgId::MlDsa65)?;
        let pq_bak = bak_dir.path().join("pq.rkmsbak");
        let pq_dst = tempdir()?;
        kms_os::set_private_path_permissions(pq_dst.path(), 0o700)?;
        let reopened = KmsStore::open(
            &dst_dir.path().join("state.redb"),
            &ledger_path,
            derive_mek_subkeys(&mek, uuid.as_bytes())?,
        )?;
        let pq_manifest = create_encrypted_backup_with_options(
            &reopened,
            &dst_dir.path().join("state.redb"),
            &dst_dir.path().join("sealed.mek"),
            &pq_bak,
            99,
            "bb".repeat(48),
            BackupOptions {
                identity_dir: None,
                recipient_kem: Some((AlgId::MlKem768, &kem_pk)),
                signing_key: Some(&sign_sk),
                header_signer: None,
                audit_hmac_enabled: false,
            },
        )?;
        assert_eq!(pq_manifest.manifest.backup_mode, BACKUP_MODE_PQ_HPKE);
        assert_eq!(
            pq_manifest.manifest.manifest_sig_alg.as_deref(),
            Some("ML-DSA-65")
        );

        drop(reopened);
        // Wrong signing key rejected
        let wrong_sign = generate_signing_keypair(AlgId::MlDsa65)?;
        assert!(
            restore_encrypted_backup_pq_hpke_verified(
                &pq_bak,
                &kem_sk,
                derive_mek_subkeys(&mek, uuid.as_bytes())?,
                pq_dst.path(),
                Some((AlgId::MlDsa65, &wrong_sign.public_key)),
                &pq_manifest.identity,
                &ledger_path,
            )
            .is_err()
        );

        let (restored_pq, _) = restore_encrypted_backup_pq_hpke_verified(
            &pq_bak,
            &kem_sk,
            derive_mek_subkeys(&mek, uuid.as_bytes())?,
            pq_dst.path(),
            Some((AlgId::MlDsa65, &sign_sk.public_key)),
            &pq_manifest.identity,
            &ledger_path,
        )?;
        assert_eq!(restored_pq.audit_seq, 99);
        Ok(())
    }

    #[test]
    fn verified_recipient_restore_supported_kems() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempdir()?;
        kms_os::set_private_path_permissions(dir.path(), 0o700)?;
        let path = dir.path().join("state.redb");
        let seal = dir.path().join("sealed.mek");
        kms_os::offline::create_private(&seal, b"synthetic sealed artifact")?;
        let uuid = Uuid::new_v4();
        let mek = random_locked::<32>(true)?;
        let derive = || derive_mek_subkeys(&mek, uuid.as_bytes());
        let ledger_path = path.with_extension("invocation.redb");
        let generation = KmsStore::create(&path, &ledger_path, uuid, derive()?, "pq-hybrid")?
            .approval_generation();
        let sign = generate_signing_keypair(AlgId::MlDsa65)?;
        for alg in [
            AlgId::MlKem768,
            AlgId::MlKem1024,
            AlgId::MlKem768P256,
            AlgId::MlKem1024P384,
            AlgId::HybridX25519MlKem768,
        ] {
            let recipient = generate_kem_keypair(alg)?;
            let public = recipient.public_key_bytes();
            let backup = dir.path().join(format!("{}.rkmsbak", alg.as_str()));
            let store = KmsStore::open(&path, &ledger_path, derive()?)?;
            let created = create_encrypted_backup_with_options(
                &store,
                &path,
                &seal,
                &backup,
                1,
                "11".repeat(48),
                BackupOptions {
                    identity_dir: None,
                    recipient_kem: Some((alg, &public)),
                    signing_key: Some(&sign),
                    header_signer: None,
                    audit_hmac_enabled: false,
                },
            )?;
            drop(store);
            let target = tempdir()?;
            kms_os::set_private_path_permissions(target.path(), 0o700)?;
            let (manifest, recovered) = restore_encrypted_backup_pq_hpke_verified(
                &backup,
                &recipient,
                derive()?,
                target.path(),
                Some((sign.alg_id, &sign.public_key)),
                &created.identity,
                &ledger_path,
            )?;
            assert_eq!(manifest.recipient_kem_alg.as_deref(), Some(alg.as_str()));
            assert_eq!(recovered.instance_uuid(), uuid);
            let restored_generation = recovered.approval_generation();
            assert_ne!(restored_generation, generation);
            drop(recovered);
            let path = target.path().join("state.redb");
            let keys = derive()?;
            let ledger = InvocationLedger::open(&ledger_path, uuid, &keys)?;
            assert!(matches!(
                KmsStore::verify_restored_offline(&path, &keys, generation, &ledger),
                Err(StoreError::RestoreAuthenticationState)
            ));
            assert_eq!(
                KmsStore::verify_restored_offline(&path, &keys, restored_generation, &ledger)?,
                uuid
            );
        }
        Ok(())
    }

    proptest! {
        #[test]
        fn proptest_encrypted_record_blob_bit_flips_rejected(
            pt in proptest::collection::vec(any::<u8>(), 0..128),
            flip_seed in any::<usize>(),
            flip_bit in 0u8..8,
        ) {
            let key = [0x33u8; 32];
            let uuid = [0x77u8; 16];
            let aead = kms_core::Aes256GcmKey::new(&key)
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
            let mut blob = crate::aead::seal_record_with_key(&aead, &uuid, "keys", b"k1", 7, &pt)
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
            let idx = flip_seed % blob.len();
            blob[idx] ^= 1u8 << flip_bit;
            prop_assert!(open_record(&key, &uuid, "keys", b"k1", &blob).is_err());
        }
    }
}
