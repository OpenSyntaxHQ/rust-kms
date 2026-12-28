use super::*;
use kms_core::{derive_mek_subkeys, random_locked};
use std::path::PathBuf;

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn setup() -> Result<(Scratch, Arc<KmsStore>, KeyManager), Box<dyn std::error::Error>> {
    let dir = Scratch(std::env::temp_dir().join(format!("kms-public-test-{}", Uuid::new_v4())));
    kms_os::offline::private_dir(&dir.0)?;
    let mek = random_locked::<32>(true)?;
    let uuid = Uuid::new_v4();
    let path = dir.0.join("state.redb");
    let keys = derive_mek_subkeys(&mek, uuid.as_bytes())?;
    let store = Arc::new(KmsStore::create(
        &path,
        &path.with_extension("invocations.redb"),
        uuid,
        keys,
        "pq-hybrid",
    )?);
    let manager = KeyManager::new(store.clone(), PqcPreset::PqHybrid);
    Ok((dir, store, manager))
}

#[test]
fn public_operations_succeed_without_the_private_version_table()
-> Result<(), Box<dyn std::error::Error>> {
    let (_dir, store, manager) = setup()?;
    let signer = "dev/keys/signer";
    let kem = "dev/keys/kem";
    manager.create_key(signer, AlgId::MlDsa65, KeyUsage::SignVerify)?;
    manager.create_key(kem, AlgId::MlKem768, KeyUsage::Kem)?;
    let sign_pin = manager.get_public_key(signer, None)?;
    let kem_pin = manager.get_public_key(kem, None)?;
    let message = b"private read isolation fixture";
    let (signature, _, _, _) = manager.sign(signer, message, "test")?;
    let txn = store.db().begin_write()?;
    assert!(txn.delete_table(T_KEY_VERSIONS)?);
    txn.commit()?;

    let exported = manager.get_public_key(signer, Some(1))?;
    assert_eq!(exported.public_key, sign_pin.public_key);
    assert_eq!(
        exported.raw_public_key_sha384,
        hex::encode(sha384(&exported.public_key))
    );
    assert!(manager.verify(signer, 1, message, &signature, "test")?.0);
    assert!(
        !manager
            .verify(signer, 1, b"mismatch", &signature, "test")?
            .0
    );
    let (ciphertext, _, version, _) = manager.encapsulate(kem, "test")?;
    assert_eq!(version, 1);
    assert_eq!(
        manager.get_public_key(kem, None)?.public_key,
        kem_pin.public_key
    );
    assert!(manager.sign(signer, message, "test").is_err());
    assert!(
        manager
            .decapsulate(kem, version, &ciphertext, "test")
            .is_err()
    );
    Ok(())
}

#[test]
fn signing_challenge_rejects_invalid_and_different_private_keys()
-> Result<(), Box<dyn std::error::Error>> {
    let (_dir, store, manager) = setup()?;
    let alias = "dev/keys/signer";
    let record = manager.create_key(alias, AlgId::MlDsa65, KeyUsage::SignVerify)?;
    let public = manager.get_public_key(alias, None)?;
    let mut material = manager.load_version(record.key_uuid, 1)?;
    assert!(material.canary.is_none());
    let encoded = encode_uuid_version_key(record.key_uuid.as_bytes(), 1);
    let key = (record.key_uuid.as_bytes(), 1);
    for private in [
        Zeroizing::new(vec![0; 8]),
        generate_signing_keypair(AlgId::MlDsa65)?.pkcs8_der,
    ] {
        let KeyMaterialPayload::Signing(secret) = &mut material.material else {
            return Err("fixture is not a signing key".into());
        };
        // Keep the original embedded public key and authenticated pin. Only the private bytes differ.
        secret.pkcs8_der = private;
        assert!(
            KeyManager::verify_version_material(
                &material,
                AlgId::MlDsa65,
                record.key_uuid,
                1,
                Some(&public.public_key),
            )
            .is_err()
        );
        let bytes = Zeroizing::new(serde_json::to_vec(&material)?);
        let blob = store.seal_value("key_versions", &encoded, &bytes)?;
        let txn = store.db().begin_write()?;
        let mut delta = store.row_mac("key_versions", &encoded, &blob);
        {
            let mut table = txn.open_table(T_KEY_VERSIONS)?;
            let previous = table
                .insert(key, blob.as_slice())?
                .ok_or("missing version")?;
            xor_digest_into(
                &mut delta,
                &store.row_mac("key_versions", &encoded, previous.value()),
            );
        }
        store.commit_write_txn(txn, Some(delta))?;
        assert!(matches!(
            manager.rotate_key_verified(alias, 1),
            Err(KeyError::RotationVerifyFailed(_))
        ));
        assert_eq!(manager.get_key_by_ref(alias)?.active_version, 1);
        assert!(manager.get_public_key(alias, Some(2)).is_err());
        assert_eq!(
            manager.get_public_key(alias, None)?.public_key,
            public.public_key
        );
    }
    Ok(())
}

#[test]
fn public_rows_follow_rotation_destruction_and_purge() -> Result<(), Box<dyn std::error::Error>> {
    let (dir, store, manager) = setup()?;
    let alias = "dev/keys/signer";
    let record = manager.create_key(alias, AlgId::MlDsa65, KeyUsage::SignVerify)?;
    let first = manager.get_public_key(alias, None)?;
    assert_eq!(
        record.versions[0].raw_public_key_sha384.as_deref(),
        Some(first.raw_public_key_sha384.as_str())
    );
    let (sig, _, _, _) = manager.sign(alias, b"v1", "test")?;
    manager.rotate_key_verified(alias, 1)?;
    let second = manager.get_public_key(alias, None)?;
    assert_ne!(second.public_key, first.public_key);
    assert_eq!(
        manager.get_public_key(alias, Some(1))?.public_key,
        first.public_key
    );
    assert!(manager.verify(alias, 1, b"v1", &sig, "test")?.0);
    manager.rotate_key_verified(alias, 2)?;
    for version in [1, 2] {
        manager.transition_version(alias, version, KeyVersionState::Disabled, None, true)?;
        manager.transition_version(
            alias,
            version,
            KeyVersionState::PendingDeletion,
            Some(MIN_DELETION_WINDOW_SECS),
            true,
        )?;
    }
    manager.transition_version_with_options(
        alias,
        1,
        KeyVersionState::Destroyed,
        None,
        true,
        false,
        true,
    )?;
    let mut pending = manager.get_key_by_ref(alias)?;
    pending.versions[1].deletion_deadline_unix = Some(1);
    let key = record.key_uuid.as_bytes();
    let blob = store.seal_value("keys", key, &serde_json::to_vec(&pending)?)?;
    let txn = store.db().begin_write()?;
    let mut delta = store.row_mac("keys", key, &blob);
    {
        let mut table = txn.open_table(T_KEYS)?;
        let previous = table
            .insert(key, blob.as_slice())?
            .ok_or("missing metadata")?;
        xor_digest_into(&mut delta, &store.row_mac("keys", key, previous.value()));
    }
    store.commit_write_txn(txn, Some(delta))?;
    let receipts = manager.purge_expired_deletions()?;
    assert_eq!(receipts.len(), 1);
    assert_eq!(receipts[0].version, 2);
    {
        let read = store.db().begin_read()?;
        let public = read.open_table(T_PUBLIC_KEYS)?;
        let private = read.open_table(T_KEY_VERSIONS)?;
        for version in [1, 2] {
            assert!(public.get((key, version))?.is_none());
            assert!(private.get((key, version))?.is_none());
            assert!(matches!(
                manager.get_public_key(alias, Some(version)),
                Err(KeyError::NotFound(_))
            ));
        }
        assert!(public.get((key, 3))?.is_some());
        assert!(private.get((key, 3))?.is_some());
    }
    drop(manager);
    let subkeys = Arc::try_unwrap(store)
        .map_err(|_| "retained store")?
        .into_subkeys();
    let store = Arc::new(KmsStore::open(
        &dir.0.join("state.redb"),
        &dir.0.join("state.redb").with_extension("invocations.redb"),
        subkeys,
    )?);
    let manager = KeyManager::new(store, PqcPreset::PqHybrid);
    let (sig, version, _, _) = manager.sign(alias, b"after reopen", "test")?;
    assert_eq!(version, 3);
    assert!(manager.verify(alias, 3, b"after reopen", &sig, "test")?.0);
    Ok(())
}
