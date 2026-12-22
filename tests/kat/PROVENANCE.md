# KAT & Test Vector Provenance

Downloaded `2026-12-21` from official upstream repositories. SHA-256 checksums are
pinned below; `crates/kms-core/tests/kat_vectors.rs` verifies every matching vector
against `kms-core` (`aws-lc-rs 1.20.0`).

| File | Source URL | SHA-256 |
| --- | --- | --- |
| `rfc9180_hpke.json` | `https://raw.githubusercontent.com/cfrg/draft-irtf-cfrg-hpke/master/test-vectors.json` | `61fc662f01996cd06d713dacf5e133167bd309a1f329442d53f1e21a47b3ede6` |
| `wycheproof/aes_gcm_test.json` | `https://raw.githubusercontent.com/C2SP/wycheproof/master/testvectors_v1/aes_gcm_test.json` | `985e5ecc172e181eaf49e89508b9470dcf478002eb7e8559c707eb42dc97dfe7` |
| `wycheproof/ecdh_secp256r1_test.json` | `https://raw.githubusercontent.com/C2SP/wycheproof/master/testvectors_v1/ecdh_secp256r1_test.json` | `cdb8bd5d1206fddb6618c69ffa18f303b4752caba321d348d4aacae3f20cbec4` |
| `wycheproof/ecdh_secp384r1_test.json` | `https://raw.githubusercontent.com/C2SP/wycheproof/master/testvectors_v1/ecdh_secp384r1_test.json` | `25a9c41573dbea97c5b4be2dd00369fa68dc37ac8f41807d8e16226d188ec6a7` |
| `wycheproof/ed25519_test.json` | `https://raw.githubusercontent.com/C2SP/wycheproof/master/testvectors_v1/ed25519_test.json` | `ea80ffebac085e21cb9d3e903e7fa2b448d96702da5b31f061d0b83b430b74b3` |
| `wycheproof/hkdf_sha384_test.json` | `https://raw.githubusercontent.com/C2SP/wycheproof/master/testvectors_v1/hkdf_sha384_test.json` | `69ff6ea3657bb9c1b8cdffbbb4e7832353d08fd15c0d9997b03f7a6b180e3678` |
| `wycheproof/hmac_sha384_test.json` | `https://raw.githubusercontent.com/C2SP/wycheproof/master/testvectors_v1/hmac_sha384_test.json` | `28b9776e979dd755d852ca471043ea6cedce8b15f7a28abdf6ea9efd982b43c0` |
| `wycheproof/hmac_sha512_test.json` | `https://raw.githubusercontent.com/C2SP/wycheproof/master/testvectors_v1/hmac_sha512_test.json` | `b6c90477bdb4a6fc8ee3d1f7b2c0b69a8dfffab34718abaa6cabd71cc2ba1207` |
| `acvp/ml_dsa_sigver_fips204.json` | `https://raw.githubusercontent.com/usnistgov/ACVP-Server/master/gen-val/json-files/ML-DSA-sigVer-FIPS204/internalProjection.json` | `4854f7925098fab1a5d934ad9d18c7173588257fded326749977630d5fe9173a` |
| `acvp/ml_kem_encapdecap_fips203.json` | `https://raw.githubusercontent.com/usnistgov/ACVP-Server/master/gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json` | `42d4cf0816c9998fd43259ffd28773944be096a94dff2140346fa3f6de75f055` |
| `wycheproof/x25519_test.json` | `https://raw.githubusercontent.com/C2SP/wycheproof/master/testvectors_v1/x25519_test.json` | `35c3f5231cf25cc640b524d403461deee9e49441d5d915a3a25b2c8ff5adbe7d` |

Note: `kat_vectors.rs` verifies all 11 pinned file SHA-256 checksums on every run.
- Wycheproof AES-128/256-GCM, HMAC-SHA-384/512, HKDF-SHA-384, Ed25519, X25519, ECDH P-256, and ECDH P-384 are executed directly (`"acceptable"` Wycheproof vectors are skipped).
- NIST ACVP FIPS 203 `ML-KEM-768`/`1024` executes all 20 `VAL` decapsulation vectors (including FO implicit rejection); `ML-KEM-512` is intentionally omitted (>= Cat 3 floor) and derandomized `encapsulation` AFT vectors are skipped because `aws-lc-rs` does not expose `Encap_internal`.
- NIST ACVP FIPS 204 `ML-DSA` executes all pure empty-context `sigVer` vectors (positive & negative); non-empty context strings are skipped because `aws-lc-rs` FIPS v4 rejects them and non-`unstable` builds do not expose `sign_with_context`.
- Official RFC 9180 `test-vectors.json` ships `kdf_id` in `{1 (SHA-256), 3 (SHA-512)}` and omits `kdf_id=2 (HKDF-SHA-384)`; `kat_vectors.rs` executes all `aead_id=2` (`AES-256-GCM`) sequence-nonce encryption vectors, while our `HKDF-SHA-384` HPKE key schedule is covered by Wycheproof `hkdf_sha384` + `kms-core` internal HPKE unit/property tests.
- Full seed-derandomized `X-Wing` (`0x647A`) and `SLH-DSA` (FIPS 205) remain deferred until AWS-LC exposes them.
