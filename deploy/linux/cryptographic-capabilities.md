# Cryptographic capabilities

The default build uses AWS-LC through `aws-lc-rs`. A build with the `fips` feature selects the AWS-LC FIPS module. The daemon's `--fips-self-test` probes the active provider and TLS priorities, and `kms-cli info` reports the active provider mode.

| KMS capability | Default build | FIPS build |
| --- | --- | --- |
| Managed AES-128/256-GCM and HMAC-SHA-384/512 | Available subject to preset | Available subject to preset |
| RKME v1 HPKE with ML-KEM-768/1024, MLKEM768-P256, MLKEM1024-P384 or HYBRID-X25519-MLKEM768 | Available in base and PSK modes with HKDF-SHA-384 and AES-256-GCM | Same functional support, subject to preset |
| ML-DSA-44/65/87 | Pure signatures with an empty context | Pure signatures with an empty context |
| Ed25519 and ECDSA-P384-SHA384 | Available subject to preset | Available subject to preset |
| SLH-DSA and X-Wing KEM | No managed key support | No managed key support |
| Passphrase sealing | Argon2id and PBKDF2-HMAC-SHA-384 can open their respective seals | PBKDF2-HMAC-SHA-384 only. Argon2id seals are rejected |
| Shamir shares | Available | Available |
| Linux TPM 2.0 sealing and hardware unseal | Requires the independent `tpm2` build feature | Requires the independent `tpm2` build feature |

The application HPKE suites use the RFC 9180 key schedule and KMS envelope framing. KMS uses fresh encapsulation and its sequence-zero nonce for each envelope. Direct managed AES-GCM uses a fresh random 96-bit nonce per encryption and has no per-version invocation counter. The TLS provider's named groups use their TLS wire formats independently of RKME.

The managed public key export is a raw 32-byte key for Ed25519 and an uncompressed SEC1 point for P-384. The signature encodings are 64 bytes for Ed25519 and ASN.1 DER for ECDSA P-384. Core verification also accepts DER SubjectPublicKeyInfo public keys for those algorithms.

| Managed algorithm | `pq-strict` | `pq-hybrid` (default) | `cnsa-2.0` | `audit-warn` |
| --- | --- | --- | --- | --- |
| AES-256-GCM, HMAC-SHA-384/512, ML-KEM-1024, MLKEM1024-P384, ML-DSA-87 | All supported operations | All supported operations | All supported operations | All supported operations |
| ML-KEM-768, MLKEM768-P256, HYBRID-X25519-MLKEM768, ML-DSA-44/65 | All supported operations | All supported operations | Denied | All supported operations |
| AES-128-GCM, Ed25519, ECDSA-P384-SHA384 | Denied | Existing keys may decrypt or verify with a warning | Denied | All supported operations with a warning |

Ordinary resource and operation authorization still applies. The preset evaluator recognizes SLH-DSA names for classification. The core algorithm registry and key service do not offer SLH-DSA operations.

The [known-answer tests](../../tests/kat/PROVENANCE.md) record functional interoperability and encoding coverage. Determine FIPS approved-mode operation against the selected module's security policy and validated configuration, including the module, platform and service in use. A successful functional call says only that the build can execute that operation.
