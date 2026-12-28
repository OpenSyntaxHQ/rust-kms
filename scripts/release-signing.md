# Offline release signing

Use the exact unsigned handoff from the expected release workflow run. Extract
`unsigned-release-handoff.tar` into an empty `unsigned` directory and retain a
read-only copy throughout signing. The workflow also uploads unsigned
target archives for rehearsal. Use the combined handoff below as the signing
reference. Independently obtain the release source
checkout at the expected commit, a trusted installed `kms-cli`, the release
signing ML-DSA-65 public key in the CLI's base64 format, its raw-key SHA-384 pin,
and the SHA-256 pin of the Authenticode signing certificate. Obtain both pins
from release custody records. The bundle supplies neither pin.

Use Python 3.11 or later with `jsonschema` and `referencing` on the verification
host. On a connected preparation host, use the trusted source checkout to fetch
the schemas, then transfer the resulting directory to the offline host. The
verifier checks both schema fingerprints before it reads a BOM.

```text
python scripts/release_handoff.py fetch-schemas schemas
python scripts/release_handoff.py verify-unsigned unsigned --schemas schemas --commit <expected-commit>
```

`BUILD.json` records the commit, release ref, toolchain, Cargo lockfile digests,
and exact target and feature set for each profile. Check the ref and toolchain
against the intended release. Each profile includes one CycloneDX BOM per
binary and full license texts from the locked package sources, plus the Rust
standard library copyright and license file. Each profile includes `LOCAL-IPC.md`. The separately staged assets are
the seven `deploy-linux/` files in each Linux profile and the versioned AWS-LC
FIPS DLL in each Windows profile. The Windows DLL uses the AWS-LC and Fiat Crypto
license entries in that profile's `THIRD-PARTY-LICENSES.txt`. Linux requires the GNU runtime
and TPM2-TSS libraries, which are supplied by the deployment OS.

## Release profile evidence

Record the exact OS build, CPU architecture, toolchain, provider crate and module
versions, and provider mode for each tested artifact. Use `BUILD.json` and the
profile's binary-specific BOMs to identify the target, features and locked
provider. Keep the native `kms-daemon --fips-self-test` and `kms-cli info`
results with the evidence for that profile.

| Release profile | Hosted release smoke platform | Provider form and policy to check |
| --- | --- | --- |
| `linux-x64` (`fips,tpm2`) | Ubuntu 26.04 x64 | Statically linked AWS-LC 4 FIPS module, [CMVP #5596](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5596) |
| `linux-arm64` (`fips,tpm2`) | Ubuntu 26.04 ARM64 | Statically linked AWS-LC 4 FIPS module, [CMVP #5596](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5596) |
| `windows-x64` (`fips`) | Windows Server 2022 x64 | Packaged AWS-LC 4 FIPS DLL, [CMVP #5595](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5595) |

Before signing, record the applicable module security policy, operating
environment and installation/configuration match, and approved-mode service
indicator evidence for each cryptographic service claimed in the intended
deployment. Record the specific KEM or signature operations and TLS groups
exercised in the functional PQC results. Hosted smoke results cover provider
activation and packaged IPC on the listed runners. Windows ARM64 FIPS release
qualification remains paused pending a native provider startup integrity test.

## Signing and finalization

Keep all production signing keys outside CI and agent environments. Use a
quiescent staging directory through finalization and signing.

1. On the offline Windows verification host, copy the verified unsigned bundle
   to a separate `candidate` directory. Authenticode-sign the daemon, CLI, and
   AWS-LC FIPS DLL in each Windows profile directory in place. Use a single
   embedded Authenticode signature per PE. Configure the host's Authenticode
   trust policy in advance so it can validate the intended signing chain.
2. The finalizer compares each PE with the unsigned reference byte for byte.
   It permits changes to the checksum and certificate directory and accepts a
   single aligned PKCS#7 certificate record at the end, with only the required
   zero padding. It checks Windows Authenticode status and the independently
   supplied certificate pin, then hashes every complete payload file with
   SHA-384. [Microsoft PE format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)
3. Sign the new `SHA384SUMS` with the hardware-backed offline release KMS key.
   Its signature authenticates the Linux binaries, the signed Windows bytes,
   and the remaining payload files across all active profiles. Verify the entire
   signed bundle with the intended Windows certificate pin and ML-DSA-65
   release key.

```text
python scripts/release_handoff.py finalize candidate --unsigned unsigned --schemas schemas --commit <expected-commit> --certificate-sha256 <64-lowercase-hex>
kms-cli sign-artifact --key <offline-release-key> --input candidate/SHA384SUMS --output candidate/SHA384SUMS.sig
python scripts/release_handoff.py verify-final candidate --schemas schemas --commit <expected-commit> --certificate-sha256 <64-lowercase-hex> --cli <trusted-kms-cli-path> --pubkey <trusted-public-key-path> --key-sha384 <96-lowercase-hex>
```

Keep the unsigned reference, final signed bundle, and verification report in
release custody. Run `verify-final` again after transferring or extracting the
final bundle. `SHA384SUMS` lists every payload file in the bundle and
`SHA384SUMS.sig` authenticates the manifest itself.

## Disposable Windows rehearsal

Use two Windows x64 builds and a test-only signing certificate trusted on the
rehearsal host. From the same verified unsigned reference, make two candidate
copies and sign each with that certificate. In the second candidate, substitute
one separately signed PE of the same architecture from the other build. Check
that Windows reports `Valid` and `Authenticode` for both builds and that both
use the same certificate SHA-256 pin. Run `finalize` against each candidate with
that pin. The first must produce a fresh manifest covering the signed PE bytes.
The second must report an executable identity mismatch and preserve its
original manifest. Record the host OS build, signing tool version, certificate
pin, commands and outcomes in the release verification report.
