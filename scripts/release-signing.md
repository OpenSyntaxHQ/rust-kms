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

Check the CMVP #5595 / #5596 Security Policy alignment for the release before
signing. Keep all signing keys outside CI and agent environments.

1. On the offline Windows verification host, copy the verified unsigned bundle
   to a separate `candidate` directory. Authenticode-sign the daemon, CLI, and
   AWS-LC FIPS DLL in each Windows profile directory in place. Configure the host's normal Authenticode
   trust policy in advance so it can validate the intended signing chain.
2. Generate fresh SHA-384 digests for every payload file. The finalizer checks
   the unsigned reference, checks that only the intended PE files changed,
   and validates each PE signature against the independently supplied pin.
3. Sign the new `SHA384SUMS` with the hardware-backed offline release KMS key. Its signature
   authenticates the Linux binaries, the signed Windows bytes, and the remaining
   payload files across all active profiles. Verify the entire signed bundle with the intended
   Windows certificate pin and ML-DSA-65 release key.

```text
python scripts/release_handoff.py finalize candidate --unsigned unsigned --schemas schemas --commit <expected-commit> --certificate-sha256 <64-lowercase-hex>
kms-cli sign-artifact --key <offline-release-key> --input candidate/SHA384SUMS --output candidate/SHA384SUMS.sig
python scripts/release_handoff.py verify-final candidate --schemas schemas --commit <expected-commit> --certificate-sha256 <64-lowercase-hex> --cli <trusted-kms-cli-path> --pubkey <trusted-public-key-path> --key-sha384 <96-lowercase-hex>
```

Keep the unsigned reference, final signed bundle, and verification report in
release custody. Run `verify-final` again after transferring or extracting the
final bundle. `SHA384SUMS` lists every payload file in the bundle and
`SHA384SUMS.sig` authenticates the manifest itself.
