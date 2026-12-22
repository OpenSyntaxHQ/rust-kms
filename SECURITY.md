# Security Policy

## Reporting a Vulnerability

Please **do not** open public GitHub issues for suspected security vulnerabilities.

Report vulnerabilities privately by emailing **samanuaia257@gmail.com** (or via GitHub Private Vulnerability Reporting once the repository is public and the feature is enabled).

Include in your report:
- Affected component/crate, command, or API endpoint
- Version or commit hash, OS/architecture, and build features (e.g., `fips`, `tpm2`, `non-fips`)
- Reproduction steps or minimal proof of concept
- Potential impact (e.g., key material exposure, seal/unseal bypass, auth/policy bypass, audit integrity break, or denial of service)

## Scope

In scope:
- Cryptographic implementation, key isolation, and FIPS/PQC enforcement (`kms-core`, `kms-keys`, `kms-seal`)
- OS memory/process hardening and IPC/mTLS authentication (`kms-os`, `kms-auth`, `kms-transport`)
- Encrypted store, backup/restore integrity, and audit hash chain (`kms-store`, `kms-audit`, `kms-policy`)
- CLI, daemon, and SDK security boundaries (`kms-daemon`, `kms-cli`, `kms-sdk`)

Out of scope:
- Vulnerabilities requiring the `dev-server` feature (development-only, rejected in release builds)
- Known unfinished or platform-pending components (such as unimplemented Windows CNG backends)
- Issues reported solely against unpatched third-party dependencies without demonstrating impact in `rust-kms` (please report upstream and let us know)

## Supported Versions

This project is pre-1.0 (`0.1.0`). Security fixes target the latest commit on `main`.

## Disclosure & Response

- You should receive an acknowledgment when the report is triaged.
- Please allow reasonable time to investigate, fix, and publish a patch before public disclosure.
- There is currently no paid bug bounty program.
