---
name: kms-platform-hardening
description: Review unsafe/FFI code, OS permissions, IPC peer/server identity, locked memory, seccomp, systemd/AppArmor, and TPM integration.
---

# Review platform hardening

## Context

Read affected `kms-os`, IPC/listener/sealing code, daemon/CLI platform entry points, target features, `deploy/linux/`, operational scripts, and relevant CI jobs before running anything.

## Workflow

1. Identify compiled OS, architecture, kernel, provider, and feature gates; verify required ownership, permissions, inherited handles/fds, and explicit failure when protections are unavailable.
2. Trace `unsafe`/FFI ownership, validity, lifetime, and cleanup on every exit path.
3. **Windows:** verify protected DACLs (`SE_DACL_PROTECTED`) and owner SID on created files/dirs (including elevated contexts), handle-based verification without path-then-reopen TOCTOU, named-pipe identity handshake after message receipt, least-privilege client ACE rights (no server-instance creation), expected server identity check, and fatal handling of failed `RevertToSelf`.
4. **Linux/Unix:** verify trusted parent boundaries for standalone sockets, architecture-specific seccomp scope (e.g. `x86_64`), AppArmor attachment, systemd unit/socket rules, readiness/shutdown, and TPM device/TCTI requirements.
5. Run applicable unit/subprocess/simulator checks (matching CI `swtpm` adjacent-port setup). Require target-host evidence for physical TPM, Windows service/IPC semantics, ARM64, and installed confinement.

## Deliverable

Run `scripts/verify-linux-isolation.sh` only with explicit authorization on disposable hosts. Report platform behavior, unsafe ownership, checks run, and target-specific qualification gaps.
