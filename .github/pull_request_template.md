## Summary
<!-- Briefly describe the change and which finding/issue it addresses. -->

## Security & Supply-Chain Checklist
- [ ] `Cargo.lock` / `fuzz/Cargo.lock` updated cleanly and builds pass with `--locked`
- [ ] No new `unsafe` block added without a `// SAFETY:` justification
- [ ] No secrets, Shamir shares, tokens, or unredacted `Debug` fields can reach logs (`HCSEC-2026-64`)
- [ ] Tested both default and FIPS (`--features "kms-daemon/fips,kms-cli/fips,kms-daemon/tpm2,kms-cli/tpm2"`) profiles where applicable
- [ ] Checked impact on Windows `x86_64` / `aarch64` MSVC and companion `aws_lc_fips_*.dll` bundling
- [ ] Relevant `docs/` runbooks or specs updated if behavior, CLI flags, API fields, or systemd/AppArmor rules changed
