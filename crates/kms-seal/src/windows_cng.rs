use kms_os::LockedBuf;
use uuid::Uuid;

use crate::provider::{
    PROVIDER_WIN_CNG_PCP_V1, SealError, SealProvider, SealedMekFile, UnsealInput,
};

/// Verified Windows `PCPKsp.dll` ECC NIST P-256 SRK handle (differs from TCG `0x81000002`).
pub const WIN_PCP_ECC_SRK_HANDLE: u32 = 0x8100_0009;

/// Documented Windows `ncrypt.h` / `winnt.h` collision: both `NCRYPT_PERSIST_FLAG` and
/// `PROTECTED_DACL_SECURITY_INFORMATION` equal `0x8000_0000`.
pub const WIN_NCRYPT_PERSIST_DACL_COLLISION: u32 = 0x8000_0000;

/// Windows CNG `MS_PLATFORM_CRYPTO_PROVIDER` adapter (Tier 2).
///
/// Production enablement requires passing the standalone `win-tpm-qualify` binary on a physical
/// Windows host verifying: `tpm_hardware_detected`, `private_export_refused`,
/// `open_without_replace`, `reopen_unseals_mek`, and out-of-band `.PCPKEY` DACL protection.
///
/// Note: Windows DPAPI (`CryptProtectData`) Tier 1 helper is deferred until
/// `Win32_Security_Cryptography` is enabled in the workspace root `Cargo.toml`.
#[derive(Debug, Clone, Default)]
pub struct WindowsCngSealProvider {
    pub key_name: String,
}

impl SealProvider for WindowsCngSealProvider {
    fn provider_id(&self) -> &'static str {
        PROVIDER_WIN_CNG_PCP_V1
    }

    fn seal_mek(
        &self,
        _instance_uuid: Uuid,
        _mek: &LockedBuf<32>,
    ) -> Result<SealedMekFile, SealError> {
        Err(SealError::Unsupported(
            "Windows CNG PCP requires physical Windows TPM 2.0 qualification (use Shamir Tier 1 baseline)",
        ))
    }

    fn unseal_mek(
        &self,
        _sealed: &SealedMekFile,
        _input: UnsealInput<'_>,
    ) -> Result<LockedBuf<32>, SealError> {
        Err(SealError::Unsupported(
            "Windows CNG PCP requires physical Windows TPM 2.0 qualification (use Shamir Tier 1 baseline)",
        ))
    }
}
