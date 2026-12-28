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

/// Reserved Windows CNG provider identifier. Seal and unseal report unsupported on every build.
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_cng_provider_rejects_seal_and_unseal() -> Result<(), Box<dyn std::error::Error>> {
        let provider = WindowsCngSealProvider::default();
        let mek = kms_core::random_locked::<32>(true)?;
        let uuid = Uuid::new_v4();
        assert_eq!(provider.provider_id(), PROVIDER_WIN_CNG_PCP_V1);
        assert!(matches!(
            provider.seal_mek(uuid, &mek),
            Err(SealError::Unsupported(_))
        ));

        let (mut envelope, _) = crate::ShamirSealProvider::new(2, 3)?.seal_and_split(uuid, &mek)?;
        envelope.provider_id = PROVIDER_WIN_CNG_PCP_V1.into();
        assert!(matches!(
            provider.unseal_mek(&envelope, UnsealInput::Hardware),
            Err(SealError::Unsupported(_))
        ));
        Ok(())
    }
}
