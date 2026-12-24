use kms_os::LockedBuf;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

/// Magic header bytes identifying a `SealedMekFile`.
pub const SEAL_MAGIC: [u8; 8] = *b"RKMSSEAL";
pub const SEAL_FORMAT_VERSION: u16 = 1;

/// Provider identifiers persisted inside `SealedMekFile`.
pub const PROVIDER_SHAMIR_V1: &str = "shamir-gf256-v1";
pub const PROVIDER_ARGON2ID_V1: &str = "argon2id-v1";
pub const PROVIDER_PBKDF2_V1: &str = "pbkdf2-hmac-sha384-v1";
pub const PROVIDER_LINUX_TPM2_V1: &str = "linux-tpm2-esapi-v1";
pub const PROVIDER_WIN_CNG_PCP_V1: &str = "win-cng-pcp-v1";

/// Errors produced by MEK sealing and unsealing providers.
#[derive(Debug, Error)]
pub enum SealError {
    #[error("invalid sealed MEK file: {0}")]
    InvalidFormat(String),

    #[error("invalid Shamir quorum or corrupted share: {0}")]
    InvalidQuorum(String),

    #[error("passphrase authentication failed or incorrect passphrase")]
    InvalidPassphrase,

    #[error("provider `{0}` is forbidden in FIPS mode")]
    ForbiddenInFips(&'static str),

    #[error("cryptographic error: {0}")]
    Crypto(#[from] kms_core::CoreError),

    #[error("OS memory error: {0}")]
    Os(#[from] kms_os::OsError),

    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),

    #[error("TPM 2.0 error: {0}")]
    Tpm2(String),

    #[error("provider `{0}` is unsupported on this platform/build")]
    Unsupported(&'static str),
}

/// On-disk sealed Master Encryption Key (MEK) envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealedMekFile {
    pub magic: [u8; 8],
    pub format_version: u16,
    pub instance_uuid: Uuid,
    pub provider_id: String,
    pub created_at_unix: u64,
    pub provider_metadata: Vec<u8>,
    pub ciphertext: Vec<u8>,
    /// `SHA-384("mek-check" || instance_uuid || mek)` used to verify reconstructed MEKs.
    #[serde(with = "kms_core::serde_zeroizing::bytes48")]
    pub mek_check: [u8; 48],
    /// Optional keyed HMAC-SHA-384 over canonical envelope fields (provider-specific key).
    #[serde(with = "kms_core::serde_zeroizing::bytes48")]
    pub header_mac: [u8; 48],
}

impl SealedMekFile {
    /// Computes the canonical `mek_check` commitment bound to `instance_uuid`.
    pub fn compute_mek_check(instance_uuid: Uuid, mek: &[u8; 32]) -> [u8; 48] {
        let mut buf = zeroize::Zeroizing::new(Vec::with_capacity(9 + 16 + 32));
        buf.extend_from_slice(b"mek-check");
        buf.extend_from_slice(instance_uuid.as_bytes());
        buf.extend_from_slice(mek);
        kms_core::sha384(buf.as_slice())
    }

    /// Computes canonical AAD bytes covering header metadata with checked integer widths.
    pub fn try_canonical_aad(&self) -> Result<Vec<u8>, SealError> {
        let pid_len = u16::try_from(self.provider_id.len())
            .map_err(|_| SealError::InvalidFormat("provider_id exceeds u16 length".into()))?;
        let meta_len = u32::try_from(self.provider_metadata.len())
            .map_err(|_| SealError::InvalidFormat("provider_metadata exceeds u32 length".into()))?;
        let mut out = Vec::with_capacity(
            8 + 2 + 16 + self.provider_id.len() + self.provider_metadata.len() + 64,
        );
        out.extend_from_slice(&self.magic);
        out.extend_from_slice(&self.format_version.to_be_bytes());
        out.extend_from_slice(self.instance_uuid.as_bytes());
        out.extend_from_slice(&pid_len.to_be_bytes());
        out.extend_from_slice(self.provider_id.as_bytes());
        out.extend_from_slice(&self.created_at_unix.to_be_bytes());
        out.extend_from_slice(&meta_len.to_be_bytes());
        out.extend_from_slice(&self.provider_metadata);
        out.extend_from_slice(&self.mek_check);
        Ok(out)
    }

    /// Computes canonical AAD bytes covering header metadata.
    ///
    /// Prefer [`Self::try_canonical_aad`] so oversized metadata fails closed instead of saturating.
    #[deprecated(note = "use try_canonical_aad for checked length encoding")]
    pub fn canonical_aad(&self) -> Vec<u8> {
        if let Ok(aad) = self.try_canonical_aad() {
            return aad;
        }
        let pid_len = u16::try_from(self.provider_id.len()).unwrap_or(u16::MAX);
        let meta_len = u32::try_from(self.provider_metadata.len()).unwrap_or(u32::MAX);
        let mut out = Vec::with_capacity(
            8 + 2 + 16 + usize::from(pid_len) + (meta_len as usize).min(1024) + 64,
        );
        out.extend_from_slice(&self.magic);
        out.extend_from_slice(&self.format_version.to_be_bytes());
        out.extend_from_slice(self.instance_uuid.as_bytes());
        out.extend_from_slice(&pid_len.to_be_bytes());
        out.extend_from_slice(&self.provider_id.as_bytes()[..usize::from(pid_len)]);
        out.extend_from_slice(&self.created_at_unix.to_be_bytes());
        out.extend_from_slice(&meta_len.to_be_bytes());
        out.extend_from_slice(
            &self.provider_metadata[..(meta_len as usize).min(self.provider_metadata.len())],
        );
        out.extend_from_slice(&self.mek_check);
        out
    }

    /// Validates magic bytes and format version.
    pub fn validate_header(&self) -> Result<(), SealError> {
        if self.magic != SEAL_MAGIC {
            return Err(SealError::InvalidFormat("bad RKMSSEAL magic".into()));
        }
        if self.format_version != SEAL_FORMAT_VERSION {
            return Err(SealError::InvalidFormat(format!(
                "unsupported format version {}",
                self.format_version
            )));
        }
        Ok(())
    }

    /// Verifies `candidate_mek` matches `self.mek_check` in constant time.
    pub fn verify_mek(&self, candidate_mek: &LockedBuf<32>) -> Result<(), SealError> {
        let expected = Self::compute_mek_check(self.instance_uuid, candidate_mek.as_bytes());
        if !kms_core::ct_eq(&expected, &self.mek_check) {
            return Err(SealError::InvalidQuorum("MEK commitment mismatch".into()));
        }
        Ok(())
    }
}

/// Caller credential input supplied when unsealing the MEK.
pub enum UnsealInput<'a> {
    /// Base64/ASCII encoded `ShamirShareEnvelopeV1` custodian shares.
    ShamirShares(&'a [&'a str]),
    /// Passphrase bytes for Argon2id (non-FIPS) or PBKDF2-HMAC-SHA-384 (FIPS).
    Passphrase(&'a [u8]),
    /// No external input required (TPM 2.0 / Windows CNG auto-unseal).
    Hardware,
}

impl std::fmt::Debug for UnsealInput<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ShamirShares(s) => write!(f, "UnsealInput::ShamirShares(count={})", s.len()),
            Self::Passphrase(_) => write!(f, "UnsealInput::Passphrase([REDACTED])"),
            Self::Hardware => write!(f, "UnsealInput::Hardware"),
        }
    }
}

/// Pluggable Master Encryption Key sealing interface.
pub trait SealProvider: Send + Sync {
    fn provider_id(&self) -> &'static str;
    fn seal_mek(
        &self,
        instance_uuid: Uuid,
        mek: &LockedBuf<32>,
    ) -> Result<SealedMekFile, SealError>;
    fn unseal_mek(
        &self,
        sealed: &SealedMekFile,
        input: UnsealInput<'_>,
    ) -> Result<LockedBuf<32>, SealError>;
}
