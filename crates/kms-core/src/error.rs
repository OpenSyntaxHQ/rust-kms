use thiserror::Error;

/// Errors returned by the non-exportable cryptographic engine.
#[derive(Debug, Error)]
pub enum CoreError {
    #[error("unsupported algorithm: {0}")]
    UnsupportedAlgorithm(String),

    #[error("invalid envelope format: {0}")]
    InvalidEnvelope(String),

    #[error("key material rejected: {0}")]
    KeyRejected(String),

    #[error("cryptographic operation failed")]
    CryptoFailed,

    #[error("authentication tag verification failed")]
    AuthTagMismatch,

    #[error("ML-DSA non-empty context strings are forbidden on AWS-LC FIPS module v4")]
    FipsContextForbidden,

    #[error("invalid input length: expected {expected}, got {got}")]
    InvalidLength { expected: usize, got: usize },

    #[error("OS locked memory failure: {0}")]
    LockedMemory(#[from] kms_os::OsError),

    #[error("payload exceeds maximum allowed size ({max} bytes)")]
    PayloadTooLarge { max: usize },

    #[error("algorithm does not support this operation: {0}")]
    WrongOperation(&'static str),
}
