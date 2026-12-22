use serde::{Deserialize, Serialize};

/// Canonical algorithm identifier stored in `KmsEnvelopeV1` and key metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u16)]
pub enum AlgId {
    /// AES-256-GCM symmetric AEAD (default KEK / envelope algorithm).
    Aes256Gcm = 0x0001,
    /// Legacy AES-128-GCM (only permitted in `audit-warn` testing; rejected in `pq-hybrid`/`pq-strict`).
    Aes128GcmLegacy = 0x0002,
    /// Pure FIPS 203 ML-KEM-768 (NIST Cat 3).
    MlKem768 = 0x0041,
    /// Pure FIPS 203 ML-KEM-1024 (NIST Cat 5 / CNSA 2.0).
    MlKem1024 = 0x0042,
    /// Hybrid ECDH P-256 + ML-KEM-768 (FIPS-boundary compatible hybrid construction).
    MlKem768P256 = 0x0050,
    /// Hybrid ECDH P-384 + ML-KEM-1024 (NIST Cat 5 / CNSA 2.0 hybrid construction).
    MlKem1024P384 = 0x0051,
    /// Hybrid X25519 + ML-KEM-768 using HKDF-SHA-384 combiner.
    ///
    /// Tagged separately from draft-connolly-cfrg-xwing-kem (`0x647A`) because `aws-lc-rs 1.20.0`
    /// does not expose `ML-KEM.KeyGen_internal(d, z)` seed expansion or high-level `SHAKE256`.
    HybridX25519MlKem768 = 0x0052,
    /// FIPS 204 ML-DSA-44 (NIST Cat 2).
    MlDsa44 = 0x0101,
    /// FIPS 204 ML-DSA-65 (NIST Cat 3, default signing algorithm).
    MlDsa65 = 0x0102,
    /// FIPS 204 ML-DSA-87 (NIST Cat 5 / CNSA 2.0).
    MlDsa87 = 0x0103,
    /// Classical Ed25519 (migration / verify-only under `pq-hybrid`).
    Ed25519 = 0x0201,
    /// Classical ECDSA P-384 with SHA-384 (migration / verify-only under `pq-hybrid`).
    EcdsaP384Sha384 = 0x0202,
    /// HMAC-SHA-384 MAC key.
    HmacSha384 = 0x0301,
    /// HMAC-SHA-512 MAC key.
    HmacSha512 = 0x0302,
}

/// HPKE KDF identifier (IANA HPKE Registry).
pub const HPKE_KDF_NONE: u16 = 0x0000;
pub const HPKE_KDF_HKDF_SHA384: u16 = 0x0002;
pub const HPKE_KDF_HKDF_SHA512: u16 = 0x0003;

/// HPKE AEAD identifier (IANA HPKE Registry).
pub const HPKE_AEAD_AES_128_GCM: u16 = 0x0001;
pub const HPKE_AEAD_AES_256_GCM: u16 = 0x0002;

impl AlgId {
    /// Decodes a big-endian wire `u16` into a known [`AlgId`].
    pub const fn from_u16(raw: u16) -> Option<Self> {
        match raw {
            0x0001 => Some(Self::Aes256Gcm),
            0x0002 => Some(Self::Aes128GcmLegacy),
            0x0041 => Some(Self::MlKem768),
            0x0042 => Some(Self::MlKem1024),
            0x0050 => Some(Self::MlKem768P256),
            0x0051 => Some(Self::MlKem1024P384),
            0x0052 => Some(Self::HybridX25519MlKem768),
            0x0101 => Some(Self::MlDsa44),
            0x0102 => Some(Self::MlDsa65),
            0x0103 => Some(Self::MlDsa87),
            0x0201 => Some(Self::Ed25519),
            0x0202 => Some(Self::EcdsaP384Sha384),
            0x0301 => Some(Self::HmacSha384),
            0x0302 => Some(Self::HmacSha512),
            _ => None,
        }
    }

    /// Parses a human-readable CLI/API algorithm identifier.
    pub fn parse_name(name: &str) -> Option<Self> {
        match name.to_ascii_uppercase().as_str() {
            "AES-256-GCM" | "AES_256_GCM" | "AES256GCM" => Some(Self::Aes256Gcm),
            "AES-128-GCM" | "AES_128_GCM" => Some(Self::Aes128GcmLegacy),
            "ML-KEM-768" | "ML_KEM_768" | "MLKEM768" => Some(Self::MlKem768),
            "ML-KEM-1024" | "ML_KEM_1024" | "MLKEM1024" => Some(Self::MlKem1024),
            "MLKEM768-P256" | "ML_KEM_768_P256" => Some(Self::MlKem768P256),
            "MLKEM1024-P384" | "ML_KEM_1024_P384" => Some(Self::MlKem1024P384),
            "HYBRID-X25519-MLKEM768" | "X25519-MLKEM768" | "X25519MLKEM768" => {
                Some(Self::HybridX25519MlKem768)
            }
            "ML-DSA-44" | "ML_DSA_44" | "MLDSA44" => Some(Self::MlDsa44),
            "ML-DSA-65" | "ML_DSA_65" | "MLDSA65" => Some(Self::MlDsa65),
            "ML-DSA-87" | "ML_DSA_87" | "MLDSA87" => Some(Self::MlDsa87),
            "ED25519" => Some(Self::Ed25519),
            "ECDSA-P384-SHA384" | "ECDSA-P384" | "ECDSA_P384_SHA384" => Some(Self::EcdsaP384Sha384),
            "HMAC-SHA-384" | "HMAC_SHA384" => Some(Self::HmacSha384),
            "HMAC-SHA-512" | "HMAC_SHA512" => Some(Self::HmacSha512),
            _ => None,
        }
    }

    /// Canonical wire name used in audit logs and API JSON payloads.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Aes256Gcm => "AES-256-GCM",
            Self::Aes128GcmLegacy => "AES-128-GCM",
            Self::MlKem768 => "ML-KEM-768",
            Self::MlKem1024 => "ML-KEM-1024",
            Self::MlKem768P256 => "MLKEM768-P256",
            Self::MlKem1024P384 => "MLKEM1024-P384",
            Self::HybridX25519MlKem768 => "HYBRID-X25519-MLKEM768",
            Self::MlDsa44 => "ML-DSA-44",
            Self::MlDsa65 => "ML-DSA-65",
            Self::MlDsa87 => "ML-DSA-87",
            Self::Ed25519 => "Ed25519",
            Self::EcdsaP384Sha384 => "ECDSA-P384-SHA384",
            Self::HmacSha384 => "HMAC-SHA-384",
            Self::HmacSha512 => "HMAC-SHA-512",
        }
    }

    /// Specification revision tag authenticated inside `KmsEnvelopeV1` AAD.
    pub const fn spec_rev(self) -> &'static str {
        match self {
            Self::Aes256Gcm | Self::Aes128GcmLegacy => "nist-sp800-38d",
            Self::MlKem768 | Self::MlKem1024 => "fips203-2024",
            Self::MlKem768P256 => "fips203-p256-hkdf384-v1",
            Self::MlKem1024P384 => "fips203-p384-hkdf384-v1",
            Self::HybridX25519MlKem768 => "fips203-x25519-hkdf384-v1",
            Self::MlDsa44 | Self::MlDsa65 | Self::MlDsa87 => "fips204-2024",
            Self::Ed25519 => "rfc8032",
            Self::EcdsaP384Sha384 => "fips186-5-p384",
            Self::HmacSha384 | Self::HmacSha512 => "rfc2104-fips198-1",
        }
    }

    pub const fn is_symmetric(self) -> bool {
        matches!(self, Self::Aes256Gcm | Self::Aes128GcmLegacy)
    }

    pub const fn is_kem(self) -> bool {
        matches!(
            self,
            Self::MlKem768
                | Self::MlKem1024
                | Self::MlKem768P256
                | Self::MlKem1024P384
                | Self::HybridX25519MlKem768
        )
    }

    pub const fn is_signature(self) -> bool {
        matches!(
            self,
            Self::MlDsa44 | Self::MlDsa65 | Self::MlDsa87 | Self::Ed25519 | Self::EcdsaP384Sha384
        )
    }

    pub const fn is_mac(self) -> bool {
        matches!(self, Self::HmacSha384 | Self::HmacSha512)
    }

    /// Returns true if the algorithm meets post-quantum or >=256-bit symmetric floor.
    pub const fn is_pqc_compliant(self) -> bool {
        !matches!(
            self,
            Self::Aes128GcmLegacy | Self::Ed25519 | Self::EcdsaP384Sha384
        )
    }

    /// Returns true if the algorithm satisfies NIST Category 5 / CNSA 2.0 minimum floor.
    pub const fn is_cnsa2_compliant(self) -> bool {
        matches!(
            self,
            Self::Aes256Gcm
                | Self::MlKem1024
                | Self::MlKem1024P384
                | Self::MlDsa87
                | Self::HmacSha384
                | Self::HmacSha512
        )
    }
}
