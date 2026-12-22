use std::collections::BTreeSet;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use kms_core::{ct_eq, fill_random, sha384};
use kms_os::LockedBuf;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use vsss_rs::Gf256;
use zeroize::{Zeroize, Zeroizing};

use crate::provider::{
    PROVIDER_SHAMIR_V1, SEAL_FORMAT_VERSION, SEAL_MAGIC, SealError, SealProvider, SealedMekFile,
    UnsealInput,
};

/// Current wire version of `ShamirShareEnvelopeV1`.
pub const SHARE_ENVELOPE_VERSION: u8 = 1;
const SHARE_CHECKSUM_LEN: usize = 16;

/// Metadata stored inside `SealedMekFile::provider_metadata` for Shamir sealing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShamirMetadata {
    pub threshold_m: u8,
    pub total_n: u8,
}

/// Fail-closed RNG fed exclusively from a pre-filled `Zeroizing<Vec<u8>>` CSPRNG tape created
/// via `kms_core::fill_random`. `rand_core::CryptoRng` requires `Error = Infallible`, so any
/// hypothetical tape exhaustion sets `*exhausted = true` and `seal_and_split` discards all
/// shares and returns `Err` (never using silently-zeroed shares).
struct TapeRng<'a> {
    tape: &'a [u8],
    pos: usize,
    exhausted: &'a mut bool,
}

impl<'a> TapeRng<'a> {
    fn new(tape: &'a [u8], exhausted: &'a mut bool) -> Self {
        Self {
            tape,
            pos: 0,
            exhausted,
        }
    }

    fn take_bytes(&mut self, dest: &mut [u8]) {
        let Some(end) = self.pos.checked_add(dest.len()) else {
            *self.exhausted = true;
            return;
        };
        if end > self.tape.len() {
            *self.exhausted = true;
            return;
        }
        dest.copy_from_slice(&self.tape[self.pos..end]);
        self.pos = end;
    }
}

impl rand_core::TryRng for TapeRng<'_> {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut b = [0u8; 4];
        self.take_bytes(&mut b);
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut b = [0u8; 8];
        self.take_bytes(&mut b);
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        self.take_bytes(dest);
        Ok(())
    }
}

impl rand_core::TryCryptoRng for TapeRng<'_> {}

/// RAII container that zeroizes every contained share buffer on drop, including early returns.
struct ZeroizingShares(Vec<Vec<u8>>);

impl Drop for ZeroizingShares {
    fn drop(&mut self) {
        for share in &mut self.0 {
            share.zeroize();
        }
    }
}

/// Audited GF(256) Shamir M-of-N secret-sharing provider (`vsss-rs 6.0.1`).
///
/// Never enables experimental unaudited `lattice-pvss`. Every share envelope carries a
/// truncated SHA-384 integrity checksum, `instance_uuid`, `threshold_m`, `total_n`, and
/// `share_index` validated before calling `Gf256::combine_bytes`.
#[derive(Debug, Clone, Copy)]
pub struct ShamirSealProvider {
    pub threshold_m: u8,
    pub total_n: u8,
}

impl ShamirSealProvider {
    pub fn new(threshold_m: u8, total_n: u8) -> Result<Self, SealError> {
        if threshold_m < 2 || total_n < threshold_m {
            return Err(SealError::InvalidQuorum(
                "require 2 <= threshold_m <= total_n <= 255".into(),
            ));
        }
        Ok(Self {
            threshold_m,
            total_n,
        })
    }

    /// Splits `mek` into `total_n` authenticated Base64URL share envelopes alongside the
    /// persisted `SealedMekFile` metadata commitment.
    pub fn seal_and_split(
        &self,
        instance_uuid: Uuid,
        mek: &LockedBuf<32>,
    ) -> Result<(SealedMekFile, Vec<Zeroizing<String>>), SealError> {
        let sealed = self.seal_mek(instance_uuid, mek)?;

        // Pre-fill CSPRNG tape failing hard on any RNG failure (no silent zeros).
        let tape_len = 128usize
            .checked_mul(usize::from(self.threshold_m))
            .and_then(|v| v.checked_add(256))
            .ok_or_else(|| SealError::InvalidQuorum("random tape length overflow".into()))?;
        let mut tape = Zeroizing::new(vec![0u8; tape_len]);
        fill_random(tape.as_mut_slice())?;
        if tape.iter().all(|&b| b == 0) {
            return Err(SealError::InvalidQuorum(
                "CSPRNG entropy sanity check failed (all-zero tape)".into(),
            ));
        }

        let mut tape_exhausted = false;
        let raw_shares = ZeroizingShares(
            Gf256::split_bytes(
                usize::from(self.threshold_m),
                usize::from(self.total_n),
                mek.as_bytes(),
                TapeRng::new(tape.as_slice(), &mut tape_exhausted),
            )
            .map_err(|e| SealError::InvalidQuorum(format!("vsss-rs split failed: {e:?}")))?,
        );
        if tape_exhausted {
            return Err(SealError::InvalidQuorum(
                "CSPRNG random tape exhausted during Shamir split".into(),
            ));
        }

        let mut envelopes = Vec::with_capacity(raw_shares.0.len());
        for raw_share in &raw_shares.0 {
            let share_buf = Zeroizing::new(raw_share.clone());
            if share_buf.len() != 33 {
                return Err(SealError::InvalidQuorum(format!(
                    "unexpected GF(256) share length {}",
                    share_buf.len()
                )));
            }
            let share_index = share_buf[0];
            if share_index < 1 || share_index > self.total_n {
                return Err(SealError::InvalidQuorum(format!(
                    "generated share index {share_index} out of range 1..={}",
                    self.total_n
                )));
            }
            let mut payload = Zeroizing::new(Vec::with_capacity(
                1 + 16 + 1 + 1 + 1 + 33 + SHARE_CHECKSUM_LEN,
            ));
            payload.push(SHARE_ENVELOPE_VERSION);
            payload.extend_from_slice(instance_uuid.as_bytes());
            payload.push(self.threshold_m);
            payload.push(self.total_n);
            payload.push(share_index);
            payload.extend_from_slice(share_buf.as_slice());
            let checksum = sha384(payload.as_slice());
            payload.extend_from_slice(&checksum[..SHARE_CHECKSUM_LEN]);
            let encoded = Zeroizing::new(format!(
                "rkms1.{}",
                URL_SAFE_NO_PAD.encode(payload.as_slice())
            ));
            envelopes.push(encoded);
        }
        Ok((sealed, envelopes))
    }

    /// Parses and validates a single `ShamirShareEnvelopeV1` before quorum reconstruction.
    pub fn decode_share_envelope(
        encoded: &str,
        expected_instance: Uuid,
        expected_threshold: u8,
    ) -> Result<(u8, Zeroizing<Vec<u8>>), SealError> {
        Self::decode_share_envelope_inner(encoded, expected_instance, expected_threshold, None)
    }

    /// Parses and validates a single `ShamirShareEnvelopeV1` including exact `total_n`.
    pub fn decode_share_envelope_with_total(
        encoded: &str,
        expected_instance: Uuid,
        expected_threshold: u8,
        expected_total: u8,
    ) -> Result<(u8, Zeroizing<Vec<u8>>), SealError> {
        Self::decode_share_envelope_inner(
            encoded,
            expected_instance,
            expected_threshold,
            Some(expected_total),
        )
    }

    fn decode_share_envelope_inner(
        encoded: &str,
        expected_instance: Uuid,
        expected_threshold: u8,
        expected_total: Option<u8>,
    ) -> Result<(u8, Zeroizing<Vec<u8>>), SealError> {
        let body = encoded
            .trim()
            .strip_prefix("rkms1.")
            .ok_or_else(|| SealError::InvalidQuorum("missing rkms1. share prefix".into()))?;
        let raw =
            Zeroizing::new(URL_SAFE_NO_PAD.decode(body).map_err(|_| {
                SealError::InvalidQuorum("invalid base64url share encoding".into())
            })?);
        const EXPECTED_LEN: usize = 1 + 16 + 1 + 1 + 1 + 33 + SHARE_CHECKSUM_LEN; // 69 bytes
        if raw.len() != EXPECTED_LEN {
            return Err(SealError::InvalidQuorum(format!(
                "invalid share envelope length {} (expected {EXPECTED_LEN})",
                raw.len()
            )));
        }
        let body_len = EXPECTED_LEN - SHARE_CHECKSUM_LEN;
        let calc = sha384(&raw[..body_len]);
        if !ct_eq(&calc[..SHARE_CHECKSUM_LEN], &raw[body_len..]) {
            return Err(SealError::InvalidQuorum(
                "share checksum verification failed".into(),
            ));
        }
        if raw[0] != SHARE_ENVELOPE_VERSION {
            return Err(SealError::InvalidQuorum(
                "unsupported share envelope version".into(),
            ));
        }
        let mut uuid_bytes = [0u8; 16];
        uuid_bytes.copy_from_slice(&raw[1..17]);
        let share_uuid = Uuid::from_bytes(uuid_bytes);
        if share_uuid != expected_instance {
            return Err(SealError::InvalidQuorum(
                "share instance_uuid mismatch".into(),
            ));
        }
        let m = raw[17];
        let n = raw[18];
        let idx = raw[19];
        if m != expected_threshold || m < 2 || n < m {
            return Err(SealError::InvalidQuorum(
                "share threshold/total mismatch".into(),
            ));
        }
        if let Some(exp_n) = expected_total
            && n != exp_n
        {
            return Err(SealError::InvalidQuorum(
                "share total_n does not match metadata".into(),
            ));
        }
        if idx < 1 || idx > n {
            return Err(SealError::InvalidQuorum(format!(
                "share index {idx} out of valid range 1..={n}"
            )));
        }
        if raw[20] != idx {
            return Err(SealError::InvalidQuorum(
                "share index header mismatch".into(),
            ));
        }
        Ok((idx, Zeroizing::new(raw[20..53].to_vec())))
    }
}

impl SealProvider for ShamirSealProvider {
    fn provider_id(&self) -> &'static str {
        PROVIDER_SHAMIR_V1
    }

    fn seal_mek(
        &self,
        instance_uuid: Uuid,
        mek: &LockedBuf<32>,
    ) -> Result<SealedMekFile, SealError> {
        let meta = serde_json::to_vec(&ShamirMetadata {
            threshold_m: self.threshold_m,
            total_n: self.total_n,
        })?;
        let mek_check = SealedMekFile::compute_mek_check(instance_uuid, mek.as_bytes());
        Ok(SealedMekFile {
            magic: SEAL_MAGIC,
            format_version: SEAL_FORMAT_VERSION,
            instance_uuid,
            provider_id: PROVIDER_SHAMIR_V1.to_string(),
            created_at_unix: kms_os::unix_now_secs(),
            provider_metadata: meta,
            ciphertext: Vec::new(),
            mek_check,
            header_mac: [0u8; 48],
        })
    }

    fn unseal_mek(
        &self,
        sealed: &SealedMekFile,
        input: UnsealInput<'_>,
    ) -> Result<LockedBuf<32>, SealError> {
        sealed.validate_header()?;
        if sealed.provider_id != PROVIDER_SHAMIR_V1 {
            return Err(SealError::InvalidFormat("provider_id mismatch".into()));
        }
        let meta: ShamirMetadata = serde_json::from_slice(&sealed.provider_metadata)?;
        if meta.threshold_m < 2 || meta.total_n < meta.threshold_m {
            return Err(SealError::InvalidQuorum(
                "invalid Shamir metadata bounds".into(),
            ));
        }
        let shares_in = match input {
            UnsealInput::ShamirShares(s) => s,
            _ => return Err(SealError::InvalidQuorum("expected Shamir shares".into())),
        };
        let m = usize::from(meta.threshold_m);
        if shares_in.len() < m {
            return Err(SealError::InvalidQuorum(format!(
                "need at least {m} shares, got {}",
                shares_in.len()
            )));
        }

        let mut seen = BTreeSet::new();
        let mut raw_shares = ZeroizingShares(Vec::with_capacity(shares_in.len()));
        for encoded in shares_in {
            let (idx, share) = Self::decode_share_envelope_with_total(
                encoded,
                sealed.instance_uuid,
                meta.threshold_m,
                meta.total_n,
            )?;
            if !seen.insert(idx) {
                return Err(SealError::InvalidQuorum(format!(
                    "duplicate share index {idx}"
                )));
            }
            raw_shares.0.push(share.to_vec());
        }

        let reconstructed = Zeroizing::new(
            Gf256::combine_bytes(&raw_shares.0[..m])
                .map_err(|e| SealError::InvalidQuorum(format!("combine failed: {e:?}")))?,
        );
        if reconstructed.len() != 32 {
            return Err(SealError::InvalidQuorum(
                "reconstructed MEK length != 32".into(),
            ));
        }

        // Verify ALL extra submitted shares beyond threshold_m reconstruct the exact same MEK.
        for extra_idx in m..raw_shares.0.len() {
            let mut subset = ZeroizingShares(Vec::with_capacity(m));
            subset.0.extend_from_slice(&raw_shares.0[..m - 1]);
            subset.0.push(raw_shares.0[extra_idx].clone());
            let check = Zeroizing::new(Gf256::combine_bytes(&subset.0).map_err(|e| {
                SealError::InvalidQuorum(format!("extra share combine failed: {e:?}"))
            })?);
            if !ct_eq(check.as_slice(), reconstructed.as_slice()) {
                return Err(SealError::InvalidQuorum(
                    "inconsistent extra Shamir share rejected".into(),
                ));
            }
        }

        let mut arr = Zeroizing::new([0u8; 32]);
        arr.copy_from_slice(reconstructed.as_slice());
        let mek = LockedBuf::<32>::from_slice_secret_mem(&arr)?;
        sealed.verify_mek(&mek)?;
        Ok(mek)
    }
}
