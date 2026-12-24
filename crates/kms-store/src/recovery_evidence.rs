use kms_core::{AlgId, artifact_signing_digest, sha384, verify_signature};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::StoreError;

const DOMAIN: &[u8] = b"rust-kms-backup-recovery-v1\0";
const PAYLOAD_LEN: usize = DOMAIN.len() + 16 + 48 + 8 + 8 + 48 + 16 + 8;
const VERIFIER_KEY_LEN: usize = 1952;
const VERIFIER_SIGNATURE_LEN: usize = 3309;
pub const MAX_RECOVERY_EVIDENCE_BYTES: usize = 8 * 1024;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BackupIdentity {
    pub instance_uuid: Uuid,
    pub archive_sha384: String,
    pub created_at_unix: u64,
    pub audit_seq: u64,
    pub audit_tip_hash: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryReceipt {
    pub backup: BackupIdentity,
    pub restore_id: Uuid,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryEvidence {
    pub receipt: RecoveryReceipt,
    pub verified_at_unix: u64,
}

impl RecoveryEvidence {
    pub fn encode(&self) -> Result<Vec<u8>, StoreError> {
        let backup = &self.receipt.backup;
        let mut archive = [0; 48];
        let mut tip = [0; 48];
        hex::decode_to_slice(&backup.archive_sha384, &mut archive)
            .map_err(|_| StoreError::InvalidRecoveryEvidence)?;
        hex::decode_to_slice(&backup.audit_tip_hash, &mut tip)
            .map_err(|_| StoreError::InvalidRecoveryEvidence)?;
        if backup.instance_uuid.is_nil()
            || self.receipt.restore_id.is_nil()
            || backup.created_at_unix == 0
            || self.verified_at_unix < backup.created_at_unix
        {
            return Err(StoreError::InvalidRecoveryEvidence);
        }
        let mut payload = Vec::with_capacity(PAYLOAD_LEN);
        payload.extend_from_slice(DOMAIN);
        payload.extend_from_slice(backup.instance_uuid.as_bytes());
        payload.extend_from_slice(&archive);
        payload.extend_from_slice(&backup.created_at_unix.to_be_bytes());
        payload.extend_from_slice(&backup.audit_seq.to_be_bytes());
        payload.extend_from_slice(&tip);
        payload.extend_from_slice(self.receipt.restore_id.as_bytes());
        payload.extend_from_slice(&self.verified_at_unix.to_be_bytes());
        Ok(payload)
    }

    pub fn decode(payload: &[u8]) -> Result<Self, StoreError> {
        let body = payload
            .strip_prefix(DOMAIN)
            .ok_or(StoreError::InvalidRecoveryEvidence)?;
        if payload.len() != PAYLOAD_LEN {
            return Err(StoreError::InvalidRecoveryEvidence);
        }
        let read_time = |bytes: &[u8]| {
            bytes
                .try_into()
                .map(u64::from_be_bytes)
                .map_err(|_| StoreError::InvalidRecoveryEvidence)
        };
        let read_uuid =
            |bytes: &[u8]| Uuid::from_slice(bytes).map_err(|_| StoreError::InvalidRecoveryEvidence);
        let evidence = Self {
            receipt: RecoveryReceipt {
                backup: BackupIdentity {
                    instance_uuid: read_uuid(&body[..16])?,
                    archive_sha384: hex::encode(&body[16..64]),
                    created_at_unix: read_time(&body[64..72])?,
                    audit_seq: read_time(&body[72..80])?,
                    audit_tip_hash: hex::encode(&body[80..128]),
                },
                restore_id: read_uuid(&body[128..144])?,
            },
            verified_at_unix: read_time(&body[144..152])?,
        };
        if evidence.receipt.backup.instance_uuid.is_nil()
            || evidence.receipt.restore_id.is_nil()
            || evidence.receipt.backup.created_at_unix == 0
            || evidence.verified_at_unix < evidence.receipt.backup.created_at_unix
        {
            return Err(StoreError::InvalidRecoveryEvidence);
        }
        Ok(evidence)
    }
}

#[derive(Clone, Debug)]
pub struct RecoveryVerifier {
    public_key: Vec<u8>,
    fingerprint: String,
}

impl RecoveryVerifier {
    pub fn new(public_key: Vec<u8>) -> Result<Self, StoreError> {
        if public_key.len() != VERIFIER_KEY_LEN {
            return Err(StoreError::InvalidRecoveryEvidence);
        }
        Ok(Self {
            fingerprint: hex::encode(sha384(&public_key)),
            public_key,
        })
    }

    pub(crate) fn verify(&self, payload: &[u8], signature: &[u8]) -> Result<(), StoreError> {
        let digest = artifact_signing_digest(&sha384(payload));
        if signature.len() != VERIFIER_SIGNATURE_LEN
            || !verify_signature(AlgId::MlDsa65, &self.public_key, &digest, signature)?
        {
            return Err(StoreError::InvalidRecoveryEvidence);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AcceptedEvidence {
    pub(crate) restore_id: Uuid,
    pub(crate) verified_at_unix: u64,
    pub(crate) verifier_fingerprint: String,
}

impl AcceptedEvidence {
    pub(crate) fn new(evidence: &RecoveryEvidence, verifier: &RecoveryVerifier) -> Self {
        Self {
            restore_id: evidence.receipt.restore_id,
            verified_at_unix: evidence.verified_at_unix,
            verifier_fingerprint: verifier.fingerprint.clone(),
        }
    }

    pub(crate) fn matches(&self, verifier: &RecoveryVerifier) -> bool {
        self.verifier_fingerprint == verifier.fingerprint
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BackupStatus {
    pub(crate) backup: BackupIdentity,
    pub(crate) published: bool,
    pub(crate) verified: Option<AcceptedEvidence>,
    pub(crate) verify_after_unix: u64,
}

#[derive(Debug, Serialize)]
pub struct BackupHealth {
    pub status: &'static str,
    pub created_at_unix: Option<u64>,
    pub verified_at_unix: Option<u64>,
    pub stale: bool,
}

impl BackupHealth {
    pub fn unavailable() -> Self {
        Self {
            status: "unavailable",
            created_at_unix: None,
            verified_at_unix: None,
            stale: true,
        }
    }

    pub(crate) fn from_status(
        status: Option<BackupStatus>,
        verifier: Option<&RecoveryVerifier>,
        now: u64,
        max_age_hours: u64,
    ) -> Self {
        let Some(status) = status else {
            return Self {
                status: "missing",
                ..Self::unavailable()
            };
        };
        let mut health = Self {
            status: "pending",
            created_at_unix: Some(status.backup.created_at_unix),
            ..Self::unavailable()
        };
        if status.published {
            health.status = if verifier.is_some() {
                "unverified"
            } else {
                "unconfigured"
            };
            if let Some(accepted) = status.verified
                && verifier.is_some_and(|pin| accepted.matches(pin))
            {
                health.verified_at_unix = Some(accepted.verified_at_unix);
                health.stale = accepted.verified_at_unix > now
                    || now.saturating_sub(status.backup.created_at_unix)
                        > max_age_hours.saturating_mul(3600);
                health.status = if health.stale { "stale" } else { "verified" };
            }
        }
        health
    }
}
