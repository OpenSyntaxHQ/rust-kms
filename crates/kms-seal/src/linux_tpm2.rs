use std::str::FromStr;

use kms_core::{ct_eq, sha256, sha384};
use kms_os::LockedBuf;
use serde::{Deserialize, Serialize};
use tss_esapi::attributes::{ObjectAttributesBuilder, SessionAttributesBuilder};
use tss_esapi::constants::SessionType;
use tss_esapi::handles::{KeyHandle, ObjectHandle, SessionHandle};
use tss_esapi::interface_types::algorithm::{HashingAlgorithm, PublicAlgorithm};
use tss_esapi::interface_types::ecc::EccCurve;
use tss_esapi::interface_types::resource_handles::Hierarchy;
use tss_esapi::interface_types::session_handles::{AuthSession, PolicySession};
use tss_esapi::structures::{
    Digest, DigestList, EccParameter, EccPoint, KeyedHashScheme, Name, Nonce,
    PcrSelectionListBuilder, PcrSlot, Private, Public, PublicBuilder, PublicEccParametersBuilder,
    PublicKeyedHashParameters, SensitiveData, Signature, SymmetricDefinition,
    SymmetricDefinitionObject, VerifiedTicket,
};
use tss_esapi::traits::{Marshall, UnMarshall};
use tss_esapi::{Context, TctiNameConf};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::provider::{
    PROVIDER_LINUX_TPM2_V1, SEAL_FORMAT_VERSION, SEAL_MAGIC, SealError, SealProvider,
    SealedMekFile, UnsealInput,
};

/// PCR policy strategy for Linux TPM 2.0 sealing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum TpmPcrPolicyMode {
    /// Strict bare-metal policy binding exact live SHA-256 PCR values (default: `[0, 7]`).
    StrictPcr { pcrs: Vec<u32> },
    /// Cloud vTPM policy (e.g., Azure Trusted Launch) combining live PCR branch with an
    /// alternative recovery policy digest via `TPM2_PolicyOR` so hypervisor updates do not
    /// permanently brick auto-unseal. Must still be paired with offline Shamir escrow.
    CloudPcrOrRecovery {
        pcrs: Vec<u32>,
        recovery_policy_digest: [u8; 32],
    },
}

impl Default for TpmPcrPolicyMode {
    fn default() -> Self {
        Self::StrictPcr { pcrs: vec![0, 7] }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Tpm2SealedMetadata {
    private_blob: Vec<u8>,
    public_blob: Vec<u8>,
    policy_mode: TpmPcrPolicyMode,
    pcr_digests_hex: Vec<(u32, String)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    srk_name_sha384_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sealed_pcr_branch: Option<[u8; 32]>,
}

/// Linux TPM 2.0 `SealProvider` using `tss-esapi 7.7.0` over `/dev/tpmrm0` (or `KMS_TPM_TCTI`).
///
/// Always uses salted encrypted parameter sessions (AES-128-CFB + HMAC-SHA256) for `TPM2_Create`,
/// `TPM2_Load`, and `TPM2_Unseal` to protect the 32-byte MEK on the LPC/SPI bus, reads live PCR
/// values via `Esys_PCR_Read` (never event-log replay), pins the SRK `Name` digest, and enforces
/// `fixed_tpm = true`, `fixed_parent = true`, `user_with_auth = false`.
#[derive(Debug, Clone)]
pub struct Tpm2SealProvider {
    tcti_conf: String,
    policy_mode: TpmPcrPolicyMode,
}

type PolicyDigestInfo = (Digest, Vec<(u32, String)>, [u8; 32]);

impl Tpm2SealProvider {
    pub fn new(tcti_conf: Option<String>, policy_mode: TpmPcrPolicyMode) -> Self {
        let env_tcti = std::env::var("KMS_TPM_TCTI").ok().filter(|v| {
            // SEC-10: prevent untrusted env injection redirecting production TPM calls to a simulator.
            v.starts_with("device:/dev/tpmrm")
                || cfg!(test)
                || std::env::var("KMS_ALLOW_TEST_TCTI").as_deref() == Ok("1")
        });
        let tcti = tcti_conf
            .or(env_tcti)
            .unwrap_or_else(|| "device:/dev/tpmrm0".to_string());
        Self {
            tcti_conf: tcti,
            policy_mode,
        }
    }

    fn connect(&self) -> Result<Context, SealError> {
        let conf = TctiNameConf::from_str(&self.tcti_conf)
            .map_err(|e| SealError::Tpm2(format!("invalid TCTI `{}`: {e}", self.tcti_conf)))?;
        Context::new(conf).map_err(|e| SealError::Tpm2(format!("TPM2 context init failed: {e}")))
    }

    fn ecc_p256_srk_template() -> Result<Public, SealError> {
        let obj_attrs = ObjectAttributesBuilder::new()
            .with_fixed_tpm(true)
            .with_fixed_parent(true)
            .with_sensitive_data_origin(true)
            .with_user_with_auth(true)
            .with_decrypt(true)
            .with_restricted(true)
            .build()
            .map_err(|e| SealError::Tpm2(format!("SRK attrs: {e}")))?;

        let ecc_params = PublicEccParametersBuilder::new()
            .with_symmetric(SymmetricDefinitionObject::AES_128_CFB)
            .with_ecc_scheme(tss_esapi::structures::EccScheme::Null)
            .with_curve(EccCurve::NistP256)
            .with_key_derivation_function_scheme(
                tss_esapi::structures::KeyDerivationFunctionScheme::Null,
            )
            .with_is_signing_key(false)
            .with_is_decryption_key(true)
            .with_restricted(true)
            .build()
            .map_err(|e| SealError::Tpm2(format!("SRK ecc params: {e}")))?;

        PublicBuilder::new()
            .with_public_algorithm(PublicAlgorithm::Ecc)
            .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
            .with_object_attributes(obj_attrs)
            .with_ecc_parameters(ecc_params)
            .with_ecc_unique_identifier(EccPoint::new(
                EccParameter::default(),
                EccParameter::default(),
            ))
            .build()
            .map_err(|e| SealError::Tpm2(format!("SRK public template: {e}")))
    }

    fn slot_from_u32(idx: u32) -> Result<PcrSlot, SealError> {
        match idx {
            0 => Ok(PcrSlot::Slot0),
            1 => Ok(PcrSlot::Slot1),
            2 => Ok(PcrSlot::Slot2),
            3 => Ok(PcrSlot::Slot3),
            4 => Ok(PcrSlot::Slot4),
            5 => Ok(PcrSlot::Slot5),
            6 => Ok(PcrSlot::Slot6),
            7 => Ok(PcrSlot::Slot7),
            _ => Err(SealError::Tpm2(format!(
                "PCR slot {idx} refused (use conservative slots 0..=7)"
            ))),
        }
    }

    fn normalize_pcrs(pcrs: &[u32]) -> Result<Vec<u32>, SealError> {
        if pcrs.is_empty() {
            return Err(SealError::Tpm2(
                "PCR selection list must not be empty".into(),
            ));
        }
        let mut sorted = pcrs.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        for &p in &sorted {
            let _ = Self::slot_from_u32(p)?;
        }
        Ok(sorted)
    }

    fn build_pcr_selection(
        pcrs: &[u32],
    ) -> Result<(Vec<u32>, tss_esapi::structures::PcrSelectionList), SealError> {
        let sorted = Self::normalize_pcrs(pcrs)?;
        let mut slots = Vec::with_capacity(sorted.len());
        for &p in &sorted {
            slots.push(Self::slot_from_u32(p)?);
        }
        let sel = PcrSelectionListBuilder::new()
            .with_selection(HashingAlgorithm::Sha256, &slots)
            .build()
            .map_err(|e| SealError::Tpm2(format!("PCR selection build failed: {e}")))?;
        Ok((sorted, sel))
    }

    fn start_encrypted_session(
        ctx: &mut Context,
        srk: KeyHandle,
        session_type: SessionType,
    ) -> Result<AuthSession, SealError> {
        let sym = SymmetricDefinition::AES_128_CFB;
        let opt = ctx
            .start_auth_session(
                Some(srk),
                None,
                None,
                session_type,
                sym,
                HashingAlgorithm::Sha256,
            )
            .map_err(|e| SealError::Tpm2(format!("start_auth_session failed: {e}")))?;
        let sess = opt.ok_or_else(|| SealError::Tpm2("TPM returned no auth session".into()))?;
        let (attrs, mask) = SessionAttributesBuilder::new()
            .with_decrypt(true)
            .with_encrypt(true)
            .build();
        if let Err(e) = ctx.tr_sess_set_attributes(sess, attrs, mask) {
            let _ = ctx.flush_context(ObjectHandle::from(SessionHandle::from(sess)));
            return Err(SealError::Tpm2(format!(
                "tr_sess_set_attributes failed: {e}"
            )));
        }
        Ok(sess)
    }

    fn start_encrypted_policy_session(
        ctx: &mut Context,
        srk: KeyHandle,
        session_type: SessionType,
    ) -> Result<PolicySession, SealError> {
        let sess = Self::start_encrypted_session(ctx, srk, session_type)?;
        match PolicySession::try_from(sess) {
            Ok(ps) => Ok(ps),
            Err(e) => {
                // Flush the session handle even if conversion to PolicySession fails.
                let _ = ctx.flush_context(ObjectHandle::from(SessionHandle::from(sess)));
                Err(SealError::Tpm2(format!("expected policy session: {e}")))
            }
        }
    }

    fn compute_srk_name_sha384(ctx: &mut Context, srk: KeyHandle) -> Result<String, SealError> {
        let name = ctx
            .tr_get_name(srk.into())
            .map_err(|e| SealError::Tpm2(format!("tr_get_name(SRK) failed: {e}")))?;
        Ok(hex::encode(sha384(name.value())))
    }

    fn compute_policy_digest(
        ctx: &mut Context,
        srk: KeyHandle,
        mode: &TpmPcrPolicyMode,
    ) -> Result<PolicyDigestInfo, SealError> {
        let pcrs = match mode {
            TpmPcrPolicyMode::StrictPcr { pcrs } => pcrs,
            TpmPcrPolicyMode::CloudPcrOrRecovery { pcrs, .. } => pcrs,
        };
        let (sorted_pcrs, pcr_sel) = Self::build_pcr_selection(pcrs)?;
        let (_, _, pcr_values) = ctx
            .pcr_read(pcr_sel.clone())
            .map_err(|e| SealError::Tpm2(format!("pcr_read failed: {e}")))?;
        let mut live_hex = Vec::new();
        for (&p, d) in sorted_pcrs.iter().zip(pcr_values.value().iter()) {
            live_hex.push((p, hex::encode(d.value())));
        }

        let trial = Self::start_encrypted_policy_session(ctx, srk, SessionType::Trial)?;
        let res = (|| -> Result<(Digest, [u8; 32]), SealError> {
            ctx.policy_pcr(trial, Digest::default(), pcr_sel)
                .map_err(|e| SealError::Tpm2(format!("trial policy_pcr failed: {e}")))?;
            let pcr_branch = ctx
                .policy_get_digest(trial)
                .map_err(|e| SealError::Tpm2(format!("policy_get_digest failed: {e}")))?;
            let pcr_branch_arr = <[u8; 32]>::try_from(pcr_branch.value()).map_err(|_| {
                SealError::Tpm2("unexpected PCR policy branch digest length".into())
            })?;

            match mode {
                TpmPcrPolicyMode::StrictPcr { .. } => Ok((pcr_branch, pcr_branch_arr)),
                TpmPcrPolicyMode::CloudPcrOrRecovery {
                    recovery_policy_digest,
                    ..
                } => {
                    let rec_digest = Digest::try_from(recovery_policy_digest.as_slice())
                        .map_err(|e| SealError::Tpm2(format!("invalid recovery digest: {e}")))?;
                    let mut list = DigestList::new();
                    list.add(pcr_branch)
                        .map_err(|e| SealError::Tpm2(format!("digest list add: {e}")))?;
                    list.add(rec_digest)
                        .map_err(|e| SealError::Tpm2(format!("digest list add: {e}")))?;
                    ctx.policy_or(trial, list)
                        .map_err(|e| SealError::Tpm2(format!("trial policy_or failed: {e}")))?;
                    let combined = ctx.policy_get_digest(trial).map_err(|e| {
                        SealError::Tpm2(format!("policy_get_digest or failed: {e}"))
                    })?;
                    Ok((combined, pcr_branch_arr))
                }
            }
        })();
        let _ = ctx.flush_context(ObjectHandle::from(SessionHandle::from(trial)));
        let (digest, pcr_branch_arr) = res?;
        Ok((digest, live_hex, pcr_branch_arr))
    }

    /// Computes TPM 2.0 Part 3 §23.16 `aHash = SHA-256(approvedPolicy || policyRef)` signed by
    /// the external `PolicyAuthorize` authority key.
    pub fn policy_authorize_ahash(approved_policy: &[u8], policy_ref: &[u8]) -> [u8; 32] {
        let mut buf = Vec::with_capacity(approved_policy.len() + policy_ref.len());
        buf.extend_from_slice(approved_policy);
        buf.extend_from_slice(policy_ref);
        sha256(&buf)
    }

    /// Computes the `TPM2_PolicyAuthorize` recovery policy digest bound to an external signing
    /// authority's TPM `Name` and `policy_ref` (supports Azure vTPM firmware PCR updates via
    /// signed policy updates rather than re-sealing from scratch).
    pub fn compute_policy_authorize_digest(
        &self,
        signing_key_name: &Name,
        policy_ref: &[u8],
    ) -> Result<[u8; 32], SealError> {
        let mut ctx = self.connect()?;
        let srk_tmpl = Self::ecc_p256_srk_template()?;
        let primary = ctx
            .execute_with_nullauth_session(|c| {
                c.create_primary(Hierarchy::Owner, srk_tmpl, None, None, None, None)
            })
            .map_err(|e| SealError::Tpm2(format!("SRK create_primary failed: {e}")))?;
        let srk = primary.key_handle;
        let res = (|| -> Result<[u8; 32], SealError> {
            let trial = Self::start_encrypted_policy_session(&mut ctx, srk, SessionType::Trial)?;
            let inner = (|| -> Result<[u8; 32], SealError> {
                let p_ref = Nonce::try_from(policy_ref)
                    .map_err(|e| SealError::Tpm2(format!("invalid policy_ref: {e}")))?;
                let ticket = VerifiedTicket::try_from(tss_esapi::tss2_esys::TPMT_TK_VERIFIED {
                    tag: tss_esapi::constants::tss::TPM2_ST_VERIFIED,
                    hierarchy: tss_esapi::constants::tss::TPM2_RH_NULL,
                    digest: tss_esapi::tss2_esys::TPM2B_DIGEST::default(),
                })
                .map_err(|e| SealError::Tpm2(format!("verified ticket template: {e}")))?;
                ctx.policy_authorize(trial, Digest::default(), p_ref, signing_key_name, ticket)
                    .map_err(|e| SealError::Tpm2(format!("trial policy_authorize failed: {e}")))?;
                let digest = ctx
                    .policy_get_digest(trial)
                    .map_err(|e| SealError::Tpm2(format!("policy_get_digest failed: {e}")))?;
                <[u8; 32]>::try_from(digest.value())
                    .map_err(|_| SealError::Tpm2("unexpected PolicyAuthorize digest length".into()))
            })();
            let _ = ctx.flush_context(ObjectHandle::from(SessionHandle::from(trial)));
            inner
        })();
        let _ = ctx.flush_context(srk.into());
        res
    }

    /// Satisfies `TPM2_PolicyAuthorize` on an active policy session whose current `policyDigest`
    /// already equals `approved_policy`, verifying `signature` over
    /// `aHash = SHA-256(approvedPolicy || policyRef)` per TPM 2.0 Part 3 §23.16.
    pub fn satisfy_policy_authorize(
        ctx: &mut Context,
        sess: PolicySession,
        verify_key: KeyHandle,
        approved_policy: Digest,
        policy_ref: Nonce,
        signature: Signature,
    ) -> Result<(), SealError> {
        let key_name = ctx
            .tr_get_name(verify_key.into())
            .map_err(|e| SealError::Tpm2(format!("tr_get_name(verify_key) failed: {e}")))?;
        let a_hash = Self::policy_authorize_ahash(approved_policy.value(), policy_ref.value());
        let a_hash_digest = Digest::try_from(a_hash.as_slice())
            .map_err(|e| SealError::Tpm2(format!("invalid aHash digest: {e}")))?;
        let ticket = ctx
            .verify_signature(verify_key, a_hash_digest, signature)
            .map_err(|e| SealError::Tpm2(format!("TPM2_VerifySignature failed: {e}")))?;
        ctx.policy_authorize(sess, approved_policy, policy_ref, &key_name, ticket)
            .map_err(|e| SealError::Tpm2(format!("TPM2_PolicyAuthorize failed: {e}")))
    }

    /// Unseals a `CloudPcrOrRecovery` sealed MEK via the signed `TPM2_PolicyAuthorize` recovery
    /// branch (used after cloud hypervisor/firmware updates change PCR 0/7).
    ///
    /// `build_approved_policy` must run the newly approved policy commands on `sess` (for example
    /// `ctx.policy_pcr(sess, Digest::default(), new_pcr_sel)`) so `sess` holds `approved_policy`
    /// before `TPM2_PolicyAuthorize` executes.
    pub fn unseal_with_authorized_policy<F>(
        &self,
        sealed: &SealedMekFile,
        verify_key_public: Public,
        approved_policy: Digest,
        policy_ref: &[u8],
        signature: Signature,
        build_approved_policy: F,
    ) -> Result<LockedBuf<32>, SealError>
    where
        F: FnOnce(&mut Context, PolicySession) -> Result<(), SealError>,
    {
        sealed.validate_header()?;
        if sealed.provider_id != PROVIDER_LINUX_TPM2_V1 {
            return Err(SealError::InvalidFormat("provider_id mismatch".into()));
        }
        let meta: Tpm2SealedMetadata = serde_json::from_slice(&sealed.provider_metadata)?;
        let (pcrs, recovery_policy_digest) = match &meta.policy_mode {
            TpmPcrPolicyMode::CloudPcrOrRecovery {
                pcrs,
                recovery_policy_digest,
            } => (pcrs, recovery_policy_digest),
            TpmPcrPolicyMode::StrictPcr { .. } => {
                return Err(SealError::InvalidFormat(
                    "PolicyAuthorize recovery requires CloudPcrOrRecovery policy mode".into(),
                ));
            }
        };
        let _ = Self::build_pcr_selection(pcrs)?;
        let expected_srk = meta.srk_name_sha384_hex.as_deref().ok_or_else(|| {
            SealError::InvalidFormat(
                "sealed TPM2 metadata missing required srk_name_sha384_hex pin".into(),
            )
        })?;
        let sealed_pcr_branch = meta.sealed_pcr_branch.ok_or_else(|| {
            SealError::InvalidFormat(
                "sealed TPM2 metadata missing required sealed_pcr_branch digest".into(),
            )
        })?;
        let out_private = Private::try_from(meta.private_blob)
            .map_err(|e| SealError::Tpm2(format!("corrupt TPM2B_PRIVATE: {e}")))?;
        let out_public = Public::unmarshall(&meta.public_blob)
            .map_err(|e| SealError::Tpm2(format!("corrupt TPM2B_PUBLIC: {e}")))?;

        let mut ctx = self.connect()?;
        let srk_tmpl = Self::ecc_p256_srk_template()?;
        let primary = ctx
            .execute_with_nullauth_session(|c| {
                c.create_primary(Hierarchy::Owner, srk_tmpl, None, None, None, None)
            })
            .map_err(|e| SealError::Tpm2(format!("SRK create_primary failed: {e}")))?;
        let srk = primary.key_handle;

        let res = (|| -> Result<LockedBuf<32>, SealError> {
            let actual_srk = Self::compute_srk_name_sha384(&mut ctx, srk)?;
            if !ct_eq(actual_srk.as_bytes(), expected_srk.as_bytes()) {
                return Err(SealError::Tpm2(
                    "SRK name digest mismatch (pinned SRK changed)".into(),
                ));
            }
            let verify_key = ctx
                .execute_with_nullauth_session(|c| {
                    c.load_external_public(verify_key_public, Hierarchy::Owner)
                })
                .map_err(|e| SealError::Tpm2(format!("load_external(verify_key) failed: {e}")))?;
            let load_sess = match Self::start_encrypted_session(&mut ctx, srk, SessionType::Hmac) {
                Ok(s) => s,
                Err(e) => {
                    let _ = ctx.flush_context(verify_key.into());
                    return Err(e);
                }
            };
            let load_res =
                ctx.execute_with_session(Some(load_sess), |c| c.load(srk, out_private, out_public));
            let _ = ctx.flush_context(ObjectHandle::from(SessionHandle::from(load_sess)));
            let item = match load_res {
                Ok(h) => h,
                Err(e) => {
                    let _ = ctx.flush_context(verify_key.into());
                    return Err(SealError::Tpm2(format!("TPM2_Load failed: {e}")));
                }
            };
            let sess =
                match Self::start_encrypted_policy_session(&mut ctx, srk, SessionType::Policy) {
                    Ok(s) => s,
                    Err(e) => {
                        let _ = ctx.flush_context(item.into());
                        let _ = ctx.flush_context(verify_key.into());
                        return Err(e);
                    }
                };
            let inner = (|| -> Result<LockedBuf<32>, SealError> {
                build_approved_policy(&mut ctx, sess)?;
                let p_ref = Nonce::try_from(policy_ref)
                    .map_err(|e| SealError::Tpm2(format!("invalid policy_ref: {e}")))?;
                Self::satisfy_policy_authorize(
                    &mut ctx,
                    sess,
                    verify_key,
                    approved_policy,
                    p_ref,
                    signature,
                )?;
                let auth_branch = ctx
                    .policy_get_digest(sess)
                    .map_err(|e| SealError::Tpm2(format!("policy_get_digest: {e}")))?;
                if !ct_eq(auth_branch.value(), recovery_policy_digest) {
                    return Err(SealError::Tpm2(
                        "PolicyAuthorize digest does not match sealed recovery_policy_digest"
                            .into(),
                    ));
                }
                let pcr_branch_digest = Digest::try_from(sealed_pcr_branch.as_slice())
                    .map_err(|e| SealError::Tpm2(format!("invalid sealed_pcr_branch: {e}")))?;
                // Exact branch ordering used during seal_mek(): [sealed_pcr_branch, rec_digest].
                let mut list = DigestList::new();
                list.add(pcr_branch_digest)
                    .map_err(|e| SealError::Tpm2(format!("digest list add: {e}")))?;
                list.add(auth_branch)
                    .map_err(|e| SealError::Tpm2(format!("digest list add: {e}")))?;
                ctx.policy_or(sess, list)
                    .map_err(|e| SealError::Tpm2(format!("policy_or failed: {e}")))?;
                let raw = ctx
                    .execute_with_session(Some(sess.into()), |c| c.unseal(item.into()))
                    .map_err(|e| SealError::Tpm2(format!("TPM2_Unseal failed: {e}")))?;
                let bytes = Zeroizing::new(raw.value().to_vec());
                drop(raw);
                if bytes.len() != 32 {
                    return Err(SealError::Tpm2(format!(
                        "unsealed MEK length {} != 32",
                        bytes.len()
                    )));
                }
                let mut arr = Zeroizing::new([0u8; 32]);
                arr.copy_from_slice(bytes.as_slice());
                let mek = LockedBuf::<32>::from_slice_secret_mem(&arr)?;
                sealed.verify_mek(&mek)?;
                Ok(mek)
            })();
            let _ = ctx.flush_context(ObjectHandle::from(SessionHandle::from(sess)));
            let _ = ctx.flush_context(item.into());
            let _ = ctx.flush_context(verify_key.into());
            inner
        })();
        let _ = ctx.flush_context(srk.into());
        res
    }

    /// Non-destructive smoke check against a live TPM (reads SHA-256 PCRs 0 & 7 and creates +
    /// immediately flushes a transient ECC P-256 SRK without modifying NVRAM).
    pub fn smoke_check(&self) -> Result<Vec<(u32, String)>, SealError> {
        let mut ctx = self.connect()?;
        let (sorted_pcrs, sel) = Self::build_pcr_selection(&[0, 7])?;
        let (_, _, values) = ctx
            .pcr_read(sel)
            .map_err(|e| SealError::Tpm2(format!("pcr_read failed: {e}")))?;
        let mut out = Vec::new();
        for (&p, d) in sorted_pcrs.iter().zip(values.value().iter()) {
            out.push((p, hex::encode(d.value())));
        }
        let srk_tmpl = Self::ecc_p256_srk_template()?;
        let primary = ctx
            .execute_with_nullauth_session(|c| {
                c.create_primary(Hierarchy::Owner, srk_tmpl, None, None, None, None)
            })
            .map_err(|e| SealError::Tpm2(format!("create_primary failed: {e}")))?;
        let _ = ctx.flush_context(primary.key_handle.into());
        Ok(out)
    }
}

impl SealProvider for Tpm2SealProvider {
    fn provider_id(&self) -> &'static str {
        PROVIDER_LINUX_TPM2_V1
    }

    fn seal_mek(
        &self,
        instance_uuid: Uuid,
        mek: &LockedBuf<32>,
    ) -> Result<SealedMekFile, SealError> {
        let mut ctx = self.connect()?;
        let srk_tmpl = Self::ecc_p256_srk_template()?;
        let primary = ctx
            .execute_with_nullauth_session(|c| {
                c.create_primary(Hierarchy::Owner, srk_tmpl, None, None, None, None)
            })
            .map_err(|e| SealError::Tpm2(format!("SRK create_primary failed: {e}")))?;
        let srk = primary.key_handle;

        let res = (|| -> Result<SealedMekFile, SealError> {
            let srk_name_sha384_hex = Self::compute_srk_name_sha384(&mut ctx, srk)?;
            let (policy_digest, pcr_digests_hex, sealed_pcr_branch) =
                Self::compute_policy_digest(&mut ctx, srk, &self.policy_mode)?;

            let obj_attrs = ObjectAttributesBuilder::new()
                .with_fixed_tpm(true)
                .with_fixed_parent(true)
                .with_user_with_auth(false)
                .build()
                .map_err(|e| SealError::Tpm2(format!("sealed attrs: {e}")))?;

            let sealed_pub = PublicBuilder::new()
                .with_public_algorithm(PublicAlgorithm::KeyedHash)
                .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
                .with_object_attributes(obj_attrs)
                .with_auth_policy(policy_digest)
                .with_keyed_hash_parameters(PublicKeyedHashParameters::new(KeyedHashScheme::Null))
                .with_keyed_hash_unique_identifier(Digest::default())
                .build()
                .map_err(|e| SealError::Tpm2(format!("sealed public template: {e}")))?;

            let mek_copy = Zeroizing::new(mek.as_bytes().to_vec());
            let sensitive = SensitiveData::try_from(mek_copy.as_slice())
                .map_err(|e| SealError::Tpm2(format!("sensitive data wrap: {e}")))?;

            // Execute TPM2_Create inside a salted AES-128-CFB HMAC session so the 32-byte MEK
            // is encrypted on the LPC/SPI bus during sealing as well as unsealing.
            let create_sess = Self::start_encrypted_session(&mut ctx, srk, SessionType::Hmac)?;
            let create_res = ctx.execute_with_session(Some(create_sess), |c| {
                c.create(srk, sealed_pub, None, Some(sensitive), None, None)
            });
            let _ = ctx.flush_context(ObjectHandle::from(SessionHandle::from(create_sess)));
            let created =
                create_res.map_err(|e| SealError::Tpm2(format!("TPM2_Create failed: {e}")))?;

            let private_blob = created.out_private.value().to_vec();
            let public_blob = created
                .out_public
                .marshall()
                .map_err(|e| SealError::Tpm2(format!("marshal public: {e}")))?;

            let meta = serde_json::to_vec(&Tpm2SealedMetadata {
                private_blob,
                public_blob,
                policy_mode: self.policy_mode.clone(),
                pcr_digests_hex,
                srk_name_sha384_hex: Some(srk_name_sha384_hex),
                sealed_pcr_branch: Some(sealed_pcr_branch),
            })?;
            let mek_check = SealedMekFile::compute_mek_check(instance_uuid, mek.as_bytes());
            Ok(SealedMekFile {
                magic: SEAL_MAGIC,
                format_version: SEAL_FORMAT_VERSION,
                instance_uuid,
                provider_id: PROVIDER_LINUX_TPM2_V1.to_string(),
                created_at_unix: kms_os::unix_now_secs(),
                provider_metadata: meta,
                ciphertext: Vec::new(),
                mek_check,
                header_mac: [0u8; 48],
            })
        })();

        let _ = ctx.flush_context(srk.into());
        res
    }

    fn unseal_mek(
        &self,
        sealed: &SealedMekFile,
        input: UnsealInput<'_>,
    ) -> Result<LockedBuf<32>, SealError> {
        sealed.validate_header()?;
        if sealed.provider_id != PROVIDER_LINUX_TPM2_V1 {
            return Err(SealError::InvalidFormat("provider_id mismatch".into()));
        }
        if !matches!(input, UnsealInput::Hardware) {
            return Err(SealError::InvalidFormat(
                "expected Hardware unseal input".into(),
            ));
        }
        let meta: Tpm2SealedMetadata = serde_json::from_slice(&sealed.provider_metadata)?;
        let out_private = Private::try_from(meta.private_blob)
            .map_err(|e| SealError::Tpm2(format!("corrupt TPM2B_PRIVATE: {e}")))?;
        let out_public = Public::unmarshall(&meta.public_blob)
            .map_err(|e| SealError::Tpm2(format!("corrupt TPM2B_PUBLIC: {e}")))?;

        let mut ctx = self.connect()?;
        let srk_tmpl = Self::ecc_p256_srk_template()?;
        let primary = ctx
            .execute_with_nullauth_session(|c| {
                c.create_primary(Hierarchy::Owner, srk_tmpl, None, None, None, None)
            })
            .map_err(|e| SealError::Tpm2(format!("SRK create_primary failed: {e}")))?;
        let srk = primary.key_handle;

        let res = (|| -> Result<LockedBuf<32>, SealError> {
            let expected_srk = meta.srk_name_sha384_hex.as_deref().ok_or_else(|| {
                SealError::InvalidFormat(
                    "sealed TPM2 metadata missing required srk_name_sha384_hex pin".into(),
                )
            })?;
            let actual_srk = Self::compute_srk_name_sha384(&mut ctx, srk)?;
            if !ct_eq(actual_srk.as_bytes(), expected_srk.as_bytes()) {
                return Err(SealError::Tpm2(
                    "SRK name digest mismatch (pinned SRK changed)".into(),
                ));
            }

            // Load sealed object inside a salted AES-128-CFB HMAC session.
            let load_sess = Self::start_encrypted_session(&mut ctx, srk, SessionType::Hmac)?;
            let load_res =
                ctx.execute_with_session(Some(load_sess), |c| c.load(srk, out_private, out_public));
            let _ = ctx.flush_context(ObjectHandle::from(SessionHandle::from(load_sess)));
            let item = load_res.map_err(|e| SealError::Tpm2(format!("TPM2_Load failed: {e}")))?;

            let sess =
                match Self::start_encrypted_policy_session(&mut ctx, srk, SessionType::Policy) {
                    Ok(s) => s,
                    Err(e) => {
                        let _ = ctx.flush_context(item.into());
                        return Err(e);
                    }
                };
            let unseal_res = (|| -> Result<LockedBuf<32>, SealError> {
                let pcrs = match &meta.policy_mode {
                    TpmPcrPolicyMode::StrictPcr { pcrs } => pcrs,
                    TpmPcrPolicyMode::CloudPcrOrRecovery { pcrs, .. } => pcrs,
                };
                let (_sorted_pcrs, pcr_sel) = Self::build_pcr_selection(pcrs)?;
                ctx.policy_pcr(sess, Digest::default(), pcr_sel)
                    .map_err(|e| SealError::Tpm2(format!("policy_pcr failed: {e}")))?;
                if let TpmPcrPolicyMode::CloudPcrOrRecovery {
                    recovery_policy_digest,
                    ..
                } = &meta.policy_mode
                {
                    let pcr_branch = ctx
                        .policy_get_digest(sess)
                        .map_err(|e| SealError::Tpm2(format!("policy_get_digest: {e}")))?;
                    let rec_digest = Digest::try_from(recovery_policy_digest.as_slice())
                        .map_err(|e| SealError::Tpm2(format!("invalid recovery digest: {e}")))?;
                    let mut list = DigestList::new();
                    list.add(pcr_branch)
                        .map_err(|e| SealError::Tpm2(format!("digest list add: {e}")))?;
                    list.add(rec_digest)
                        .map_err(|e| SealError::Tpm2(format!("digest list add: {e}")))?;
                    ctx.policy_or(sess, list)
                        .map_err(|e| SealError::Tpm2(format!("policy_or failed: {e}")))?;
                }

                let raw = ctx
                    .execute_with_session(Some(sess.into()), |c| c.unseal(item.into()))
                    .map_err(|e| SealError::Tpm2(format!("TPM2_Unseal failed: {e}")))?;
                let bytes = Zeroizing::new(raw.value().to_vec());
                drop(raw);

                if bytes.len() != 32 {
                    return Err(SealError::Tpm2(format!(
                        "unsealed MEK length {} != 32",
                        bytes.len()
                    )));
                }
                let mut arr = Zeroizing::new([0u8; 32]);
                arr.copy_from_slice(bytes.as_slice());
                let mek = LockedBuf::<32>::from_slice_secret_mem(&arr)?;
                sealed.verify_mek(&mek)?;
                Ok(mek)
            })();

            let _ = ctx.flush_context(ObjectHandle::from(SessionHandle::from(sess)));
            let _ = ctx.flush_context(item.into());
            unseal_res
        })();

        let _ = ctx.flush_context(srk.into());
        res
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kms_core::random_locked;
    use tss_esapi::structures::DigestValues;

    #[test]
    fn empty_pcr_list_rejected_and_sorted_deduped() -> Result<(), SealError> {
        assert!(Tpm2SealProvider::normalize_pcrs(&[]).is_err());
        assert!(Tpm2SealProvider::normalize_pcrs(&[8]).is_err());
        assert_eq!(Tpm2SealProvider::normalize_pcrs(&[7, 0, 7])?, vec![0, 7]);
        Ok(())
    }

    #[test]
    #[ignore = "requires KMS_TPM_TCTI=swtpm:..."]
    fn swtpm_seal_unseal_encrypted_session_and_pcr_extend() -> Result<(), Box<dyn std::error::Error>>
    {
        let _ = std::env::var("KMS_TPM_TCTI")
            .map_err(|_| "KMS_TPM_TCTI must be set when running swtpm test")?;
        let provider = Tpm2SealProvider::new(
            None,
            TpmPcrPolicyMode::StrictPcr {
                pcrs: vec![7, 0, 7],
            },
        );
        let uuid = Uuid::new_v4();
        let mek = random_locked::<32>(true)?;
        let sealed = provider.seal_mek(uuid, &mek)?;
        let unsealed = provider.unseal_mek(&sealed, UnsealInput::Hardware)?;
        assert_eq!(mek.as_bytes(), unsealed.as_bytes());

        // Corrupt 1 byte of TPM2B_PRIVATE -> must fail cleanly without panic
        let mut bad = sealed.clone();
        let mut meta: Tpm2SealedMetadata = serde_json::from_slice(&bad.provider_metadata)?;
        if let Some(b) = meta.private_blob.last_mut() {
            *b ^= 0xFF;
        }
        bad.provider_metadata = serde_json::to_vec(&meta)?;
        assert!(provider.unseal_mek(&bad, UnsealInput::Hardware).is_err());

        // Cloud PolicyOR mode also unseals cleanly via live PCR branch
        let cloud_provider = Tpm2SealProvider::new(
            None,
            TpmPcrPolicyMode::CloudPcrOrRecovery {
                pcrs: vec![7],
                recovery_policy_digest: [0x5Au8; 32],
            },
        );
        let cloud_sealed = cloud_provider.seal_mek(uuid, &mek)?;
        let cloud_unsealed = cloud_provider.unseal_mek(&cloud_sealed, UnsealInput::Hardware)?;
        assert_eq!(mek.as_bytes(), cloud_unsealed.as_bytes());

        // Extend PCR 7 -> unseal must fail with TPM policy mismatch (0x99d)
        let mut ctx = provider.connect()?;
        let mut vals = DigestValues::new();
        vals.set(
            HashingAlgorithm::Sha256,
            Digest::try_from([0xAAu8; 32].as_slice())?,
        );
        ctx.execute_with_nullauth_session(|c| {
            c.pcr_extend(tss_esapi::handles::PcrHandle::Pcr7, vals)
        })?;
        let pcr_err = provider.unseal_mek(&sealed, UnsealInput::Hardware);
        let err_str = format!(
            "{}",
            pcr_err
                .err()
                .ok_or("expected policy error after pcr_extend")?
        );
        assert!(
            err_str.contains("policy")
                || err_str.contains("99d")
                || err_str.contains("TPM2_Unseal"),
            "unexpected error after pcr_extend: {err_str}"
        );
        Ok(())
    }

    #[test]
    #[ignore = "requires KMS_TPM_TCTI=swtpm:..."]
    fn swtpm_policy_authorize_recovery_after_pcr_change() -> Result<(), Box<dyn std::error::Error>>
    {
        use tss_esapi::interface_types::algorithm::SignatureSchemeAlgorithm;
        use tss_esapi::structures::{EccScheme, HashScheme, SignatureScheme};

        let _ = std::env::var("KMS_TPM_TCTI")
            .map_err(|_| "KMS_TPM_TCTI must be set when running swtpm test")?;
        let provider = Tpm2SealProvider::new(None, TpmPcrPolicyMode::StrictPcr { pcrs: vec![7] });
        let mut ctx = provider.connect()?;

        // Create an ECC P-256 authority signing key inside the TPM (simulates offline signing authority)
        let auth_attrs = ObjectAttributesBuilder::new()
            .with_fixed_tpm(true)
            .with_fixed_parent(true)
            .with_sensitive_data_origin(true)
            .with_user_with_auth(true)
            .with_sign_encrypt(true)
            .build()?;
        let auth_ecc = PublicEccParametersBuilder::new()
            .with_symmetric(SymmetricDefinitionObject::Null)
            .with_ecc_scheme(EccScheme::EcDsa(HashScheme::new(HashingAlgorithm::Sha256)))
            .with_curve(EccCurve::NistP256)
            .with_key_derivation_function_scheme(
                tss_esapi::structures::KeyDerivationFunctionScheme::Null,
            )
            .with_is_signing_key(true)
            .with_is_decryption_key(false)
            .with_restricted(false)
            .build()?;
        let auth_tmpl = PublicBuilder::new()
            .with_public_algorithm(PublicAlgorithm::Ecc)
            .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
            .with_object_attributes(auth_attrs)
            .with_ecc_parameters(auth_ecc)
            .with_ecc_unique_identifier(EccPoint::new(
                EccParameter::default(),
                EccParameter::default(),
            ))
            .build()?;
        let auth_primary = ctx.execute_with_nullauth_session(|c| {
            c.create_primary(Hierarchy::Owner, auth_tmpl, None, None, None, None)
        })?;
        let auth_key = auth_primary.key_handle;
        let auth_pub = auth_primary.out_public;
        let auth_name = ctx.tr_get_name(auth_key.into())?;

        let policy_ref = b"rust-kms-azure-vtpm-v1";
        let rec_digest = provider.compute_policy_authorize_digest(&auth_name, policy_ref)?;

        let cloud_provider = Tpm2SealProvider::new(
            None,
            TpmPcrPolicyMode::CloudPcrOrRecovery {
                pcrs: vec![7],
                recovery_policy_digest: rec_digest,
            },
        );
        let uuid = Uuid::new_v4();
        let mek = random_locked::<32>(true)?;
        let sealed = cloud_provider.seal_mek(uuid, &mek)?;

        // Simulate firmware update extending PCR 7 -> normal unseal fails
        let mut vals = DigestValues::new();
        vals.set(
            HashingAlgorithm::Sha256,
            Digest::try_from([0x55u8; 32].as_slice())?,
        );
        ctx.execute_with_nullauth_session(|c| {
            c.pcr_extend(tss_esapi::handles::PcrHandle::Pcr7, vals)
        })?;
        assert!(
            cloud_provider
                .unseal_mek(&sealed, UnsealInput::Hardware)
                .is_err()
        );

        // Compute newly approved policy digest for the updated PCR 7
        let (_, pcr_sel) = Tpm2SealProvider::build_pcr_selection(&[7])?;
        let trial_opt = ctx.start_auth_session(
            None,
            None,
            None,
            SessionType::Trial,
            SymmetricDefinition::Null,
            HashingAlgorithm::Sha256,
        )?;
        let trial = PolicySession::try_from(trial_opt.ok_or("no trial session")?)?;
        ctx.policy_pcr(trial, Digest::default(), pcr_sel.clone())?;
        let approved_policy = ctx.policy_get_digest(trial)?;
        let _ = ctx.flush_context(ObjectHandle::from(SessionHandle::from(trial)));

        // Sign aHash = SHA-256(approved_policy || policy_ref) with the authority key
        let a_hash = Tpm2SealProvider::policy_authorize_ahash(approved_policy.value(), policy_ref);
        let a_hash_digest = Digest::try_from(a_hash.as_slice())?;
        let validation = tss_esapi::structures::HashcheckTicket::try_from(
            tss_esapi::tss2_esys::TPMT_TK_HASHCHECK {
                tag: tss_esapi::constants::tss::TPM2_ST_HASHCHECK,
                hierarchy: tss_esapi::constants::tss::TPM2_RH_NULL,
                digest: tss_esapi::tss2_esys::TPM2B_DIGEST::default(),
            },
        )?;
        let sig = ctx.execute_with_nullauth_session(|c| {
            c.sign(
                auth_key,
                a_hash_digest,
                SignatureScheme::EcDsa {
                    hash_scheme: HashScheme::new(HashingAlgorithm::Sha256),
                },
                validation,
            )
        })?;
        let _ = SignatureSchemeAlgorithm::EcDsa;
        let _ = ctx.flush_context(auth_key.into());
        drop(ctx);

        // Recover MEK via signed PolicyAuthorize branch!
        let recovered = cloud_provider.unseal_with_authorized_policy(
            &sealed,
            auth_pub,
            approved_policy,
            policy_ref,
            sig,
            |c, sess| {
                c.policy_pcr(sess, Digest::default(), pcr_sel)
                    .map_err(|e| SealError::Tpm2(format!("approved policy_pcr failed: {e}")))
            },
        )?;
        assert_eq!(mek.as_bytes(), recovered.as_bytes());
        Ok(())
    }

    #[test]
    #[ignore = "requires live /dev/tpmrm0 hardware or vTPM"]
    fn live_tpm_smoke() -> Result<(), Box<dyn std::error::Error>> {
        let provider = Tpm2SealProvider::new(
            Some("device:/dev/tpmrm0".to_string()),
            TpmPcrPolicyMode::CloudPcrOrRecovery {
                pcrs: vec![7],
                recovery_policy_digest: [0u8; 32],
            },
        );
        let pcrs = provider.smoke_check()?;
        assert_eq!(pcrs.len(), 2);
        Ok(())
    }
}
