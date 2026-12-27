use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use kms_core::{
    AEAD_NONCE_LEN, aes256_gcm_open_raw, aes256_gcm_seal_raw, fill_random, hkdf_sha384_locked,
};
use kms_store::KmsStore;
use zeroize::Zeroizing;

use super::ApiError;

const MAX_PAGE_SIZE: usize = 128;
const DEFAULT_PAGE_SIZE: usize = 64;
const MAX_CURSOR_LEN: usize = 192;

pub(super) fn page_size(requested: Option<usize>) -> Result<usize, ApiError> {
    let size = requested.unwrap_or(DEFAULT_PAGE_SIZE);
    if !(1..=MAX_PAGE_SIZE).contains(&size) {
        return Err(ApiError::bad_request("page_size must be between 1 and 128"));
    }
    Ok(size)
}

/// Scoped to the collection, caller, search and authenticated restore generation.
/// The position can reference a row the caller's current policy does not disclose.
pub(super) struct Cursor<'a> {
    pub store: &'a KmsStore,
    pub action: &'static str,
    pub principal: &'a str,
    pub search: Option<&'a str>,
}

impl Cursor<'_> {
    fn key(&self) -> Result<kms_os::LockedBuf<32>, ApiError> {
        hkdf_sha384_locked(
            self.store.subkeys().store_aead_key.as_bytes(),
            self.store.approval_generation().as_bytes(),
            b"rust-kms-collection-cursor-v1",
            true,
        )
        .map_err(|_| ApiError::internal("collection cursor unavailable"))
    }

    fn context(&self) -> Result<Vec<u8>, ApiError> {
        serde_json::to_vec(&(self.action, self.principal, self.search))
            .map_err(|_| ApiError::internal("collection cursor context unavailable"))
    }

    pub fn encode(&self, position: &[u8]) -> Result<String, ApiError> {
        let key = self.key()?;
        let mut nonce = [0; AEAD_NONCE_LEN];
        fill_random(&mut nonce).map_err(|_| ApiError::internal("collection cursor unavailable"))?;
        let sealed = aes256_gcm_seal_raw(key.as_bytes(), &nonce, &self.context()?, position)
            .map_err(|_| ApiError::internal("collection cursor unavailable"))?;
        let mut bytes = nonce.to_vec();
        bytes.extend_from_slice(&sealed);
        Ok(URL_SAFE_NO_PAD.encode(bytes))
    }

    pub fn decode(&self, cursor: &str) -> Result<Zeroizing<Vec<u8>>, ApiError> {
        let invalid = || ApiError::bad_request("invalid collection cursor");
        if cursor.len() > MAX_CURSOR_LEN {
            return Err(invalid());
        }
        let bytes = URL_SAFE_NO_PAD.decode(cursor).map_err(|_| invalid())?;
        let (nonce, ciphertext) = bytes.split_at_checked(AEAD_NONCE_LEN).ok_or_else(invalid)?;
        let nonce = nonce.try_into().map_err(|_| invalid())?;
        aes256_gcm_open_raw(self.key()?.as_bytes(), nonce, &self.context()?, ciphertext)
            .map_err(|_| invalid())
    }
}
