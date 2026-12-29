use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use kms_core::{
    AEAD_NONCE_LEN, aes256_gcm_open_raw, aes256_gcm_seal_raw, fill_random, hkdf_sha384_locked,
};
use kms_store::KmsStore;
use zeroize::Zeroizing;

use super::{ApiError, MAX_RPC_RESPONSE_BYTES, Response, secret_response};

use serde::Serialize;
use serde_json::Value;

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

    pub fn position<const N: usize>(
        &self,
        token: Option<&str>,
    ) -> Result<Option<[u8; N]>, ApiError> {
        token
            .map(|token| {
                self.decode(token)?
                    .as_slice()
                    .try_into()
                    .map_err(|_| ApiError::bad_request("invalid collection cursor"))
            })
            .transpose()
    }
}

/// Counts the encoded envelope, separators, items and continuation before writing a response.
pub(super) fn bounded_page<T: Serialize, const N: usize>(
    cursor: &Cursor<'_>,
    mut body: Value,
    array: &str,
    rows: Vec<T>,
    next: Option<[u8; N]>,
    position: impl Fn(&T) -> [u8; N],
) -> Result<Response, ApiError> {
    let serialization_error = |_| ApiError::internal("could not serialize collection");
    let mut bytes = serde_json::to_vec(&body)
        .map_err(serialization_error)?
        .len();
    // The initial body contains a four-byte null. A cursor is a quoted base64url
    // token containing the nonce, position and authentication tag.
    let cursor_bytes = (4 * (AEAD_NONCE_LEN + N + 16)).div_ceil(3) + 2 - 4;
    let items = body
        .pointer_mut(array)
        .and_then(Value::as_array_mut)
        .ok_or_else(|| ApiError::internal("collection reply array missing"))?;
    let mut last = None;
    let mut continuation = next;
    let total = rows.len();
    for (index, row) in rows.into_iter().enumerate() {
        let value = serde_json::to_value(&row).map_err(serialization_error)?;
        let size = serde_json::to_vec(&value)
            .map_err(serialization_error)?
            .len();
        let new_size = bytes
            .saturating_add(size)
            .saturating_add(usize::from(index != 0));
        let extra = if next.is_some() || index + 1 < total {
            cursor_bytes
        } else {
            0
        };
        if new_size.saturating_add(extra) >= MAX_RPC_RESPONSE_BYTES {
            continuation = Some(last.ok_or_else(|| {
                ApiError::internal("collection entry exceeds response size limit")
            })?);
            break;
        }
        bytes = new_size;
        items.push(value);
        last = Some(position(&row));
    }
    body["next_cursor"] = Value::from(
        continuation
            .map(|point| cursor.encode(&point))
            .transpose()?,
    );
    secret_response(&body)
}
