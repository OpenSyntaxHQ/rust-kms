//! Explicit serde helpers for `Zeroizing<Vec<u8>>` serializing secret byte buffers as canonical
//! RFC 4648 Base64 strings (never JSON integer arrays) and zeroizing temporary decode buffers.

use std::fmt;
use std::io::{self, Read, Write};

use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

use crate::envelope::{
    MAX_CIPHERTEXT_LEN, MAX_ENCRYPTION_CONTEXT_BYTES, MAX_ENVELOPE_BASE64_BYTES,
};
use crate::hpke::{HPKE_MAX_PSK_ID_LEN, HPKE_MAX_PSK_LEN};

const B64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
pub const MAX_RPC_REQUEST_BYTES: usize = 256 * 1024;
pub const MAX_RPC_RESPONSE_BYTES: usize = 1024 * 1024;
const JSON_CONTEXT_BYTES: usize = 6 * MAX_ENCRYPTION_CONTEXT_BYTES;
// Covers JSON field syntax, a canonical key reference and whitespace.
const JSON_ENVELOPE_FIELDS_BYTES: usize = 1024;
pub const MAX_RPC_ENVELOPE_REQUEST_BYTES: usize =
    MAX_ENVELOPE_BASE64_BYTES + 2 * JSON_CONTEXT_BYTES + JSON_ENVELOPE_FIELDS_BYTES;
// Every character of a JSON string can occupy six bytes when sent as \uXXXX.
const JSON_ESCAPED_ENVELOPE_BYTES: usize = 6 * MAX_ENVELOPE_BASE64_BYTES;
const JSON_ESCAPED_PSK_BYTES: usize =
    6 * (HPKE_MAX_PSK_LEN.div_ceil(3) + HPKE_MAX_PSK_ID_LEN.div_ceil(3)) * 4;
pub const MAX_RPC_REQUEST_BODY_BYTES: usize = JSON_ESCAPED_ENVELOPE_BYTES
    + JSON_ESCAPED_PSK_BYTES
    + JSON_CONTEXT_BYTES
    + JSON_ENVELOPE_FIELDS_BYTES;

/// The JSON envelope routes have room for their Base64 payload and escaped contexts.
pub fn rpc_request_body_limit(path: &str) -> usize {
    match path {
        "/v1/encrypt" => {
            MAX_CIPHERTEXT_LEN.div_ceil(3) * 4 + JSON_CONTEXT_BYTES + JSON_ENVELOPE_FIELDS_BYTES
        }
        "/v1/decrypt" => {
            MAX_ENVELOPE_BASE64_BYTES + JSON_CONTEXT_BYTES + JSON_ENVELOPE_FIELDS_BYTES
        }
        "/v1/re-encrypt" => MAX_RPC_ENVELOPE_REQUEST_BYTES,
        "/v1/hpke-open" => MAX_RPC_REQUEST_BODY_BYTES,
        "/v1/rotate" => JSON_ESCAPED_ENVELOPE_BYTES + JSON_ENVELOPE_FIELDS_BYTES,
        "/v1/generate-data-key" => JSON_CONTEXT_BYTES + JSON_ENVELOPE_FIELDS_BYTES,
        _ => MAX_RPC_REQUEST_BYTES,
    }
}

fn b64_encode_zeroizing(input: &[u8]) -> Zeroizing<String> {
    let cap = input.len().div_ceil(3) * 4;
    let mut out = Zeroizing::new(String::with_capacity(cap));
    let mut i = 0;
    while i < input.len() {
        let b0 = u32::from(input[i]);
        let b1 = if i + 1 < input.len() {
            u32::from(input[i + 1])
        } else {
            0
        };
        let b2 = if i + 2 < input.len() {
            u32::from(input[i + 2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_ALPHABET[((triple >> 18) & 0x3F) as usize] as char);
        out.push(B64_ALPHABET[((triple >> 12) & 0x3F) as usize] as char);
        if i + 1 < input.len() {
            out.push(B64_ALPHABET[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if i + 2 < input.len() {
            out.push(B64_ALPHABET[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        i += 3;
    }
    out
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

pub fn b64_decode_zeroizing(input: &str) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    let bytes = input.as_bytes();
    if bytes.is_empty() {
        return Ok(Zeroizing::new(Vec::new()));
    }
    if !bytes.len().is_multiple_of(4) {
        return Err("invalid base64 length");
    }
    let out_cap = (bytes.len() / 4) * 3;
    let mut out = Zeroizing::new(Vec::with_capacity(out_cap));
    let mut i = 0;
    while i < bytes.len() {
        let c0 = b64_val(bytes[i]).ok_or("invalid base64 character")?;
        let c1 = b64_val(bytes[i + 1]).ok_or("invalid base64 character")?;
        let is_last = i + 4 == bytes.len();
        let b2 = bytes[i + 2];
        let b3 = bytes[i + 3];

        if b2 == b'=' {
            if !is_last || b3 != b'=' || (c1 & 0x0F) != 0 {
                return Err("non-canonical base64 padding");
            }
            out.push((c0 << 2) | (c1 >> 4));
        } else if b3 == b'=' {
            if !is_last {
                return Err("non-canonical base64 padding");
            }
            let c2 = b64_val(b2).ok_or("invalid base64 character")?;
            if (c2 & 0x03) != 0 {
                return Err("non-canonical base64 padding");
            }
            out.push((c0 << 2) | (c1 >> 4));
            out.push((c1 << 4) | (c2 >> 2));
        } else {
            let c2 = b64_val(b2).ok_or("invalid base64 character")?;
            let c3 = b64_val(b3).ok_or("invalid base64 character")?;
            out.push((c0 << 2) | (c1 >> 4));
            out.push((c1 << 4) | (c2 >> 2));
            out.push((c2 << 6) | c3);
        }
        i += 4;
    }
    Ok(out)
}

struct Base64ZeroizingVisitor;

impl Visitor<'_> for Base64ZeroizingVisitor {
    type Value = Zeroizing<Vec<u8>>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a canonical base64-encoded string")
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        b64_decode_zeroizing(v).map_err(E::custom)
    }

    fn visit_string<E>(self, v: String) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        let guarded = Zeroizing::new(v);
        b64_decode_zeroizing(guarded.as_str()).map_err(E::custom)
    }
}

pub fn serialize<S>(val: &Zeroizing<Vec<u8>>, s: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    let encoded = b64_encode_zeroizing(val.as_slice());
    s.serialize_str(encoded.as_str())
}

pub fn deserialize<'de, D>(d: D) -> Result<Zeroizing<Vec<u8>>, D::Error>
where
    D: Deserializer<'de>,
{
    d.deserialize_str(Base64ZeroizingVisitor)
}

/// Serializes borrowed bytes without leaving an unguarded Base64 string.
pub struct Base64Ref<'a>(pub &'a [u8]);

impl fmt::Debug for Base64Ref<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Base64Ref([REDACTED])")
    }
}

impl Serialize for Base64Ref<'_> {
    fn serialize<S>(&self, s: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let encoded = b64_encode_zeroizing(self.0);
        s.serialize_str(encoded.as_str())
    }
}

/// Text that remains guarded even when a subsequent field fails deserialization.
#[derive(Debug)]
pub struct SecretText(Zeroizing<String>);

impl SecretText {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn into_inner(self) -> Zeroizing<String> {
        self.0
    }

    pub fn decode_base64(self) -> Result<Zeroizing<Vec<u8>>, &'static str> {
        b64_decode_zeroizing(self.as_str())
    }
}

impl From<Zeroizing<String>> for SecretText {
    fn from(value: Zeroizing<String>) -> Self {
        Self(value)
    }
}

impl AsRef<[u8]> for SecretText {
    fn as_ref(&self) -> &[u8] {
        self.as_str().as_bytes()
    }
}

impl<'de> Deserialize<'de> for SecretText {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d).map(Zeroizing::new).map(Self)
    }
}

/// Bounded owner for serialized or collected bytes. Growth drops and wipes the
/// previous allocation before reusing the buffer.
#[derive(Debug)]
pub struct SecretBuffer {
    bytes: Zeroizing<Vec<u8>>,
    limit: usize,
}

impl SecretBuffer {
    pub fn new(limit: usize) -> Self {
        Self {
            bytes: Zeroizing::new(Vec::new()),
            limit,
        }
    }

    pub fn append(&mut self, input: &[u8]) -> io::Result<()> {
        let len = self.bytes.len().saturating_add(input.len());
        if len > self.limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "size limit exceeded",
            ));
        }
        if len > self.bytes.capacity() {
            let capacity = len
                .max(self.bytes.capacity().saturating_mul(2))
                .min(self.limit);
            let mut next = Zeroizing::new(Vec::with_capacity(capacity));
            next.extend_from_slice(&self.bytes);
            self.bytes = next;
        }
        self.bytes.extend_from_slice(input);
        Ok(())
    }

    pub fn read_from(mut reader: impl Read, limit: usize) -> io::Result<Self> {
        let mut out = Self::new(limit);
        let mut chunk = Zeroizing::new([0u8; 8192]);
        loop {
            let capacity = (limit - out.bytes.len()).saturating_add(1).min(chunk.len());
            match reader.read(&mut chunk[..capacity]) {
                Ok(0) => return Ok(out),
                Ok(len) => out.append(&chunk[..len])?,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                Err(err) => return Err(err),
            }
        }
    }

    pub fn into_inner(self) -> Zeroizing<Vec<u8>> {
        self.bytes
    }
}

impl AsRef<[u8]> for SecretBuffer {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl Write for SecretBuffer {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        self.append(input)?;
        Ok(input.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct OptBase64ZeroizingVisitor;

impl<'de> Visitor<'de> for OptBase64ZeroizingVisitor {
    type Value = Option<Zeroizing<Vec<u8>>>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("null or a canonical base64-encoded string")
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_some<D>(self, d: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        d.deserialize_str(Base64ZeroizingVisitor).map(Some)
    }
}

pub mod opt {
    use super::*;

    pub fn serialize<S>(val: &Option<Zeroizing<Vec<u8>>>, s: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match val {
            Some(inner) => s.serialize_some(&Base64Ref(inner.as_slice())),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D>(d: D) -> Result<Option<Zeroizing<Vec<u8>>>, D::Error>
    where
        D: Deserializer<'de>,
    {
        d.deserialize_option(OptBase64ZeroizingVisitor)
    }
}

/// Serde helper for fixed 48-byte SHA-384 / HMAC-SHA-384 arrays.
pub mod bytes48 {
    use super::*;

    pub fn serialize<S>(val: &[u8; 48], s: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        val.as_slice().serialize(s)
    }

    pub fn deserialize<'de, D>(d: D) -> Result<[u8; 48], D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = Vec::<u8>::deserialize(d)?;
        raw.try_into()
            .map_err(|_| serde::de::Error::custom("expected 48 bytes"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guarded_representations_and_bounded_growth() -> Result<(), Box<dyn std::error::Error>> {
        let token: SecretText = serde_json::from_str(r#""test marker""#)?;
        let binary = Base64Ref(token.as_ref());
        let expected = br#"{"a":"test marker"}"#;
        let mut body = SecretBuffer::new(expected.len());
        body.write_all(b"{\"a\":")?;
        serde_json::to_writer(&mut body, token.as_str())?;
        body.write_all(b"}")?;
        assert!(body.write_all(b"overflow").is_err());
        assert_eq!(body.as_ref(), expected);
        assert!(!format!("{token:?} {binary:?} {body:?}").contains("test marker"));
        assert_eq!(
            b64_decode_zeroizing(&b64_encode_zeroizing(binary.0))?.as_slice(),
            b"test marker"
        );
        assert!(b64_decode_zeroizing("dGVz!!!!").is_err());
        Ok(())
    }
}
