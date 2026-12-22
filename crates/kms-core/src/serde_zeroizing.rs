//! Explicit serde helpers for `Zeroizing<Vec<u8>>` serializing secret byte buffers as canonical
//! RFC 4648 Base64 strings (never JSON integer arrays) and zeroizing temporary decode buffers.

use std::fmt;

use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

const B64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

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

fn b64_decode_zeroizing(input: &str) -> Result<Zeroizing<Vec<u8>>, &'static str> {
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

struct Base64Ref<'a>(&'a [u8]);

impl Serialize for Base64Ref<'_> {
    fn serialize<S>(&self, s: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let encoded = b64_encode_zeroizing(self.0);
        s.serialize_str(encoded.as_str())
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
