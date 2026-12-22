use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value};
use tracing::field::{Field, Visit};
use tracing::{Event, Subscriber};
use tracing_subscriber::fmt::format::Writer;
use tracing_subscriber::fmt::{FmtContext, FormatEvent, FormatFields, FormattedFields};
use tracing_subscriber::registry::LookupSpan;

/// Field-name fragments that always force value redaction.
const SENSITIVE_FIELD_SUBSTRINGS: &[&str] = &[
    "secret",
    "token",
    "password",
    "passphrase",
    "passwd",
    "pwd",
    "pin",
    "otp",
    "totp",
    "mfa",
    "nonce",
    "salt",
    "apikey",
    "api-key",
    "privkey",
    "cek",
    "seed",
    "key_bytes",
    "plaintext",
    "share",
    "authorization",
    "private_key",
    "dek",
    "mek",
    "psk",
    "ikm",
    "prk",
    "kek",
    "api_key",
    "credential",
    "hmac_key",
    "signing_key",
    "wrapping_key",
    "cookie",
    "jwt",
    "master_key",
    "root_key",
    "shamir",
    "bearer",
    "raw_key",
    "key_material",
    "priv_key",
    "derived_key",
    "kdf_out",
    "session",
];

/// Exact field names permitted to carry format-validated hex digests or UUIDs.
const ALLOWLISTED_FIELDS: &[&str] = &[
    "audit_hash",
    "prev_hash",
    "entry_hash",
    "audit_tip_hash",
    "key_uuid",
    "instance_uuid",
    "trace_id",
    "spki_sha384",
    "sha384_prefix",
    "ciphertext_hash",
];

/// Returns `true` if a field name is sensitive and its value must always be redacted.
pub fn is_sensitive_field_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    SENSITIVE_FIELD_SUBSTRINGS
        .iter()
        .any(|needle| lower.contains(needle))
}

/// Formats `ts` as an RFC 3339 UTC timestamp with millisecond precision (`YYYY-MM-DDTHH:MM:SS.mmmZ`).
pub fn format_rfc3339_utc(ts: SystemTime) -> String {
    let dur = ts.duration_since(UNIX_EPOCH).unwrap_or_default();
    let total_secs = dur.as_secs();
    let millis = dur.subsec_millis();
    let days = (total_secs / 86_400) as i64;
    let secs_of_day = total_secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

/// Howard Hinnant's civil-from-days algorithm converting UNIX epoch days into `(year, month, day)`.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year, m as u32, d as u32)
}

/// Scrubs contiguous high-entropy hex (`>= 64` chars) and Base64/Base64url (`>= 43` chars) runs.
///
/// Directly mitigates accidental or malicious encoded-secret exfiltration via structured logs
/// (cf. HashiCorp `HCSEC-2026-64`, Dec 2026). Does not skip homogeneous high-length tokens
/// (e.g. all-digit or all-letter runs), while keeping short words and lowercase absolute Unix
/// paths intact.
pub fn scrub_entropy(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        let ch = bytes[i];
        if is_b64_token_byte(ch) {
            let start = i;
            let mut all_hex = ch.is_ascii_hexdigit();
            let mut slash_count = usize::from(ch == b'/');
            let mut has_upper = ch.is_ascii_uppercase();
            let mut has_plus_or_eq = matches!(ch, b'+' | b'=');
            while i < bytes.len() && is_b64_token_byte(bytes[i]) {
                let b = bytes[i];
                // Treat `=` followed by a non-`=` token byte as a `key=value` separator so
                // prefixes like `p=/var/...` do not defeat path detection or hide field names.
                if b == b'='
                    && let Some(&next) = bytes.get(i + 1)
                    && is_b64_token_byte(next)
                    && next != b'='
                {
                    break;
                }
                all_hex &= b.is_ascii_hexdigit();
                slash_count += usize::from(b == b'/');
                has_upper |= b.is_ascii_uppercase();
                has_plus_or_eq |= matches!(b, b'+' | b'=');
                i += 1;
            }
            let len = i - start;
            let token = &input[start..i];
            let is_unix_path =
                bytes[start] == b'/' && slash_count >= 2 && !has_upper && !has_plus_or_eq;
            let path_has_secret_segment = is_unix_path && {
                let mut hex_segs = 0usize;
                let bad_seg = token.split('/').any(|seg| {
                    let is_hex = !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_hexdigit());
                    if is_hex && seg.len() >= 16 {
                        hex_segs += 1;
                    }
                    seg.len() >= 43 || (is_hex && seg.len() >= 32)
                });
                bad_seg || hex_segs >= 2
            };
            let looks_like_hex_secret = all_hex && len >= 64;
            let looks_like_b64_secret = len >= 43 && !is_unix_path;
            if looks_like_hex_secret || looks_like_b64_secret || path_has_secret_segment {
                out.push_str("[SCRUBBED_ENTROPY]");
            } else {
                out.push_str(token);
            }
            if i < bytes.len() && bytes[i] == b'=' {
                out.push('=');
                i += 1;
            }
        } else {
            // SEC-12: scrub raw Debug byte-array dumps such as `[142, 19, 251, ...]` (>= 16 numbers).
            if ch == b'[' {
                let mut j = i + 1;
                let mut count = 0usize;
                let mut num_len = 0usize;
                let mut valid_arr = true;
                while j < bytes.len() {
                    let b = bytes[j];
                    if b.is_ascii_digit() {
                        num_len += 1;
                        if num_len > 3 {
                            valid_arr = false;
                            break;
                        }
                    } else if b == b',' {
                        if num_len == 0 {
                            valid_arr = false;
                            break;
                        }
                        count += 1;
                        num_len = 0;
                    } else if b.is_ascii_whitespace() {
                        // allow spacing after commas
                    } else if b == b']' {
                        if num_len > 0 {
                            count += 1;
                        }
                        break;
                    } else {
                        valid_arr = false;
                        break;
                    }
                    j += 1;
                }
                if valid_arr && j < bytes.len() && bytes[j] == b']' && count >= 16 {
                    out.push_str("[SCRUBBED_BYTES]");
                    i = j + 1;
                    continue;
                }
            }
            let ch_str = input[i..].chars().next();
            if let Some(c) = ch_str {
                out.push(c);
                i += c.len_utf8();
            } else {
                break;
            }
        }
    }
    out
}

fn is_uuid_shape(v: &str) -> bool {
    let b = v.as_bytes();
    if b.len() != 36 {
        return false;
    }
    for (idx, &ch) in b.iter().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            if ch != b'-' {
                return false;
            }
        } else if !ch.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

fn is_allowlisted_value_valid(field: &str, value: &str) -> bool {
    match field {
        "audit_hash" | "prev_hash" | "entry_hash" | "audit_tip_hash" | "spki_sha384"
        | "ciphertext_hash" => {
            value.len() == 96
                && value
                    .bytes()
                    .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
        }
        "key_uuid" | "instance_uuid" => is_uuid_shape(value),
        "sha384_prefix" => {
            !value.is_empty() && value.len() <= 16 && value.bytes().all(|b| b.is_ascii_hexdigit())
        }
        "trace_id" => {
            if is_uuid_shape(value) {
                return true;
            }
            !value.is_empty()
                && value.len() <= 128
                && value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
                && scrub_entropy(value) == value
        }
        _ => false,
    }
}

/// Scrubs a single field value according to field-name sensitivity, allowlist format validation,
/// and high-entropy token scrubbing rules.
pub fn scrub_field_value(field: &str, value: &str) -> String {
    if is_sensitive_field_name(field) {
        return "[REDACTED]".to_string();
    }
    let clean = strip_ansi(value);
    if ALLOWLISTED_FIELDS.contains(&field) {
        return if is_allowlisted_value_valid(field, &clean) {
            clean
        } else {
            "[REDACTED]".to_string()
        };
    }
    scrub_entropy(&clean)
}

fn is_b64_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'_' | b'-')
}

/// Strips bounded CSI (`\x1b[...`) and OSC (`\x1b]...`) ANSI escape sequences without allowing
/// an unterminated escape sequence to swallow the remainder of the log line.
fn strip_ansi(input: &str) -> String {
    const MAX_CSI_LEN: usize = 64;
    const MAX_OSC_LEN: usize = 256;

    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == 0x1b && i + 1 < bytes.len() {
            match bytes[i + 1] {
                b'[' => {
                    let mut j = i + 2;
                    let limit = (j + MAX_CSI_LEN).min(bytes.len());
                    let mut terminated = false;
                    while j < limit {
                        let b = bytes[j];
                        if (0x40..=0x7e).contains(&b) {
                            j += 1;
                            terminated = true;
                            break;
                        }
                        if !(0x20..=0x3f).contains(&b) {
                            break;
                        }
                        j += 1;
                    }
                    if terminated {
                        i = j;
                        continue;
                    }
                    // Unterminated CSI: drop ESC only so remainder stays visible and scrubbed.
                    i += 1;
                    continue;
                }
                b']' => {
                    let mut j = i + 2;
                    let limit = (j + MAX_OSC_LEN).min(bytes.len());
                    let mut terminated = false;
                    while j < limit {
                        if bytes[j] == 0x07 {
                            j += 1;
                            terminated = true;
                            break;
                        }
                        if bytes[j] == 0x1b && j + 1 < bytes.len() && bytes[j + 1] == b'\\' {
                            j += 2;
                            terminated = true;
                            break;
                        }
                        j += 1;
                    }
                    if terminated {
                        i = j;
                        continue;
                    }
                    i += 1;
                    continue;
                }
                b'P' | b'^' | b'_' => {
                    // DCS / PM / APC: skip until ST (ESC \) or bounded cap.
                    let mut j = i + 2;
                    let limit = (j + MAX_OSC_LEN).min(bytes.len());
                    let mut terminated = false;
                    while j < limit {
                        if bytes[j] == 0x1b && j + 1 < bytes.len() && bytes[j + 1] == b'\\' {
                            j += 2;
                            terminated = true;
                            break;
                        }
                        j += 1;
                    }
                    if terminated {
                        i = j;
                        continue;
                    }
                    i += 1;
                    continue;
                }
                b'(' | b')' | b'*' | b'+' if i + 2 < bytes.len() => {
                    // 3-byte charset designation ESC sequences (e.g. `\x1b(B`).
                    i += 3;
                    continue;
                }
                0x40..=0x7e => {
                    // 2-byte ESC sequence (e.g. `\x1bM`).
                    i += 2;
                    continue;
                }
                _ => {}
            }
        }
        if let Some(ch) = input[i..].chars().next() {
            // Strip 8-bit C1 controls and zero-width / bidi format characters used to split tokens.
            let is_c1 = matches!(ch, '\u{0080}'..='\u{009f}');
            let is_zw_or_bidi = matches!(
                ch,
                '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}'
            );
            if !is_c1 && !is_zw_or_bidi {
                out.push(ch);
            }
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

/// Tokenizes `FormattedFields` keeping quoted multi-word values attached to their `key=` field.
fn scrub_span_fields_str(raw: &str) -> String {
    let clean = strip_ansi(raw);
    let chars: Vec<char> = clean.chars().collect();
    let mut parts = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        while i < chars.len() && chars[i].is_whitespace() {
            i += 1;
        }
        if i >= chars.len() {
            break;
        }
        let mut token = String::new();
        let mut in_quotes = false;
        while i < chars.len() {
            let c = chars[i];
            if c == '"' {
                in_quotes = !in_quotes;
                token.push(c);
                i += 1;
                continue;
            }
            if in_quotes && c == '\\' && i + 1 < chars.len() {
                token.push(c);
                token.push(chars[i + 1]);
                i += 2;
                continue;
            }
            if !in_quotes && c.is_whitespace() {
                break;
            }
            token.push(c);
            i += 1;
        }
        if let Some((k, v)) = token.split_once('=') {
            let trimmed_v = v
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .unwrap_or(v);
            let clean_v = scrub_field_value(k, trimmed_v);
            parts.push(format!("{k}={clean_v}"));
        } else {
            parts.push(scrub_entropy(&token));
        }
    }
    parts.join(" ")
}

struct JsonScrubVisitor {
    fields: Map<String, Value>,
}

impl JsonScrubVisitor {
    fn new() -> Self {
        Self { fields: Map::new() }
    }

    fn insert_scrubbed(&mut self, field: &Field, raw: String) {
        let name = field.name();
        let cleaned = scrub_field_value(name, &raw);
        self.fields.insert(name.to_string(), Value::String(cleaned));
    }
}

impl Visit for JsonScrubVisitor {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.insert_scrubbed(field, value.to_string());
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        if is_sensitive_field_name(field.name()) {
            self.fields
                .insert(field.name().to_string(), Value::String("[REDACTED]".into()));
        } else {
            self.fields
                .insert(field.name().to_string(), Value::Bool(value));
        }
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        if is_sensitive_field_name(field.name()) {
            self.fields
                .insert(field.name().to_string(), Value::String("[REDACTED]".into()));
        } else {
            self.fields
                .insert(field.name().to_string(), Value::Number(value.into()));
        }
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        if is_sensitive_field_name(field.name()) {
            self.fields
                .insert(field.name().to_string(), Value::String("[REDACTED]".into()));
        } else {
            self.fields
                .insert(field.name().to_string(), Value::Number(value.into()));
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.insert_scrubbed(field, format!("{value:?}"));
    }
}

/// Structured JSON `tracing_subscriber` formatter that redacts sensitive fields, validates
/// allowlisted digest/ID fields, scrubs high-entropy hex/Base64 blobs across event and span
/// fields, and attaches an RFC 3339 UTC timestamp on every emitted log line.
#[derive(Debug, Default, Clone, Copy)]
pub struct ScrubbingJsonFormatter;

impl<S, N> FormatEvent<S, N> for ScrubbingJsonFormatter
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
{
    fn format_event(
        &self,
        ctx: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &Event<'_>,
    ) -> fmt::Result {
        let mut visitor = JsonScrubVisitor::new();
        event.record(&mut visitor);

        let mut obj = Map::new();
        obj.insert(
            "timestamp".to_string(),
            Value::String(format_rfc3339_utc(SystemTime::now())),
        );
        obj.insert(
            "level".to_string(),
            Value::String(event.metadata().level().as_str().to_string()),
        );
        obj.insert(
            "target".to_string(),
            Value::String(event.metadata().target().to_string()),
        );
        obj.insert("fields".to_string(), Value::Object(visitor.fields));

        if let Some(scope) = ctx.event_scope() {
            let mut spans = Vec::new();
            for span in scope.from_root() {
                let mut span_obj = Map::new();
                span_obj.insert(
                    "name".to_string(),
                    Value::String(scrub_entropy(&strip_ansi(span.name()))),
                );
                let exts = span.extensions();
                if let Some(formatted) = exts.get::<FormattedFields<N>>()
                    && !formatted.fields.is_empty()
                {
                    span_obj.insert(
                        "fields".to_string(),
                        Value::String(scrub_span_fields_str(&formatted.fields)),
                    );
                }
                spans.push(Value::Object(span_obj));
            }
            if !spans.is_empty() {
                obj.insert("spans".to_string(), Value::Array(spans));
            }
        }

        let line = serde_json::to_string(&Value::Object(obj)).map_err(|_| fmt::Error)?;
        writeln!(writer, "{line}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;
    use std::sync::{Arc, Mutex};
    use tracing_subscriber::fmt::MakeWriter;

    #[derive(Clone, Default)]
    struct SharedBuf(Arc<Mutex<Vec<u8>>>);

    struct BufGuard(Arc<Mutex<Vec<u8>>>);

    impl io::Write for BufGuard {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let mut guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
            guard.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl<'a> MakeWriter<'a> for SharedBuf {
        type Writer = BufGuard;

        fn make_writer(&'a self) -> Self::Writer {
            BufGuard(Arc::clone(&self.0))
        }
    }

    #[test]
    fn scrubs_sensitive_names_and_validates_allowlisted_formats() {
        let sha384_hex = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
        assert_eq!(scrub_field_value("plaintext", "hello"), "[REDACTED]");
        assert_eq!(scrub_field_value("x_kms_lease_token", "abc"), "[REDACTED]");
        assert_eq!(scrub_field_value("psk_value", "abc"), "[REDACTED]");
        assert_eq!(scrub_field_value("jwt", "abc"), "[REDACTED]");
        assert_eq!(scrub_field_value("shamir_idx", "1"), "[REDACTED]");
        assert_eq!(scrub_field_value("audit_hash", sha384_hex), sha384_hex);
        assert_eq!(scrub_field_value("audit_hash", "short"), "[REDACTED]");
        assert_eq!(
            scrub_field_value("audit_hash", &sha384_hex.to_ascii_uppercase()),
            "[REDACTED]"
        );
        assert_eq!(
            scrub_field_value("key_uuid", "550e8400-e29b-41d4-a716-446655440000"),
            "550e8400-e29b-41d4-a716-446655440000"
        );
        assert_eq!(scrub_field_value("key_uuid", "not-a-uuid"), "[REDACTED]");
        assert_eq!(
            scrub_field_value("sha384_prefix", "deadbeef0123"),
            "deadbeef0123"
        );
        assert_eq!(
            scrub_field_value("sha384_prefix", "deadbeef0123456789"),
            "[REDACTED]"
        );
        let b64url_32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopq";
        assert_eq!(scrub_field_value("trace_id", b64url_32), "[REDACTED]");
        assert_eq!(scrub_field_value("trace_id", "req-abc_123"), "req-abc_123");
    }

    #[test]
    fn scrubs_hex_base64url_and_homogeneous_secrets() {
        let all_digits_64 = "0".repeat(64);
        let all_hex_letters_64 = "a".repeat(64);
        let b64url_43 = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY";
        let all_alpha_43 = "A".repeat(43);
        let unix_path = "/var/lib/rust-kms/data/nested/subpath/state";
        let msg = format!(
            "d={all_digits_64} l={all_hex_letters_64} b={b64url_43} a={all_alpha_43} p={unix_path} ok=short123"
        );
        let out = scrub_entropy(&msg);
        assert!(!out.contains(&all_digits_64));
        assert!(!out.contains(&all_hex_letters_64));
        assert!(!out.contains(b64url_43));
        assert!(!out.contains(&all_alpha_43));
        assert!(out.contains(unix_path));
        assert!(out.contains("ok=short123"));

        // Path segment containing a lowercase hex/b64 secret must still be scrubbed.
        let path_secret = format!("/x/{}/y", "ab".repeat(32));
        assert_eq!(scrub_entropy(&path_secret), "[SCRUBBED_ENTROPY]");
        let path_b64 = format!("/var/{}", "a".repeat(44));
        assert_eq!(scrub_entropy(&path_b64), "[SCRUBBED_ENTROPY]");
        let uuid_path = "/var/lib/rust-kms/550e8400-e29b-41d4-a716-446655440000";
        assert_eq!(scrub_entropy(uuid_path), uuid_path);

        // Event field ANSI embedding and unterminated CSI must not bypass or truncate.
        let ansi_hex = format!(
            "{}0123456789abcdef\x1b[0m{}",
            "\x1b[31m",
            "0123456789abcdef".repeat(3)
        );
        assert_eq!(scrub_field_value("msg", &ansi_hex), "[SCRUBBED_ENTROPY]");
        let unterminated = format!("\x1b[31{}", "0123456789abcdef".repeat(4));
        assert!(!scrub_field_value("msg", &unterminated).contains("0123456789abcdef"));
        let osc = format!("\x1b]0;title\x07{}", "0123456789abcdef".repeat(4));
        assert_eq!(scrub_field_value("msg", &osc), "[SCRUBBED_ENTROPY]");

        // Multi-word quoted sensitive span value must be redacted in full.
        let span_out = scrub_span_fields_str(r#"password="correct horse battery" trace_id=req-1"#);
        assert_eq!(span_out, "password=[REDACTED] trace_id=req-1");
    }

    #[test]
    fn format_rfc3339_utc_matches_epoch_and_known_date() {
        assert_eq!(format_rfc3339_utc(UNIX_EPOCH), "1970-01-01T00:00:00.000Z");
        let ts = UNIX_EPOCH + std::time::Duration::from_millis(1_700_000_000_456);
        assert_eq!(format_rfc3339_utc(ts), "2023-11-14T22:13:20.456Z");
    }

    #[test]
    fn end_to_end_tracing_subscriber_scrubs_json_line() -> Result<(), Box<dyn std::error::Error>> {
        let buf = SharedBuf::default();
        let subscriber = tracing_subscriber::fmt()
            .event_format(ScrubbingJsonFormatter)
            .with_writer(buf.clone())
            .finish();

        let raw_hex = "0123456789abcdef".repeat(4);
        let b64url_43 = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY";
        let bad_hash = "Z".repeat(96);

        tracing::subscriber::with_default(subscriber, || {
            let span = tracing::info_span!(
                "kms_req",
                api_key = "super-secret-api-key",
                trace_id = "req-42"
            );
            let _entered = span.enter();
            tracing::info!(
                msg = %format!("leaked hex={raw_hex} b64={b64url_43}"),
                audit_hash = %bad_hash,
                kek = "raw-kek-material",
                "handled"
            );
        });

        let bytes = buf.0.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let line = String::from_utf8(bytes)?;
        let parsed: Value = serde_json::from_str(line.trim())?;
        let ts = parsed
            .get("timestamp")
            .and_then(Value::as_str)
            .ok_or("missing timestamp")?;
        assert!(ts.ends_with('Z') && ts.contains('T') && ts.len() == 24);
        assert!(!line.contains(&raw_hex));
        assert!(!line.contains(b64url_43));
        assert!(!line.contains(&bad_hash));
        assert!(!line.contains("raw-kek-material"));
        assert!(!line.contains("super-secret-api-key"));
        assert_eq!(parsed["fields"]["audit_hash"], "[REDACTED]");
        assert_eq!(parsed["fields"]["kek"], "[REDACTED]");
        assert!(
            parsed["spans"][0]["fields"]
                .as_str()
                .ok_or("missing span fields")?
                .contains("api_key=[REDACTED]")
        );
        Ok(())
    }
}
