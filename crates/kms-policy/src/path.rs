use thiserror::Error;

/// Strict canonical resource path grammar: `<env>/<service>/<purpose>`.
pub const RESOURCE_PATH_PATTERN: &str = r"^(prod|staging|dev)/[a-z0-9-]{2,32}/[a-z0-9-]{2,48}$";

/// Error returned when a resource path violates the mandatory hierarchy schema.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum PathError {
    #[error("invalid resource path `{0}`: must match {RESOURCE_PATH_PATTERN}")]
    InvalidFormat(String),
}

fn is_valid_segment_len(seg: &str, min: usize, max: usize) -> bool {
    (min..=max).contains(&seg.len())
        && seg
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Validates a canonical key/policy/secret path (zero-dep byte scan matching
/// `^(prod|staging|dev)/[a-z0-9-]{2,32}/[a-z0-9-]{2,48}$`).
pub fn validate_resource_path(path: &str) -> Result<(), PathError> {
    if !path.is_ascii() {
        return Err(PathError::InvalidFormat(path.to_string()));
    }
    let mut parts = path.split('/');
    let (Some(env), Some(service), Some(purpose), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(PathError::InvalidFormat(path.to_string()));
    };
    if !matches!(env, "prod" | "staging" | "dev")
        || !is_valid_segment_len(service, 2, 32)
        || !is_valid_segment_len(purpose, 2, 48)
    {
        return Err(PathError::InvalidFormat(path.to_string()));
    }
    Ok(())
}

fn is_valid_pattern_segment(seg: &str) -> bool {
    !seg.is_empty()
        && seg
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Validates a policy resource pattern: `"*"`, `<segments>/*`, or an exact canonical path.
///
/// Rejects prefix wildcards without a segment boundary (e.g., `prod/app*`), internal wildcards
/// (e.g., `prod/*/k`), multi-wildcard patterns (e.g., `prod/*/*`), traversal (`..`), and empty
/// segments (`//`).
pub fn validate_resource_pattern(pattern: &str) -> Result<(), PathError> {
    if pattern == "*" {
        return Ok(());
    }
    if pattern.is_empty() || !pattern.is_ascii() {
        return Err(PathError::InvalidFormat(pattern.to_string()));
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        let Some(base) = prefix.strip_suffix('/') else {
            return Err(PathError::InvalidFormat(pattern.to_string()));
        };
        if base.is_empty() || base.contains('*') || !base.split('/').all(is_valid_pattern_segment) {
            return Err(PathError::InvalidFormat(pattern.to_string()));
        }
        return Ok(());
    }
    if pattern.contains('*') || !pattern.split('/').all(is_valid_pattern_segment) {
        return Err(PathError::InvalidFormat(pattern.to_string()));
    }
    Ok(())
}

/// Matches a rule resource pattern (exact path, `"*"`, or segment-bounded `<prefix>/*`)
/// against a resource path.
pub fn resource_matches(pattern: &str, resource: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        // Enforce segment boundary so `prod/app*` never matches `prod/application/k`.
        return prefix.ends_with('/') && !prefix.contains('*') && resource.starts_with(prefix);
    }
    if pattern.contains('*') {
        return false;
    }
    pattern == resource
}
