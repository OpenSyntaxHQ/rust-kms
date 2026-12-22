use thiserror::Error;

/// Errors raised by OS-level memory protection, process hardening, and sandboxing helpers.
#[derive(Debug, Error)]
pub enum OsError {
    #[error("locked memory budget exceeded (requested {requested} bytes, used {used}, cap {cap})")]
    LockedBudgetExceeded {
        requested: usize,
        used: usize,
        cap: usize,
    },

    #[error("locked buffer size {0} overflows address space")]
    InvalidSize(usize),

    #[error("RLIMIT_MEMLOCK yields {cap} bytes, smaller than OS page size {page_size}")]
    InsufficientMlockLimit { cap: usize, page_size: usize },

    #[error("OS syscall `{op}` failed: {source}")]
    Syscall {
        op: &'static str,
        #[source]
        source: std::io::Error,
    },

    #[error("insecure directory permissions on `{path}`: {reason}")]
    InsecurePermissions { path: String, reason: String },

    #[error("I/O error on `{path}`: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },

    #[error("platform operation unsupported: {0}")]
    Unsupported(&'static str),
}
