//! Platform-specific OS hardening, locked memory buffers, secret-scrubbing logs, and seccomp.

pub mod error;
pub mod harden;
pub mod locked_buf;
pub mod log_scrub;
pub mod offline;
pub mod seccomp;

pub use error::OsError;
#[cfg(unix)]
pub use harden::open_file_nofollow;
#[cfg(unix)]
mod unix_ipc;
#[cfg(unix)]
pub use unix_ipc::{verify_unix_socket_endpoint, verify_unix_socket_parent};
#[cfg(target_os = "windows")]
pub mod windows_ipc;
pub use harden::{
    harden_process, harden_process_memory_and_dumps, open_verified_private_file,
    open_verified_readonly_config_file, set_private_path_permissions, verify_private_dir_mode,
    verify_private_directory, verify_private_file, verify_readonly_config_dir,
    verify_readonly_config_file,
};
pub use locked_buf::{
    LockedBacking, LockedBuf, checked_max_locked_bytes, effective_max_locked_bytes, lock_stats,
};
pub use log_scrub::{
    ScrubbingJsonFormatter, format_rfc3339_utc, is_sensitive_field_name, scrub_entropy,
};
pub use seccomp::{SeccompPolicy, install_seccomp_filter};

/// Returns the host platform identifier compiled into this binary.
pub const fn platform_name() -> &'static str {
    std::env::consts::OS
}

/// Returns the current effective Unix user ID (`geteuid()`).
#[cfg(unix)]
pub fn effective_uid() -> u32 {
    // SAFETY: `geteuid()` cannot fail.
    unsafe { libc::geteuid() }
}

/// Returns current UNIX epoch timestamp in seconds (0 if system clock precedes epoch).
pub fn unix_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
