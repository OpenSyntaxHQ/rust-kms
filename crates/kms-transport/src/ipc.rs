#[cfg(unix)]
use std::path::Path;

use thiserror::Error;

/// Maximum IPC/HTTP request payload size (256 KiB; accommodates hybrid KEM envelopes & large sigs).
pub use kms_core::serde_zeroizing::MAX_RPC_REQUEST_BYTES as MAX_BODY_BYTES;

/// Kernel- or TLS-authenticated caller identity attached to every accepted connection.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum PeerIdentity {
    Unix {
        uid: u32,
        gid: u32,
        pid: Option<i32>,
    },
    Windows {
        sid: String,
        pid: u32,
    },
    MtlsCert {
        subject_cn: String,
        spki_sha384: String,
    },
}

impl PeerIdentity {
    pub fn transport_kind(&self) -> &'static str {
        match self {
            Self::Unix { .. } | Self::Windows { .. } => "ipc",
            Self::MtlsCert { .. } => "mtls",
        }
    }

    pub fn audit_label(&self) -> String {
        match self {
            Self::Unix { uid, gid, pid } => format!("unix:uid={uid},gid={gid},pid={pid:?}"),
            Self::Windows { sid, pid } => format!("win:sid={sid},pid={pid}"),
            Self::MtlsCert {
                subject_cn,
                spki_sha384,
            } => format!(
                "mtls:cn={subject_cn},spki={}",
                &spki_sha384[..spki_sha384.len().min(16)]
            ),
        }
    }

    /// Full, non-truncated canonical identity used for lease and step-up peer binding.
    /// Uses all 96 hex chars (384 bits) of `spki_sha384` for mTLS certificates.
    pub fn canonical_binding_key(&self) -> String {
        match self {
            Self::Unix { uid, gid, pid } => format!("unix:uid={uid},gid={gid},pid={pid:?}"),
            Self::Windows { sid, pid } => format!("win:sid={sid},pid={pid}"),
            Self::MtlsCert {
                subject_cn,
                spki_sha384,
            } => format!(
                "mtls:cn={subject_cn},spki={}",
                spki_sha384.to_ascii_lowercase()
            ),
        }
    }
}

/// Errors produced by local IPC or PQ mTLS listeners.
#[derive(Debug, Error)]
pub enum TransportError {
    #[error("IPC I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("unauthorized root caller over IPC (allow_root_cli=false)")]
    RootRejected,

    #[error("peer credential extraction failed: {0}")]
    PeerCred(String),

    #[error("TLS configuration error: {0}")]
    Tls(String),
}

/// Binds a Unix Domain Socket (`0660`) and returns `(listener, lock_file)`.
///
/// The companion advisory lockfile (`<socket>.lock`) is held exclusively via
/// `flock(LOCK_EX | LOCK_NB)` for the lifetime of `lock_file` so stale-socket recovery after
/// `SIGKILL` never needs `UnixStream::connect` (avoiding `EACCES` deadlocks under AppArmor).
/// Refuses symlinks, non-socket files, and insecure world-writable non-sticky parent directories.
#[cfg(unix)]
pub fn bind_unix_socket_guarded(
    socket_path: &Path,
) -> Result<(tokio::net::UnixListener, std::fs::File), TransportError> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
    use std::os::unix::io::AsRawFd;

    if let Some(parent) = socket_path.parent()
        && !parent.as_os_str().is_empty()
    {
        if std::fs::symlink_metadata(parent).is_err() {
            std::fs::create_dir_all(parent)?;
        }
        let parent_meta = std::fs::symlink_metadata(parent)?;
        if parent_meta.file_type().is_symlink() || !parent_meta.is_dir() {
            return Err(TransportError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "socket parent `{}` must be a real directory",
                    parent.display()
                ),
            )));
        }
        let mode = parent_meta.mode() & 0o777;
        // Reject world-writable non-sticky directories (allows /tmp 1777 for tests, rejects 0777).
        if (mode & 0o002) != 0 && (parent_meta.mode() & 0o1000) == 0 {
            return Err(TransportError::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "socket parent `{}` is world-writable (mode {mode:04o})",
                    parent.display()
                ),
            )));
        }
    }

    let mut lock_os = socket_path.as_os_str().to_os_string();
    lock_os.push(".lock");
    let lock_path = std::path::PathBuf::from(lock_os);
    let mut lock_opts = std::fs::OpenOptions::new();
    lock_opts.read(true).write(true).create(true).mode(0o600);
    let lock_file = kms_os::open_file_nofollow(&lock_path, &mut lock_opts)
        .map_err(|e| TransportError::Io(std::io::Error::other(e.to_string())))?;
    // SAFETY: `lock_file.as_raw_fd()` is a valid open file descriptor.
    if unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EWOULDBLOCK) || err.raw_os_error() == Some(libc::EAGAIN)
        {
            return Err(TransportError::Io(std::io::Error::new(
                std::io::ErrorKind::AddrInUse,
                format!(
                    "socket {} is already locked by a live daemon",
                    socket_path.display()
                ),
            )));
        }
        return Err(TransportError::Io(err));
    }

    if let Ok(meta) = std::fs::symlink_metadata(socket_path) {
        if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
            return Err(TransportError::Io(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                format!(
                    "refusing to unlink non-socket path `{}`",
                    socket_path.display()
                ),
            )));
        }
        // Safe to remove stale socket left by crash/SIGKILL while holding the exclusive lockfile.
        std::fs::remove_file(socket_path)?;
    }

    let listener = tokio::net::UnixListener::bind(socket_path)?;
    let bound_meta = std::fs::symlink_metadata(socket_path)?;
    if bound_meta.file_type().is_symlink() || !bound_meta.file_type().is_socket() {
        return Err(TransportError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "bound socket path changed unexpectedly",
        )));
    }
    std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o660))?;
    Ok((listener, lock_file))
}

/// Convenience wrapper around [`bind_unix_socket_guarded`] when the caller drops the guard.
/// Prefer [`bind_unix_socket_guarded`] in long-lived daemons to keep the advisory lock held.
#[cfg(unix)]
pub fn bind_unix_socket(socket_path: &Path) -> Result<tokio::net::UnixListener, TransportError> {
    bind_unix_socket_guarded(socket_path).map(|(listener, _guard)| listener)
}

/// Extracts kernel-verified `SO_PEERCRED` identity from a Unix Domain Socket stream.
#[cfg(unix)]
pub fn extract_unix_peer(
    stream: &tokio::net::UnixStream,
    allow_root_cli: bool,
) -> Result<PeerIdentity, TransportError> {
    let cred = stream.peer_cred()?;
    let uid = cred.uid();
    if uid == 0 && !allow_root_cli {
        return Err(TransportError::RootRejected);
    }
    Ok(PeerIdentity::Unix {
        uid,
        gid: cred.gid(),
        pid: cred.pid(),
    })
}

/// Windows Named Pipe security helper (`first_pipe_instance`, `reject_remote_clients`, explicit SDDL).
#[cfg(target_os = "windows")]
pub fn create_windows_named_pipe(
    pipe_name: &str,
    sddl: &str,
    first_instance: bool,
) -> Result<tokio::net::windows::named_pipe::NamedPipeServer, TransportError> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
    use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};

    let wide_sddl: Vec<u16> = std::ffi::OsStr::new(sddl)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SDDL_REVISION_1 = 1
    // SAFETY: `wide_sddl` is NUL-terminated UTF-16; `sd` receives allocated descriptor.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide_sddl.as_ptr(),
            1,
            &mut sd,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 || sd.is_null() {
        return Err(TransportError::PeerCred(format!(
            "SDDL conversion failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    let mut sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    };

    let mut opts = tokio::net::windows::named_pipe::ServerOptions::new();
    opts.first_pipe_instance(first_instance)
        .reject_remote_clients(true);
    // SAFETY: `sa` points to a valid `SECURITY_ATTRIBUTES` for the duration of pipe creation.
    let server = unsafe {
        opts.create_with_security_attributes_raw(
            pipe_name,
            (&mut sa as *mut SECURITY_ATTRIBUTES).cast(),
        )
    };
    // SAFETY: Free descriptor allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW.
    unsafe {
        LocalFree(sd);
    }
    Ok(server?)
}

/// RAII guard guaranteeing `RevertToSelf` runs on every exit path after impersonating a pipe client.
#[cfg(target_os = "windows")]
struct RevertGuard;

#[cfg(target_os = "windows")]
impl Drop for RevertGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = windows_sys::Win32::Security::RevertToSelf();
        }
    }
}

/// Extracts kernel-authenticated Windows client SID and PID from a connected Named Pipe.
#[cfg(target_os = "windows")]
pub fn extract_windows_pipe_peer(
    server: &tokio::net::windows::named_pipe::NamedPipeServer,
) -> Result<PeerIdentity, TransportError> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, LocalFree};
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser};
    use windows_sys::Win32::System::Pipes::{
        GetNamedPipeClientProcessId, ImpersonateNamedPipeClient,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};

    let handle = server.as_raw_handle() as HANDLE;
    let mut pid: u32 = 0;
    // SAFETY: `handle` is an open connected NamedPipeServer handle.
    if unsafe { GetNamedPipeClientProcessId(handle, &mut pid) } == 0 {
        return Err(TransportError::PeerCred(format!(
            "GetNamedPipeClientProcessId: {}",
            std::io::Error::last_os_error()
        )));
    }
    // SAFETY: Impersonate client strictly for reading token SID; `RevertGuard` always reverts.
    if unsafe { ImpersonateNamedPipeClient(handle) } == 0 {
        return Err(TransportError::PeerCred(format!(
            "ImpersonateNamedPipeClient: {}",
            std::io::Error::last_os_error()
        )));
    }
    let _revert = RevertGuard;

    let mut token: HANDLE = std::ptr::null_mut();
    if unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) } == 0 {
        return Err(TransportError::PeerCred(format!(
            "OpenThreadToken: {}",
            std::io::Error::last_os_error()
        )));
    }

    let mut needed: u32 = 0;
    unsafe {
        let _ = GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
    }
    let words = (needed as usize)
        .div_ceil(std::mem::size_of::<u64>())
        .max(1);
    let mut buf = vec![0u64; words];
    let buf_bytes = u32::try_from(words.saturating_mul(std::mem::size_of::<u64>()))
        .map_err(|_| TransportError::PeerCred("TOKEN_USER buffer overflow".into()))?;
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr().cast(),
            buf_bytes,
            &mut needed,
        )
    };
    unsafe {
        let _ = CloseHandle(token);
    }
    if ok == 0 || (needed as usize) < std::mem::size_of::<TOKEN_USER>() {
        return Err(TransportError::PeerCred(
            "GetTokenInformation failed or returned truncated TOKEN_USER".into(),
        ));
    }
    // SAFETY: `buf` is 8-byte aligned (`Vec<u64>`) and holds initialized `TOKEN_USER`.
    let user = unsafe { &*(buf.as_ptr().cast::<TOKEN_USER>()) };
    let mut str_sid: *mut u16 = std::ptr::null_mut();
    if unsafe { ConvertSidToStringSidW(user.User.Sid, &mut str_sid) } == 0 || str_sid.is_null() {
        return Err(TransportError::PeerCred(
            "ConvertSidToStringSidW failed".into(),
        ));
    }
    let mut len = 0usize;
    unsafe {
        while *str_sid.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(str_sid, len);
        let sid = String::from_utf16_lossy(slice);
        LocalFree(str_sid.cast());
        Ok(PeerIdentity::Windows { sid, pid })
    }
}
