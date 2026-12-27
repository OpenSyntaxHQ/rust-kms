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
/// Requires a pre-existing trusted parent chain and refuses symlinks and non-socket files.
#[cfg(unix)]
pub fn bind_unix_socket_guarded(
    socket_path: &Path,
) -> Result<(tokio::net::UnixListener, std::fs::File), TransportError> {
    use std::os::unix::fs::{FileTypeExt, OpenOptionsExt, PermissionsExt};
    use std::os::unix::io::AsRawFd;

    kms_os::verify_unix_socket_parent(socket_path, None)?;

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

    match std::fs::symlink_metadata(socket_path) {
        Ok(meta) if meta.file_type().is_socket() => {
            // Holding the lock excludes another standalone daemon while removing a stale socket.
            std::fs::remove_file(socket_path)?;
        }
        Ok(_) => {
            return Err(TransportError::Io(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                format!(
                    "refusing to unlink non-socket path `{}`",
                    socket_path.display()
                ),
            )));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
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

/// Validates the prebound systemd listener against the configured filesystem endpoint.
#[cfg(unix)]
pub fn verify_inherited_unix_listener(
    listener: &std::os::unix::net::UnixListener,
    path: &Path,
) -> Result<(), TransportError> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::MetadataExt;

    let address = listener.local_addr()?;
    if address.as_pathname() != Some(path) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "inherited Unix listener is not bound to the configured socket path",
        )
        .into());
    }
    let socket_option = |option| {
        let mut value: libc::c_int = 0;
        let mut len = size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: listener owns the open fd, and value and len are writable for getsockopt.
        let rc = unsafe {
            libc::getsockopt(
                listener.as_raw_fd(),
                libc::SOL_SOCKET,
                option,
                std::ptr::addr_of_mut!(value).cast(),
                &mut len,
            )
        };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
        if len as usize != size_of::<libc::c_int>() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "unexpected Unix socket option size",
            ));
        }
        Ok(value)
    };
    if socket_option(libc::SO_ACCEPTCONN)? != 1
        || socket_option(libc::SO_TYPE)? != libc::SOCK_STREAM
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "inherited Unix socket is not listening",
        )
        .into());
    }

    kms_os::verify_unix_socket_endpoint(path, None)?;
    let metadata = std::fs::symlink_metadata(path)?;
    let uid = kms_os::effective_uid();
    if (metadata.uid() != 0 && metadata.uid() != uid) || metadata.mode() & 0o7777 != 0o660 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "inherited Unix socket must be owned by root or the service account with mode 0660",
        )
        .into());
    }
    Ok(())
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

/// Builds a protected pipe ACL with an explicit service owner and individual client rights.
#[cfg(target_os = "windows")]
pub fn windows_pipe_sddl(allowed_sids: &[String]) -> Result<String, TransportError> {
    use std::fmt::Write as _;

    let owner = kms_os::windows_ipc::process_user_sid()?;
    let client_access = kms_os::windows_ipc::PIPE_CLIENT_ACCESS;
    let mut sddl = format!(
        "O:{owner}D:P(A;;GA;;;{owner})(A;;0x{client_access:x};;;SY)(A;;0x{client_access:x};;;BA)"
    );
    for sid in allowed_sids {
        let sid = kms_os::windows_ipc::canonical_sid(sid)?;
        let _ = write!(sddl, "(A;;0x{client_access:x};;;{sid})");
    }
    Ok(sddl)
}

/// Windows Named Pipe security helper (`first_pipe_instance`, `reject_remote_clients`, explicit SDDL).
#[cfg(target_os = "windows")]
pub fn create_windows_named_pipe(
    pipe_name: &str,
    sddl: &str,
    first_instance: bool,
) -> Result<tokio::net::windows::named_pipe::NamedPipeServer, TransportError> {
    use std::os::windows::{ffi::OsStrExt, io::AsHandle};
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
    use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};

    struct SecurityDescriptor(PSECURITY_DESCRIPTOR);

    impl Drop for SecurityDescriptor {
        fn drop(&mut self) {
            // SAFETY: The Win32 SDDL converter allocates this descriptor for LocalFree.
            unsafe { LocalFree(self.0) };
        }
    }

    kms_os::windows_ipc::validate_pipe_name(pipe_name)?;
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
    let descriptor = SecurityDescriptor(sd);
    let mut sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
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
    let server = server?;
    let owner = kms_os::windows_ipc::pipe_owner_sid(server.as_handle())?;
    if owner != kms_os::windows_ipc::process_user_sid()? {
        return Err(TransportError::PeerCred(
            "Windows pipe owner is not the service user SID".into(),
        ));
    }
    Ok(server)
}

/// Performs the bounded preface exchange and extracts the client identity after reading.
#[cfg(target_os = "windows")]
pub(crate) async fn authenticate_windows_pipe(
    pipe: &mut tokio::net::windows::named_pipe::NamedPipeServer,
) -> Result<PeerIdentity, TransportError> {
    use kms_os::windows_ipc::{PIPE_CLIENT_HELLO, PIPE_SERVER_ACK, received_pipe_client_identity};
    use std::os::windows::io::AsHandle;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut hello = [0; PIPE_CLIENT_HELLO.len()];
    pipe.read_exact(&mut hello).await?;
    if hello != *PIPE_CLIENT_HELLO {
        return Err(TransportError::PeerCred(
            "invalid Windows pipe preface".into(),
        ));
    }
    let (sid, pid) = received_pipe_client_identity(pipe.as_handle())
        .map_err(|error| TransportError::PeerCred(error.to_string()))?;
    pipe.write_all(PIPE_SERVER_ACK).await?;
    Ok(PeerIdentity::Windows { sid, pid })
}
