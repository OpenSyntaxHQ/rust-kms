use std::path::Path;

use crate::error::OsError;

/// Applies mandatory process-wide OS hardening before secrets, DBs, or IPC listeners open.
///
/// - Linux: `RLIMIT_CORE = 0`, `PR_SET_DUMPABLE = 0`, `umask(0o077)`, verifies `data_dir` is
///   owned by effective UID with no group/other bits (`mode & 0o077 == 0`).
/// - Windows: `SetErrorMode`, validates `data_dir` DACL is protected (`SE_DACL_PROTECTED`) and
///   denies unapproved ACEs (`Everyone`, `BUILTIN\Users`).
pub fn harden_process(data_dir: &Path) -> Result<(), OsError> {
    harden_process_memory_and_dumps()?;
    verify_private_directory(data_dir)
}

/// Applies process-level anti-dump & restrictive umask controls without checking a data dir.
pub fn harden_process_memory_and_dumps() -> Result<(), OsError> {
    #[cfg(target_os = "linux")]
    {
        let zero = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `zero` is a valid initialized `libc::rlimit`.
        if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &zero) } != 0 {
            return Err(OsError::Syscall {
                op: "setrlimit(RLIMIT_CORE)",
                source: std::io::Error::last_os_error(),
            });
        }
        // SAFETY: Disable core dumps and ptrace attach by same-UID non-root processes.
        if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
            return Err(OsError::Syscall {
                op: "prctl(PR_SET_DUMPABLE)",
                source: std::io::Error::last_os_error(),
            });
        }
        // SAFETY: Force all newly created files to owner-only permissions.
        unsafe {
            libc::umask(0o077);
        }
        Ok(())
    }

    #[cfg(all(unix, not(target_os = "linux")))]
    {
        let zero = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &zero) } != 0 {
            return Err(OsError::Syscall {
                op: "setrlimit(RLIMIT_CORE)",
                source: std::io::Error::last_os_error(),
            });
        }
        unsafe {
            libc::umask(0o077);
        }
        Ok(())
    }

    #[cfg(target_os = "windows")]
    {
        use windows_sys::Win32::System::Diagnostics::Debug::{
            SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SetErrorMode,
        };
        // SAFETY: Suppress crash dialogs and interactive dump capture.
        unsafe {
            SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
        }
        Ok(())
    }
}

/// Verifies that `dir` exists, is not a symlink, is owned by the current effective principal
/// (Unix), and exposes zero group/other permissions (or has a protected restrictive NTFS DACL on
/// Windows).
pub fn verify_private_directory(dir: &Path) -> Result<(), OsError> {
    verify_private_dir_mode(dir, 0o077)
}

/// Verifies that `dir` exists, is not a symlink, is a directory owned by the effective UID (Unix),
/// and has none of `forbidden_mode_bits` set (e.g. `0o077` requires `0700` for `data_dir`;
/// `0o027` permits `0750` for `audit_dir` read-only group access).
pub fn verify_private_dir_mode(dir: &Path, forbidden_mode_bits: u32) -> Result<(), OsError> {
    #[cfg(unix)]
    {
        let meta = std::fs::symlink_metadata(dir).map_err(|e| OsError::Io {
            path: dir.display().to_string(),
            source: e,
        })?;
        if meta.file_type().is_symlink() {
            return Err(OsError::InsecurePermissions {
                path: dir.display().to_string(),
                reason: "directory path must not be a symlink".to_string(),
            });
        }
        if !meta.is_dir() {
            return Err(OsError::InsecurePermissions {
                path: dir.display().to_string(),
                reason: "path is not a directory".to_string(),
            });
        }

        use std::os::unix::fs::MetadataExt;
        // SAFETY: `geteuid()` cannot fail.
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid {
            return Err(OsError::InsecurePermissions {
                path: dir.display().to_string(),
                reason: format!("owned by uid {}, expected {euid}", meta.uid()),
            });
        }
        let mode = meta.mode() & 0o7777;
        // Allow setgid (0o2000) when group-read is permitted (e.g., audit_dir 2750) for group inheritance.
        let extra_special = if (forbidden_mode_bits & 0o077) == 0o077 {
            0o6000
        } else {
            0o4000
        };
        let mask = forbidden_mode_bits | extra_special;
        if (mode & mask) != 0 {
            return Err(OsError::InsecurePermissions {
                path: dir.display().to_string(),
                reason: format!("mode {mode:04o} sets forbidden permission bits (mask {mask:04o})"),
            });
        }
        Ok(())
    }

    #[cfg(target_os = "windows")]
    {
        let _ = forbidden_mode_bits;
        open_windows_verified(dir, true, false).map(drop)
    }
}

/// Verifies an individual sensitive file (e.g., `sealed.mek`, `state.redb`) is a regular
/// non-symlink file with owner-only permissions.
pub fn verify_private_file(path: &Path) -> Result<(), OsError> {
    #[cfg(unix)]
    {
        let meta = std::fs::symlink_metadata(path).map_err(|e| OsError::Io {
            path: path.display().to_string(),
            source: e,
        })?;
        if meta.file_type().is_symlink() {
            return Err(OsError::InsecurePermissions {
                path: path.display().to_string(),
                reason: "file path must not be a symlink".to_string(),
            });
        }
        if !meta.is_file() {
            return Err(OsError::InsecurePermissions {
                path: path.display().to_string(),
                reason: "path is not a regular file".to_string(),
            });
        }
        use std::os::unix::fs::MetadataExt;
        // SAFETY: `geteuid()` cannot fail.
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid {
            return Err(OsError::InsecurePermissions {
                path: path.display().to_string(),
                reason: format!("owned by uid {}, expected {euid}", meta.uid()),
            });
        }
        let mode = meta.mode() & 0o7777;
        if (mode & 0o6077) != 0 {
            return Err(OsError::InsecurePermissions {
                path: path.display().to_string(),
                reason: format!(
                    "mode {mode:04o} grants group/other or setuid/setgid access; expected 0600"
                ),
            });
        }
        Ok(())
    }
    #[cfg(target_os = "windows")]
    {
        open_verified_private_file(path).map(drop)
    }
}

/// Verifies a read-only configuration or policy file (e.g., `/etc/rust-kms/config.toml`) is a
/// regular non-symlink file owned by `root` (uid `0`) or the effective UID, with no group-write or
/// world bits (`mode & 0o027 == 0`).
pub fn verify_readonly_config_file(path: &Path) -> Result<(), OsError> {
    #[cfg(unix)]
    {
        let meta = std::fs::symlink_metadata(path).map_err(|e| OsError::Io {
            path: path.display().to_string(),
            source: e,
        })?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(OsError::InsecurePermissions {
                path: path.display().to_string(),
                reason: "config path must be a regular non-symlink file".to_string(),
            });
        }
        use std::os::unix::fs::MetadataExt;
        // SAFETY: `geteuid()` cannot fail.
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid && meta.uid() != 0 {
            return Err(OsError::InsecurePermissions {
                path: path.display().to_string(),
                reason: format!("owned by uid {}, expected root or {euid}", meta.uid()),
            });
        }
        let mode = meta.mode() & 0o7777;
        if (mode & 0o6027) != 0 {
            return Err(OsError::InsecurePermissions {
                path: path.display().to_string(),
                reason: format!(
                    "mode {mode:04o} grants group-write, world, or setuid/setgid access; expected 0640 or 0600"
                ),
            });
        }
        Ok(())
    }
    #[cfg(target_os = "windows")]
    {
        open_verified_readonly_config_file(path).map(drop)
    }
}

/// Verifies a read-only configuration or policy directory (e.g., `/etc/rust-kms/policies`) is a
/// non-symlink directory owned by `root` (uid `0`) or the effective UID, with no group-write or
/// world bits (`mode & 0o027 == 0`).
pub fn verify_readonly_config_dir(dir: &Path) -> Result<(), OsError> {
    #[cfg(unix)]
    {
        let meta = std::fs::symlink_metadata(dir).map_err(|e| OsError::Io {
            path: dir.display().to_string(),
            source: e,
        })?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(OsError::InsecurePermissions {
                path: dir.display().to_string(),
                reason: "config directory must be a non-symlink directory".to_string(),
            });
        }
        use std::os::unix::fs::MetadataExt;
        // SAFETY: `geteuid()` cannot fail.
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid && meta.uid() != 0 {
            return Err(OsError::InsecurePermissions {
                path: dir.display().to_string(),
                reason: format!("owned by uid {}, expected root or {euid}", meta.uid()),
            });
        }
        let mode = meta.mode() & 0o7777;
        if (mode & 0o4027) != 0 {
            return Err(OsError::InsecurePermissions {
                path: dir.display().to_string(),
                reason: format!(
                    "mode {mode:04o} grants group-write, world, or setuid access; expected 0750 or 0700"
                ),
            });
        }
        Ok(())
    }
    #[cfg(target_os = "windows")]
    {
        open_windows_verified(dir, true, true).map(drop)
    }
}

/// Opens a regular file on Unix refusing symlinks (`O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK`),
/// verifying `fstat` reports a regular file (rejecting FIFOs, sockets, and device nodes),
/// and clearing `O_NONBLOCK` before returning the handle.
#[cfg(unix)]
pub fn open_file_nofollow(
    path: &Path,
    options: &mut std::fs::OpenOptions,
) -> Result<std::fs::File, OsError> {
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::AsRawFd;

    let file = options
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| OsError::Io {
            path: path.display().to_string(),
            source: e,
        })?;
    let meta = file.metadata().map_err(|e| OsError::Io {
        path: path.display().to_string(),
        source: e,
    })?;
    if !meta.is_file() {
        return Err(OsError::InsecurePermissions {
            path: path.display().to_string(),
            reason: "opened descriptor is not a regular file".to_string(),
        });
    }
    let fd = file.as_raw_fd();
    // SAFETY: `fd` is a valid open file descriptor owned by `file`.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(OsError::Syscall {
            op: "fcntl(F_GETFL)",
            source: std::io::Error::last_os_error(),
        });
    }
    if (flags & libc::O_NONBLOCK) != 0 {
        // SAFETY: Clearing `O_NONBLOCK` on a regular file restores standard blocking semantics.
        if unsafe { libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK) } != 0 {
            return Err(OsError::Syscall {
                op: "fcntl(F_SETFL)",
                source: std::io::Error::last_os_error(),
            });
        }
    }
    Ok(file)
}

/// Opens a private file read-only. Type, owner and permissions are validated on the
/// handle used for reads (`0600` on Unix, protected DACL without reparse points on Windows).
pub fn open_verified_private_file(path: &Path) -> Result<std::fs::File, OsError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let file = open_file_nofollow(path, std::fs::OpenOptions::new().read(true))?;
        let meta = file.metadata().map_err(|e| OsError::Io {
            path: path.display().to_string(),
            source: e,
        })?;
        // SAFETY: `geteuid()` cannot fail.
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid {
            return Err(OsError::InsecurePermissions {
                path: path.display().to_string(),
                reason: format!("owned by uid {}, expected {euid}", meta.uid()),
            });
        }
        let mode = meta.mode() & 0o7777;
        if (mode & 0o6077) != 0 {
            return Err(OsError::InsecurePermissions {
                path: path.display().to_string(),
                reason: format!(
                    "mode {mode:04o} grants group/other or setuid/setgid access; expected 0600"
                ),
            });
        }
        Ok(file)
    }
    #[cfg(target_os = "windows")]
    {
        open_windows_verified(path, false, false)
    }
}

/// Opens and verifies a configuration/policy file on the handle used for reads.
/// Root-managed or administrator-managed configuration is also accepted.
pub fn open_verified_readonly_config_file(path: &Path) -> Result<std::fs::File, OsError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let file = open_file_nofollow(path, std::fs::OpenOptions::new().read(true))?;
        let meta = file.metadata().map_err(|e| OsError::Io {
            path: path.display().to_string(),
            source: e,
        })?;
        // SAFETY: `geteuid()` cannot fail.
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid && meta.uid() != 0 {
            return Err(OsError::InsecurePermissions {
                path: path.display().to_string(),
                reason: format!("owned by uid {}, expected root or {euid}", meta.uid()),
            });
        }
        let mode = meta.mode() & 0o7777;
        if (mode & 0o6027) != 0 {
            return Err(OsError::InsecurePermissions {
                path: path.display().to_string(),
                reason: format!(
                    "mode {mode:04o} grants group-write, world, or setuid/setgid access; expected 0640 or 0600"
                ),
            });
        }
        Ok(file)
    }
    #[cfg(target_os = "windows")]
    {
        open_windows_verified(path, false, true)
    }
}

#[cfg(target_os = "windows")]
fn open_windows_verified(
    path: &Path,
    directory: bool,
    allow_admin_owners: bool,
) -> Result<std::fs::File, OsError> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use std::os::windows::io::{AsHandle, AsRawHandle};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_SHARE_READ, FILE_TYPE_DISK, GetFileType, SECURITY_IDENTIFICATION,
    };

    let io_error = |source| OsError::Io {
        path: path.display().to_string(),
        source,
    };
    let mut flags = FILE_FLAG_OPEN_REPARSE_POINT;
    if directory {
        flags |= FILE_FLAG_BACKUP_SEMANTICS;
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(flags)
        .security_qos_flags(SECURITY_IDENTIFICATION)
        .open(path)
        .map_err(io_error)?;
    // SAFETY: file owns the live handle for the entire validation and subsequent read.
    if unsafe { GetFileType(file.as_raw_handle()) } != FILE_TYPE_DISK {
        return Err(OsError::InsecurePermissions {
            path: path.display().to_string(),
            reason: "expected a disk file or directory".into(),
        });
    }
    let metadata = file.metadata().map_err(io_error)?;
    let expected_type = if directory {
        metadata.is_dir()
    } else {
        metadata.is_file()
    };
    if !expected_type || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(OsError::InsecurePermissions {
            path: path.display().to_string(),
            reason: "expected a filesystem object of the required type with no reparse point"
                .into(),
        });
    }
    verify_windows_protected_dacl(file.as_handle(), path, allow_admin_owners)?;
    Ok(file)
}

#[cfg(target_os = "windows")]
fn verify_windows_protected_dacl(
    handle: std::os::windows::io::BorrowedHandle<'_>,
    path: &Path,
    allow_admin_owners: bool,
) -> Result<(), OsError> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_SUCCESS, LocalFree};
    use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_SIZE_INFORMATION, AclSizeInformation,
        CreateWellKnownSid, DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetAclInformation,
        GetSecurityDescriptorControl, GetTokenInformation, IsValidSid, OWNER_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR, PSID, SE_DACL_PROTECTED, TOKEN_QUERY, TOKEN_USER, TokenUser,
        WinBuiltinAdministratorsSid, WinLocalSystemSid,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
    const ACCESS_ALLOWED_COMPOUND_ACE_TYPE: u8 = 4;
    const ACCESS_ALLOWED_OBJECT_ACE_TYPE: u8 = 5;
    const ACCESS_ALLOWED_CALLBACK_ACE_TYPE: u8 = 9;
    const ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE: u8 = 11;
    const SECURITY_MAX_SID_SIZE: u32 = 68;

    struct SdGuard(PSECURITY_DESCRIPTOR);
    impl Drop for SdGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was allocated by `GetSecurityInfo`.
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
    }

    let mut owner_sid: PSID = std::ptr::null_mut();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();

    // SAFETY: The data handle remains open. The requested outputs borrow from the descriptor.
    let rc = unsafe {
        GetSecurityInfo(
            handle.as_raw_handle(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | OWNER_SECURITY_INFORMATION,
            &mut owner_sid,
            std::ptr::null_mut(),
            &mut dacl,
            std::ptr::null_mut(),
            &mut sd,
        )
    };
    if rc != ERROR_SUCCESS || sd.is_null() {
        return Err(OsError::Syscall {
            op: "GetSecurityInfo",
            source: std::io::Error::from_raw_os_error(rc as i32),
        });
    }
    // Keep `sd` alive while inspecting `owner_sid` and `dacl`; freed automatically on return.
    let _sd_guard = SdGuard(sd);

    let mut control: u16 = 0;
    let mut revision: u32 = 0;
    // SAFETY: `sd` is valid until `_sd_guard` drops.
    if unsafe { GetSecurityDescriptorControl(sd, &mut control, &mut revision) } == 0 {
        return Err(OsError::Syscall {
            op: "GetSecurityDescriptorControl",
            source: std::io::Error::last_os_error(),
        });
    }
    if (control & SE_DACL_PROTECTED) == 0 {
        return Err(OsError::InsecurePermissions {
            path: path.display().to_string(),
            reason: "NTFS DACL is missing SE_DACL_PROTECTED (inheritance enabled)".to_string(),
        });
    }
    if dacl.is_null() {
        return Err(OsError::InsecurePermissions {
            path: path.display().to_string(),
            reason: "NTFS NULL DACL grants unrestricted access".to_string(),
        });
    }
    if owner_sid.is_null() {
        return Err(OsError::InsecurePermissions {
            path: path.display().to_string(),
            reason: "NTFS security descriptor missing owner SID".to_string(),
        });
    }

    // Verify owner SID matches current process token user.
    let mut token = std::ptr::null_mut();
    // SAFETY: `GetCurrentProcess()` returns a pseudo-handle; `token` receives our handle.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(OsError::Syscall {
            op: "OpenProcessToken",
            source: std::io::Error::last_os_error(),
        });
    }
    let mut needed: u32 = 0;
    unsafe {
        let _ = GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
    }
    if needed == 0 {
        let err = std::io::Error::last_os_error();
        unsafe { CloseHandle(token) };
        return Err(OsError::Syscall {
            op: "GetTokenInformation(size)",
            source: err,
        });
    }
    if (needed as usize) < std::mem::size_of::<TOKEN_USER>() {
        let err = std::io::Error::last_os_error();
        unsafe { CloseHandle(token) };
        return Err(OsError::Syscall {
            op: "GetTokenInformation(size<TOKEN_USER)",
            source: err,
        });
    }
    let words = (needed as usize)
        .div_ceil(std::mem::size_of::<u64>())
        .max(1);
    let buf_bytes =
        u32::try_from(words.saturating_mul(std::mem::size_of::<u64>())).map_err(|_| {
            unsafe { CloseHandle(token) };
            OsError::InvalidSize(words)
        })?;
    let mut token_buf = vec![0u64; words];
    // SAFETY: `token_buf` is 8-byte aligned and holds `buf_bytes >= needed` writable bytes.
    let tok_ok = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            token_buf.as_mut_ptr().cast(),
            buf_bytes,
            &mut needed,
        )
    };
    unsafe { CloseHandle(token) };
    if tok_ok == 0 || (needed as usize) < std::mem::size_of::<TOKEN_USER>() {
        return Err(OsError::Syscall {
            op: "GetTokenInformation(TokenUser)",
            source: std::io::Error::last_os_error(),
        });
    }
    // SAFETY: `GetTokenInformation(TokenUser)` initializes a `TOKEN_USER` header in 8-byte aligned `token_buf`.
    let current_user_sid = unsafe { (*(token_buf.as_ptr().cast::<TOKEN_USER>())).User.Sid };
    if current_user_sid.is_null() || unsafe { IsValidSid(current_user_sid) } == 0 {
        return Err(OsError::InsecurePermissions {
            path: path.display().to_string(),
            reason: "current process TokenUser SID is invalid".to_string(),
        });
    }

    // Build strict allowlist of approved privileged SIDs: SYSTEM and BUILTIN\Administrators.
    // Fail closed if `CreateWellKnownSid` fails.
    let mut admin_sids: Vec<([u32; (SECURITY_MAX_SID_SIZE as usize).div_ceil(4)], &str)> =
        Vec::with_capacity(2);
    for (wk, label) in [
        (WinLocalSystemSid, "NT AUTHORITY\\SYSTEM (S-1-5-18)"),
        (
            WinBuiltinAdministratorsSid,
            "BUILTIN\\Administrators (S-1-5-32-544)",
        ),
    ] {
        let mut sid_buf = [0u32; (SECURITY_MAX_SID_SIZE as usize).div_ceil(4)];
        let mut sid_len = (sid_buf.len() * 4) as u32;
        // SAFETY: `sid_buf` is 4-byte aligned with `SECURITY_MAX_SID_SIZE` writable bytes.
        if unsafe {
            CreateWellKnownSid(
                wk,
                std::ptr::null_mut(),
                sid_buf.as_mut_ptr().cast(),
                &mut sid_len,
            )
        } == 0
        {
            return Err(OsError::Syscall {
                op: "CreateWellKnownSid",
                source: std::io::Error::last_os_error(),
            });
        }
        admin_sids.push((sid_buf, label));
    }

    let mut owner_ok = unsafe { EqualSid(owner_sid, current_user_sid) } != 0;
    if !owner_ok && allow_admin_owners {
        for (sid_buf, _) in &admin_sids {
            if unsafe { EqualSid(owner_sid, sid_buf.as_ptr() as PSID) } != 0 {
                owner_ok = true;
                break;
            }
        }
    }
    if !owner_ok {
        return Err(OsError::InsecurePermissions {
            path: path.display().to_string(),
            reason: "NTFS owner SID does not match current process user".to_string(),
        });
    }

    let mut acl_info = ACL_SIZE_INFORMATION {
        AceCount: 0,
        AclBytesInUse: 0,
        AclBytesFree: 0,
    };
    // SAFETY: `dacl` is valid while `_sd_guard` is alive.
    if unsafe {
        GetAclInformation(
            dacl,
            std::ptr::addr_of_mut!(acl_info).cast(),
            std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
    } == 0
    {
        return Err(OsError::Syscall {
            op: "GetAclInformation",
            source: std::io::Error::last_os_error(),
        });
    }

    for i in 0..acl_info.AceCount {
        let mut ace_ptr: *mut core::ffi::c_void = std::ptr::null_mut();
        // SAFETY: `i < acl_info.AceCount` and `dacl` is valid.
        if unsafe { GetAce(dacl, i, &mut ace_ptr) } == 0 || ace_ptr.is_null() {
            return Err(OsError::Syscall {
                op: "GetAce",
                source: std::io::Error::last_os_error(),
            });
        }
        // SAFETY: Every ACE begins with `ACE_HEADER`.
        let header = unsafe { *(ace_ptr.cast::<ACE_HEADER>()) };
        let ace_type = header.AceType;
        if ace_type == ACCESS_ALLOWED_COMPOUND_ACE_TYPE
            || ace_type == ACCESS_ALLOWED_OBJECT_ACE_TYPE
            || ace_type == ACCESS_ALLOWED_CALLBACK_ACE_TYPE
            || ace_type == ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE
        {
            return Err(OsError::InsecurePermissions {
                path: path.display().to_string(),
                reason: format!(
                    "unexpected non-simple allow ACE type {ace_type} in protected DACL"
                ),
            });
        }
        if ace_type == ACCESS_ALLOWED_ACE_TYPE {
            if (header.AceSize as usize) < std::mem::size_of::<ACCESS_ALLOWED_ACE>() {
                return Err(OsError::InsecurePermissions {
                    path: path.display().to_string(),
                    reason: format!("truncated ACCESS_ALLOWED_ACE (size {})", header.AceSize),
                });
            }
            // SAFETY: `ace_ptr` points to a validated `ACCESS_ALLOWED_ACE`.
            let sid_ptr: PSID = unsafe {
                std::ptr::addr_of!((*(ace_ptr.cast::<ACCESS_ALLOWED_ACE>())).SidStart) as PSID
            };
            if unsafe { IsValidSid(sid_ptr) } == 0 {
                return Err(OsError::InsecurePermissions {
                    path: path.display().to_string(),
                    reason: "invalid SID in ACCESS_ALLOWED_ACE".to_string(),
                });
            }
            let allowed = unsafe { EqualSid(sid_ptr, current_user_sid) } != 0
                || admin_sids
                    .iter()
                    .any(|(s, _)| unsafe { EqualSid(sid_ptr, s.as_ptr() as PSID) } != 0);
            if !allowed {
                return Err(OsError::InsecurePermissions {
                    path: path.display().to_string(),
                    reason: "NTFS DACL grants access to an unapproved SID (allowlist permits only current user, SYSTEM, Administrators)".to_string(),
                });
            }
        }
    }
    Ok(())
}

/// Applies private permissions to `path` (POSIX mode `unix_mode` on Unix; protected NTFS DACL
/// restricted to the current process user, `SYSTEM`, and `Administrators` on Windows).
pub fn set_private_path_permissions(path: &Path, unix_mode: u32) -> Result<(), OsError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(unix_mode)).map_err(|e| {
            OsError::Io {
                path: path.display().to_string(),
                source: e,
            }
        })
    }
    #[cfg(target_os = "windows")]
    {
        let _ = unix_mode;
        apply_windows_protected_dacl(path)
    }
    #[cfg(not(any(unix, target_os = "windows")))]
    {
        let _ = (path, unix_mode);
        Ok(())
    }
}

#[cfg(target_os = "windows")]
fn apply_windows_protected_dacl(path: &Path) -> Result<(), OsError> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_SUCCESS, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        SE_FILE_OBJECT, SetNamedSecurityInfoW,
    };
    use windows_sys::Win32::Security::{
        ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, GetTokenInformation, IsValidSid,
        OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
        TOKEN_QUERY, TOKEN_USER, TokenUser,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let meta = std::fs::symlink_metadata(path).map_err(|e| OsError::Io {
        path: path.display().to_string(),
        source: e,
    })?;
    if meta.file_type().is_symlink() {
        return Err(OsError::InsecurePermissions {
            path: path.display().to_string(),
            reason: "refusing to modify DACL on symlink".to_string(),
        });
    }
    let is_dir = meta.is_dir();

    let mut token = std::ptr::null_mut();
    // SAFETY: `GetCurrentProcess()` returns a pseudo-handle; `token` receives our handle.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(OsError::Syscall {
            op: "OpenProcessToken",
            source: std::io::Error::last_os_error(),
        });
    }
    let mut needed: u32 = 0;
    unsafe {
        let _ = GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
    }
    if (needed as usize) < std::mem::size_of::<TOKEN_USER>() {
        let err = std::io::Error::last_os_error();
        unsafe { CloseHandle(token) };
        return Err(OsError::Syscall {
            op: "GetTokenInformation(size)",
            source: err,
        });
    }
    let words = (needed as usize)
        .div_ceil(std::mem::size_of::<u64>())
        .max(1);
    let buf_bytes =
        u32::try_from(words.saturating_mul(std::mem::size_of::<u64>())).map_err(|_| {
            unsafe { CloseHandle(token) };
            OsError::InvalidSize(words)
        })?;
    let mut token_buf = vec![0u64; words];
    // SAFETY: `token_buf` is 8-byte aligned and holds `buf_bytes >= needed` writable bytes.
    let tok_ok = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            token_buf.as_mut_ptr().cast(),
            buf_bytes,
            &mut needed,
        )
    };
    unsafe { CloseHandle(token) };
    if tok_ok == 0 || (needed as usize) < std::mem::size_of::<TOKEN_USER>() {
        return Err(OsError::Syscall {
            op: "GetTokenInformation(TokenUser)",
            source: std::io::Error::last_os_error(),
        });
    }
    // SAFETY: `token_buf` holds initialized `TOKEN_USER`.
    let current_user_sid = unsafe { (*(token_buf.as_ptr().cast::<TOKEN_USER>())).User.Sid };
    if current_user_sid.is_null() || unsafe { IsValidSid(current_user_sid) } == 0 {
        return Err(OsError::InsecurePermissions {
            path: path.display().to_string(),
            reason: "current process TokenUser SID is invalid".to_string(),
        });
    }

    let mut str_sid: *mut u16 = std::ptr::null_mut();
    // SAFETY: `current_user_sid` was validated by `IsValidSid`; freed with `LocalFree`.
    if unsafe { ConvertSidToStringSidW(current_user_sid, &mut str_sid) } == 0 || str_sid.is_null() {
        return Err(OsError::Syscall {
            op: "ConvertSidToStringSidW",
            source: std::io::Error::last_os_error(),
        });
    }
    let user_sid = unsafe {
        let mut len = 0usize;
        while *str_sid.add(len) != 0 {
            len += 1;
        }
        let s = String::from_utf16_lossy(std::slice::from_raw_parts(str_sid, len));
        LocalFree(str_sid.cast());
        s
    };

    let flags = if is_dir { "OICI" } else { "" };
    let sddl = format!("D:P(A;{flags};GA;;;SY)(A;{flags};GA;;;BA)(A;{flags};GA;;;{user_sid})");
    let wide_sddl: Vec<u16> = std::ffi::OsStr::new(&sddl)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SDDL_REVISION_1 = 1
    // SAFETY: `wide_sddl` is NUL-terminated UTF-16; `sd` receives allocated descriptor.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide_sddl.as_ptr(),
            1,
            &mut sd,
            std::ptr::null_mut(),
        )
    } == 0
        || sd.is_null()
    {
        return Err(OsError::Syscall {
            op: "ConvertStringSecurityDescriptorToSecurityDescriptorW",
            source: std::io::Error::last_os_error(),
        });
    }

    let mut dacl_present: i32 = 0;
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut dacl_defaulted: i32 = 0;
    // SAFETY: `sd` is valid until `LocalFree(sd)` below.
    let got_dacl =
        unsafe { GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted) };
    if got_dacl == 0 || dacl_present == 0 || dacl.is_null() {
        let err = std::io::Error::last_os_error();
        unsafe { LocalFree(sd) };
        return Err(OsError::Syscall {
            op: "GetSecurityDescriptorDacl",
            source: err,
        });
    }

    let wide_path: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    // Set owner explicitly to the current process TokenUser SID too: elevated Windows
    // Administrators otherwise default new files/dirs to BUILTIN\Administrators (S-1-5-32-544),
    // which fails strict owner-SID verification.
    // SAFETY: `wide_path` is NUL-terminated UTF-16; `current_user_sid` lives in `token_buf` and
    // `dacl` stays valid while `sd` is alive.
    let rc = unsafe {
        SetNamedSecurityInfoW(
            wide_path.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION
                | DACL_SECURITY_INFORMATION
                | PROTECTED_DACL_SECURITY_INFORMATION,
            current_user_sid,
            std::ptr::null_mut(),
            dacl,
            std::ptr::null_mut(),
        )
    };
    unsafe { LocalFree(sd) };
    if rc != ERROR_SUCCESS {
        return Err(OsError::Syscall {
            op: "SetNamedSecurityInfoW",
            source: std::io::Error::from_raw_os_error(rc as i32),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "windows")]
    #[test]
    fn windows_protected_dacl_roundtrip() -> Result<(), Box<dyn std::error::Error>> {
        use std::io::Read;

        let tmp = std::env::temp_dir().join(format!("rust-kms-os-win-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp)?;
        set_private_path_permissions(&tmp, 0o700)?;
        verify_private_directory(&tmp)?;
        let f = tmp.join("secret.key");
        std::fs::write(&f, b"ok")?;
        assert!(open_verified_private_file(&f).is_err());
        assert!(open_verified_readonly_config_file(&f).is_err());
        assert!(open_verified_private_file(&tmp).is_err());
        set_private_path_permissions(&f, 0o600)?;
        verify_private_file(&f)?;
        let mut handle = open_verified_readonly_config_file(&f)?;
        let replacement = tmp.join("other.key");
        std::fs::write(&replacement, b"other")?;
        assert!(std::fs::rename(&replacement, &f).is_err());
        let mut data = Vec::new();
        handle.read_to_end(&mut data)?;
        assert_eq!(data, b"ok");
        drop(handle);
        let _ = std::fs::remove_dir_all(&tmp);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn verify_private_directory_rejects_world_readable() -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::PermissionsExt;
        let tmp = std::env::temp_dir().join(format!("rust-kms-os-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp)?;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755))?;
        assert!(verify_private_directory(&tmp).is_err());

        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o750))?;
        assert!(verify_private_directory(&tmp).is_err());
        verify_private_dir_mode(&tmp, 0o027)?;

        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o770))?;
        assert!(verify_private_dir_mode(&tmp, 0o027).is_err());

        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o700))?;
        verify_private_directory(&tmp)?;
        let _ = std::fs::remove_dir_all(&tmp);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn verify_rejects_symlinks_and_non_regular_files() -> Result<(), Box<dyn std::error::Error>> {
        use std::ffi::CString;
        use std::os::unix::fs::{PermissionsExt, symlink};

        let base =
            std::env::temp_dir().join(format!("rust-kms-os-symlink-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base)?;
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700))?;

        let real_dir = base.join("real_dir");
        std::fs::create_dir(&real_dir)?;
        std::fs::set_permissions(&real_dir, std::fs::Permissions::from_mode(0o700))?;
        let dir_link = base.join("dir_link");
        symlink(&real_dir, &dir_link)?;
        assert!(verify_private_directory(&dir_link).is_err());

        let real_file = base.join("secret.key");
        std::fs::write(&real_file, b"ok")?;
        std::fs::set_permissions(&real_file, std::fs::Permissions::from_mode(0o600))?;
        verify_private_file(&real_file)?;

        let file_link = base.join("file_link");
        symlink(&real_file, &file_link)?;
        assert!(verify_private_file(&file_link).is_err());
        assert!(open_file_nofollow(&file_link, std::fs::OpenOptions::new().read(true)).is_err());

        let fifo_path = base.join("pipe.fifo");
        let c_path = CString::new(fifo_path.to_str().ok_or("non-utf8 path")?)?;
        // SAFETY: `c_path` is a valid NUL-terminated path string.
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
        assert!(verify_private_file(&fifo_path).is_err());
        assert!(
            open_file_nofollow(
                &fifo_path,
                std::fs::OpenOptions::new().read(true).write(true)
            )
            .is_err()
        );

        let _ = std::fs::remove_dir_all(&base);
        Ok(())
    }
}
