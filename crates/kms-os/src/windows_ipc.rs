//! Windows local IPC identity and access rights shared by server and client.

use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle};
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{ERROR_SUCCESS, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSidToSidW, GetSecurityInfo, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, OWNER_SECURITY_INFORMATION, PSID, RevertToSelf, SECURITY_MAX_SID_SIZE,
    TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_OVERLAPPED, FILE_READ_DATA, FILE_WRITE_DATA, READ_CONTROL, SECURITY_IDENTIFICATION,
    SYNCHRONIZE,
};
use windows_sys::Win32::System::Pipes::{GetNamedPipeClientProcessId, ImpersonateNamedPipeClient};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken,
};

pub const PIPE_CLIENT_HELLO: &[u8; 12] = b"RKMS-PIPE-1\0";
pub const PIPE_SERVER_ACK: &[u8; 12] = b"RKMS-ACK--1\0";

/// Individual duplex data rights and security descriptor access. FILE_APPEND_DATA
/// shares a bit with FILE_CREATE_PIPE_INSTANCE and must be excluded.
pub const PIPE_CLIENT_ACCESS: u32 = FILE_READ_DATA | FILE_WRITE_DATA | READ_CONTROL | SYNCHRONIZE;

struct LocalAllocation(*mut c_void);

impl Drop for LocalAllocation {
    fn drop(&mut self) {
        // SAFETY: The pointer was allocated by a Win32 API that requires LocalFree.
        unsafe { LocalFree(self.0) };
    }
}

/// Restricts the path to the local named-pipe namespace and a single pipe name.
pub fn validate_pipe_name(name: &str) -> io::Result<()> {
    let valid = name
        .get(..9)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(r"\\.\pipe\"))
        && name
            .get(9..)
            .is_some_and(|suffix| !suffix.is_empty() && !suffix.contains(['\\', '/', '\0']));
    if !valid || name.encode_utf16().count() > 256 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a local Windows named pipe path",
        ));
    }
    Ok(())
}

/// Opens a pipe with identification-only, static client context. The handle is
/// suitable for an overlapped I/O reactor and is verified before being returned.
pub fn open_verified_pipe_client(name: &str, expected_sid: &str) -> io::Result<File> {
    validate_pipe_name(name)?;
    let file = OpenOptions::new()
        .access_mode(PIPE_CLIENT_ACCESS)
        .share_mode(0)
        .custom_flags(FILE_FLAG_OVERLAPPED)
        .security_qos_flags(SECURITY_IDENTIFICATION)
        .open(name)?;
    if pipe_owner_sid(file.as_handle())? != expected_sid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Windows pipe owner differs from the configured server SID",
        ));
    }
    Ok(file)
}

/// Reads the owner of the particular named-pipe handle used for I/O.
pub fn pipe_owner_sid(pipe: BorrowedHandle<'_>) -> io::Result<String> {
    let mut owner = null_mut();
    let mut descriptor = null_mut();
    // SAFETY: The borrowed handle is live and the descriptor returned on success
    // owns the memory pointed to by owner. The unused output pointers are null.
    let rc = unsafe {
        GetSecurityInfo(
            pipe.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut descriptor,
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(rc as i32));
    }
    if descriptor.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Windows pipe security descriptor lacks an owner",
        ));
    }
    let _descriptor = LocalAllocation(descriptor);
    // SAFETY: owner is a SID within the descriptor kept alive above.
    unsafe { sid_to_string(owner) }
}

/// Parses a numeric SID and returns its canonical spelling.
pub fn canonical_sid(value: &str) -> io::Result<String> {
    if value.len() > 184
        || !value.starts_with("S-1-")
        || !value[4..].bytes().all(|b| b.is_ascii_digit() || b == b'-')
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a numeric Windows SID",
        ));
    }
    let wide: Vec<u16> = value.encode_utf16().chain([0]).collect();
    let mut sid = null_mut();
    // SAFETY: wide is NUL-terminated and sid receives a LocalFree-owned SID on success.
    if unsafe { ConvertStringSidToSidW(wide.as_ptr(), &mut sid) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let _sid = LocalAllocation(sid);
    // SAFETY: ConvertStringSidToSidW returned a valid SID and _sid keeps it alive.
    unsafe { sid_to_string(sid) }
}

/// Exact account SID, independent of the token's default owner or group membership.
pub fn process_user_sid() -> io::Result<String> {
    let mut token = null_mut();
    // SAFETY: GetCurrentProcess provides a pseudo-handle. On success OpenProcessToken
    // returns a new handle which is immediately owned by token below.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: OpenProcessToken transferred an owned, non-null token handle.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    token_user_sid(token.as_handle())
}

struct RevertGuard;

impl Drop for RevertGuard {
    fn drop(&mut self) {
        // SAFETY: The guard stays on the thread that just impersonated the client.
        // If Windows cannot restore the service identity, process execution must end.
        if unsafe { RevertToSelf() } == 0 {
            std::process::abort();
        }
    }
}

/// Returns the account SID of the pipe's last received message and the client PID.
/// The server must have already received the validated client preface.
pub fn received_pipe_client_identity(pipe: BorrowedHandle<'_>) -> io::Result<(String, u32)> {
    let handle = pipe.as_raw_handle();
    let mut pid = 0;
    // SAFETY: handle is borrowed and live, and pid is a writable u32.
    if unsafe { GetNamedPipeClientProcessId(handle, &mut pid) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: The caller has received the preface on this connected server handle.
    // The guard restores this thread before returning and there are no suspension points.
    if unsafe { ImpersonateNamedPipeClient(handle) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let _revert = RevertGuard;

    let mut token = null_mut();
    // SAFETY: The current thread pseudo-handle is valid. TRUE checks access using
    // the service account, and the out pointer receives a newly owned token handle.
    if unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: OpenThreadToken transferred an owned, non-null token handle.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    Ok((token_user_sid(token.as_handle())?, pid))
}

fn token_user_sid(token: BorrowedHandle<'_>) -> io::Result<String> {
    #[repr(C)]
    struct TokenUserBuffer {
        header: TOKEN_USER,
        sid: [u32; (SECURITY_MAX_SID_SIZE as usize).div_ceil(4)],
    }
    let mut buffer = std::mem::MaybeUninit::<TokenUserBuffer>::uninit();
    let mut bytes = 0;
    // SAFETY: token is borrowed and live. The aligned buffer has room for the
    // TOKEN_USER header and the largest SID allowed by Windows.
    let ok = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            buffer.as_mut_ptr().cast(),
            size_of::<TokenUserBuffer>() as u32,
            &mut bytes,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    if (bytes as usize) < size_of::<TOKEN_USER>() || bytes as usize > size_of::<TokenUserBuffer>() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid Windows TOKEN_USER size",
        ));
    }
    // SAFETY: On success GetTokenInformation writes the header and points Sid to
    // initialized SID storage within buffer, which remains alive during conversion.
    unsafe { sid_to_string((*buffer.as_ptr()).header.User.Sid) }
}

// SAFETY: sid must point to a Windows SID that remains alive through conversion.
unsafe fn sid_to_string(sid: PSID) -> io::Result<String> {
    if sid.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing Windows SID",
        ));
    }
    let mut wide = null_mut();
    // SAFETY: sid is valid by contract, and wide receives a LocalFree-owned string.
    if unsafe { ConvertSidToStringSidW(sid, &mut wide) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let _wide = LocalAllocation(wide.cast());
    let mut len = 0;
    // SAFETY: ConvertSidToStringSidW returns a NUL-terminated UTF-16 string.
    unsafe {
        while *wide.add(len) != 0 {
            len += 1;
        }
        String::from_utf16(std::slice::from_raw_parts(wide, len)).map_err(io::Error::other)
    }
}
