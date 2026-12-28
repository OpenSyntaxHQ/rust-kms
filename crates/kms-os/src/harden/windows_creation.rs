use std::fs::{File, OpenOptions};
use std::io;
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::Path;
use std::ptr::{null, null_mut};

use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_CREATE, FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN_REPARSE_POINT,
    FILE_SYNCHRONOUS_IO_NONALERT, NtCreateFile,
};
use windows_sys::Win32::Foundation::{
    ERROR_SUCCESS, GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE, LocalFree,
    OBJ_CASE_INSENSITIVE, OBJ_DONT_REPARSE, RtlNtStatusToDosError, UNICODE_STRING,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1, SE_FILE_OBJECT,
    SetSecurityInfo,
};
use windows_sys::Win32::Security::{
    DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, GetSecurityDescriptorOwner,
    OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ, FILE_READ_ATTRIBUTES, FILE_SHARE_READ,
    FILE_SHARE_WRITE, FILE_TYPE_DISK, GetFileType, READ_CONTROL, SECURITY_IDENTIFICATION,
    SYNCHRONIZE, WRITE_DAC, WRITE_OWNER,
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

use super::verify_windows_file_handle;
use crate::OsError;
use crate::windows_ipc::process_user_sid;

const SHARE_ACTIVE: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE;

struct SecurityDescriptor(PSECURITY_DESCRIPTOR);

impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        // SAFETY: The descriptor is owned by this guard and was allocated by Win32.
        unsafe { LocalFree(self.0) };
    }
}

impl SecurityDescriptor {
    fn from_sddl(sddl: &str) -> io::Result<Self> {
        let wide: Vec<u16> = sddl.encode_utf16().chain([0]).collect();
        let mut descriptor = null_mut();
        // SAFETY: `wide` is NUL-terminated. On success, `descriptor` receives a LocalFree-owned SD.
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(descriptor))
    }

    fn private(directory: bool) -> io::Result<Self> {
        // TokenUser is the account SID even when TokenOwner defaults to Administrators.
        let user = process_user_sid()?;
        let flags = if directory { "OICI" } else { "" };
        Self::from_sddl(&format!(
            "O:{user}D:P(A;{flags};GA;;;SY)(A;{flags};GA;;;BA)(A;{flags};GA;;;{user})"
        ))
    }
}

fn open_existing(path: &Path, access: u32, allow_directory: bool) -> io::Result<File> {
    let mut flags = FILE_FLAG_OPEN_REPARSE_POINT;
    if allow_directory {
        flags |= FILE_FLAG_BACKUP_SEMANTICS;
    }
    OpenOptions::new()
        .access_mode(access)
        .share_mode(SHARE_ACTIVE)
        .custom_flags(flags)
        .security_qos_flags(SECURITY_IDENTIFICATION)
        .open(path)
}

pub(crate) fn open_windows_private_file_for_update(path: &Path) -> io::Result<File> {
    let file = open_existing(path, GENERIC_READ | GENERIC_WRITE, false)?;
    verify_windows_file_handle(&file, path, false, false).map_err(io::Error::other)?;
    Ok(file)
}

pub(crate) fn create_windows_private_file(path: &Path) -> io::Result<File> {
    create_private(path, false)
}

pub(crate) fn create_windows_private_dir(path: &Path) -> io::Result<()> {
    create_private(path, true).map(drop)
}

fn create_private(path: &Path, directory: bool) -> io::Result<File> {
    let file = create_with_descriptor(path, directory, &SecurityDescriptor::private(directory)?)?;
    verify_windows_file_handle(&file, path, directory, false).map_err(io::Error::other)?;
    Ok(file)
}

fn create_with_descriptor(
    path: &Path,
    directory: bool,
    descriptor: &SecurityDescriptor,
) -> io::Result<File> {
    let mut leaf: Vec<u16> = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing private path name"))?
        .encode_wide()
        .collect();
    if leaf
        .iter()
        .any(|c| *c < 32 || b"<>:\"/\\|?*".iter().any(|b| u16::from(*b) == *c))
        || matches!(leaf.last(), Some(0x20 | 0x2e))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid private path name",
        ));
    }
    let len = u16::try_from(leaf.len() * size_of::<u16>())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "private path name too long"))?;
    let mut name = UNICODE_STRING {
        Length: len,
        MaximumLength: len,
        Buffer: leaf.as_mut_ptr(),
    };
    let parent_path = path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let parent = open_existing(parent_path, FILE_GENERIC_READ, true)?;
    let metadata = parent.metadata()?;
    // SAFETY: `parent` owns the live handle and remains open through creation below.
    if unsafe { GetFileType(parent.as_raw_handle()) } != FILE_TYPE_DISK
        || !metadata.is_dir()
        || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid private path parent",
        ));
    }
    let attributes = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: parent.as_raw_handle(),
        ObjectName: &mut name,
        Attributes: OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
        SecurityDescriptor: descriptor.0.cast(),
        SecurityQualityOfService: null_mut(),
    };
    let (access, options) = if directory {
        (FILE_READ_ATTRIBUTES | READ_CONTROL, FILE_DIRECTORY_FILE)
    } else {
        (
            GENERIC_READ | GENERIC_WRITE,
            FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT,
        )
    };
    let mut handle = null_mut();
    let mut status_block = IO_STATUS_BLOCK::default();
    // SAFETY: The directory handle, leaf name, and security descriptor remain live for this
    // synchronous call. Both outputs have writable storage. Unlike CreateDirectoryW, this API
    // returns the handle of the new directory for validation before callers populate it.
    let status = unsafe {
        NtCreateFile(
            &mut handle,
            access | SYNCHRONIZE,
            &attributes,
            &mut status_block,
            null(),
            FILE_ATTRIBUTE_NORMAL,
            SHARE_ACTIVE,
            FILE_CREATE,
            options | FILE_SYNCHRONOUS_IO_NONALERT,
            null(),
            0,
        )
    };
    if status < 0 {
        // SAFETY: This conversion accepts any NTSTATUS, with no storage or lifetime requirements.
        let error = unsafe { RtlNtStatusToDosError(status) };
        return Err(io::Error::from_raw_os_error(error as i32));
    }
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::other(
            "Windows private creation returned no handle",
        ));
    }
    // SAFETY: Successful NtCreateFile transferred an owned file handle to this function.
    Ok(unsafe { File::from_raw_handle(handle) })
}

pub(super) fn apply_windows_protected_dacl(path: &Path) -> Result<(), OsError> {
    apply_permissions(path).map_err(|source| OsError::Io {
        path: path.display().to_string(),
        source,
    })
}

fn apply_permissions(path: &Path) -> io::Result<()> {
    // The same handle supports inheritance processing and reads back the protected ACL.
    let file = open_existing(path, FILE_GENERIC_READ | WRITE_DAC | WRITE_OWNER, true)?;
    let metadata = file.metadata()?;
    // SAFETY: The file owns the live handle during inspection and permission setting.
    if unsafe { GetFileType(file.as_raw_handle()) } != FILE_TYPE_DISK
        || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid private path type",
        ));
    }
    let descriptor = SecurityDescriptor::private(metadata.is_dir())?;
    let mut owner = null_mut();
    let mut dacl = null_mut();
    let mut present = 0;
    let mut defaulted = 0;
    // SAFETY: The descriptor is live and these outputs borrow from it for the next call.
    if unsafe { GetSecurityDescriptorOwner(descriptor.0, &mut owner, &mut defaulted) } == 0
        || unsafe {
            GetSecurityDescriptorDacl(descriptor.0, &mut present, &mut dacl, &mut defaulted)
        } == 0
    {
        return Err(io::Error::last_os_error());
    }
    if owner.is_null() || present == 0 || dacl.is_null() {
        return Err(io::Error::other(
            "private security descriptor is missing its owner or DACL",
        ));
    }
    // SAFETY: The handle remains open and owner and dacl remain valid in `descriptor`.
    let result = unsafe {
        SetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION
                | DACL_SECURITY_INFORMATION
                | PROTECTED_DACL_SECURITY_INFORMATION,
            owner,
            null_mut(),
            dacl,
            null_mut(),
        )
    };
    if result != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(result as i32));
    }
    verify_windows_file_handle(&file, path, metadata.is_dir(), false).map_err(io::Error::other)
}

#[cfg(test)]
mod tests {
    use super::{SecurityDescriptor, create_with_descriptor};
    use crate::harden::{
        create_windows_private_dir, create_windows_private_file,
        open_windows_private_file_for_update, open_windows_verified,
    };
    use crate::windows_ipc::{pipe_owner_sid, process_user_sid};
    use std::io;
    use std::io::{Read, Seek, Write};
    use std::os::windows::io::AsHandle;

    #[test]
    fn private_objects_exclude_inherited_permissions_and_preserve_existing_destinations()
    -> io::Result<()> {
        let temp =
            std::env::temp_dir().join(format!("rust-kms-win-private-{}", std::process::id()));
        let parent = create_with_descriptor(
            &temp,
            true,
            &SecurityDescriptor::from_sddl("D:P(A;OICI;GA;;;WD)")?,
        )?;
        drop(parent);
        let result = (|| {
            let inherited = temp.join("inherited");
            std::fs::write(&inherited, b"existing")?;
            assert!(crate::verify_private_file(&inherited).is_err());
            assert!(open_windows_private_file_for_update(&inherited).is_err());
            assert!(matches!(
                create_windows_private_file(&inherited),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists
            ));
            assert_eq!(std::fs::read(&inherited)?, b"existing");
            assert!(crate::verify_private_file(&inherited).is_err());

            let path = temp.join("private.key");
            let mut file = create_windows_private_file(&path)?;
            // Compare the owner with the account SID on the actual write handle.
            let user = process_user_sid()?;
            assert_eq!(pipe_owner_sid(file.as_handle())?, user);
            file.write_all(b"private")?;
            file.rewind()?;
            let mut bytes = Vec::new();
            file.read_to_end(&mut bytes)?;
            assert_eq!(bytes, b"private");
            let second = open_windows_private_file_for_update(&path)?;
            file.try_lock().map_err(io::Error::other)?;
            assert!(matches!(
                second.try_lock(),
                Err(std::fs::TryLockError::WouldBlock)
            ));
            file.unlock()?;
            drop(second);
            drop(file);

            let dir = temp.join("private-dir");
            create_windows_private_dir(&dir)?;
            assert!(matches!(
                create_windows_private_dir(&dir),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists
            ));
            let handle = open_windows_verified(&dir, true, false).map_err(io::Error::other)?;
            assert_eq!(pipe_owner_sid(handle.as_handle())?, user);
            Ok(())
        })();
        let cleanup = std::fs::remove_dir_all(&temp);
        result.and(cleanup)
    }
}
