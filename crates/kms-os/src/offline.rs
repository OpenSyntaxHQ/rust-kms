//! Exclusive ownership of an instance directory across offline publication and service startup.
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::Path;

pub const LOCK: &str = ".kms-instance.lock";
pub const JOURNAL: &str = ".kms-operation.json";

pub fn sync_dir(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(path)?
            .sync_all()?;
    }
    // Windows does not expose directory fsync through std. Files are flushed before rename.
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

/// Publish a same-volume name change. Windows requests a synchronous move.
pub fn rename(from: &Path, to: &Path, replace: bool) -> io::Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{
            MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
        };
        let mut from: Vec<u16> = from.as_os_str().encode_wide().collect();
        let mut to: Vec<u16> = to.as_os_str().encode_wide().collect();
        if from.contains(&0) || to.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "path contains NUL",
            ));
        }
        from.push(0);
        to.push(0);
        let flags = MOVEFILE_WRITE_THROUGH
            | if replace {
                MOVEFILE_REPLACE_EXISTING
            } else {
                0
            };
        // SAFETY: both vectors remain valid, NUL-terminated UTF-16 strings until the call returns.
        if unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), flags) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        if !replace && to.symlink_metadata().is_ok() {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        fs::rename(from, to)
    }
}

pub fn create_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    #[cfg(windows)]
    crate::set_private_path_permissions(path, 0o600).map_err(io::Error::other)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    sync_dir(
        path.parent()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or(Path::new(".")),
    )
}

pub fn private_dir(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(path)?;
    }
    #[cfg(not(unix))]
    fs::create_dir(path)?;
    #[cfg(windows)]
    crate::set_private_path_permissions(path, 0o700).map_err(io::Error::other)?;
    crate::verify_private_directory(path).map_err(io::Error::other)?;
    sync_dir(
        path.parent()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or(Path::new(".")),
    )
}

#[derive(Debug)]
pub struct InstanceLock {
    file: File,
    dir: std::path::PathBuf,
}

impl Drop for InstanceLock {
    fn drop(&mut self) {
        // A Unix child between fork and exec can still share the description.
        let _ = self.file.unlock();
    }
}

impl InstanceLock {
    pub fn acquire(dir: &Path) -> io::Result<Self> {
        crate::verify_private_directory(dir).map_err(io::Error::other)?;
        let dir = dir.canonicalize()?;
        let path = dir.join(LOCK);
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true);
        #[cfg(unix)]
        let file = {
            use std::os::unix::fs::OpenOptionsExt;
            crate::open_file_nofollow(&path, opts.mode(0o600)).map_err(io::Error::other)?
        };
        #[cfg(not(unix))]
        let file = {
            if path.is_symlink() {
                return Err(io::Error::other("invalid operation lock"));
            }
            opts.open(&path)?
        };
        file.try_lock().map_err(|error| match error {
            fs::TryLockError::WouldBlock => io::Error::new(
                io::ErrorKind::WouldBlock,
                "instance busy, stop daemon or other offline operation",
            ),
            fs::TryLockError::Error(error) => error,
        })?;
        Ok(Self { file, dir })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn require_clean(&self) -> io::Result<()> {
        match fs::symlink_metadata(self.dir.join(JOURNAL)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
            Ok(_) => Err(io::Error::other(format!(
                "incomplete operation, run kms-cli recover-operation --data-dir {} status",
                self.dir.display()
            ))),
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn instance_lock_release_does_not_wait_for_duplicate() -> io::Result<()> {
        let dir = std::env::temp_dir().join(format!("kms-instance-lock-{}", std::process::id()));
        private_dir(&dir)?;
        let result = (|| {
            let lock = InstanceLock::acquire(&dir)?;
            let duplicate = lock.file.try_clone()?;
            assert_eq!(
                InstanceLock::acquire(&dir).err().map(|e| e.kind()),
                Some(io::ErrorKind::WouldBlock)
            );

            drop(lock);
            let reopened = InstanceLock::acquire(&dir)?;
            drop(duplicate);
            assert_eq!(
                InstanceLock::acquire(&dir).err().map(|e| e.kind()),
                Some(io::ErrorKind::WouldBlock)
            );
            drop(reopened);
            Ok(())
        })();
        let cleanup = fs::remove_dir_all(dir);
        result.and(cleanup)
    }
}
