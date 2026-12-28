//! Exclusive ownership of an instance directory across offline publication and service startup.
#[cfg(unix)]
use std::fs::OpenOptions;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};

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
    #[cfg(target_os = "linux")]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

        if replace {
            return fs::rename(from, to);
        }
        let as_c_path =
            |path: &Path| CString::new(path.as_os_str().as_bytes()).map_err(io::Error::other);
        let from = as_c_path(from)?;
        let to = as_c_path(to)?;
        // SAFETY: both paths are valid NUL-terminated strings for the full system call.
        let result = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                libc::AT_FDCWD,
                from.as_ptr(),
                libc::AT_FDCWD,
                to.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        if !replace && to.symlink_metadata().is_ok() {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        fs::rename(from, to)
    }
}

/// Creates a new private file and returns the handle used for subsequent writes.
pub fn create_private_file(path: &Path) -> io::Result<File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        crate::open_file_nofollow(
            path,
            OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .mode(0o600),
        )
        .map_err(|error| match error {
            crate::OsError::Io { source, .. } => source,
            other => io::Error::other(other),
        })
    }
    #[cfg(windows)]
    crate::harden::create_windows_private_file(path)
}

/// Opens an existing private file and verifies the handle used to update it.
#[cfg(windows)]
pub fn open_private_file_for_update(path: &Path) -> io::Result<File> {
    crate::harden::open_windows_private_file_for_update(path)
}

pub fn create_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = create_private_file(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    sync_dir(parent_dir(path))
}

pub fn private_dir(path: &Path) -> io::Result<()> {
    create_directory(path, 0o700)?;
    crate::verify_private_directory(path).map_err(io::Error::other)?;
    sync_dir(parent_dir(path))
}

fn parent_dir(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

/// Canonicalize the existing prefix of a path whose final components may be absent.
pub fn canonical_path_allow_missing(path: &Path) -> io::Result<PathBuf> {
    let absolute = std::path::absolute(path)?;
    let mut ancestor = absolute.as_path();
    let mut names = Vec::new();
    loop {
        match ancestor.canonicalize() {
            Ok(mut canonical) => {
                canonical.extend(names.into_iter().rev());
                return Ok(canonical);
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let (Some(parent), Some(name)) = (ancestor.parent(), ancestor.file_name()) else {
                    return Err(error);
                };
                names.push(name);
                ancestor = parent;
            }
            Err(error) => return Err(error),
        }
    }
}

/// Resolve a file in a pre-provisioned private directory outside managed directories.
pub fn private_file_path_outside(path: &Path, managed_dirs: &[&Path]) -> io::Result<PathBuf> {
    let Some(Component::Normal(name)) = path.components().next_back() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a file name",
        ));
    };
    let parent = parent_dir(path);
    crate::verify_private_directory(parent).map_err(io::Error::other)?;
    let parent = parent.canonicalize()?;
    for managed in managed_dirs {
        if parent.starts_with(canonical_path_allow_missing(managed)?) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "private file must sit outside managed directories",
            ));
        }
    }
    Ok(parent.join(name))
}

fn create_directory(path: &Path, mode: u32) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(mode).create(path)?;
    }
    #[cfg(windows)]
    {
        let _ = mode;
        crate::harden::create_windows_private_dir(path)?;
    }
    Ok(())
}

/// Creates missing directory components, publishing each parent link before descending.
pub fn create_directory_tree(path: &Path, mode: u32) -> io::Result<()> {
    create_directory_tree_with_sync(path, mode, sync_dir)
}

fn create_directory_tree_with_sync(
    path: &Path,
    mode: u32,
    mut sync: impl FnMut(&Path) -> io::Result<()>,
) -> io::Result<()> {
    let mut missing = Vec::new();
    let mut ancestor = path;
    loop {
        match ancestor.symlink_metadata() {
            Ok(metadata) if metadata.is_dir() => break,
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::NotADirectory,
                    "expected directory",
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                if ancestor.file_name().is_none() {
                    return Err(error);
                }
                missing.push(ancestor);
                ancestor = parent_dir(ancestor);
            }
            Err(error) => return Err(error),
        }
    }
    // The existing edge may come from a prior creation with an unconfirmed barrier.
    if ancestor.parent().is_some() {
        sync(parent_dir(ancestor))?;
    }
    for dir in missing.into_iter().rev() {
        create_directory(dir, mode)?;
        sync(parent_dir(dir))?;
    }
    Ok(())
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
        #[cfg(unix)]
        let file = {
            use std::os::unix::fs::OpenOptionsExt;
            crate::open_file_nofollow(
                &path,
                OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create(true)
                    .mode(0o600),
            )
            .map_err(io::Error::other)?
        };
        #[cfg(windows)]
        let file = match create_private_file(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                open_private_file_for_update(&path)?
            }
            Err(error) => return Err(error),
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
    fn directory_tree_waits_for_each_parent_barrier() -> io::Result<()> {
        let root = std::env::temp_dir().join(format!("kms-durable-tree-{}", std::process::id()));
        private_dir(&root)?;
        let parent = root.join("parent");
        let target = parent.join("target");
        let result = (|| {
            let Err(error) = create_directory_tree_with_sync(&target, 0o700, |dir| {
                if dir == root {
                    return Err(io::Error::other("injected parent namespace failure"));
                }
                sync_dir(dir)
            }) else {
                return Err(io::Error::other(
                    "directory creation continued after a failed barrier",
                ));
            };
            assert_eq!(error.to_string(), "injected parent namespace failure");
            assert!(parent.is_dir());
            assert!(!target.exists());
            let mut synced = Vec::new();
            create_directory_tree_with_sync(&target, 0o700, |dir| {
                synced.push(dir.to_path_buf());
                sync_dir(dir)
            })?;
            assert_eq!(synced, [root.clone(), parent]);
            crate::verify_private_directory(&target).map_err(io::Error::other)
        })();
        let cleanup = fs::remove_dir_all(root);
        result.and(cleanup)
    }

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
