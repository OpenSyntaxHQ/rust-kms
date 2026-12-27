use std::io;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Component, Path, PathBuf};

/// Checks every ancestor before pathname-based IPC. Root and the selected service
/// UID are trusted to manage the endpoint. By default the selected UID is the caller.
pub fn verify_unix_socket_parent(path: &Path, trusted_uid: Option<u32>) -> io::Result<()> {
    let Some(parent) = path.parent().filter(|p| p.is_absolute()) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Unix socket must have an absolute filesystem path",
        ));
    };
    if path.file_name().is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "missing Unix socket name",
        ));
    }
    let trusted_uid = trusted_uid.unwrap_or_else(crate::effective_uid);
    let mut components = parent.components().peekable();
    let mut ancestor = PathBuf::new();
    while let Some(part) = components.next() {
        if !matches!(part, Component::RootDir | Component::Normal(_)) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Unix socket ancestry must have no parent traversal",
            ));
        }
        ancestor.push(part);
        let metadata = std::fs::symlink_metadata(&ancestor)?;
        if !metadata.is_dir() || (metadata.uid() != 0 && metadata.uid() != trusted_uid) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "Unix socket ancestor `{}` is not a trusted directory",
                    ancestor.display()
                ),
            ));
        }
        // A root-owned sticky directory (such as /tmp) can protect an existing
        // trusted owner's child entry. The socket's direct parent must deny writes.
        let protected_by_sticky =
            metadata.uid() == 0 && metadata.mode() & 0o1000 != 0 && components.peek().is_some();
        if metadata.mode() & 0o022 != 0 && !protected_by_sticky {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "Unix socket ancestor `{}` grants group or public writes",
                    ancestor.display()
                ),
            ));
        }
    }
    Ok(())
}

/// Checks the trusted parent chain and refuses symlinks or non-socket endpoints.
pub fn verify_unix_socket_endpoint(path: &Path, trusted_uid: Option<u32>) -> io::Result<()> {
    verify_unix_socket_parent(path, trusted_uid)?;
    if !std::fs::symlink_metadata(path)?.file_type().is_socket() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Unix IPC path is not a socket",
        ));
    }
    Ok(())
}
