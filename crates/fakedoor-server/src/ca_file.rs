//! Writes the certificate of the generated CA for clients that may already
//! read the file.

use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, ErrorKind, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// Puts `pem` at `path` in one step, so that a client which reads during a
/// restart gets the old or the new certificate and never a part of one. The
/// permissions of an existing file stay as they are.
///
/// Writes in place where another file cannot take over the name: at a mount
/// point, in a directory that allows no new file, at a file of another owner or
/// group, and at a symbolic link or a device, which has to stay what it is.
///
/// Any other failure, such as a full disk, leaves an existing file as it is.
pub(crate) fn write(path: &Path, pem: &str) -> io::Result<()> {
    let existing = fs::symlink_metadata(path).ok();
    if existing.as_ref().is_none_or(Metadata::is_file) {
        match replace(path, pem, existing.as_ref()) {
            Err(error) if forbids_replacement(&error) => {}
            replaced => return replaced,
        }
    }
    fs::write(path, pem)
}

/// Whether the system refuses a new file or its new name, which says nothing
/// about a write to the existing file. `ResourceBusy` means a mount point.
fn forbids_replacement(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        ErrorKind::PermissionDenied | ErrorKind::ReadOnlyFilesystem | ErrorKind::ResourceBusy
    )
}

fn replace(path: &Path, pem: &str, existing: Option<&Metadata>) -> io::Result<()> {
    let (temporary, mut file) = create_beside(path)?;
    let replaced = file
        .write_all(pem.as_bytes())
        .and_then(|()| existing.map_or(Ok(()), |existing| take_over(&file, existing)))
        .and_then(|()| fs::rename(&temporary, path));
    if replaced.is_err() {
        drop(fs::remove_file(&temporary));
    }
    replaced
}

/// Creates a file in the directory of `path`. It never opens an existing entry,
/// because another user could have put a symbolic link there.
fn create_beside(path: &Path) -> io::Result<(PathBuf, File)> {
    let mut number = 0_u64;
    loop {
        let mut temporary = path.as_os_str().to_owned();
        temporary.push(format!(".{}-{number}.tmp", std::process::id()));
        let temporary = PathBuf::from(temporary);
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)
        {
            Err(error) if error.kind() == ErrorKind::AlreadyExists => number += 1,
            created => return created.map(|file| (temporary, file)),
        }
    }
}

/// Gives `file` the permissions of the file that it is to replace, or fails
/// when the two have another owner or group.
fn take_over(file: &File, existing: &Metadata) -> io::Result<()> {
    let created = file.metadata()?;
    if (created.uid(), created.gid()) != (existing.uid(), existing.gid()) {
        return Err(ErrorKind::PermissionDenied.into());
    }
    file.set_permissions(existing.permissions())
}
