//! Directory-FD-pinned file operations (`openat`, `O_NOFOLLOW`, `fstatat`,
//! `fchown`, `fchmod`, `renameat`, `unlinkat`) for provisional host staging.
//!
//! Walking every component from `/` with `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`
//! keeps an open file descriptor anchored on the real parent directory so a
//! concurrent symlink swap cannot redirect reads, writes or renames.

#![allow(unsafe_code)]

use std::ffi::CString;
use std::fs::File;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::{AsRawFd, FromRawFd, RawFd};
use std::path::{Component, Path};

pub(super) struct DirFd(RawFd);

impl Drop for DirFd {
    fn drop(&mut self) {
        // SAFETY: `self.0` is a valid owned file descriptor opened by this module.
        let _ = unsafe { libc::close(self.0) };
    }
}

fn c_name(raw: &[u8]) -> io::Result<CString> {
    if raw.is_empty() || raw.contains(&0) || raw.contains(&b'/') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid path component",
        ));
    }
    CString::new(raw).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "interior NUL byte"))
}

pub(super) fn open_pinned_dir(dir: &Path) -> io::Result<DirFd> {
    let root_c = CString::new("/").map_err(io::Error::other)?;
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC;
    // SAFETY: `root_c` is a valid NUL-terminated string literal.
    let root_fd = unsafe { libc::open(root_c.as_ptr(), flags) };
    if root_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut cur = DirFd(root_fd);
    let mut saw_root = false;
    for comp in dir.components() {
        match comp {
            Component::RootDir => saw_root = true,
            Component::Normal(part) => {
                if !saw_root {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "pinned directory path must be absolute",
                    ));
                }
                let seg = c_name(part.as_bytes())?;
                // SAFETY: `cur.0` is a valid directory fd and `seg` is NUL-terminated.
                let next_fd =
                    unsafe { libc::openat(cur.0, seg.as_ptr(), flags | libc::O_NOFOLLOW) };
                if next_fd < 0 {
                    return Err(io::Error::last_os_error());
                }
                cur = DirFd(next_fd);
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "pinned directory path contains non-normal component",
                ));
            }
        }
    }
    if !saw_root {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "pinned directory path must be absolute",
        ));
    }
    Ok(cur)
}

pub(super) fn open_file_readonly_nofollow(dir: &DirFd, name: &str) -> io::Result<Option<File>> {
    let seg = c_name(name.as_bytes())?;
    let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK;
    // SAFETY: `dir.0` is a valid directory fd and `seg` is NUL-terminated.
    let fd = unsafe { libc::openat(dir.0, seg.as_ptr(), flags) };
    if fd < 0 {
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::NotFound {
            return Ok(None);
        }
        return Err(err);
    }
    // SAFETY: `fd` is a freshly opened owned file descriptor.
    Ok(Some(unsafe { File::from_raw_fd(fd) }))
}

pub(super) fn stat_mode_nofollow(dir: &DirFd, name: &str) -> io::Result<Option<u32>> {
    let seg = c_name(name.as_bytes())?;
    // SAFETY: `libc::stat` is a plain C struct; all-zero bits are valid before `fstatat` initializes it.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `dir.0` is valid, `seg` is NUL-terminated and `st` is writable.
    let rc = unsafe { libc::fstatat(dir.0, seg.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) };
    if rc < 0 {
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::NotFound {
            return Ok(None);
        }
        return Err(err);
    }
    #[allow(clippy::unnecessary_cast)]
    Ok(Some(st.st_mode as u32))
}

pub(super) fn create_temp_file_nofollow(dir: &DirFd, name: &str, mode: u32) -> io::Result<File> {
    let seg = c_name(name.as_bytes())?;
    let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: `dir.0` is valid, `seg` is NUL-terminated and mode is passed for O_CREAT.
    let fd = unsafe { libc::openat(dir.0, seg.as_ptr(), flags, mode as libc::c_uint) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a freshly opened owned file descriptor.
    Ok(unsafe { File::from_raw_fd(fd) })
}

pub(super) fn fchown_fd(file: &File, uid: u32, gid: u32) -> io::Result<()> {
    // SAFETY: `file.as_raw_fd()` is valid and uid/gid are plain integers.
    let rc = unsafe { libc::fchown(file.as_raw_fd(), uid as libc::uid_t, gid as libc::gid_t) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub(super) fn fchmod_fd(file: &File, mode: u32) -> io::Result<()> {
    // SAFETY: `file.as_raw_fd()` is valid and mode is a plain integer.
    let rc = unsafe { libc::fchmod(file.as_raw_fd(), mode as libc::mode_t) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub(super) fn rename_in_dir(dir: &DirFd, old: &str, new: &str) -> io::Result<()> {
    let old_c = c_name(old.as_bytes())?;
    let new_c = c_name(new.as_bytes())?;
    // SAFETY: `dir.0` is valid and both names are NUL-terminated single components.
    let rc = unsafe { libc::renameat(dir.0, old_c.as_ptr(), dir.0, new_c.as_ptr()) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub(super) fn unlink_in_dir(dir: &DirFd, name: &str) -> io::Result<()> {
    let seg = c_name(name.as_bytes())?;
    // SAFETY: `dir.0` is valid and `seg` is a NUL-terminated single component.
    let rc = unsafe { libc::unlinkat(dir.0, seg.as_ptr(), 0) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub(super) fn sync_dir(dir: &DirFd) -> io::Result<()> {
    // SAFETY: `dir.0` is a valid directory fd.
    let rc = unsafe { libc::fsync(dir.0) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}
