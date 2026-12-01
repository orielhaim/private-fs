//! OpenBSD's native UFS permission boundary.

use crate::{Error, Result};
use rustix::fs;
use std::os::fd::BorrowedFd;

pub(super) fn verify_filesystem(fd: BorrowedFd<'_>) -> Result<()> {
    let stat = fs::fstatfs(fd)?;
    let name = || {
        stat.f_fstypename[..4]
            .iter()
            .map(|byte| byte.to_ne_bytes()[0])
    };
    // FFS1, FFS2, and MFS use UFS vnode operations for access and creation.
    // Locality alone says nothing about ownership or access enforcement.
    if stat.f_flags & libc::MNT_LOCAL as u32 == 0
        || stat.f_flags & libc::MNT_NOPERM as u32 != 0
        || !(name().eq(*b"ffs\0") || name().eq(*b"mfs\0"))
    {
        return Err(Error::UnsupportedFilesystem {
            capability: "OpenBSD local FFS or MFS permissions",
        });
    }
    Ok(())
}

pub(super) fn require_sync(fd: BorrowedFd<'_>) -> Result<()> {
    // ffs_fsync asks ffs_update to wait, but ffs_update on an async
    // mount still schedules the inode write without waiting.
    if fs::fstatfs(fd)?.f_flags & libc::MNT_ASYNC as u32 != 0 {
        return Err(Error::UnsupportedFilesystem {
            capability: "OpenBSD synchronous inode updates",
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests;
