use crate::{PrivateDir, PrivateFile, Result};
use std::path::Path;

/// The kind of lock held by a [`FileLease`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockMode {
    /// Only one cooperating holder may lock this file object.
    Exclusive,
    /// Multiple shared holders may coexist. Exclusive locks conflict.
    Shared,
}

/// An owning lease on a verified private lock file.
///
/// The lease keeps its file handle open until it is unlocked or dropped.
/// Keep the lock file at a stable name while any process may hold or acquire a
/// lease. Locks apply to the opened object. Replacing or removing the name can
/// leave different processes locking different objects.
///
/// Use dedicated lock files. Unix uses advisory `flock`. Windows locks a byte
/// range covering the file, which can interfere with ordinary reads and writes.
/// Unix descriptors close on exec. A child that forks without exec can still
/// keep a lock alive through its inherited descriptor.
#[must_use = "dropping the lease releases the lock"]
#[derive(Debug)]
pub struct FileLease {
    file: PrivateFile,
}

impl PrivateDir {
    /// Open or privately create a lock file and wait for the requested lock.
    ///
    /// Existing content is preserved. The file is opened for read/write access
    /// and its privacy is checked before and after locking. Native errors,
    /// including interrupted waits, are returned to the caller.
    ///
    /// Acquire each lock once per operation. Reacquiring a lock or waiting to
    /// upgrade a shared lock while still holding it can deadlock.
    pub fn lock_file(&self, path: impl AsRef<Path>, mode: LockMode) -> Result<FileLease> {
        let file = self.open_lock_file(path)?;
        native::lock(&file, mode)?;
        FileLease::verify_locked(file)
    }

    /// Open or privately create a lock file and attempt to lock it without waiting.
    ///
    /// `Ok(None)` means native lock contention. Security checks and other failures
    /// return errors. Acquisition can create a private lock file even if a
    /// competing caller locks it first.
    pub fn try_lock_file(
        &self,
        path: impl AsRef<Path>,
        mode: LockMode,
    ) -> Result<Option<FileLease>> {
        let file = self.open_lock_file(path)?;
        if native::try_lock(&file, mode)? {
            FileLease::verify_locked(file).map(Some)
        } else {
            Ok(None)
        }
    }

    fn open_lock_file(&self, path: impl AsRef<Path>) -> Result<PrivateFile> {
        // Acquisition validates the retained object before any lock operation.
        self.open_file_with(
            path,
            crate::OpenOptions {
                access: crate::FileAccess::ReadWrite,
                creation: crate::FileCreation::OpenOrCreate,
                ..crate::OpenOptions::default()
            },
        )
    }
}

impl FileLease {
    fn verify_locked(file: PrivateFile) -> Result<Self> {
        let lease = Self { file };
        if let Err(error) = lease.file.verify() {
            // Preserve the verification error. Closing the owned handle also
            // releases the lock if native unlock fails.
            let _ = lease.unlock();
            return Err(error);
        }
        Ok(lease)
    }

    /// Release the lock and close the owned file, reporting any native error.
    ///
    /// Dropping the lease also releases it through handle closure. On Windows
    /// the operating system may defer close-based release. Use this method
    /// when the caller needs to confirm release before proceeding.
    pub fn unlock(self) -> Result<()> {
        native::unlock(&self.file)
    }
}

#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "netbsd",
    windows
))]
mod native {
    use super::{LockMode, PrivateFile, Result};
    use std::fs::TryLockError;

    pub(super) fn lock(file: &PrivateFile, mode: LockMode) -> Result<()> {
        let file = file.raw_file();
        match mode {
            LockMode::Exclusive => file.lock()?,
            LockMode::Shared => file.lock_shared()?,
        }
        Ok(())
    }

    pub(super) fn try_lock(file: &PrivateFile, mode: LockMode) -> Result<bool> {
        let file = file.raw_file();
        match match mode {
            LockMode::Exclusive => file.try_lock(),
            LockMode::Shared => file.try_lock_shared(),
        } {
            Ok(()) => Ok(true),
            Err(TryLockError::WouldBlock) => Ok(false),
            Err(TryLockError::Error(error)) => Err(error.into()),
        }
    }

    pub(super) fn unlock(file: &PrivateFile) -> Result<()> {
        Ok(file.raw_file().unlock()?)
    }
}

#[cfg(target_os = "openbsd")]
mod native {
    use super::{LockMode, PrivateFile, Result};
    use rustix::{
        fs::{FlockOperation, flock},
        io::Errno,
    };

    pub(super) fn lock(file: &PrivateFile, mode: LockMode) -> Result<()> {
        flock(
            file,
            match mode {
                LockMode::Exclusive => FlockOperation::LockExclusive,
                LockMode::Shared => FlockOperation::LockShared,
            },
        )
        .map_err(std::io::Error::from)?;
        Ok(())
    }

    pub(super) fn try_lock(file: &PrivateFile, mode: LockMode) -> Result<bool> {
        match flock(
            file,
            match mode {
                LockMode::Exclusive => FlockOperation::NonBlockingLockExclusive,
                LockMode::Shared => FlockOperation::NonBlockingLockShared,
            },
        ) {
            Ok(()) => Ok(true),
            Err(Errno::WOULDBLOCK) => Ok(false),
            Err(error) => Err(std::io::Error::from(error).into()),
        }
    }

    pub(super) fn unlock(file: &PrivateFile) -> Result<()> {
        flock(file, FlockOperation::Unlock).map_err(std::io::Error::from)?;
        Ok(())
    }
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    windows
)))]
mod native {
    use super::{LockMode, PrivateFile, Result};
    use crate::Error;

    fn unsupported<T>() -> Result<T> {
        Err(Error::UnsupportedFilesystem {
            capability: "native file locking",
        })
    }

    pub(super) fn lock(_: &PrivateFile, _: LockMode) -> Result<()> {
        unsupported()
    }

    pub(super) fn try_lock(_: &PrivateFile, _: LockMode) -> Result<bool> {
        unsupported()
    }

    pub(super) fn unlock(_: &PrivateFile) -> Result<()> {
        unsupported()
    }
}

#[cfg(all(
    test,
    any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        windows
    )
))]
mod tests;
