#![allow(unsafe_code)]

use super::*;
use crate::{Durability, FileAccess, LockMode, OpenOptions, PrivateDir};
use rustix::fs::Mode;
use std::{
    ffi::{CStr, CString},
    io::{Read, Write},
    os::{
        fd::{AsFd, AsRawFd},
        unix::{ffi::OsStrExt, fs::symlink, process::ExitStatusExt},
    },
    path::Path,
    process::Command,
    ptr,
};

#[test]
fn unreadable_ancestor_preserves_retained_access() {
    let fixture = tempfile::tempdir().unwrap();
    let parent = std::fs::File::open(fixture.path()).unwrap();
    let root = fixture.path().join("private");
    let dir = PrivateDir::ensure(&root).unwrap();
    fs::fchmod(&parent, Mode::from_raw_mode(0o300)).unwrap();
    let opened = PrivateDir::open(&root);
    let published = dir.write_atomic("file", b"retained directory");
    fs::fchmod(&parent, Mode::from_raw_mode(0o700)).unwrap();
    if rustix::process::geteuid().is_root() {
        assert!(opened.is_ok());
    } else {
        assert!(matches!(opened, Err(Error::Io(error))
            if error.raw_os_error() == Some(libc::EACCES)));
    }
    published.unwrap();
    assert_eq!(
        std::fs::read(root.join("file")).unwrap(),
        b"retained directory"
    );
}

#[test]
fn sandbox() {
    const CHILD: &str = "PRIVATE_FS_OPENBSD_SANDBOX_CHILD";
    if let Some(case) = std::env::var_os(CHILD) {
        sandbox_child(case.to_str().unwrap());
        return;
    }

    for case in [
        "retained",
        "relative",
        "read-only",
        "denied-destination",
        "hidden",
        "pledge-violation",
    ] {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().join("allowed");
        let dir = PrivateDir::ensure(&root).unwrap();
        dir.write_atomic("sentinel", b"original").unwrap();
        dir.create_dir("held").unwrap();
        symlink(fixture.path(), fixture.path().join("alias")).unwrap();

        let child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "openbsd::tests::sandbox", "--nocapture"])
            .env(CHILD, case)
            .current_dir(fixture.path())
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&child.stdout);
        let stderr = String::from_utf8_lossy(&child.stderr);
        if case == "pledge-violation" {
            assert!(stdout.contains("pledge violation armed"));
            assert_eq!(
                child.status.signal(),
                Some(libc::SIGABRT),
                "{stdout}\n{stderr}"
            );
        } else {
            assert!(child.status.success(), "{case}: {stdout}\n{stderr}");
            assert!(stdout.contains(&format!("sandbox case completed: {case}")));
        }
        assert!(!root.join("escaped").exists());
        assert_eq!(std::fs::read(root.join("sentinel")).unwrap(), b"original");
    }
}

fn unveil(path: &Path, permissions: &CStr) {
    let path = CString::new(path.as_os_str().as_bytes()).unwrap();
    // SAFETY: both arguments are live, NUL-terminated strings. Only the child
    // process calls this helper.
    assert_eq!(
        unsafe { libc::unveil(path.as_ptr(), permissions.as_ptr()) },
        0
    );
}

fn pledge(promises: &CStr) {
    // SAFETY: promises is NUL-terminated. NULL leaves execpromises unchanged.
    assert_eq!(unsafe { libc::pledge(promises.as_ptr(), ptr::null()) }, 0);
}

fn sandbox_child(case: &str) {
    let current = std::env::current_dir().unwrap();
    let root = current.join("allowed");
    let dir = PrivateDir::open(&root).unwrap();
    let held = dir.open_dir("held").unwrap();

    match case {
        "relative" => unveil(&current, c"rwc"),
        "retained" => unveil(&root, c"rwc"),
        "read-only" => unveil(&root, c"r"),
        "denied-destination" => {
            unveil(&root, c"rwc");
            unveil(&root.join("sentinel"), c"c");
        }
        "hidden" => unveil(&root.join("sentinel"), c"r"),
        "pledge-violation" => {}
        _ => unreachable!(),
    }
    if case != "pledge-violation" {
        // SAFETY: two NULL arguments lock the child process's existing policy.
        assert_eq!(unsafe { libc::unveil(ptr::null(), ptr::null()) }, 0);
    }
    if case == "pledge-violation" {
        pledge(c"stdio");
        println!("pledge violation armed");
        std::io::stdout().flush().unwrap();
        // Descriptor metadata is allowed by stdio. fstatfs also needs rpath.
        let _ = dir.check_private();
        panic!("missing rpath did not terminate the process");
    }

    if case == "hidden" {
        pledge(c"stdio rpath");
    } else if case == "retained" {
        pledge(c"stdio rpath wpath cpath fattr flock");
    } else {
        pledge(c"stdio rpath wpath cpath fattr");
    }
    match case {
        "retained" => {
            assert_eq!(
                std::fs::symlink_metadata(current.join("alias"))
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::ENOENT)
            );
            assert!(std::fs::File::open(current.join("alias/allowed")).is_ok());
            assert!(PrivateDir::ensure(current.join("alias/allowed/escaped")).is_err());
            assert!(PrivateDir::open(&root).is_err());
            let child = dir.ensure_dir_all("nested/child").unwrap();
            child.harden().unwrap();
            child.write_atomic_durable("published", b"secret").unwrap();
            for _ in 0..2 {
                assert_eq!(child.entries().unwrap(), ["published"]);
            }
            let mut data = Vec::new();
            child
                .open_file("published")
                .unwrap()
                .read_to_end(&mut data)
                .unwrap();
            assert_eq!(data, b"secret");
            child.remove_file("published", Durability::Full).unwrap();
            assert!(child.entries().unwrap().is_empty());
            let lease = child
                .lock_file("coordination", LockMode::Exclusive)
                .unwrap();
            assert!(
                child
                    .try_lock_file("coordination", LockMode::Shared)
                    .unwrap()
                    .is_none()
            );
            lease.unlock().unwrap();

            fs::renameat(&dir, "held", &dir, "moved").unwrap();
            let replacement = dir.create_dir("held").unwrap();
            held.write_atomic("bound", b"original inode").unwrap();
            assert!(replacement.entries().unwrap().is_empty());
            assert_eq!(dir.open_dir("moved").unwrap().entries().unwrap(), ["bound"]);
        }
        "relative" => {
            let opened = PrivateDir::open("allowed").unwrap();
            opened.ensure_dir("relative").unwrap();
            assert!(PrivateDir::open("alias/allowed").is_err());
        }
        "read-only" => {
            assert!(dir.open_file("sentinel").is_ok());
            assert!(dir.try_lock_file("sentinel", LockMode::Shared).is_err());
            assert!(dir.entries().is_ok());
            assert!(dir.create("denied").is_err());
            assert!(dir.atomic("sentinel").is_err());
            assert!(dir.remove_file("sentinel", Durability::None).is_err());
            pledge(c"stdio rpath");
            dir.open_file("sentinel").unwrap().verify().unwrap();
            assert!(!dir.entries().unwrap().is_empty());
        }
        "denied-destination" => {
            assert!(matches!(
                dir.write_atomic("sentinel", b"denied"),
                Err(Error::AtomicCommit {
                    may_have_published: false,
                    source,
                }) if matches!(source.as_ref(), Error::Io(error) if error.raw_os_error() == Some(libc::EACCES))
            ));
        }
        "hidden" => {
            assert!(dir.open_file("sentinel").is_ok());
            assert!(dir.entries().is_err());
        }
        _ => unreachable!(),
    }
    println!("sandbox case completed: {case}");
}

#[test]
fn restrictive_and_permissive_umasks() {
    const CHILD: &str = "PRIVATE_FS_OPENBSD_UMASK_CHILD";
    if let Ok(mask) = std::env::var(CHILD) {
        let mask = Mode::from_raw_mode(u32::from_str_radix(&mask, 8).unwrap());
        let root = std::env::current_dir().unwrap().join("private");
        let retained = PrivateDir::ensure(&root).unwrap();
        rustix::process::umask(mask);
        let file = retained.create("file").unwrap();
        assert_eq!(fs::fstat(&file).unwrap().st_mode & 0o7777, 0o600);
        if mask == Mode::from_raw_mode(0o400) && !rustix::process::geteuid().is_root() {
            assert!(matches!(retained.create_dir("child"), Err(Error::Io(error))
                if error.raw_os_error() == Some(libc::EACCES)));
            let stat = fs::statat(&retained, "child", fs::AtFlags::SYMLINK_NOFOLLOW).unwrap();
            assert_eq!(stat.st_mode & 0o7777, 0o300);
            fs::chmodat(
                &retained,
                "child",
                Mode::from_raw_mode(0o700),
                fs::AtFlags::SYMLINK_NOFOLLOW,
            )
            .unwrap();
        } else {
            let dir = retained.create_dir("child").unwrap();
            assert_eq!(fs::fstat(&dir).unwrap().st_mode & 0o7777, 0o700);
        }
        assert_eq!(rustix::process::umask(mask), mask);
        return;
    }
    for mask in ["000", "277", "400"] {
        let fixture = tempfile::tempdir().unwrap();
        let status = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "openbsd::tests::restrictive_and_permissive_umasks",
            ])
            .env(CHILD, mask)
            .current_dir(fixture.path())
            .status()
            .unwrap();
        assert!(status.success());
        assert!(fixture.path().join("private/file").is_file());
        fixture.close().unwrap();
    }
}

#[test]
fn immutable_and_append_only_are_owned_by_the_kernel() {
    let fixture = tempfile::tempdir().unwrap();
    let dir = PrivateDir::ensure(fixture.path().join("private")).unwrap();
    let mut file = dir.create("file").unwrap();
    file.write_all(b"original").unwrap();
    for flag in [libc::UF_IMMUTABLE, libc::UF_APPEND] {
        let guard = FileFlag::set(&file, flag);
        file.verify().unwrap();
        assert!(file.harden().is_err());
        assert!(file.set_len(0).is_err());
        assert!(
            dir.open_file_with(
                "file",
                OpenOptions {
                    access: FileAccess::ReadWrite,
                    truncate: true,
                    ..OpenOptions::default()
                }
            )
            .is_err()
        );
        assert!(dir.write_atomic("file", b"replacement").is_err());
        assert!(dir.remove_file("file", Durability::None).is_err());
        assert_eq!(fs::fstat(&file).unwrap().st_flags, flag);
        assert_eq!(
            std::fs::read(fixture.path().join("private/file")).unwrap(),
            b"original"
        );
        drop(guard);
    }
    dir.remove_file("file", Durability::Full).unwrap();
}

struct FileFlag<'a>(&'a crate::PrivateFile);

impl<'a> FileFlag<'a> {
    fn set(file: &'a crate::PrivateFile, flag: u32) -> Self {
        // SAFETY: the live file remains borrowed until the guard clears the flag.
        assert_eq!(unsafe { libc::fchflags(file.as_fd().as_raw_fd(), flag) }, 0);
        Self(file)
    }
}

impl Drop for FileFlag<'_> {
    fn drop(&mut self) {
        // SAFETY: the guard still borrows the live file descriptor.
        unsafe { libc::fchflags(self.0.as_fd().as_raw_fd(), 0) };
    }
}

#[test]
fn fifo_is_rejected_before_open() {
    let fixture = tempfile::tempdir().unwrap();
    let dir = PrivateDir::ensure(fixture.path().join("private")).unwrap();
    fs::mkfifoat(&dir, "fifo", Mode::from_raw_mode(0o600)).unwrap();
    for access in [FileAccess::Read, FileAccess::ReadWrite] {
        assert!(matches!(
            dir.open_file_with(
                "fifo",
                OpenOptions {
                    access,
                    ..OpenOptions::default()
                }
            ),
            Err(Error::WrongObjectKind)
        ));
    }
}

#[test]
fn foreign_ownership_is_rejected() {
    if let Some(path) = std::env::var_os("PRIVATE_FS_OPENBSD_FOREIGN") {
        assert!(!rustix::process::geteuid().is_root());
        let file = std::fs::File::open(path).unwrap();
        assert!(matches!(
            crate::verify(&file),
            Err(Error::WrongOwner { .. })
        ));
        assert!(matches!(
            crate::harden(&file),
            Err(Error::WrongOwner { .. })
        ));
        println!("native foreign owner verified");
    } else if !rustix::process::geteuid().is_root() {
        assert!(matches!(
            PrivateDir::open("/var"),
            Err(Error::WrongOwner { .. })
        ));
    }
}

#[test]
fn create_cross_user_fixture() {
    let Some(path) = std::env::var_os("PRIVATE_FS_OPENBSD_SHARING") else {
        return;
    };
    assert!(!rustix::process::geteuid().is_root());
    let path = Path::new(&path);
    let dir = PrivateDir::ensure(path.join("private")).unwrap();
    dir.write_atomic("nested", b"directory secret").unwrap();
    dir.write_atomic("direct", b"file secret").unwrap();
    std::fs::rename(path.join("private/direct"), path.join("direct")).unwrap();
    assert_eq!(std::fs::read(path.join("direct")).unwrap(), b"file secret");
    println!("native cross-user fixture created");
}

#[test]
fn sticky_file_mode_fixture() {
    let Some(path) = std::env::var_os("PRIVATE_FS_OPENBSD_STICKY") else {
        return;
    };
    assert!(!rustix::process::geteuid().is_root());
    let file = std::fs::File::open(&path).unwrap();
    assert!(matches!(
        crate::verify(&file),
        Err(Error::InsecurePermissions {
            expected: 0o600,
            actual: 0o1600,
        })
    ));
    assert_eq!(fs::fstat(&file).unwrap().st_mode & 0o7777, 0o1600);
    println!("native sticky file mode rejected");
}

#[test]
fn native_mount_fixture() {
    if let Some(path) = std::env::var_os("PRIVATE_FS_OPENBSD_READONLY") {
        let dir = PrivateDir::open(path).unwrap();
        let mut file = dir.open_file("key").unwrap();
        let mut data = Vec::new();
        file.read_to_end(&mut data).unwrap();
        assert_eq!(data, b"read-only");
        assert!(matches!(dir.create("new"), Err(Error::Io(error))
            if error.raw_os_error() == Some(libc::EROFS)));
        assert!(matches!(file.harden(), Err(Error::Io(error))
            if error.raw_os_error() == Some(libc::EROFS)));
        assert!(dir.write_atomic_durable("key", b"replacement").is_err());
        assert!(dir.remove_file("key", Durability::Full).is_err());
        assert_eq!(dir.entries().unwrap(), ["key"]);
        println!("native read-only mount verified");
    }
    if let Some(path) = std::env::var_os("PRIVATE_FS_OPENBSD_UNSUPPORTED") {
        let path = Path::new(&path);
        assert!(matches!(
            PrivateDir::ensure(path.join("escape")),
            Err(Error::UnsupportedFilesystem { .. })
        ));
        assert!(!path.join("escape").exists());
        println!("native unsupported mount rejected");
    }
    if let Some(path) = std::env::var_os("PRIVATE_FS_OPENBSD_NOPERM") {
        let path = Path::new(&path);
        let file = std::fs::File::open(path.join("key")).unwrap();
        assert_eq!(fs::fstat(&file).unwrap().st_mode & 0o7777, 0o600);
        assert!(matches!(
            crate::verify(&file),
            Err(Error::UnsupportedFilesystem { .. })
        ));
        assert!(matches!(
            crate::harden(&file),
            Err(Error::UnsupportedFilesystem { .. })
        ));
        assert!(matches!(
            PrivateDir::open(path),
            Err(Error::UnsupportedFilesystem { .. })
        ));
        println!("native noperm mount rejected");
    }
    if let Some(path) = std::env::var_os("PRIVATE_FS_OPENBSD_ASYNC") {
        let dir = PrivateDir::open(path).unwrap();
        dir.write_atomic("async", b"visible").unwrap();
        for durability in [Durability::Data, Durability::Full] {
            assert!(matches!(
                dir.atomic_with_durability("durable", durability),
                Err(Error::UnsupportedFilesystem { .. })
            ));
        }
        let file = dir.open_file("async").unwrap();
        assert!(matches!(
            file.sync_data(),
            Err(Error::UnsupportedFilesystem { .. })
        ));
        assert!(matches!(
            file.sync_all(),
            Err(Error::UnsupportedFilesystem { .. })
        ));
        assert!(matches!(
            dir.sync_all(),
            Err(Error::UnsupportedFilesystem { .. })
        ));
        assert!(matches!(
            dir.remove_file("async", Durability::Full),
            Err(Error::UnsupportedFilesystem { .. })
        ));
        let mut names = dir.entries().unwrap();
        names.sort();
        assert_eq!(names, ["async", "key"]);
        dir.remove_file("async", Durability::None).unwrap();
        println!("native async mount rejected explicit sync");
    }
}
