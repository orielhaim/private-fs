use super::*;
use crate::{Error, lifecycle_tests::fixture};
use std::{
    fs,
    io::{self, BufRead, BufReader, Read, Write},
    process::{Child, Command, Stdio},
    sync::mpsc,
    thread,
    time::Duration,
};

const CHILD_MODE: &str = "PRIVATE_FS_LEASE_TEST_MODE";
const LOCKED: &str = "private-fs child holds lease";

#[test]
fn lock_child() {
    let Some(mode) = std::env::var_os(CHILD_MODE) else {
        return;
    };
    let mode = match mode.to_str().unwrap() {
        "exclusive" => LockMode::Exclusive,
        "shared" => LockMode::Shared,
        _ => panic!("invalid child lock mode"),
    };
    let dir = PrivateDir::open(std::env::current_dir().unwrap()).unwrap();
    let lease = dir.lock_file("coordination", mode).unwrap();
    println!("{LOCKED}");
    io::stdout().flush().unwrap();
    // The parent closes the pipe for ordinary Drop or kills this process.
    assert_eq!(io::stdin().read(&mut [0]).unwrap(), 0);
    drop(lease);
}

struct Holder(Child);

impl Holder {
    fn start(root: &Path, mode: &str) -> Self {
        let mut holder = Self(
            Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "lease::tests::lock_child", "--no-capture"])
                .env(CHILD_MODE, mode)
                .current_dir(root)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let stdout = holder.0.stdout.take().unwrap();
        let (ready, held) = mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(stdout)
                .lines()
                .map_while(std::result::Result::ok)
            {
                if line == LOCKED {
                    let _ = ready.send(());
                }
            }
        });
        held.recv_timeout(Duration::from_secs(30)).unwrap();
        holder
    }
}

impl Drop for Holder {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn exclusive_contention_and_process_termination() {
    let (temp, dir) = fixture();
    let mut holder = Holder::start(&temp.path().join("private"), "exclusive");
    for mode in [LockMode::Exclusive, LockMode::Shared] {
        assert!(dir.try_lock_file("coordination", mode).unwrap().is_none());
    }
    holder.0.kill().unwrap();
    assert!(!holder.0.wait().unwrap().success());
    // Handle closure during process termination may release asynchronously.
    dir.lock_file("coordination", LockMode::Exclusive)
        .unwrap()
        .unlock()
        .unwrap();
}

#[test]
fn shared_holders_coexist_until_drop_and_explicit_unlock() {
    let (temp, dir) = fixture();
    let lease = dir
        .try_lock_file("coordination", LockMode::Shared)
        .unwrap()
        .unwrap();
    let mut holder = Holder::start(&temp.path().join("private"), "shared");
    assert!(
        dir.try_lock_file("coordination", LockMode::Exclusive)
            .unwrap()
            .is_none()
    );
    lease.unlock().unwrap();
    assert!(
        dir.try_lock_file("coordination", LockMode::Exclusive)
            .unwrap()
            .is_none()
    );
    drop(holder.0.stdin.take().unwrap());
    assert!(holder.0.wait().unwrap().success());
    let lease = dir.lock_file("coordination", LockMode::Exclusive).unwrap();
    lease.unlock().unwrap();
    assert!(
        dir.try_lock_file("coordination", LockMode::Exclusive)
            .unwrap()
            .is_some()
    );
}

#[test]
fn secure_creation_preserves_existing_contents() {
    let (temp, dir) = fixture();
    let root = temp.path().join("private");
    let lease = dir.lock_file("coordination", LockMode::Exclusive).unwrap();
    dir.open_file("coordination").unwrap().verify().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(root.join("coordination"))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o600
        );
    }
    lease.unlock().unwrap();
    fs::write(root.join("coordination"), b"retained contents").unwrap();
    let lease = dir.lock_file("coordination", LockMode::Exclusive).unwrap();
    #[cfg(windows)]
    assert_eq!(
        fs::read(root.join("coordination"))
            .unwrap_err()
            .raw_os_error(),
        Some(33)
    );
    drop(lease);
    dir.lock_file("coordination", LockMode::Exclusive)
        .unwrap()
        .unlock()
        .unwrap();
    assert_eq!(
        fs::read(root.join("coordination")).unwrap(),
        b"retained contents"
    );
}

#[cfg(unix)]
#[test]
fn existing_unsafe_names_are_rejected() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let (temp, dir) = fixture();
    let root = temp.path().join("private");
    dir.create("coordination").unwrap();
    fs::set_permissions(root.join("coordination"), fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(
        dir.try_lock_file("coordination", LockMode::Exclusive),
        Err(Error::InsecurePermissions { .. })
    ));
    symlink("coordination", root.join("alias")).unwrap();
    assert!(matches!(
        dir.lock_file("alias", LockMode::Shared),
        Err(Error::PathRedirect)
    ));
}

#[test]
fn waiter_revalidates_the_retained_file_and_releases_on_error() {
    let (temp, dir) = fixture();
    let holder = dir.lock_file("coordination", LockMode::Exclusive).unwrap();
    let (verified, opened) = mpsc::channel();
    let waiter = thread::spawn(move || {
        let file = dir.open_lock_file("coordination").unwrap();
        verified.send(()).unwrap();
        native::lock(&file, LockMode::Exclusive).unwrap();
        FileLease::verify_locked(file)
    });
    opened.recv_timeout(Duration::from_secs(30)).unwrap();
    let root = temp.path().join("private");
    fs::hard_link(root.join("coordination"), root.join("alias")).unwrap();
    holder.unlock().unwrap();
    assert!(matches!(
        waiter.join().unwrap(),
        Err(Error::MultipleHardLinks { links: 2 })
    ));
    fs::remove_file(root.join("alias")).unwrap();
    // Successful immediate acquisition proves the failure released its lock.
    let dir = PrivateDir::open(root).unwrap();
    dir.try_lock_file("coordination", LockMode::Exclusive)
        .unwrap()
        .unwrap()
        .unlock()
        .unwrap();
}
