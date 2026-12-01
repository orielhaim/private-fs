# Security contract

`private-fs` protects application files from other unprivileged principals on
Linux, macOS, Windows, FreeBSD 15.1+, NetBSD 11.0+, and OpenBSD 7.9 or 8.0.
The filesystem must report metadata truthfully, enforce native access controls,
and honor creation-time mode
or security-descriptor requests. It rejects hostile namespace state rather than
repairing it implicitly. Root/administrator bypass, the kernel, storage firmware,
process compromise, privileged access-control bypass, and actors sharing the
effective UID or Windows TokenUser are outside the isolation boundary. This is access control, not encryption.
Do not give an untrusted same-principal actor write access to a private tree.

## Guarantees

- Files are created exclusively and privately in the creation syscall; directories
  are private from birth. Unix modes are exactly `0600` / `0700`, including rejection
  of special bits. The library never changes process umask. A narrower creation
  mode may be normalized through the newly held descriptor.
- Unix ownership is the effective UID. Windows ownership is the process TokenUser,
  with a protected DACL containing exactly one noninheritable full-access user ACE.
  No extra SYSTEM or administrator grant is inserted.
- Relative paths reject roots, prefixes, traversal, interior dots, NULs, and colons
  (including Windows alternate streams). Unix also rejects backslashes. Native
  names are passed without lossy Unicode conversion; filesystem encoding rules
  still apply. [APFS requires valid UTF-8 filenames](https://developer.apple.com/library/archive/documentation/FileManagement/Conceptual/APFS_Guide/FAQ/FAQ.html),
  so invalid Unix byte names can fail with `EILSEQ`, including during publication.
  The original filesystem error is propagated without renaming to a substitute.
  Windows root acquisition accepts drive-letter paths and relative paths on a
  drive-letter working directory. UNC and volume-device roots are unsupported.
  Windows NT names are not normalized to Win32 spelling conventions; callers should use the capability for subsequent access.
- Children are resolved through retained directory descriptors/handles. Redirects
  are rejected, including Linux magic links and Windows reparse points. Linux uses
  `openat2` where available and a secure descriptor walk otherwise. Acquisition
  ancestors must exist; they are never hardened. Unix directory creation requires
  a trusted parent owner (effective UID or root) and no group/other namespace write,
  unless sticky protection applies. macOS additionally requires a current-user
  parent with empty extended ACL and enforced ownership.
- Actual objects are checked for kind, ownership, permissions/ACL, identity, and
  regular-file hard-link count. Public regular files must have exactly one link.
  Internal anonymous Linux staging is validated separately with zero links.
  Mutable metadata is checked again before/after I/O by default and at publication boundaries.
  `Verification::OnDemand` instead checks at acquisition, explicit verification,
  resizing, and sync. The caller brackets a transaction with `verify()` and handles
  post-I/O failure. No policy provides a lock against concurrent metadata changes.
- macOS ACL operations are FD-bound. Nonempty extended ACLs are rejected; explicit
  hardening clears and revalidates them. Ownership-disabled mounts fail closed.
- Linux POSIX access ACLs are bounded by mode bits. Named users, named groups, and
  the owning group are limited by the ACL mask, represented by the group mode
  bits. Exact private modes set that mask and other permissions to zero. Inherited
  default ACLs are intersected with requested creation permissions by the kernel;
  they cannot grant nonowner access to a `0600` file or `0700` directory. A later
  mode change that activates dormant grants is rejected. Default ACLs can remain
  on private Linux directories; hardening restricts the access mask without
  deleting dormant entries. This reasoning applies to POSIX ACLs, not arbitrary
  server-specific access-control models.
- FreeBSD and NetBSD query both native ACL capability selectors through
  `fpathconf` on each
  object. Only explicit 0/1 responses establish no ACL enforcement, POSIX.1e,
  or NFSv4 semantics. Errors and ambiguous reporting fail closed. On ACL-enabled
  filesystems, descriptor ACL inspection must succeed. Access ACLs must be trivial,
  equivalent to the verified mode without lost rules. Nontrivial named grants,
  deny rules, and inheritance are rejected, including dormant POSIX entries.
  Directories must have an empty POSIX default ACL. Trivial NFSv4 ACLs have no
  inheritance rules. Creation checks the parent before the syscall and validates
  the child afterward. Explicit handle hardening strips access ACLs to their
  mode-equivalent representation and clears POSIX defaults; it never changes owners.
- FreeBSD uses `O_RESOLVE_BENEATH` on component opens, `funlinkat` for identity-bound
  unlink, and `renameat2(AT_RENAME_NOREPLACE)` for create-only publication. No older
  syscall fallback exists. The running kernel must include the
  [FreeBSD-SA-26:42.unlinkat fix](https://www.freebsd.org/security/advisories/FreeBSD-SA-26:42.unlinkat.asc),
  shipped in 15.1-RELEASE-p1. A non-destructive directory probe verifies that
  `funlinkat` rejects escape. That probe does not establish that every unrelated
  security patch is installed; keep the operating system patched.
  NetBSD uses retained descriptors and nofollow component traversal.
- OpenBSD uses descriptor `fstatfs` to require local `ffs` or `mfs`. OpenBSD
  FFS1, FFS2, and MFS enforce owner UID and Unix mode bits through UFS vnode
  operations. A read-only mount can supply private inputs. The kernel rejects
  writes and metadata changes there. A path can cross a supported mount boundary.
  Each acquired descriptor must pass the same checks, including ancestors opened
  during root acquisition. The allowlist excludes remote filesystems, FUSE, FAT,
  and other filesystem types. The library rejects mounts with `noperm`, which
  disables ownership and mode enforcement even when metadata appears secure.
  These checks rely on a trustworthy kernel and filesystem implementation.
- Immutable and append-only flags, and no-unlink where provided, do not weaken privacy checks.
  The library does not reject harmless flags or clear them implicitly. Native
  write, resize, replace, and removal errors propagate when flags prohibit an operation.
- Windows validates persistent ACL support and volume plus 128-bit `FILE_ID_INFO`
  identity. Child creation and publication use native handle-relative operations.
- Existing-handle `verify` and `harden` use the supplied object, preserving its
  cursor. Hardening refuses wrong owners, kinds, and links, and revalidates access.
  It cannot undo previous disclosure or prove private creation/tree membership.

Native identity comparisons use device/inode pairs or Windows volume/file IDs
within the lifetime of retained handles. They are not persistent identifiers for
reopening objects after close, mount changes, or process restart. Filesystems and
protocols with unreliable identity or access-control reporting are outside the
verified contract.

## Publication and durability

Atomic staging is exclusive and private in the same validated directory. Named
temps have a 128-bit `getrandom` nonce. Publication retains staging identity,
reopens the destination through the parent capability, and checks identity and
security again. Readers observe whole old or new objects. Unix rename uses a
name within the private parent; Windows renames the exact source handle. These
checks detect same-principal replacement races, but cannot prevent a trusted
namespace writer from changing the destination immediately after validation.

Privacy, atomic visibility, and persistence are independent:

| Durability | Requested ordering                                                    |
| ---------- | --------------------------------------------------------------------- |
| `None`     | Atomic publication; no explicit flush                                 |
| `Data`     | File data sync before publication; directory entry may be lost        |
| `Full`     | File contents/metadata sync, publication, then `PrivateDir::sync_all` |

BSD `Data` requests native file-data sync. `Full` requests file and parent
`fsync` in publication order. OpenBSD's `fdatasync` calls `fsync`, so `Data`
and `Full` use the same file flush. Only `Full` flushes the directory after
publication. OpenBSD rejects explicit sync on `async` mounts because FFS can
defer inode writes even after `fsync`. Use `mount_mfs -o noasync` for file and
directory sync on MFS. Successful MFS sync is bounded by the lifetime of the
memory-backed filesystem. Filesystem sync failures propagate.

`PrivateDir::sync_all` synchronizes the retained directory, including namespace
changes as supported by that filesystem. It does not synchronize file contents,
nested directories, or the entry that names this directory in its parent. It is
not a transaction, does not prove that a particular deletion occurred, and does
not promise physical persistence beyond the platform and filesystem contract.

macOS directory sync requests `fsync` and then `F_FULLFSYNC`. macOS `Full` also
requests `F_FULLFSYNC` for the file. Windows uses native file flushes and a
validated writable handle to the same directory object. Unsupported flushes
return errors rather than reducing the requested guarantee. A Windows deletion
can remain pending while other handles stay open; directory sync does not finish
that disposition. Hardware may still lie about persistence. Process-exit tests
do not prove physical power-cut behavior. On older Windows/filesystems, classic
atomic rename may refuse replacing an open destination when the extended POSIX
rename class is unavailable.

A failed commit reports whether publication **may** have occurred. Post-publication
failure cannot safely roll back. Check the error and construct a fresh writer to
retry; do not assume an error means the old destination is still present. A stream
I/O error poisons the transaction. `flush` alone does not commit or request durability.

## Cleanup and unsupported filesystems

Cleanup never deletes a replacement object by stale name. Windows disposes the
original handle. FreeBSD uses identity-bound `funlinkat` cleanup. Unlinked Linux anonymous staging disappears on close. **Named
Linux, macOS, NetBSD, and OpenBSD staging is retained on abort or pre-publication failure**, even when its
current name still matches: no supported identity-bound compare-and-unlink exists.
Explicit abort on those platforms reports `UnsupportedFilesystem`; drop preserves
the primary error. FreeBSD and Windows report native cleanup failures.
After an ambiguous publication attempt the library does not retry cleanup. Crashes
can leave private named orphans on every platform. macOS, FreeBSD, NetBSD, and
OpenBSD always use named staging. Linux may use it when `O_TMPFILE` is unavailable
or after materialization.
Successful publication removes the staging name. There is no automatic prefix-based orphan collector. During exclusive maintenance,
call `entries()`, select known abandoned files using application knowledge, and
call `remove_file(name, durability)`. On Linux, macOS, NetBSD, and OpenBSD, callers must
exclude concurrent same-principal namespace writers during that maintenance.
Enumeration alone never proves that a temp is abandoned.

## Acquisition, enumeration, and removal

`open_file_with` separates data access, creation, truncation, and verification.
Read-only acquisition cannot create or truncate. Read/write acquisition of an
existing object never passes native truncate flags; the library validates the
retained object first, then resizes that exact object. `OpenOrCreate` preserves
existing contents by default and creates exclusively if absent. Unix acquisition
checks the observed type before opening to reject known special files, then
validates the opened identity. Concurrent same-principal substitution is excluded
from the confidentiality boundary. Resizing and writes can take effect before a
post-operation verification error; these operations are not transactions.

`open_dir` verifies without creation. `ensure_dir_all` creates and validates each
component sequentially through private handles. Failure can leave earlier private
directories; it does not harden existing ancestors or promise crash persistence.

`entries()` reads the retained directory through a native enumeration handle and
returns native filenames, without type hints. It excludes `.` and `..`, reports
unusable names and native errors, and does not reopen the ambient root pathname.
Enumeration is not a snapshot; concurrently created or removed entries can be
missing, repeated, or stale. Fresh secure acquisition is required before use.
Each enumeration owns an independent scan cursor.

`remove_file` validates a private regular target and its parent. A missing file is
`Io(NotFound)`. Windows disposition selects the exact handle and can remain
pending while other handles exist. FreeBSD `funlinkat` atomically requires the
entry to refer to the retained file. On Linux, macOS, NetBSD, and OpenBSD,
`unlinkat` acts on
the current name. Identity checks before that syscall detect some replacements
but do not eliminate the compare/unlink race. Callers coordinate concurrent
same-principal namespace writers. Other principals cannot write a verified private
parent under this contract. The method does not recursively delete directories.
`None` and `Data` add no deletion sync; `Full` calls `sync_all` on the parent after removal.
`Error::Removal` distinguishes known native refusals from uncertain I/O outcomes.
It reports possible removal after success followed by a sync/verification failure.
A FreeBSD identity mismatch, access refusal, or supported sharing refusal reports
that removal did not occur. Unclassified native errors remain conservative.
It does not promise immediate reclamation or power-loss persistence on Windows
while disposition remains pending.

`Publication::Replace` validates any existing destination before replacement but
is not compare-and-swap. `CreateNew` uses native exclusive atomic rename on Linux,
macOS, FreeBSD, and Windows. A filesystem can reject that optional capability;
NetBSD and OpenBSD reject this policy before staging because they lack equivalent
exclusive rename semantics. `AtomicCommit` reports definite non-publication for
known native refusals such as
an existing create-only target. Unclassified syscall errors remain indeterminate.

## File leases

`lock_file` and `try_lock_file` open or privately create a dedicated lock file
through a verified directory capability. Both modes use read/write access and
preserve existing contents. A lease exclusively owns a fresh handle and keeps
the chosen mode for its lifetime. The library verifies the retained object on
acquisition and again after locking. If that check fails, it attempts native
unlock and closes the handle, returning the verification error.
`try_lock_file` reports only native lock contention as `Ok(None)`. Other failures,
including interrupted waits, propagate as errors.

Keep lock names stable. The OS locks the opened file object. Removing or replacing
its directory entry can split coordination across different objects. Avoid
recursive acquisition and shared-to-exclusive upgrades while holding a lease.
Leases coordinate cooperating processes only. Privacy still comes from native
access controls. A lease gives no namespace immutability or atomic compare-and-swap
guarantee. SQLite databases require SQLite's locking protocol.

Unix uses advisory `flock`. Windows uses a byte-range lock that can affect
file I/O on other handles. Use a separate file for protected data. Explicit
`unlock` reports native release errors. Drop and process exit release the handle,
and Windows can defer the corresponding lock release. Lock behavior depends on
native filesystem support, including on remote or emulated filesystems.

Windows lease handles are non-inheritable. Unix lease descriptors close on
exec. A forked child can prolong the lock by retaining the inherited
descriptor without exec.

## Native handles and filesystem limits

Borrowed native descriptors/handles permit interoperability but bypass streaming
verification and the capability-relative API. Callers take responsibility for native
operations, access checks, mutable metadata, and namespace changes. Do not close
or transfer a borrowed handle. A later `verify` detects only the properties that
can currently be inspected; it cannot undo disclosure or prove creation history.

Other operating systems fail closed. Use fully patched OpenBSD 7.9 or 8.0.
FreeBSD and NetBSD ACL capability queries must work even with ACLs disabled.
UFS, NetBSD FFSv2ea, and FreeBSD ZFS are exercised by the native profile script;
filesystems with unavailable or ambiguous ACL reporting are rejected. Windows volumes without persistent ACLs and
macOS mounts without ownership enforcement are rejected. Arbitrary network, FUSE,
and synthetic filesystems are not certified by these metadata checks; use a local
filesystem whose semantics you trust. The library cannot establish that a server
or filesystem implementation is truthful merely by querying it.

## OpenBSD pledge and unveil

Acquire or create a `PrivateDir` before activating unveil when ancestors will
be hidden or unreadable. Unveil the directory with `rwc` for operations that
create, publish, or remove children, then lock the application's unveil policy.
Use the retained directory for subsequent operations. Unveil still applies to
lookups relative to a retained descriptor. Existing file descriptors continue
to support descriptor-only I/O subject to pledge and native file permissions.

For path-based acquisition after unveil, each component and the starting
directory must allow the walk's read opens. Start from an explicitly unveiled
working directory and pass a relative path. Acquisition stops at the first
failed component, including an ancestor or symlink that unveil hides with
`ENOENT`. The library never searches deeper for a visible anchor. It leaves
sandbox activation and policy to the application.

Pledge `stdio rpath wpath cpath fattr` for mutating filesystem operations.
Add `flock` for lease acquisition and explicit unlock, and unveil the directory
with `rwc` so a missing lock file can be created. Read-only acquisition,
enumeration, and handle verification need `stdio rpath`. `rpath` covers
`fstatfs` even for an already-held file. `wpath` covers write opens, `cpath`
covers namespace changes, and `fattr` covers hardening and normalization when
umask narrows the creation mode. `stdio` covers I/O, descriptor duplication,
sync, and the `getentropy` used for random staging names. A missing pledge
promise can terminate the process. Use unveil `r` for read-only trees and keep
the required pledge promises for any operation you call.

The umask must leave owner read permission for new directories. If it removes
owner read access, an unprivileged process can fail to acquire the directory
it just created. The private directory can remain at the narrower mode.
The library normalizes permissions only after opening and checking the
created object's descriptor.

## Reporting

Do not post credentials, secret contents, or exploit details in public issues.
This repository currently declares no private security-reporting contact. Arrange
a private channel with the maintainer before disclosing a sensitive vulnerability.
