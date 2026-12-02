# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- OpenBSD 7.9 and 8.0 support for local FFS and MFS, with native VM profiles
  and application-controlled pledge and unveil interoperability. Atomic
  create-only publication and automatic named staging cleanup are unavailable.
- `PrivateDir::lock_file` and `try_lock_file` acquire owning shared or exclusive
  leases on verified private files.

### Changed

- The library now requires Rust 1.89. The Windows binding generator still
  requires Rust 1.95.

## [0.2.2] - 2026-12-01

### Changed

- Upgraded to windows-rs 0.101 and simplified Windows handle, directory, and ACL operations.

## [0.2.1] - 2026-10-15

### Added

- `PrivateDir::sync_all` synchronizes the retained directory's namespace after
  identity and security checks. It does not sync file contents, nested
  directories, or this directory's name in its parent.

## [0.2.0] - 2026-10-14

### Added

- Native FreeBSD 15.1+ and NetBSD 11.0+ support with descriptor-relative
  filesystem operations and POSIX.1e/NFSv4 ACL verification.
- `PrivateDir::open_file_with` and `OpenOptions` for read/write access,
  exclusive creation, open-or-create, and explicit truncation after validation.
- `Verification::OnDemand` for applications that manage their own
  verification boundaries.
- Capability-relative directory enumeration, recursive directory creation,
  opening existing directories, and file deletion with durability options.
- `PrivateFile::set_len` with validation before and after resizing.
- `Publication::CreateNew` for atomic create-only publication on supported
  platforms.

### Changed

- Consolidated Unix filesystem operations while preserving native
  platform-specific security checks.
- Strengthened ownership, ACL, object identity, and path traversal validation.
- Improved atomic publication, durability, and temporary-file cleanup.
- Extended Windows handle-relative file access, enumeration, and deletion.
- Expanded lifecycle, fault-injection, and regression tests.

## [0.1.0] - 2026-09-30

Initial release.

- Private filesystem capabilities for Linux, macOS, and Windows.
- Secure file and directory creation with ownership, permissions, ACL,
  and object identity validation.
- Capability-relative filesystem operations and atomic writes with
  configurable durability.
- Protection against symlinks, reparse points, hard links, and path traversal.
