#!/bin/sh
set -eu

test "$(uname -s)" = OpenBSD
test "$(id -u)" = 0
umask 022
export PATH="/usr/local/bin:$PATH"
release=$(uname -r)
property_cases=${PROPTEST_CASES:-1024}
case "$property_cases" in ''|*[!0-9]*) exit 1 ;; esac

tester=pfscheck
other=pfsother
for user in "$tester" "$other"; do
    if ! id "$user" >/dev/null 2>&1; then
        useradd -m -s /bin/sh "$user"
    fi
    test "$(id -u "$user")" != 0
done
test "$(id -u "$tester")" != "$(id -u "$other")"

work=$(mktemp -d /tmp/private-fs-openbsd.XXXXXX)
mountpoint="$work/fs"
checkout="$work/source"
device=
mounted=
cleanup() {
    result=$?
    trap - EXIT HUP INT TERM
    if [ -n "$mounted" ]; then
        umount "$mountpoint" || exit 1
    fi
    if [ -n "$device" ]; then
        vnconfig -u "$device" || exit 1
    fi
    rm -rf "$work"
    exit "$result"
}
trap cleanup EXIT HUP INT TERM
mkdir "$mountpoint" "$checkout"
chmod 755 "$work"
cp -R Cargo.toml Cargo.lock README.md SECURITY.md CHANGELOG.md LICENSE-* src benches tools "$checkout/"
chown -R "$tester" "$checkout"

as_user() {
    env -i HOME="/home/$1" USER="$1" LOGNAME="$1" PATH=/usr/local/bin:/usr/bin:/bin \
        /usr/sbin/chroot -u "$1" / /bin/sh -c "$2"
}

as_tester() {
    as_user "$tester" "test \"\$(id -u)\" -ne 0 && cd '$checkout' && export PROPTEST_CASES='$property_cases' RUSTDOCFLAGS='-D warnings' && $1"
}

test_fixture() {
    as_tester "$1 cargo test --locked -p private-fs --lib -- --exact openbsd::tests::$2 --nocapture" >"$work/fixture.log" 2>&1 || {
        cat "$work/fixture.log"
        return 1
    }
    cat "$work/fixture.log"
    grep -F "$3" "$work/fixture.log" >/dev/null
}

uname -a
syspatch -l
as_tester 'rustc -vV && cargo -V && cargo fmt --version && cargo clippy --version'
as_tester 'cargo fmt --all --check'
# The OpenBSD 7.9 package is Rust 1.94. The Windows binding generator needs 1.95.
case "$release" in
    7.9) packages='-p private-fs' ;;
    8.0) packages='--workspace' ;;
    *) echo "Unexpected OpenBSD release: $release" >&2; exit 1 ;;
esac
as_tester "cargo clippy --locked $packages --all-targets --all-features -- -D warnings"
as_tester "cargo test --locked $packages --all-features"
as_tester "cargo doc --locked $packages --no-deps --all-features"
as_tester 'cargo bench --locked --bench filesystem -- --sample-count 30 --sample-size 1'

sharing="$work/sharing"
mkdir "$sharing"
chown "$tester" "$sharing"
chmod 755 "$sharing"
mkdir "$work/foreign"
chown "$other" "$work/foreign"
as_user "$other" "umask 022 && printf 'foreign owner' > '$work/foreign/file'"
test_fixture "PRIVATE_FS_OPENBSD_FOREIGN='$work/foreign/file'" foreign_ownership_is_rejected 'native foreign owner verified'
test_fixture "PRIVATE_FS_OPENBSD_SHARING='$sharing'" create_cross_user_fixture 'native cross-user fixture created'
as_user "$other" "test -f '$sharing/direct' && ! cat '$sharing/direct' && ! cat '$sharing/private/nested'"
touch "$work/sticky"
chown "$tester" "$work/sticky"
chmod 1600 "$work/sticky"
test_fixture "PRIVATE_FS_OPENBSD_STICKY='$work/sticky'" sticky_file_mode_fixture 'native sticky file mode rejected'

# The device belongs to this disposable VM. Attach only to a free vnd slot.
dd if=/dev/zero of="$work/disk" bs=1m count=128
for candidate in vnd0 vnd1 vnd2 vnd3; do
    if vnconfig "$candidate" "$work/disk"; then
        device="$candidate"
        break
    fi
done
test -n "$device"

run_profile() {
    chmod 755 "$mountpoint"
    mkdir "$mountpoint/tmp"
    chown "$tester" "$mountpoint/tmp"
    chmod 700 "$mountpoint/tmp"
    echo "private-fs profile=$1 property_cases=$property_cases"
    mount | grep -F " on $mountpoint "
    as_tester "TMPDIR='$mountpoint/tmp' cargo test --locked -p private-fs --all-features"
    as_tester "TMPDIR='$mountpoint/tmp' cargo bench --locked --bench filesystem -- --test"
}

for format in 1 2; do
    newfs -O "$format" "/dev/r${device}c"
    mount -t ffs "/dev/${device}c" "$mountpoint"
    mounted=yes
    run_profile "ffs$format"
    if [ "$format" = 2 ]; then
        as_user "$tester" "umask 077 && mkdir '$mountpoint/tmp/read-only' && printf 'read-only' > '$mountpoint/tmp/read-only/key'"
        mount -u -o ro "/dev/${device}c" "$mountpoint"
        test_fixture "PRIVATE_FS_OPENBSD_READONLY='$mountpoint/tmp/read-only'" native_mount_fixture 'native read-only mount verified'
        umount "$mountpoint"
        mounted=

        mount -t ffs -o noperm "/dev/${device}c" "$mountpoint"
        mounted=yes
        test_fixture "PRIVATE_FS_OPENBSD_NOPERM='$mountpoint/tmp/read-only'" native_mount_fixture 'native noperm mount rejected'
        umount "$mountpoint"
        mounted=

        mount -t ffs -o async "/dev/${device}c" "$mountpoint"
        mounted=yes
        test_fixture "PRIVATE_FS_OPENBSD_ASYNC='$mountpoint/tmp/read-only'" native_mount_fixture 'native async mount rejected explicit sync'
    fi
    umount "$mountpoint"
    mounted=
done

newfs_msdos "/dev/r${device}c"
mount -t msdos "/dev/${device}c" "$mountpoint"
mounted=yes
test_fixture "PRIVATE_FS_OPENBSD_UNSUPPORTED='$mountpoint'" native_mount_fixture 'native unsupported mount rejected'
umount "$mountpoint"
mounted=
vnconfig -u "$device"
device=

for format in 1 2; do
    mount_mfs -O "$format" -o noasync -s 128m swap "$mountpoint"
    mounted=yes
    run_profile "mfs-ffs$format"
    umount "$mountpoint"
    mounted=
done
