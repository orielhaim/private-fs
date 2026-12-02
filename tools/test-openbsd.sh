#!/bin/sh
set -eu

test "$(uname -s)" = OpenBSD
test "$(id -u)" = 0
umask 022
export PATH="/usr/local/bin:$PATH"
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
mkdir "$mountpoint" "$checkout" "$checkout/tools"
chmod 755 "$work"
# Cargo checks that the explicit benchmark target exists when parsing Cargo.toml.
cp -R Cargo.toml Cargo.lock README.md src benches "$checkout/"
cp -R tools/windows-bindings "$checkout/tools/"
chown -R "$tester" "$checkout"

as_user() {
    env -i HOME="/home/$1" USER="$1" LOGNAME="$1" PATH=/usr/local/bin:/usr/bin:/bin \
        CARGO_PROFILE_DEV_DEBUG="${CARGO_PROFILE_DEV_DEBUG:-0}" CARGO_INCREMENTAL="${CARGO_INCREMENTAL:-0}" \
        RUSTDOCFLAGS="${RUSTDOCFLAGS:--D warnings}" \
        /usr/sbin/chroot -u "$1" / /bin/sh -c "$2"
}

as_tester() {
    as_user "$tester" "test \"\$(id -u)\" -ne 0 && cd '$checkout' && export PROPTEST_CASES='$property_cases' && $1"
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
as_tester 'rustc -vV && cargo -V'
as_tester 'time cargo test --locked -p private-fs'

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
    as_tester "TMPDIR='$mountpoint/tmp' cargo test --locked -p private-fs --lib"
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
