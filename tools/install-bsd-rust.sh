#!/bin/sh
set -eu

# Rustup is not available from both guests' package managers. Use the official,
# checksum-pinned native installer and download only the required toolchain.
case "$(uname -s)" in
    FreeBSD)
        target=x86_64-unknown-freebsd
        checksum=6c2fd1ace77dae186d34ad7b59d848d37d48f447cfc02c60c211e3503dc789cf
        ;;
    NetBSD)
        target=x86_64-unknown-netbsd
        checksum=b3b81e3e737bc9465acfa5872c9c0afee7c6430bceaa52c038fbd9f3c327b51d
        ;;
    *) exit 1 ;;
esac
work=$(mktemp -d)
installer="$work/rustup-init"
trap 'rm -f "$installer"; rmdir "$work"' EXIT
url="https://static.rust-lang.org/rustup/archive/1.29.3/$target/rustup-init"
case "$target" in
    *-freebsd) fetch -o "$installer" "$url" ;;
    *-netbsd) ftp -o "$installer" "$url" ;;
esac
test "$(sha256 -q "$installer")" = "$checksum"
chmod 700 "$installer"
"$installer" -y --profile minimal --default-toolchain 1.89.0 --no-modify-path
