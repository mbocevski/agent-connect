#!/usr/bin/env bash
# Install rustup, for the Linux architecture this runs on, from the pinned
# rustup-init (scripts/wheel-build-pins.txt): the binary is downloaded at the
# pinned version and checked against its pinned sha256, and only then run. The
# core wheel build uses it in the manylinux container; it replaces a piped
# `curl https://sh.rustup.rs | sh`, which runs whatever the host sends. The
# toolchain still comes from rust-toolchain.toml, which the caller installs
# afterwards (`rustup update`).
#
# Usage: scripts/install-rustup.sh [PINS]
# RUSTUP_BASE_URL replaces where rustup-init is downloaded from (the tests use
# a file:// URL); the pinned hash is checked whatever it is.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
pins=${1:-$here/wheel-build-pins.txt}
base=${RUSTUP_BASE_URL:-https://static.rust-lang.org}

fail() {
	echo "install-rustup: $*" >&2
	exit 1
}

case "$(uname -s)-$(uname -m)" in
Linux-x86_64) triple=x86_64-unknown-linux-gnu ;;
Linux-aarch64) triple=aarch64-unknown-linux-gnu ;;
*) fail "no rustup-init is pinned for $(uname -s) $(uname -m)" ;;
esac

pin() { awk -v key="$1" '$1 == key { print $2 }' "$pins"; }
version=$(pin rustup-version)
expected=$(pin "$triple")
[ -n "$version" ] || fail "$pins has no rustup-version"
[ -n "$expected" ] || fail "$pins has no sha256 for $triple"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

curl --fail --location --silent --show-error --proto '=https,file' --proto-redir '=https' \
	--retry 5 --retry-connrefused --retry-delay 5 \
	--output "$work/rustup-init" "$base/rustup/archive/$version/$triple/rustup-init"

actual=$(sha256sum "$work/rustup-init" | awk '{ print $1 }')
if [ "$actual" != "$expected" ]; then
	fail "rustup-init $version ($triple): sha256 mismatch: expected $expected, got $actual"
fi

chmod 0755 "$work/rustup-init"
echo "install-rustup: rustup-init $version ($triple), sha256 $actual"
"$work/rustup-init" -y --profile minimal --no-modify-path --default-toolchain none
