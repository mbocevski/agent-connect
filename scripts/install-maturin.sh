#!/usr/bin/env bash
# Install the pinned maturin release into DEST, for the platform this runs on,
# after checking the archive against its pinned sha256 (scripts/maturin-pins.txt).
# The core wheel build uses it, in the manylinux container and on the macOS
# runners (.github/actions/core-wheel-attempt). Nothing is unpacked or
# installed unless the hash matches, and the binary must report the pinned
# version.
#
# Usage: scripts/install-maturin.sh DEST [PINS]
# MATURIN_BASE_URL replaces where releases are downloaded from (the tests use a
# file:// URL); the pinned hash is checked whatever it is.
set -euo pipefail

dest=${1:?usage: install-maturin.sh DEST [PINS]}
here=$(cd "$(dirname "$0")" && pwd)
pins=${2:-$here/maturin-pins.txt}
base=${MATURIN_BASE_URL:-https://github.com/PyO3/maturin/releases/download}

fail() {
	echo "install-maturin: $*" >&2
	exit 1
}

case "$(uname -s)-$(uname -m)" in
Linux-x86_64) triple=x86_64-unknown-linux-musl ;;
Linux-aarch64) triple=aarch64-unknown-linux-musl ;;
Darwin-x86_64) triple=x86_64-apple-darwin ;;
Darwin-arm64) triple=aarch64-apple-darwin ;;
*) fail "no maturin is pinned for $(uname -s) $(uname -m)" ;;
esac

pin() { awk -v key="$1" '$1 == key { print $2 }' "$pins"; }
version=$(pin version)
expected=$(pin "$triple")
[ -n "$version" ] || fail "$pins has no version"
[ -n "$expected" ] || fail "$pins has no sha256 for $triple"

asset="maturin-$triple.tar.gz"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# GitHub sometimes answers with an error page: --fail turns that into an
# error, and the hash check below catches anything else that isn't the asset.
curl --fail --location --silent --show-error --proto '=https,file' --proto-redir '=https' \
	--retry 5 --retry-connrefused --retry-delay 5 \
	--output "$work/$asset" "$base/v$version/$asset"

if command -v sha256sum >/dev/null; then
	actual=$(sha256sum "$work/$asset" | awk '{ print $1 }')
else
	actual=$(shasum -a 256 "$work/$asset" | awk '{ print $1 }')
fi
if [ "$actual" != "$expected" ]; then
	fail "$asset $version: sha256 mismatch: expected $expected, got $actual"
fi

mkdir "$work/unpacked"
tar -xzf "$work/$asset" -C "$work/unpacked" maturin
reports=$("$work/unpacked/maturin" --version)
[ "$reports" = "maturin $version" ] || fail "$asset reports '$reports', not maturin $version"

mkdir -p "$dest"
cp "$work/unpacked/maturin" "$dest/maturin"
chmod 0755 "$dest/maturin"
echo "install-maturin: maturin $version ($triple), sha256 $actual, installed in $dest"
