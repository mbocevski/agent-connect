#!/usr/bin/env bash
# One build of the core wheel inside the manylinux container (core-wheel-attempt
# runs it as root, from core-py/, with the workspace mounted at its own path):
# the build tools, Rust as rust-toolchain.toml pins it (rustup-init checked against
# its pinned sha256, scripts/install-rustup.sh), maturin checked against its
# pinned sha256 (scripts/install-maturin.sh), then the wheel into OUT_DIR. With
# BINARIES=true the relay and directory binaries are built first, with the same
# toolchain and into the same OUT_DIR, so no runner's own compiler, linker or
# libc reaches them.
set -euo pipefail

: "${MANYLINUX:?}" "${OUT_DIR:?}" "${BINARIES:?}"
root=$(cd .. && pwd)

# Vendored OpenSSL's Configure needs IPC::Cmd and Time::Piece, which
# manylinux_2_28 does not ship. They only run the build; nothing of them is in
# the wheel. Both come from AppStream; EPEL is disabled so its mirrors can't
# fail the build.
#
# A mirror sometimes serves an empty repomd.xml ("Failed to download metadata
# for repo 'baseos'"). The install is retried up to four times with a growing
# pause and a metadata cache clean in between; a failure that repeats still
# fails the build with dnf's output.
echo "::group::Install the build tools"
attempt=1
until dnf install -y --disablerepo=epel perl-IPC-Cmd perl-Time-Piece; do
	if [ "$attempt" -ge 4 ]; then
		echo "dnf install failed after $attempt attempts" >&2
		exit 1
	fi
	echo "dnf install failed (attempt $attempt); retrying" >&2
	dnf clean metadata || true
	sleep $((attempt * 15))
	attempt=$((attempt + 1))
done
echo "::endgroup::"

echo "::group::Install Rust"
# rustup-init at a pinned version, checked against its pinned sha256 before it
# runs (scripts/install-rustup.sh); the toolchain is the one rust-toolchain.toml
# names.
"$root/scripts/install-rustup.sh"
export PATH="$HOME/.cargo/bin:$PATH"
channel=$(sed -n 's/^channel = "\(.*\)"$/\1/p' "$root/rust-toolchain.toml")
rustup update --no-self-update "$channel"
rustup override set "$channel"
rustup component add llvm-tools-preview || true
echo "::endgroup::"

echo "::group::Install maturin"
"$root/scripts/install-maturin.sh" /usr/local/bin
echo "::endgroup::"

if [ "$BINARIES" = true ]; then
	echo "::group::Relay and directory binaries"
	(cd "$root" && cargo build --release --locked -p agentconnect-relay -p agentconnect-directory)
	mkdir -p "$root/$OUT_DIR"
	cp "$root/target/release/agentconnect-relay" "$root/target/release/agentconnect-directory" "$root/$OUT_DIR/"
	echo "::endgroup::"
fi

# The image's Pythons, as maturin-action listed them: maturin finds an
# interpreter for the abi3 wheel here.
for v in cp37-cp37m cp38-cp38 cp39-cp39 cp310-cp310 cp311-cp311 cp312-cp312; do
	PATH="$PATH:/opt/python/$v/bin"
done
export PATH

# The licence texts of what is compiled in, from the toolchain that compiles it.
"$root/scripts/core-wheel-licences.sh" python3.12
if [ "$BINARIES" = true ]; then
	(cd "$root" && scripts/binary-licences.sh "$OUT_DIR/agentconnect-licences.txt" python3.12)
fi
trap 'rm -f "$root/core-py/third-party-licences/THIRD-PARTY-LICENCES.txt"' EXIT
/usr/local/bin/maturin build --manylinux "$MANYLINUX" --release --locked --out "../$OUT_DIR"
