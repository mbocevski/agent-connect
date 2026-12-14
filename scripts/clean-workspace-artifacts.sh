#!/usr/bin/env bash
# Forget the build artifacts of this workspace's own packages in the cargo
# target directory the environment names (CARGO_TARGET_DIR), keeping every
# dependency's.
#
# Why: worktrees that share one target directory also share the artifacts of the
# workspace's packages, because cargo names them without the checkout's path and
# reuses one when its sources are not newer than it. A test binary bakes in the
# `CARGO_MANIFEST_DIR` of the checkout that built it (tests read `testdata/`
# through it). When that checkout is gone, or the binary came from another one,
# a checkout whose files are older than the artifact runs the binary against a
# path that isn't its own, and its tests fail on files they can't find. Cleaning
# the workspace's packages makes the next build in this checkout its own.
#
# Does nothing when CARGO_TARGET_DIR is unset: the target is then the checkout's
# own. Fails (and so does the caller) when the packages can't be listed or the
# clean fails, rather than leaving a stale artifact to be used.
#
# usage: [CARGO_TARGET_DIR=<dir>] scripts/clean-workspace-artifacts.sh [<checkout>]
set -euo pipefail

if [[ -z "${CARGO_TARGET_DIR:-}" ]]; then
    echo "clean-workspace-artifacts: no shared target directory; nothing to clean"
    exit 0
fi

cd "${1:-.}"
names="$(cargo metadata --no-deps --format-version 1 --locked | jq -r '.packages[].name')"
[[ -n "$names" ]] || { echo "clean-workspace-artifacts: no packages found" >&2; exit 1; }

args=()
while IFS= read -r name; do
    args+=(-p "$name")
done <<<"$names"
cargo clean "${args[@]}"
# What the target directory remembers of the checkout that last built in it
# (scripts/hooks/fast-tests.sh) is gone with those builds.
rm -f -- "$CARGO_TARGET_DIR/ac-built-from"
echo "clean-workspace-artifacts: cleaned $((${#args[@]} / 2)) workspace packages in $CARGO_TARGET_DIR"
