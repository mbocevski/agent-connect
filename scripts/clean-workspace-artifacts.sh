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
# `cargo clean -p` alone clears only the dev profile of the host. The binding
# `uv sync` builds is a release build, and cross builds, other profiles and the
# target directories nested in this one keep their own, so each profile
# directory found under CARGO_TARGET_DIR is cleaned by name.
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
# Every profile directory holds cargo's `.cargo-lock`. It is <root>/<profile>
# or <root>/<target triple>/<profile>, where a root is CARGO_TARGET_DIR or a
# target directory inside it (cargo writes `.rustc_info.json` there). Listed
# before any clean, so that a failure to list stops the script.
locks=""
if [[ -d "$CARGO_TARGET_DIR" ]]; then
    locks="$(find "$CARGO_TARGET_DIR" -maxdepth 6 \
        -type d \( -name build -o -name deps -o -name incremental -o -name .fingerprint \) -prune \
        -o -type f -name .cargo-lock -print)"
fi

# The host's dev profile, whatever the listing holds: a clean that cannot run
# fails here.
cargo clean "${args[@]}"

while IFS= read -r lock; do
    [[ -n "$lock" && "$lock" != "${CARGO_TARGET_DIR%/}/debug/.cargo-lock" ]] || continue
    dir="${lock%/*}"
    above="${dir%/*}"
    profile="${dir##*/}"
    where=()
    if [[ "$above" == "${CARGO_TARGET_DIR%/}" || -f "$above/.rustc_info.json" ]]; then
        root="$above"
    else
        root="${above%/*}"
        where=(--target "${above##*/}")
    fi
    case "$profile" in
    debug) profile=dev ;;
    release) ;;
    # A profile this checkout may not define (another branch built it) has to
    # be defined for cargo to accept its name.
    *) where+=(--config "profile.$profile.inherits=\"release\"") ;;
    esac
    # Named in the environment: `cargo clean --target-dir` refuses a directory
    # without a CACHEDIR.TAG, which one made before cargo built in it lacks.
    # (bash 3.2, macOS's, calls an empty array unbound under `set -u`.)
    CARGO_TARGET_DIR="$root" cargo clean "${args[@]}" ${where[@]+"${where[@]}"} --profile "$profile"
done <<<"$locks"
# What the target directory remembers of the checkout that last built in it
# (scripts/hooks/fast-tests.sh) is gone with those builds.
rm -f -- "$CARGO_TARGET_DIR/ac-built-from"
echo "clean-workspace-artifacts: cleaned $((${#args[@]} / 2)) workspace packages in $CARGO_TARGET_DIR"
