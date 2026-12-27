#!/usr/bin/env bash
# The cargo target directory a checkout builds in when CARGO_TARGET_DIR isn't
# set: <root>/<its directory's name>-<a checksum of its full path>, with the
# root /tmp/ac-target-<your user id>. The pre-push hook and the merge train
# build there, and clean-merged.sh removes it with the worktree. The path is in
# the name so that two checkouts called alike never share a target and reuse
# each other's binaries.
#
# /tmp is shared and anyone may create a name in it, and the path is
# predictable, so the root is checked before anything is built or deleted under
# it: it is created with mode 0700 if it is missing, and it has to be a real
# directory (not a symlink) that you own, with no write permission for group or
# others. Anything else is refused, and nothing is printed: a swapped root would
# let another user plant the binaries the tests run, or redirect a deletion.
#
# usage: scripts/target-dir.sh [--no-create] <checkout> [name]
#        scripts/target-dir.sh [--no-create] --root
#        scripts/target-dir.sh --name <checkout> [name]
# `--name` prints only <its directory's name>-<checksum>, and looks at no root.
# `name` replaces the directory's name in the result (the merge train, whose
# builds are shared by checkouts that come and go, uses "train"). `--root` prints
# the root. `--no-create` doesn't make a missing root (clean-merged.sh deletes,
# it never builds). AC_TARGET_PARENT, for the tests, is the directory the root
# is made in, in place of /tmp.
set -euo pipefail

create=1
if [[ "${1:-}" == --no-create ]]; then
    create=0
    shift
fi
usage="usage: target-dir.sh [--no-create] <checkout> [name] | --root | --name <checkout> [name]"
arg="${1:?$usage}"

# The leaf name of a checkout's directory: the path is in it, see above.
leaf() {
    local path sum
    path="$(cd "$1" && pwd -P)" || return 1
    sum="$(printf '%s' "$path" | cksum | cut -d' ' -f1)"
    printf '%s-%s\n' "${2:-$(basename "$path")}" "$sum"
}

if [[ "$arg" == --name ]]; then
    leaf "${2:?$usage}" "${3:-}"
    exit 0
fi

uid="$(id -u)"
root="${AC_TARGET_PARENT:-/tmp}/ac-target-$uid"

refuse() {
    echo "target-dir: refusing $root: $1" >&2
    echo "target-dir: it must be a directory of yours, not a link, with no write permission for group or others; remove it or set CARGO_TARGET_DIR" >&2
    exit 1
}

if [[ ! -e "$root" && ! -L "$root" ]]; then
    # Nothing to delete under a root that isn't there; and not printing it means
    # a root made a moment later (by anyone) is never taken for a checked one.
    ((create)) || exit 0
    mkdir -m 700 -- "$root" 2>/dev/null || [[ -d "$root" ]] || refuse "it can't be made"
fi
if [[ -e "$root" || -L "$root" ]]; then
    [[ ! -L "$root" ]] || refuse "it is a symbolic link"
    [[ -d "$root" ]] || refuse "it is not a directory"
    owner="$(stat -c %u -- "$root" 2>/dev/null || stat -f %u -- "$root")"
    [[ "$owner" == "$uid" ]] || refuse "it is not owned by you"
    mode="$(stat -c %a -- "$root" 2>/dev/null || stat -f %Lp -- "$root")"
    (((8#$mode & 8#022) == 0)) || refuse "its mode is $mode"
fi

if [[ "$arg" == --root ]]; then
    printf '%s\n' "$root"
    exit 0
fi
name="$(leaf "$arg" "${2:-}")"
printf '%s/%s\n' "$root" "$name"
