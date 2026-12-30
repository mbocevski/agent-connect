#!/usr/bin/env bash
# The seed: a copy of the dependencies' builds that a new build folder of the
# pre-push hook starts from, instead of from nothing. Only the hook calls it
# (scripts/hooks/fast-tests.sh): the merge train, coverage, CI and releases
# always build from scratch.
#
# `publish` runs after the hook's tests passed. It copies what the tests built,
# removes everything of this workspace from the copy, and puts it beside the
# hook's build folders as .seed-<name>, in place of any earlier one. `use` runs
# before the hook's build: if the checkout's build folder is missing or empty,
# it copies the seed there and cleans it again.
#
# The copies are reflinks (`cp --reflink=always`): they share their blocks until
# one side writes, and on a file system without them nothing is copied. They
# work within one file system only.
#
# Why nothing of the workspace may stay: cargo judges the workspace's packages
# by file times, so a copy that kept them would be used as it is for a checkout
# whose changed files are older than the copy.
#
# The name hashes what cargo doesn't watch, or what makes the copy useless:
# the Rust toolchain, Cargo.lock, the system's C and C++ compilers, linker,
# assembler, make, cmake, perl and C library (they build OpenSSL, SQLCipher and
# aws-lc). A seed older than seven days is not used: /tmp is aged, and could
# have taken part of it.
#
# Nothing here fails a push. Whatever is missing or wrong, the build is a normal
# one, and `use` says so in one line. AC_NO_SEED=1 skips both: for a build
# somebody suspects, set it and remove that build folder. So do CI and
# AC_TARGET_CLEANED (the merge train).
#
# usage: scripts/seed-target.sh use|publish <checkout> <target directory>
set -uo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
say() { echo "seed-target: $*"; }

# The second half of `publish`, run while cargo's locks on the source are held.
if [[ "${1:-}" == __copy ]]; then
    from="$2" to="$3" harness="$4"
    set -e
    cp -a --reflink=always "$from/debug" "$to/debug"
    for file in .rustc_info.json CACHEDIR.TAG; do
        [[ ! -f "$from/$file" ]] || cp -a --reflink=always "$from/$file" "$to/$file"
    done
    if [[ -n "$harness" && -d "$from/harness/$harness/debug" ]]; then
        mkdir -p "$to/harness/.seed"
        cp -a --reflink=always "$from/harness/$harness/debug" "$to/harness/.seed/debug"
        for file in .rustc_info.json CACHEDIR.TAG; do
            [[ ! -f "$from/harness/$harness/$file" ]] || cp -a --reflink=always "$from/harness/$harness/$file" "$to/harness/.seed/$file"
        done
    fi
    exit 0
fi

cmd="${1:-}" checkout="${2:-}" target="${3:-}"
if [[ "$cmd" != use && "$cmd" != publish ]] || [[ -z "$checkout" || "$target" != /* ]]; then
    echo "usage: seed-target.sh use|publish <checkout> <absolute target directory>" >&2
    exit 2
fi
[[ -z "${CI:-}" && -z "${AC_TARGET_CLEANED:-}" ]] || exit 0
target="${target%/}"
# A build folder that holds something is left as it is, silently.
if [[ "$cmd" == use && (-e "$target" || -L "$target") ]]; then
    [[ -d "$target" && ! -L "$target" && -z "$(ls -A "$target" 2>/dev/null)" ]] || exit 0
fi

tmp=""
trap '[[ -z "$tmp" ]] || rm -rf -- "$tmp"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
# No seed this time: said by `use`, silent for `publish`.
plain() {
    [[ "$cmd" != use ]] || say "$1; building from scratch"
    exit 0
}

[[ -z "${AC_NO_SEED:-}" ]] || plain "AC_NO_SEED is set"
for tool in flock sha256sum cargo rustc jq; do
    command -v "$tool" >/dev/null 2>&1 || plain "there is no $tool here"
done
checkout="$(cd "$checkout" && pwd -P)" || plain "the checkout can't be read"
# Checked there: a directory of the caller's, no link, nobody else can write.
root="$("$here/target-dir.sh" --root)" || plain "there is no safe directory for a seed"
[[ -n "$root" ]] || plain "there is no safe directory for a seed"

# The same for a directory inside it.
mine() {
    local owner mode
    [[ ! -L "$1" && -d "$1" ]] || return 1
    owner="$(stat -c %u -- "$1" 2>/dev/null)" || return 1
    mode="$(stat -c %a -- "$1" 2>/dev/null)" || return 1
    [[ "$owner" == "$(id -u)" ]] && (((8#$mode & 8#022) == 0))
}

# The name of the seed for this checkout: see above.
key() {
    local tool words
    (
        cd "$checkout" || exit 1
        rustc -vV || exit 1
        cat Cargo.lock || exit 1
        for tool in "${CC:-cc}" "${CXX:-c++}" ld as make cmake perl; do
            read -ra words <<<"$tool"
            echo "== $tool"
            # Asked first: the shell's "command not found" names this script's
            # path, which differs from checkout to checkout.
            if command -v "${words[0]}" >/dev/null 2>&1; then
                "${words[@]}" --version 2>&1 || true
            fi
        done
        getconf GNU_LIBC_VERSION 2>/dev/null || true
        uname -m
    ) | sha256sum | cut -c1-16
}
name="$(key)" || plain "the toolchain or Cargo.lock can't be read"
seed="$root/.seed-$name"
# Shared while a seed is copied, exclusive while one is swapped or deleted.
lock="$root/.seed.lock"
[[ ! -L "$lock" ]] || plain "the seed's lock is a link"
# The harness's build folder inside a shared target
# (harness/src/agentconnect_harness/binaries.py).
harness="${checkout##*/}-$(printf '%s' "$checkout" | sha256sum | cut -c1-12)"

# Every binary, incremental state and example that could be run or reused:
# cargo's clean knows the workspace's members of this checkout only, and a
# folder may hold what an earlier branch built.
sweep() {
    local locked dir
    while IFS= read -r locked; do
        dir="${locked%/*}"
        rm -rf -- "$dir/examples" "$dir/incremental" || return 1
        find "$dir" -maxdepth 1 \( -type f -o -type l \) ! -name '.*' -delete || return 1
        if [[ -d "$dir/deps" ]]; then
            find "$dir/deps" -maxdepth 1 -type f -perm -u+x ! -name '*.so' -delete || return 1
        fi
        if [[ -d "$dir/build" ]]; then
            # build/<package>/<hash>/out/<binary>; build scripts stay.
            find "$dir/build" -mindepth 4 -maxdepth 4 -path '*/out/*' -type f -perm -u+x \
                ! -name '*.so' ! -name 'build_script_*' ! -name 'build-script-*' -delete || return 1
        fi
    done < <(find "$1" -maxdepth 5 -type f -name .cargo-lock)
}

# Everything of this workspace out of the folder $1.
clean() {
    CARGO_TARGET_DIR="$1" "$here/clean-workspace-artifacts.sh" "$checkout" >/dev/null 2>&1 && sweep "$1"
}

if [[ "$cmd" == use ]]; then
    [[ -e "$seed" || -L "$seed" ]] || plain "no seed for this toolchain, Cargo.lock and system compiler"
    mine "$seed" || plain "the seed is not a directory of yours that only you can write"
    [[ -n "$(find "$seed/.ac-seed" -maxdepth 0 -mmin -10080 2>/dev/null)" ]] || plain "the seed is older than 7 days"
    mkdir -p "${target%/*}" || plain "the build folder can't be made"
    tmp="$target.seed-$$"
    (
        flock -s -w 120 9 || exit 1
        cp -a --reflink=always "$seed" "$tmp"
    ) 9>>"$lock" 2>/dev/null || plain "the seed couldn't be copied here (no reflink on this file system, or it went away)"
    rm -f "$tmp/.ac-seed"
    if [[ -d "$tmp/harness/.seed" ]]; then
        # Inside the checkout the harness builds into the target itself.
        if [[ "$target/" == "$checkout/"* ]]; then
            rm -rf "$tmp/harness"
        else
            mv "$tmp/harness/.seed" "$tmp/harness/$harness" || plain "the copy couldn't be arranged"
        fi
    fi
    clean "$tmp" || plain "the copy couldn't be cleaned of the workspace's builds"
    [[ ! -d "$target" ]] || rmdir "$target" || plain "the build folder is in use"
    mv -T "$tmp" "$target" || plain "the copy couldn't be moved into place"
    tmp=""
    say "the dependencies' builds are copied from $seed (AC_NO_SEED=1 to build from scratch)"
    exit 0
fi

mine "$target" && [[ -f "$target/debug/.cargo-lock" ]] || exit 0
# Left by runs that were killed: this script's own folders, and `use`'s copies
# beside the hook's build folders. By change time: a copy keeps the seed's
# other times.
find "$root" -maxdepth 1 -regextype posix-extended \
    \( -name '.seed-tmp.*' -o -regex '.*/[^./][^/]*\.seed-[0-9]+' \) \
    -cmin +60 -exec rm -rf -- {} + 2>/dev/null
# The same beside a build folder that isn't under the root.
for left in "$target".seed-*; do
    [[ "${left#"$target".seed-}" =~ ^[0-9]+$ && ! -L "$left" ]] || continue
    [[ -z "$(find "$left" -maxdepth 0 -cmin +60 2>/dev/null)" ]] || rm -rf -- "$left"
done
# Once a day is enough.
[[ -z "$(find "$seed/.ac-seed" -maxdepth 0 -mmin -1440 2>/dev/null)" ]] || exit 0
tmp="$root/.seed-tmp.$$"
mkdir -m 700 "$tmp" || exit 0
# Not while a cargo builds into the source: it holds these locks.
copy=(bash "$here/seed-target.sh" __copy "$target" "$tmp" "$harness")
for locked in "$target"/debug/.cargo*lock "$target/harness/$harness"/debug/.cargo*lock; do
    [[ ! -f "$locked" ]] || copy=(flock -n "$locked" "${copy[@]}")
done
"${copy[@]}" >/dev/null 2>&1 || exit 0
clean "$tmp" || exit 0
touch "$tmp/.ac-seed" || exit 0
(
    flock -x -w 120 9 || exit 1
    rm -rf -- "$root"/.seed-[0-9a-f]* && mv -T "$tmp" "$seed"
) 9>>"$lock" || exit 0
tmp=""
say "kept the dependencies' builds as $seed, for the next new build folder"
