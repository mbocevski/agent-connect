#!/usr/bin/env bash
# Run the tests marked `multiuser`: they start programs as another OS user, so
# they need root. On Linux the root of a user namespace will do, with this
# user's subordinate IDs as the other users; where the system allows no such
# namespace, sudo. Fails if a test is skipped: this run is the one that must
# not skip them.
#
# They run under a `/` of their own (own_root): root owns it, which the tests of
# the whole daemon need and which no user namespace has by itself, and every
# directory above the checkout can be entered, which a home often can't.
set -euo pipefail

# As root in a mount namespace: run a command in this directory, under a new
# root at $1 with the system, the checkout and the interpreter in it.
own_root() {
    local new="$1" checkout="$PWD" path python
    shift
    bind() { mkdir -p "$new$1" && mount --rbind "$1" "$new$1"; }
    mount -t tmpfs -o mode=755 tmpfs "$new"
    for path in /usr /etc /dev /proc "$checkout"; do bind "$path"; done
    for path in /bin /sbin /lib /lib64; do
        if [[ -L "$path" ]]; then
            ln -s "$(readlink "$path")" "$new$path"
        elif [[ -d "$path" ]]; then
            bind "$path"
        fi
    done
    # The directory above it: uv links a minor version to the installed one there.
    python="$(.venv/bin/python -c 'import sys; print(sys.base_prefix)')"
    [[ "$python" == /usr ]] || bind "$(dirname "$python")"
    mkdir -p "$new/var/lib"
    # There already if the checkout is under /tmp.
    mkdir -p "$new/tmp"
    chmod 1777 "$new/tmp"
    exec chroot "$new" env -C "$checkout" TMPDIR=/tmp "$@"
}

if [[ "${1:-}" == --own-root ]]; then
    shift
    own_root "$@"
fi

cd "$(dirname "$0")/.."

# Only the files that hold such tests: loading the others runs cargo, which
# root may not have.
files=()
while IFS= read -r file; do files+=("$file"); done \
    < <(grep -rlF --include='test_*.py' 'pytest.mark.multiuser' daemon harness sdk | sort)
[[ ${#files[@]} -gt 0 ]] || { echo "multiuser tests: found none" >&2; exit 1; }

# No files of root's in the checkout: no bytecode, no pytest cache. No colours:
# the check for skipped tests below reads the report.
run=(env AC_RUN_MULTIUSER=1 PYTHONDONTWRITEBYTECODE=1
    .venv/bin/python -m pytest -q -n0 -rs --color=no -p no:cacheprovider -m multiuser "${files[@]}")
namespace=(unshare --map-auto --map-root-user)

if [[ "$(id -u)" == 0 ]]; then
    as_root=(env) # nothing to add
elif "${namespace[@]}" setpriv --reuid=65534 --clear-groups true 2>/dev/null; then
    echo "multiuser tests: as root of a user namespace"
    as_root=("${namespace[@]}")
elif sudo -n true 2>/dev/null; then
    echo "multiuser tests: with sudo"
    as_root=(sudo -n)
else
    echo "multiuser tests: this user can have neither a user namespace with other users nor sudo" >&2
    exit 1
fi

log="$(mktemp)" root="$(mktemp -d)"
trap 'rm -f "$log"; rmdir "$root"' EXIT
"${as_root[@]}" unshare --mount scripts/multiuser-tests.sh --own-root "$root" "${run[@]}" 2>&1 | tee "$log"
if grep -qE '^SKIPPED' "$log"; then
    echo "multiuser tests: a test was skipped" >&2
    exit 1
fi
