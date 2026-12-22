#!/usr/bin/env bash
# Run the tests marked `multiuser`: they start programs as another OS user, so
# they need root. On Linux the root of a user namespace will do, with this
# user's subordinate IDs as the other users; where the system allows no such
# namespace, sudo. Fails if a test is skipped: this run is the one that must
# not skip them.
set -euo pipefail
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

log="$(mktemp)"
trap 'rm -f "$log"' EXIT
"${as_root[@]}" "${run[@]}" 2>&1 | tee "$log"
if grep -qE '^SKIPPED' "$log"; then
    echo "multiuser tests: a test was skipped" >&2
    exit 1
fi
