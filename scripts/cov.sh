#!/usr/bin/env bash
# A coverage run by hand that holds the suite lock for its tests only: the
# instrumented build is compiled first, in one of the two build slots that the
# pre-push hook uses too (never the merge train's), and the tests then run on
# that build. The hook does the same with `just test-build` and `just test`
# (scripts/hooks/fast-tests.sh). CI runs the recipes themselves.
#
# usage: scripts/cov.sh [cov|cov-rust|cov-py|cov-baseline]
set -euo pipefail

recipe="${1:-cov}"
case "$recipe" in
    cov | cov-rust | cov-py | cov-baseline) ;;
    *)
        echo "usage: scripts/cov.sh [cov|cov-rust|cov-py|cov-baseline]" >&2
        exit 2
        ;;
esac
cd "$(dirname "$0")/.."

# A free slot of the two, or one of them to wait for.
slot="${AC_BUILD_LOCK:-}"
if [[ -z "$slot" ]]; then
    base="${AC_SUITE_LOCK:-/tmp/ac-suite.lock}.build"
    slot="$base-$(($$ % 2 + 1))"
    if command -v flock >/dev/null 2>&1; then
        for n in 1 2; do
            if flock -n "$base-$n" true 2>/dev/null; then
                slot="$base-$n"
                break
            fi
        done
    fi
fi
cpus="$(getconf _NPROCESSORS_ONLN 2>/dev/null)" || cpus=2
AC_SUITE_LOCK="$slot" CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-$(((cpus + 1) / 2))}" \
    nice scripts/suite-lock.sh just cov-build
AC_COV_PREBUILT=1 exec scripts/suite-lock.sh just "$recipe"
