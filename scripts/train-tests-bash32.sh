#!/bin/sh
# The merge train's tests, and the suite lock's, under bash 3.2, run inside the
# official bash 3.2 image.
#
# The train's scripts have to work with the bash that macOS still ships, 3.2:
# no associative arrays, and an empty array is an unbound variable under
# `set -u`. Their three test files start hundreds of processes each and took a
# third of the macOS job's Python time, so they are skipped on macOS and run
# here instead, on Linux with that bash first on PATH. CI runs this as the
# `train-tests` job, which the required check waits for.
#
# The suite lock's script (scripts/suite-lock.sh) runs in every contributor's
# pre-push hook, so it has to work with that bash too. Its tests run on macOS
# as well, but nearly all of them need `flock`, which macOS doesn't have, so
# this is where they run under bash 3.2. The image's flock is BusyBox's.
#
# A run that skips these tests must not pass: this is the one place they run.
# So the script fails when a tool the tests need is missing (they skip
# themselves without it), when the bash is not 3.2, and when the report pytest
# writes shows no test, or one that was skipped (scripts/junit_all_ran.py).
#
# The repository is mounted read-only at /src. Nothing is built or downloaded
# but the image's own packages: its Python and its pytest with the plugins the
# suite's configuration names, and the daemon's sources on PYTHONPATH for the
# suite's conftest. (Not `uv run`: the image's uv is too old to read this
# project's settings, and would fetch an interpreter of its own.) uv is there
# because the merge script calls it for the hygiene check.
#
# usage (from the repository root):
#   docker run --rm --volume "$PWD:/src:ro" "$(cat scripts/train-tests-bash32.image)" sh /src/scripts/train-tests-bash32.sh
set -eu

root="$(cd "$(dirname "$0")/.." && pwd)"

# In the image; anywhere else the tools have to be there already, and nothing
# of the machine's is changed.
if command -v apk >/dev/null 2>&1; then
    apk add --no-cache --quiet git jq python3 uv \
        py3-pytest py3-pytest-xdist py3-pytest-timeout py3-pytest-asyncio py3-hypothesis
    # The checkout belongs to another user than the one in the container. In
    # the container's own git configuration: the tests give git an environment
    # of their own, so a variable set here would not reach it.
    git config --global --add safe.directory "$root"
fi

# What the tests need. Without one of them a test file skips its tests.
for tool in git jq bash python3 uv flock; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "train-tests: $tool is missing, and without it the tests would be skipped" >&2
        exit 1
    fi
done

# The bash on PATH, and the one a script's first line finds, which is how the
# train's scripts start.
for shell in bash "/usr/bin/env bash"; do
    # shellcheck disable=SC2016  # for that bash to expand, not this shell
    version="$($shell -c 'echo "$BASH_VERSION"')"
    case "$version" in
        3.2.*) echo "train-tests: $shell is bash $version" ;;
        *)
            echo "train-tests: $shell is bash $version, not 3.2" >&2
            exit 1
            ;;
    esac
done

cd "$root"

export AC_TESTS_WITHOUT_HARNESS=1 PYTHONPATH=daemon/src
# uv's cache goes outside the read-only checkout.
export UV_CACHE_DIR="${TMPDIR:-/tmp}/uv-cache"
report="$(mktemp)"
# Four workers, as the runner has cores: the tests have a time limit each.
python3 -m pytest -q -n 4 -p no:cacheprovider -rs --junit-xml="$report" \
    scripts/tests/test_merge_train.py \
    scripts/tests/test_merge_train_direct.py \
    scripts/tests/test_merge_train_batch.py \
    scripts/tests/test_suite_lock.py
python3 scripts/junit_all_ran.py "$report"
echo "train-tests: every test ran, none was skipped"
