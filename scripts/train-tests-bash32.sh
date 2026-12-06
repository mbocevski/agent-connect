#!/bin/sh
# The merge train's tests under bash 3.2, run inside the official bash 3.2 image.
#
# The train's scripts have to work with the bash that macOS still ships, 3.2:
# no associative arrays, and an empty array is an unbound variable under
# `set -u`. Their three test files start hundreds of processes each and took a
# third of the macOS job's Python time, so they are skipped on macOS and run
# here instead, on Linux with that bash first on PATH. CI runs this as the
# `train-tests` job, which the required check waits for.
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

apk add --no-cache --quiet git jq python3 uv \
    py3-pytest py3-pytest-xdist py3-pytest-timeout py3-pytest-asyncio py3-hypothesis
# The checkout belongs to another user than the one in the container.
git config --global --add safe.directory /src
cd /src

version="$(bash --version | head -n 1)"
case "$version" in
    *"version 3.2."*) echo "$version" ;;
    *)
        echo "train-tests: bash is not 3.2 here: $version" >&2
        exit 1
        ;;
esac

export AC_TESTS_WITHOUT_HARNESS=1 PYTHONPATH=daemon/src
# uv's cache goes outside the read-only checkout.
export UV_CACHE_DIR=/tmp/uv-cache
# The tests check it themselves, so a run that skipped them can't pass for one.
export AC_REQUIRE_BASH_3_2=1
# Four workers, as the runner has cores: the tests have a time limit each.
exec python3 -m pytest -q -n 4 -p no:cacheprovider -rs \
    scripts/tests/test_merge_train.py \
    scripts/tests/test_merge_train_direct.py \
    scripts/tests/test_merge_train_batch.py
