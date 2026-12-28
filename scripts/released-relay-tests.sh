#!/usr/bin/env bash
# The harness's scenarios against the released relay that is named, with its
# digest, in integration/released-relay.image (TESTING.md). The relay's binary
# is taken out of the image; everything else is built from this checkout. An
# image that can't be fetched fails the run. Arguments go to pytest.
set -euo pipefail
cd "$(dirname "$0")/.."

image="$(cat integration/released-relay.image)"
work="$(mktemp -d "${TMPDIR:-/tmp}/agentconnect-released-relay.XXXXXX")"
container=""
clean_up() {
    [ -z "$container" ] || docker rm "$container" >/dev/null
    rm -rf "$work"
}
trap clean_up EXIT

docker pull --quiet "$image"
container="$(docker create "$image")"
docker cp --quiet "$container:/usr/local/bin/agentconnect-relay" "$work/agentconnect-relay"

# The version the relay has to report (harness/tests/test_released_relay.py).
version="${image%@*}"
version="${version##*:}"
AC_RELAY_BIN="$work/agentconnect-relay" AC_RELEASED_RELAY="$version" \
    scripts/ram-tmp.sh uv run --all-packages --frozen pytest -q -n auto \
    -m "not current_relay" "$@" harness/tests
