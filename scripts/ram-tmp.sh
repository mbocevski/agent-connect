#!/usr/bin/env bash
# Run a command with its temporary files in RAM: when TMPDIR is unset and
# /dev/shm exists and is writable, TMPDIR is a fresh directory there, removed
# afterwards. The stores commit every write to disk; on a copy-on-write or
# encrypted disk (btrfs, LUKS), or a busy CI runner, with a worker per core
# that is most of a test run, and tests that write many rows pass their
# 10 s limit. Otherwise the command runs as it is.
#
# usage: scripts/ram-tmp.sh <command> [args...]
set -euo pipefail

if [ -z "${TMPDIR:-}" ] && [ -d /dev/shm ] && [ -w /dev/shm ]; then
    TMPDIR=$(mktemp -d /dev/shm/agentconnect-tests.XXXXXX)
    export TMPDIR
    trap 'rm -rf "$TMPDIR"' EXIT
fi
"$@"
