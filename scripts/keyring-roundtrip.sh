#!/usr/bin/env bash
# The Rust and Python runtimes' keyring keystores share the entries of the OS
# keyring: run the cross-check against gnome-keyring on the session bus this
# script runs under (CI starts it with `dbus-run-session -- scripts/keyring-roundtrip.sh`).
# The keyring is unlocked with the password in KEYRING_PW, which the caller made
# for this run; it is read from the environment and never printed.
set -euo pipefail

: "${KEYRING_PW:?}"

printf %s "$KEYRING_PW" | gnome-keyring-daemon --unlock --components=secrets >/dev/null
AC_KEYRING_TEST=1 cargo nextest run -p agentconnect-runtime --locked \
  -E 'test(the_os_keyring_shares_entries_with_the_python_runtime)'
