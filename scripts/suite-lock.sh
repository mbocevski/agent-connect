#!/usr/bin/env bash
# Run a command while holding the machine's test-suite lock, so that one full
# test run happens at a time.
#
# A full run uses every core, and two at once take as long as two in a row
# while pushing each other's tests towards their time limits. Several checkouts
# on one machine (worktrees, people, agents) therefore take turns. The pre-push
# hook runs the fast tier through this script, so a push holds the lock for the
# test run and for nothing else: not for the other hooks, the push itself or
# the calls to GitHub. Don't wrap a push in the lock yourself. Use it by hand
# for another heavy run: `scripts/suite-lock.sh just cov`.
#
# The lock is a file, /tmp/ac-suite.lock, or the one AC_SUITE_LOCK names. A
# command that is started inside the lock already (a run inside a run, or a
# push someone wrapped in `flock` on the same file) doesn't wait for itself: it
# finds the holder's own descriptor among those it inherited. Where there is no
# `flock` (macOS, unless one was installed) the command runs without the lock,
# and says so.
#
# Each run adds a line to <lock>.log: when it ended, how long it waited and
# ran, and its exit status. (The pre-push hook adds one of its own there for a
# push that skips the fast tier: scripts/hooks/fast-tests.sh.)
#
# Written for the bash macOS ships, 3.2, as well: descriptors are plain
# numbers, never `{name}` (bash 4.1), and are found through /dev/fd.
#
# usage: scripts/suite-lock.sh <command> [args...]
set -uo pipefail

[[ $# -ge 1 ]] || { echo "usage: scripts/suite-lock.sh <command> [args...]" >&2; exit 2; }
lock="${AC_SUITE_LOCK:-/tmp/ac-suite.lock}"

if ! command -v flock >/dev/null 2>&1; then
    echo "suite-lock: no flock on this machine; running without the lock" >&2
    exec "$@"
fi

# The descriptors this process was started with that are the lock file (the
# same file, whatever path it was opened by): one of them is the holder's, if
# the command was started inside the lock. And a free one from 9 down to 3 for
# a descriptor of our own: bash opens one numbered 10 or more close-on-exec, so
# `flock`, which is another program, would be handed a number that is not open.
refuse() { echo "suite-lock: $1; not running '$command' without the lock" >&2; exit 1; }
command="$1"
inherited=""
own=""
for ((n = 3; n < 64; n++)); do
    if [[ -e "/dev/fd/$n" ]]; then
        [[ ! -e "$lock" || ! "/dev/fd/$n" -ef "$lock" ]] || inherited="$inherited $n"
    elif [[ "$n" -le 9 ]]; then
        own="$n"
    fi
done
[[ -n "$own" ]] || refuse "no descriptor from 3 to 9 is free for $lock"

# Opened now. Appending creates the file and changes nothing in it; a file
# that is someone else's is opened for reading. (eval: bash 3.2 takes a
# descriptor's number only as a literal, and $own is a number found above.)
if ! eval "exec $own>>\"\$lock\"" 2>/dev/null && ! eval "exec $own<\"\$lock\"" 2>/dev/null; then
    refuse "cannot open $lock"
fi
[[ "/dev/fd/$own" -ef "$lock" ]] || refuse "descriptor $own is not $lock after opening it"

started="$SECONDS"
waited_for_it=0
flock -n "$own"
taken=$?
# 1 is `flock -n` saying someone has the lock. Anything else is the lock not
# working, which is not a reason to wait and less of one to run.
[[ "$taken" == 0 || "$taken" == 1 ]] || refuse "flock failed on $lock (exit $taken)"
if [[ "$taken" == 1 ]]; then
    # Held. By whoever started us, if one of the inherited descriptors can take
    # it again: only the description that holds a lock can.
    ours=0
    for fd in $inherited; do
        if flock -n "$fd" 2>/dev/null; then
            ours=1
            break
        fi
    done
    if [[ "$ours" == 0 ]]; then
        echo "suite-lock: another test run has the lock ($lock); waiting for it" >&2
        waited_for_it=1
        flock "$own" || refuse "waiting for $lock failed"
    fi
fi
waited=$((SECONDS - started))
[[ "$waited_for_it" == 0 ]] || echo "suite-lock: waited ${waited}s for the lock" >&2

began="$SECONDS"
"$@"
status=$?
{
    printf '%s\twaited=%s\tran=%s\texit=%s\tcwd=%s\tcommand=%s\n' \
        "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$waited" "$((SECONDS - began))" "$status" "$PWD" "$*" >>"$lock.log"
} 2>/dev/null || true
exit "$status"
