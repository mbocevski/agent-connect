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
# Runs take the lock in the order they asked for it. `flock` alone wakes any
# one of its waiters and lets a run that arrives while the lock is free take
# it, so a run could wait behind later ones for an hour. Each run that has to
# wait makes a ticket, a file in <lock>.q/ named by the time and its pid,
# holds a lock on it while it waits, and takes the lock only when every ticket
# before its own is gone. A ticket whose lock is free belongs to a run that
# died, and whoever finds it removes it. With no second free descriptor the run
# waits in `flock` as it used to, unordered.
#
# A run with AC_SUITE_LOCK_FIRST=1 (the merge train, whose batch everyone waits
# for) makes a ticket that sorts before the ordinary ones; several of them go by
# time. Nothing is interrupted, and the run next in line is not overtaken: it
# waits in `flock` already, and between it and a later first run the kernel
# chooses. Everyone behind it goes after.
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
second=""
for ((n = 3; n < 64; n++)); do
    if [[ -e "/dev/fd/$n" ]]; then
        [[ ! -e "$lock" || ! "/dev/fd/$n" -ef "$lock" ]] || inherited="$inherited $n"
    elif [[ "$n" -le 9 ]]; then
        second="$own"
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

qdir="$lock.q"
ticket=""
# Whether any ticket is there: someone is, or was, in line.
queue_has_tickets() {
    local t
    for t in "$qdir"/*; do
        [[ ! -e "$t" ]] || return 0
    done
    return 1
}
say_waiting() {
    if [[ "$waited_for_it" == 0 ]]; then
        echo "suite-lock: another test run has the lock ($lock); waiting for it" >&2
        waited_for_it=1
    fi
}

have=0
if [[ "$taken" == 0 ]]; then
    # Free. It is ours at once unless others are in line, in which case it is theirs first.
    if queue_has_tickets; then flock -u "$own"; else have=1; fi
else
    # Held. By whoever started us, if one of the inherited descriptors can take
    # it again: only the description that holds a lock can.
    for fd in $inherited; do
        if flock -n "$fd" 2>/dev/null; then
            have=2
            break
        fi
    done
fi

if [[ "$have" == 0 ]]; then
    # A ticket, held (locked) for as long as this run waits, when a second
    # descriptor is free for it and the lock on it works.
    if [[ -n "$second" ]]; then
        mkdir -m 1777 "$qdir" 2>/dev/null || true
        for _ in 1 2 3; do
            now="$(date +%s%N 2>/dev/null)"
            case "$now" in *[!0-9]* | "") now="$(date +%s)000000000" ;; esac
            candidate="$qdir/$(printf '%020d' "$now")-$$"
            # Twenty zeros are less than any time: it sorts first.
            [[ "${AC_SUITE_LOCK_FIRST:-}" != 1 ]] || candidate="$qdir/00000000000000000000-${candidate##*/}"
            if eval "exec $second>\"\$candidate\"" 2>/dev/null && flock -n "$second" 2>/dev/null; then
                chmod 666 "$candidate" 2>/dev/null || true
                # Not removed by someone who saw it before it was locked.
                if [[ -e "$candidate" ]]; then
                    ticket="$candidate"
                    break
                fi
            fi
            eval "exec $second>&-" 2>/dev/null
        done
    fi
    # Said once the ticket is made: a run that says it waits is in line.
    [[ "$taken" == 0 ]] || say_waiting
    if [[ -n "$ticket" ]]; then
        trap 'rm -f "$ticket"; exit 143' TERM
        trap 'rm -f "$ticket"; exit 130' INT
        trap 'rm -f "$ticket"' EXIT
        while :; do
            ahead=0
            for t in "$qdir"/*; do
                [[ -e "$t" ]] || continue
                [[ "$t" != "$ticket" ]] || break
                # Locked by a run that is waiting, or free: its run is gone.
                if flock -n "$t" true 2>/dev/null; then
                    rm -f "$t"
                else
                    ahead=1
                    break
                fi
            done
            [[ "$ahead" == 1 ]] || break
            say_waiting
            sleep "${AC_SUITE_LOCK_POLL:-2}"
        done
    fi
    # Next in line: the lock is held, if at all, by the run that is ending.
    flock "$own" || refuse "waiting for $lock failed"
    if [[ -n "$ticket" ]]; then
        rm -f "$ticket"
        eval "exec $second>&-" 2>/dev/null
        trap - EXIT TERM INT
        ticket=""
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
