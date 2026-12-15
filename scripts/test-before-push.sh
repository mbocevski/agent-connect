#!/usr/bin/env bash
# Run the pre-push fast tier BEFORE `git push` opens its connection, and record
# the commit that passed. `just pr` and `just update-branch` call this.
#
# Why: git connects to the remote first and runs the pre-push hooks after, so a
# push that waits for the suite lock holds an open SSH connection for as long
# as the queue is. Pushes that waited a quarter of an hour or more were lost
# after their tests passed (exit 141). The cause is not GitHub's idle limit: a
# connection held idle for 55 minutes with keepalives was not closed. It is
# somewhere on the path from this machine, and not holding a connection while
# the tests run avoids it. Here the tests run first, with no connection open.
#
# It runs the checkout's own pre-push hook (scripts/hooks/fast-tests.sh) with
# the environment a push of HEAD to <branch> would give it, so the same rules
# apply, the skip for a branch that was only rebased among them. When that
# passes and the tree is as clean after as before, it writes HEAD's id to
# <git dir>/ac-tested-push. The hook, when the push comes, skips the tests for
# exactly that commit with a clean tree, and runs them for any other commit or
# a tree with changes. Nothing here skips tests: it moves them before the push.
#
# Don't edit the checkout while the tests run. A tracked file whose status
# changed during the run keeps the commit from being recorded (below), and so
# does a change that leaves the status not clean. What isn't seen: a change in
# a directory with no tracked file, an untracked file made and removed again, and
# a change that also resets the file's change time (which takes root or a clock
# set back): the tests would have run on other content than the commit's.
# The local tier is a convenience gate, not the authority: CI runs the full
# tests on every PR head and train branch. Running them in a separate checkout
# would catch more, and cost a full rebuild of the workspace on every push.
#
# A tree that isn't clean isn't tested here (what would be tested is not what is
# pushed): the hook runs the tests when the push comes, as it always did.
#
# usage: scripts/test-before-push.sh <remote> <branch>
set -euo pipefail

# Hooks and wrappers export these; they would point git at the wrong repo.
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_PREFIX GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES

remote="${1:?usage: test-before-push.sh <remote> <branch>}"
branch="${2:?usage: test-before-push.sh <remote> <branch>}"
fail() { echo "test-before-push: $*" >&2; exit 1; }

if [[ -n "$(git status --porcelain --untracked-files=all)" ]]; then
    echo "test-before-push: the working tree isn't clean; the pre-push hook runs the tests when the push comes" >&2
    exit 0
fi

root="$(git rev-parse --show-toplevel)"
marker="$(git rev-parse --absolute-git-dir)/ac-tested-push"
hook="$root/scripts/hooks/fast-tests.sh"
[[ -f "$hook" ]] || fail "$hook is missing"
head="$(git rev-parse HEAD)"

# A marker from an earlier run says nothing about this one.
rm -f "$marker"

out="$(mktemp)"
since="$(mktemp)"
trap 'rm -f "$out" "$since"' EXIT
(
    cd "$root"
    PRE_COMMIT_TO_REF="$head" PRE_COMMIT_REMOTE_BRANCH="refs/heads/$branch" \
        PRE_COMMIT_REMOTE_NAME="$remote" bash "$hook"
) | tee "$out"

# Only a run of the tests is recorded. When the hook skipped them (a branch only
# rebased onto main: it says so) there is nothing tested to remember, and the
# hook will decide the same way when the push comes.
if ! grep -q '^fast-tests: passed in ' "$out"; then
    echo "test-before-push: the tests were not run for ${head:0:12}; nothing recorded"
    exit 0
fi

# The tests ran on this commit, with nothing changed or added meanwhile.
[[ "$(git rev-parse HEAD)" == "$head" ]] || fail "HEAD moved while the tests ran; not recording a tested commit"
[[ -z "$(git status --porcelain --untracked-files=all)" ]] \
    || fail "the working tree changed while the tests ran; not recording a tested commit"
# A tracked file changed and put back during the run leaves the status clean and
# the tests having run on other content. So a tracked file whose status was
# changed since $since (made just before the run) is such a change, whatever it
# holds now. The change time is looked at, not the modification time: a file
# moved aside and back keeps its modification time and not its change time.
#
# Only the tracked files are looked at, and the status. What git ignores is not
# the commit: the build makes its output again (the binding of the core is
# rebuilt into the source tree) and first runs make .venv, .pytest_cache and
# __pycache__. What isn't seen: an untracked file that is not ignored, made and
# removed again during the run (a module the tests import, say). One that is
# left shows in the status above.
# `find -cnewer` where there is one (GNU, BSD); busybox's find has none, so there
# the change times come from `stat`, in whole seconds (a change in the second
# before $since was made isn't told apart: the run began after it).
if find . -maxdepth 0 -cnewer "$since" >/dev/null 2>&1; then
    # shellcheck disable=SC2016 # the command is the inner shell's, and expands there
    newer='find "$@" -prune -cnewer "$SINCE" -print'
    touched="$(git -C "$root" ls-files -z | (cd "$root" && SINCE="$since" xargs -0 sh -c "$newer" sh) | LC_ALL=C sort -u)"
else
    limit="$(stat -c %Y "$since" 2>/dev/null || stat -f %m "$since")"
    touched="$(git -C "$root" ls-files -z | (cd "$root" && xargs -0 stat -c '%Z %n') \
        | awk -v limit="$limit" '$1 > limit { sub(/^[0-9]+ /, ""); print }' | LC_ALL=C sort -u)"
fi
while IFS= read -r path; do
    [[ -z "$path" ]] || fail "$path was changed while the tests ran; not recording a tested commit"
done <<<"$touched"

tmp="$(mktemp "$marker.XXXXXX")"
printf '%s\n' "$head" >"$tmp"
mv -f "$tmp" "$marker"
echo "test-before-push: ${head:0:12} passed its tests; the push needn't run them again"
