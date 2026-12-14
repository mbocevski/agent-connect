#!/usr/bin/env bash
# Run the pre-push fast tier BEFORE `git push` opens its connection, and record
# the commit that passed. `just pr` and `just update-branch` call this.
#
# Why: git connects to the remote first and runs the pre-push hooks after, so a
# push that waits for the suite lock holds an open SSH
# connection for as long as the queue is, and GitHub closes it after a quarter
# of an hour or so even with keepalives: the tests pass and the push is lost.
# Here the tests run first, with no connection open.
#
# It runs the checkout's own pre-push hook (scripts/hooks/fast-tests.sh) with
# the environment a push of HEAD to <branch> would give it, so the same rules
# apply, the skip for a branch that was only rebased among them. When that
# passes and the tree is as clean after as before, it writes HEAD's id to
# <git dir>/ac-tested-push. The hook, when the push comes, skips the tests for
# exactly that commit with a clean tree, and runs them for any other commit or
# a tree with changes. Nothing here skips tests: it moves them before the push.
#
# Don't edit the checkout while the tests run. A tracked file, or a directory
# holding one, whose status changed during the run keeps the commit from being
# recorded (below). What isn't seen: a change in a directory with no tracked file,
# and a change that also resets the file's change time (which takes root or a
# clock set back): the tests would have run on other content than the commit's.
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

# Every tracked file, each followed by the directory it is in.
listing() {
    local f dir
    while IFS= read -r -d '' f; do
        printf '%s\0' "$f"
        dir="${f%/*}"
        [[ "$dir" != "$f" ]] || dir=.
        printf '%s\0' "$dir"
    done < <(git -C "$root" ls-files -z)
}

out="$(mktemp)"
since="$(mktemp)"
entries="$(mktemp)"
trap 'rm -f "$out" "$since" "$entries"' EXIT
# The entries of every directory that holds a tracked file, before the run:
# "<directory><tab><entry>".
listing | while IFS= read -r -d '' item; do
    [[ -d "$root/$item" && ! -L "$root/$item" ]] || continue
    # shellcheck disable=SC2012 # names as ls prints them, on both sides of the comparison
    (cd "$root/$item" && ls -A | while IFS= read -r entry; do printf '%s\t%s\n' "$item" "$entry"; done)
done | LC_ALL=C sort -u >"$entries"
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
# the tests having run on other content, and so does a file made and removed in
# a directory of tracked files (a module the tests import, say). So a tracked
# file whose status was changed since $since (made just before the run) is such
# a change, whatever it holds now. The change time is looked at, not the
# modification time: a file moved aside and back keeps its modification time
# and not its change time.
# A directory that holds a tracked file has its change time moved by any entry
# made or removed in it, and the tests make some that stay (.venv, .pytest_cache,
# __pycache__: first runs in a checkout). Those are no change to anything
# tracked, so for a directory what is compared is its entries before and after:
# the directory is fine when entries were only added, and every one is ignored
# by git. An entry removed, or made and removed again (the entries are the same),
# is a change; so is one added that git doesn't ignore.
# shellcheck disable=SC2016 # the command is the inner shell's, and expands there
newer='find "$@" -prune -cnewer "$SINCE" -print'
touched="$(listing | (cd "$root" && SINCE="$since" xargs -0 sh -c "$newer" sh) | LC_ALL=C sort -u)"
# A tracked file first: it is the plain change, and the one to name.
while IFS= read -r path; do
    [[ -n "$path" && ( ! -d "$root/$path" || -L "$root/$path" ) ]] || continue
    fail "$path was changed while the tests ran; not recording a tested commit"
done <<<"$touched"
while IFS= read -r path; do
    [[ -n "$path" ]] || continue
    if [[ -d "$root/$path" && ! -L "$root/$path" ]]; then
        # shellcheck disable=SC2012 # as above
        now="$(cd "$root/$path" && ls -A | LC_ALL=C sort)"
        was="$(awk -F'\t' -v d="$path" '$1 == d { print $2 }' "$entries" | LC_ALL=C sort)"
        removed="$(LC_ALL=C comm -23 <(printf '%s\n' "$was") <(printf '%s\n' "$now") | sed '/^$/d')"
        added="$(LC_ALL=C comm -13 <(printf '%s\n' "$was") <(printf '%s\n' "$now") | sed '/^$/d')"
        [[ -z "$removed" && -n "$added" ]] || fail "$path was changed while the tests ran; not recording a tested commit"
        while IFS= read -r entry; do
            rel="$path/$entry"
            rel="${rel#./}"
            git -C "$root" check-ignore -q -- "$rel" \
                || fail "$rel was added while the tests ran; not recording a tested commit"
        done <<<"$added"
    else
        fail "$path was changed while the tests ran; not recording a tested commit"
    fi
done <<<"$touched"

tmp="$(mktemp "$marker.XXXXXX")"
printf '%s\n' "$head" >"$tmp"
mv -f "$tmp" "$marker"
echo "test-before-push: ${head:0:12} passed its tests; the push needn't run them again"
