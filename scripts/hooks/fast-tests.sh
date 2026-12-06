#!/usr/bin/env bash
# pre-push: the fast tier (`just test`), one run at a time on the machine
# (scripts/suite-lock.sh).
#
# One kind of push doesn't run it: a branch that was only rebased onto main.
# The fast tier ran when the commits now on the remote were pushed, CI runs on
# the rebased head, and a batch tests it again before it merges; running it
# here a second time is most of what keeps pushes waiting for each other. The
# push is such a rebase only when all of this holds, and anything that can't be
# established runs the tests:
#   - it updates a branch that is on the remote already, and not main: one this
#     repository has fetched, at the commit the push replaces, which the
#     pushed commit doesn't simply build on;
#   - what is pushed is what is checked out (HEAD);
#   - the pushed commit is on top of the remote's main as this repository has
#     it (<remote>/main);
#   - the branch's own commits before (from where the remote's copy left main)
#     and after (from <remote>/main) are the same in number and order, none is
#     a merge, and each has exactly the change it had: the same patch, to the
#     byte (`git patch-id --verbatim`). A rebase that needed a conflict
#     resolved changes a patch, and so does any edit, however small.
# It says what it did either way. The tests' own output is shown when they
# fail.
#
# Reads what is pushed from the environment the hook runner gives a pre-push
# hook: PRE_COMMIT_FROM_REF (the remote's commit), PRE_COMMIT_TO_REF (the one
# pushed), PRE_COMMIT_REMOTE_BRANCH and PRE_COMMIT_REMOTE_NAME.
set -uo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"

run_tests() {
    local out status started="$SECONDS"
    echo "fast-tests: running the fast tier: $1"
    out="$(mktemp)" || exit 1
    "$root/scripts/suite-lock.sh" just test >"$out" 2>&1
    status=$?
    if [[ "$status" == 0 ]]; then
        grep '^suite-lock: ' "$out" || true
        echo "fast-tests: passed in $((SECONDS - started)) s"
    else
        cat "$out"
        echo "fast-tests: failed (exit $status)"
    fi
    rm -f "$out"
    exit "$status"
}

# The change a commit makes, as an id of its patch to the byte. Empty when it
# can't be had (a commit with no parent, a git without --verbatim).
patch_of() {
    git diff-tree --patch --no-ext-diff --no-textconv --no-renames --full-index --binary "$1" 2>/dev/null \
        | git patch-id --verbatim 2>/dev/null | cut -d' ' -f1
}

old="${PRE_COMMIT_FROM_REF:-}"
new="${PRE_COMMIT_TO_REF:-}"
target="${PRE_COMMIT_REMOTE_BRANCH:-}"
remote="${PRE_COMMIT_REMOTE_NAME:-}"
sha='^[0-9a-f]{40}$'

[[ "$new" =~ $sha ]] || run_tests "what is pushed isn't known"
[[ "$old" =~ $sha && "$old" != 0000000000000000000000000000000000000000 ]] \
    || run_tests "the branch is new on the remote"
[[ "$target" == refs/heads/* && "$target" != refs/heads/main ]] || run_tests "not a push to a branch"
[[ "$remote" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || run_tests "the remote isn't known"
main="refs/remotes/$remote/main"
git rev-parse --quiet --verify "$main^{commit}" >/dev/null 2>&1 || run_tests "there is no $remote/main here"
[[ "$(git rev-parse HEAD 2>/dev/null)" == "$new" ]] || run_tests "what is pushed is not what is checked out"
git cat-file -e "$old^{commit}" 2>/dev/null || run_tests "the remote's commit ${old:0:12} is not in this repository"
# For a branch that is new on the remote the hook runner gives, as the remote's
# commit, the nearest ancestor that some other branch there has. So the branch
# has to be one this repository has seen on the remote, at that very commit,
# and the push must not be that commit with more on top.
seen="$(git rev-parse --quiet --verify "refs/remotes/$remote/${target#refs/heads/}^{commit}" 2>/dev/null)" \
    || run_tests "the branch is new on the remote"
[[ "$seen" == "$old" ]] || run_tests "the remote's copy of the branch is not the commit this repository last saw there"
[[ "$old" != "$new" ]] || run_tests "nothing changed"
! git merge-base --is-ancestor "$old" "$new" 2>/dev/null || run_tests "the push adds commits to what the remote has"
git merge-base --is-ancestor "$main" "$new" 2>/dev/null || run_tests "the branch is not on top of $remote/main"
left="$(git merge-base "$old" "$main" 2>/dev/null)" || run_tests "the remote's commit shares no history with $remote/main"
[[ "$left" =~ $sha ]] || run_tests "the remote's commit shares no history with $remote/main"

before="$(git rev-list --reverse "$left..$old" 2>/dev/null)" || run_tests "the branch's commits can't be listed"
after="$(git rev-list --reverse "$main..$new" 2>/dev/null)" || run_tests "the branch's commits can't be listed"
[[ -n "$before" && -n "$after" ]] || run_tests "the branch has no commits of its own"
merges="$(git rev-list --merges "$left..$old" 2>/dev/null; git rev-list --merges "$main..$new" 2>/dev/null)"
[[ -z "$merges" ]] || run_tests "the branch has a merge commit"
count="$(wc -l <<<"$after" | tr -d ' ')"
[[ "$(wc -l <<<"$before" | tr -d ' ')" == "$count" ]] || run_tests "the branch has other commits than it had"

# Pair by pair, in order: the same change, to the byte.
exec 3<<<"$before" 4<<<"$after"
while IFS= read -r was <&3 && IFS= read -r is <&4; do
    [[ "$was" =~ $sha && "$is" =~ $sha ]] || run_tests "the branch's commits can't be listed"
    had="$(patch_of "$was")"
    has="$(patch_of "$is")"
    [[ -n "$had" && -n "$has" ]] || run_tests "the change of ${is:0:12} can't be compared"
    [[ "$had" == "$has" ]] || run_tests "${is:0:12} is not the change ${was:0:12} was"
done
exec 3<&- 4<&-

echo "fast-tests: skipped the fast tier: ${new:0:12} is ${old:0:12} rebased onto $remote/main, $count commit(s), each the same change to the byte. The fast tier ran when ${old:0:12} was pushed, and CI runs it on ${new:0:12}."
exit 0
