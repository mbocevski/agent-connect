#!/usr/bin/env bash
# pre-push: the fast tier (`just test`), one run at a time on the machine
# (scripts/suite-lock.sh).
#
# One kind of push doesn't run it (two others below): a branch that was only rebased onto main.
# The fast tier ran when the commits now on the remote were pushed, CI runs on
# the rebased head, and a batch tests it again before it merges; running it
# here a second time is most of what keeps pushes waiting for each other. The
# push is such a rebase only when all of this holds, and anything that can't be
# established runs the tests:
#   - it updates a branch that is on the remote already, and not main: one this
#     repository has fetched, whose commit there the pushed commit doesn't
#     simply build on;
#   - what is pushed is what is checked out (HEAD);
#   - the pushed commit is on top of the remote's main as this repository has
#     it (<remote>/main);
#   - the branch's own commits before (from where the remote's copy left main)
#     and after (from <remote>/main) are the same in number and order, none is
#     a merge, and each has exactly the change it had: the same patch, to the
#     byte (`git patch-id --verbatim`). A rebase that needed a conflict
#     resolved changes a patch, and so does any edit, however small;
#   - the files pushed are exactly what merging the remote's branch into
#     <remote>/main gives, with nothing to resolve (`git merge-tree`). That is
#     what "only rebased" means, and it is where a change that landed in
#     another place than it had shows.
# The other commit it doesn't run them for is one `just pr` or `just update-branch`
# tested before the push (scripts/test-before-push.sh, which writes the commit's id
# to <git dir>/ac-tested-push), as long as it is the commit pushed, what is checked
# out, and the tree has no change or new file: the tests passed on exactly that.
# A push of a commit that isn't checked out is refused: the tests would run on
# another one. The exception is the tag below.
# The third is a tag whose commit is the tip of the remote's main as the remote
# says right now (`git ls-remote`), or, for a tag v<version>, of its release/<version>:
# that commit passed CI when it landed, and the release script checks the run
# before it tags. A tag anywhere else, or a remote
# that doesn't answer, runs the tests if the tag is on what is checked out.
# Any other commit, a changed tree, or a marker that isn't one id runs the tests.
# It says what it did either way, and notes a skip in the suite lock's log.
# The tests' own output is shown when they fail.
#
# What the remote-tracking branch records is what was fetched, not what was
# tested: commits that reached the remote's branch some other way (an edit on
# GitHub, a bot's push) are taken as they are. CI runs on every head, theirs
# and the rebased one.
#
# Reads what is pushed from the environment the hook runner gives a pre-push
# hook: PRE_COMMIT_TO_REF (the commit pushed), PRE_COMMIT_REMOTE_BRANCH and
# PRE_COMMIT_REMOTE_NAME; and what the remote has from the remote-tracking
# branch.
set -uo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"

# The lock a build takes: AC_BUILD_LOCK if it names one (the merge train's own,
# so it never queues behind other pushes' builds), else one of two, so two pushes
# build at once: one that is free, or either when neither is.
build_lock() {
    local base="${AC_SUITE_LOCK:-/tmp/ac-suite.lock}.build" slot
    if [[ -n "${AC_BUILD_LOCK:-}" ]]; then
        printf '%s\n' "$AC_BUILD_LOCK"
        return
    fi
    if command -v flock >/dev/null 2>&1; then
        for slot in 1 2; do
            if flock -n "$base-$slot" true 2>/dev/null; then
                printf '%s\n' "$base-$slot"
                return
            fi
        done
    fi
    printf '%s\n' "$base-$(($$ % 2 + 1))"
}

run_tests() {
    local out status repo_vars started="$SECONDS"
    # In a linked worktree git tells a hook which repository it runs in
    # (GIT_DIR, GIT_INDEX_FILE). Every `git` a test starts in a temporary
    # directory would act on that repository instead: commit to its branch and
    # rewrite its shared config. The tests are told nothing of it.
    repo_vars="$(git rev-parse --local-env-vars)" || exit 1
    # shellcheck disable=SC2086 # one variable name per word
    unset $repo_vars
    # The tests build the workspace. With no CARGO_TARGET_DIR that is this
    # checkout's own target/, tens of gigabytes under the home directory for
    # each checkout; a directory of its own under /tmp (scripts/target-dir.sh)
    # keeps the cache between pushes and the home directory free.
    if [[ -z "${CARGO_TARGET_DIR:-}" && -d /tmp && -w /tmp ]]; then
        if ! CARGO_TARGET_DIR="$("$root/scripts/target-dir.sh" "$root")"; then
            echo "fast-tests: there is no safe build directory under /tmp (see above); set CARGO_TARGET_DIR to build elsewhere"
            exit 1
        fi
        export CARGO_TARGET_DIR
        echo "fast-tests: CARGO_TARGET_DIR is not set: building in $CARGO_TARGET_DIR (set it to build elsewhere)"
    fi
    # Two checkouts that build into one directory run each other's binaries, and
    # pass or fail for the wrong code: cargo judges the workspace's packages by
    # file times and names them without the checkout's path. So unless the
    # directory is this checkout's own already, by its name once links are
    # followed, the build goes into one of that name inside it: also inside the
    # checkout, whose target/ others may be told to build in. The exception is
    # the merge train's, which removes the workspace's artifacts first and names
    # this checkout and that directory in AC_TARGET_CLEANED. A build directory
    # named apart from the target directory is shared the same way: not used.
    unset CARGO_BUILD_BUILD_DIR
    if [[ -n "${CARGO_TARGET_DIR:-}" ]]; then
        local own at here_now made
        own="$("$root/scripts/target-dir.sh" --name "$root")" || exit 1
        here_now="$(cd "$root" && pwd -P)" || exit 1
        if [[ "${AC_TARGET_CLEANED:-}" != "$here_now:$CARGO_TARGET_DIR" ]]; then
            at="${CARGO_TARGET_DIR%/}"
            [[ "$at" == /* ]] || at="$root/$at"
            made="$(cd "$at" 2>/dev/null && pwd -P)" || made="$at"
            if [[ "${made##*/}" != "$own" ]]; then
                at="$at/$own"
                echo "fast-tests: building in $at, this checkout's own in the directory named"
            fi
            export CARGO_TARGET_DIR="$at"
            if mkdir -p "$at" 2>/dev/null && made="$(cd "$at" && pwd -P)"; then
                if [[ "${made##*/}" != "$own" ]]; then
                    echo "fast-tests: refused: $at is a link to $made, where other checkouts may build"
                    exit 1
                fi
                # Remembered in the worktree's git directory, so that
                # `just clean-merged` can remove it with the worktree.
                local list
                if list="$(git rev-parse --absolute-git-dir 2>/dev/null)/ac-target-dirs"; then
                    grep -qxF -- "$made" "$list" 2>/dev/null || { printf '%s\n' "$made" >>"$list"; } 2>/dev/null || true
                fi
            fi
        fi
    fi
    # A new build folder starts from the dependencies an earlier push built
    # (scripts/seed-target.sh says when not, and why nothing else).
    if [[ -n "${CARGO_TARGET_DIR:-}" ]]; then
        "$root/scripts/seed-target.sh" use "$root" "$CARGO_TARGET_DIR" || true
    fi
    echo "fast-tests: running the fast tier: $1"
    out="$(mktemp)" || exit 1
    # Compiled first, outside the suite lock, so the next run in line isn't held
    # up by a build. It overlaps someone's test run, whose tests have time
    # limits: niced, at most two at a time (and the merge train's), each with
    # half the processors unless CARGO_BUILD_JOBS says otherwise. Nothing that
    # holds a build lock waits for the suite lock. A run asks for the suite lock
    # when its build is done, so the order there is by finished build, not by
    # which push was started first.
    cpus="$(getconf _NPROCESSORS_ONLN 2>/dev/null)" || cpus=2
    AC_SUITE_LOCK="$(build_lock)" CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-$(((cpus + 1) / 2))}" \
        nice "$root/scripts/suite-lock.sh" just test-build >"$out" 2>&1
    status=$?
    if [[ "$status" != 0 ]]; then
        cat "$out"
        echo "fast-tests: the build failed (exit $status)"
        rm -f "$out"
        exit "$status"
    fi
    "$root/scripts/suite-lock.sh" just test >"$out" 2>&1
    status=$?
    if [[ "$status" == 0 ]]; then
        grep '^suite-lock: ' "$out" || true
        echo "fast-tests: passed in $((SECONDS - started)) s"
        if [[ -n "${CARGO_TARGET_DIR:-}" ]]; then
            "$root/scripts/seed-target.sh" publish "$root" "$CARGO_TARGET_DIR" || true
        fi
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
    git diff-tree --patch -U3 --no-ext-diff --no-textconv --no-renames --full-index --binary "$1" 2>/dev/null \
        | git patch-id --verbatim 2>/dev/null | cut -d' ' -f1
}
# The lines around a change are part of what is compared: nothing in the
# environment may take them out of the patch.
unset GIT_DIFF_OPTS GIT_EXTERNAL_DIFF

new="${PRE_COMMIT_TO_REF:-}"
target="${PRE_COMMIT_REMOTE_BRANCH:-}"
remote="${PRE_COMMIT_REMOTE_NAME:-}"
sha='^[0-9a-f]{40}$'

[[ "$new" =~ $sha ]] || run_tests "what is pushed isn't known"
# A release tag on the tip of the remote's main, as the remote has it right now: that commit
# passed CI when it landed, and `scripts/release-tag.sh` checks the run before it tags, so
# there is no new code here to test. (Waiting for the suite lock with the connection open is
# also how a push is lost.) The tip is asked of the remote, not read from what was fetched
# earlier, and a tag anywhere else, or a remote that doesn't answer, runs the tests.
if [[ "$target" == refs/tags/* && "$remote" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]]; then
    tagged="$(git rev-parse --quiet --verify "$new^{commit}" 2>/dev/null)" || tagged=""
    tip="$(git ls-remote "$remote" refs/heads/main 2>/dev/null | awk -v ref="refs/heads/main" '$2 == ref { print $1 }')" || tip=""
    on="$remote/main"
    reason=tag-on-main
    # A release's tag is on the head of its release branch, which is not on main:
    # `just release-tag` pushes it from a checkout of main, after it checked that
    # branch's CI run and the nightly.
    if [[ "$tagged" =~ $sha && "$tagged" != "$tip" && "$target" =~ ^refs/tags/v([0-9][0-9A-Za-z.]*)$ ]]; then
        version="${BASH_REMATCH[1]}"
        tip="$(git ls-remote "$remote" "refs/heads/release/$version" 2>/dev/null | awk -v ref="refs/heads/release/$version" '$2 == ref { print $1 }')" || tip=""
        on="$remote/release/$version"
        reason=tag-on-release
    fi
    if [[ "$tagged" =~ $sha && "$tagged" == "$tip" ]]; then
        {
            printf '%s\tskipped=%s\tcwd=%s\tcommand=just test\n' \
                "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$reason" "$PWD" >>"${AC_SUITE_LOCK:-/tmp/ac-suite.lock}.log"
        } 2>/dev/null || true
        echo "fast-tests: skipped the fast tier: $target is on ${tagged:0:12}, the tip of $on, which CI has run."
        exit 0
    fi
fi
# The tests run on what is checked out: a push of any other commit (another branch,
# a tag somewhere else) would pass them without having been tested, so it is refused.
head="$(git rev-parse --quiet --verify 'HEAD^{commit}' 2>/dev/null)" || head=""
pushed="$(git rev-parse --quiet --verify "$new^{commit}" 2>/dev/null)" || pushed=""
if [[ -n "$pushed" && "$pushed" != "$head" ]]; then
    echo "fast-tests: refused: ${pushed:0:12} is not what is checked out (${head:0:12}), and the fast tier tests only that. Push it from a checkout of its own."
    exit 1
fi
[[ "$target" == refs/heads/* && "$target" != refs/heads/main ]] || run_tests "not a push to a branch"
[[ "$remote" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || run_tests "the remote isn't known"
main="refs/remotes/$remote/main"
git rev-parse --quiet --verify "$main^{commit}" >/dev/null 2>&1 || run_tests "there is no $remote/main here"
[[ "$head" == "$new" ]] || run_tests "what is pushed is not what is checked out"

# Tested before the push, by this very checkout, and nothing changed since.
tested="$(git rev-parse --absolute-git-dir 2>/dev/null)/ac-tested-push"
if [[ -f "$tested" && ! -L "$tested" && "$(head -c 100 "$tested" 2>/dev/null)" == "$new" ]]; then
    changes="$(git status --porcelain --untracked-files=all 2>/dev/null; echo "done:$?")"
    if [[ "$changes" == "done:0" ]]; then
        {
            printf '%s\tskipped=tested-before-push\tcwd=%s\tcommand=just test\n' \
                "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$PWD" >>"${AC_SUITE_LOCK:-/tmp/ac-suite.lock}.log"
        } 2>/dev/null || true
        echo "fast-tests: skipped the fast tier: ${new:0:12} passed it before the push (just pr / just update-branch), and the tree is clean."
        exit 0
    fi
fi
# What the remote has for the branch: the commit this repository last fetched
# there (`just update-branch` fetches it and pins its push to it). Not what the
# hook runner calls the remote's commit, PRE_COMMIT_FROM_REF: for a push that
# is no fast-forward, as every rebase is, and for a new branch, that is some
# ancestor the two sides share, never the branch's own head on the remote.
old="$(git rev-parse --quiet --verify "refs/remotes/$remote/${target#refs/heads/}^{commit}" 2>/dev/null)" \
    || run_tests "the branch is new on the remote, or was never fetched from it"
[[ "$old" =~ $sha ]] || run_tests "the branch is new on the remote, or was never fetched from it"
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

# And the files are what the remote's branch gives when it is merged into main
# with nothing to resolve. A patch says which lines change and what is around
# them, not where in the file they are: the same lines landed in another of two
# look-alike blocks, as a conflict resolved the wrong way would leave them, are
# the same patch and other code. The merged tree is where the lines are.
merged="$(git merge-tree --write-tree "$main" "$old" 2>/dev/null)" \
    || run_tests "the remote's branch doesn't merge into $remote/main without a conflict, or this git can't say"
merged="${merged%%$'\n'*}"
[[ "$merged" =~ $sha ]] || run_tests "the merge of the remote's branch into $remote/main can't be read"
[[ "$merged" == "$(git rev-parse --quiet --verify "$new^{tree}" 2>/dev/null)" ]] \
    || run_tests "the files pushed are not what the remote's branch gives on $remote/main"

# A line in the suite lock's log, beside those of the runs
# (scripts/suite-lock.sh), so the log shows how often a push skips. It has no
# `waited` or `ran`: nothing ran. A line that can't be written changes nothing.
{
    printf '%s\tskipped=only-rebased\tcwd=%s\tcommand=just test\n' \
        "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$PWD" >>"${AC_SUITE_LOCK:-/tmp/ac-suite.lock}.log"
} 2>/dev/null || true

echo "fast-tests: skipped the fast tier: ${new:0:12} is ${old:0:12} rebased onto $remote/main, $count commit(s), each the same change to the byte. The fast tier ran when ${old:0:12} was pushed, and CI runs it on ${new:0:12}."
exit 0
