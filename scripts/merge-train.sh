#!/usr/bin/env bash
# Merge an ordered list of PRs unattended, with the same gates as by hand.
#
# Without a merge queue (scripts/has-merge-queue.sh; GitHub offers them to
# organisation-owned repositories only), for each PR in turn: `just update-branch`
# if it is behind its base, wait for its checks, then `just merge`. The train
# stops at the first PR that has a rebase conflict, fails a check, times out or
# is refused, and leaves that PR and the ones after it alone. Every merge goes
# through `just merge` and every rebase through `just update-branch`, so nothing
# here can skip their gates.
#
# With a queue: wait for the PR's checks, then `just merge`, which puts it in the
# queue, then wait for it to land. The queue tests the PR on top of main in a run
# of its own (the `merge_group` event) and merges it only when that passes, so
# nothing here rebases a PR. The train also stops at a PR that leaves the queue
# without merging (a failed run of the queue's) or waits in it too long. A merge
# conflict is resolved by hand with `just update-branch`.
#
# The rebase (no queue) runs in a temporary worktree under target/, on a branch
# of the train's own (merge-train/pr-<n>) made from the head the remote has, and
# is pushed from there to the PR's branch. A local branch named like the PR's,
# and a worktree that has it, are never used or changed: they are someone's work
# and may be behind the remote. A rebase that stops on a conflict is aborted and
# the worktree and its branch removed, so nothing is left of it.
# The rebase is done by the train's own update-branch, but the hooks that run
# during it are the PR's own: its commit hooks when each commit is re-signed and
# its pre-push hook when the branch is pushed. They are the PR's code, run as
# whoever runs the train, so run the train only on PRs that have been reviewed.
# Before each rebase the workspace's artifacts in a shared cargo target
# (CARGO_TARGET_DIR) are cleaned, so the push's tests never run a binary another
# checkout built (scripts/clean-workspace-artifacts.sh). With none named, that
# target is a directory of the train's own under a per-user root in /tmp
# (scripts/target-dir.sh), not the checkout's target/ under the home directory.
#
# The wait is for the gates, not for every check: the required checks
# (.github/required-checks.txt) and the code scanning ones (`CodeQL` and each
# `Analyze (<language>)`) have to pass, and `CodeQL` has to have reported; the
# integration jobs (`integration (<half>)`) are waited for as well, since they
# test security behaviour end to end (the malicious relay among it). So is the
# macOS job of a PR merged by itself (no queue, no batch): CI leaves it out of a
# pull request's run when a batch can test the PR, and without it the train
# stops and names `just merge-train --batch`. A check
# that is none of these, the platform and image jobs, doesn't hold the merge
# while it is still running: the push to main runs it again. One that has
# failed or was cancelled by then still stops the train.
#
# Two waits are shorter, both for pending CodeQL checks that scan nothing the
# PR changes: for a PR that changes only documents, none are waited for and
# `CodeQL` needn't have reported; for one that changes no Rust, `Analyze (rust)`
# isn't. A failed one still stops the train.
#
# A job that never started (GitHub gave it no runner and cancelled it) says
# nothing about the commits. The train re-runs it, up to three times per wait,
# and goes on waiting: it still has to pass.
#
# Batches (`--batch`, without a queue): several PRs for one CI run. For up to
# AC_TRAIN_BATCH_SIZE (5) PRs at a time, each already green on its own head:
#   0. only a PR from a branch of this repository, by a person, that changes
#      nothing under .github/ enters a batch. A train branch's run is a push
#      run of this repository, not a pull request's: a fork's PR, a bot's
#      (Dependabot's among them) or one that changes a workflow goes through
#      the train without --batch, where it is tested as a pull request, and
#      the batch train refuses the whole list before it starts;
#   1. the head of each is recorded; a push to a PR after that keeps it out;
#   2. a train branch, train/<name>, is built in a temporary worktree: main plus
#      one signed commit per PR, the squash of that head, which records the PR
#      and the head (`Train-PR`, `Train-Head`);
#   3. it is pushed, and CI runs every job on it (ci.yml, pushes to train/**).
#      A train that changes what the browser member is built from
#      (browser_paths below) also has browser-tests started on it, which ci.yml
#      leaves out;
#   4. when that run is green, and the browser tests where they were started, each PR is merged in order with
#      `just merge <pr> <train-branch>`, which refuses unless what GitHub will
#      squash is the tree the train branch has for that PR, on the main the
#      batch expects (scripts/merge.sh). So main moving, by anyone else's merge,
#      stops the batch before the next merge;
#   5. of the commits it has merged, all but the last are now ones main has
#      moved past: their `ci` and CodeQL runs on main are cancelled, so that
#      the runners go to what is still tested. A cancel that fails is said and
#      nothing more.
# The train branch is deleted when the batch ends, however it ends. A PR that
# conflicts with main, or with the PRs before it in its batch, is left out of
# the train branch and the batch goes on without it: the others are built,
# tested and merged, and the one left out goes back to its owner for
# `just update-branch`. Which of two PRs that conflict with each other is left
# out is the later one in the list. The train then ends with a failure status
# and names the PRs it left out, though everything else merged. A batch
# says what it is waiting for while the train branch's run goes on (the run,
# how many jobs are left, the job queued longest and for how long), when that
# changes and every AC_TRAIN_PROGRESS_SECS (300) otherwise. A batch
# whose run fails only because a job never got a runner has those jobs run
# again (three times at most) and is not split for it. A batch whose run fails
# otherwise is split in two and each half tried as a batch of its own;
# one PR that fails alone is the one that breaks, and the train stops at it and
# names the run. It gives up after AC_TRAIN_MAX_RED (4) failed runs. A batch that
# stops part-way leaves main at a step of the tested branch: the push to main
# tests it, and the train says which PRs landed and which did not.
#
# usage: scripts/merge-train.sh [--batch] <pr-number> [<pr-number>...]
set -euo pipefail

# Hooks and wrappers export these; they would point git at the wrong repo.
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_PREFIX GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES
# Everyone waits for the train, so its test runs go to the front of the line.
export AC_SUITE_LOCK_FIRST=1

usage() { echo "usage: just merge-train [--batch] <pr-number> [<pr-number>...]" >&2; exit 2; }
batch=0
if [[ "${1:-}" == "--batch" ]]; then
    batch=1
    shift
fi
[[ $# -gt 0 ]] || usage
seen=" "
for pr in "$@"; do
    [[ "$pr" =~ ^[1-9][0-9]*$ ]] || usage
    [[ "$seen" != *" $pr "* ]] || { echo "merge-train: #$pr is listed twice" >&2; exit 2; }
    seen+="$pr "
done

timeout_secs="${AC_TRAIN_TIMEOUT_SECS:-5400}"
# How long a PR may sit in the merge queue before the train gives up on it.
queue_timeout_secs="${AC_TRAIN_QUEUE_TIMEOUT_SECS:-5400}"
poll_secs="${AC_TRAIN_POLL_SECS:-30}"
remote="${AC_REMOTE:-origin}"
# How many times one PR may be rebased because main moved during its wait.
max_rounds=3
# How many times one wait may re-run jobs that never got a runner.
max_reruns=3
# Batches: how many PRs one train branch carries, and how many failed runs of
# train branches one invocation puts up with before it stops splitting.
batch_size="${AC_TRAIN_BATCH_SIZE:-5}"
max_red="${AC_TRAIN_MAX_RED:-4}"
[[ "$batch_size" =~ ^[1-9][0-9]*$ && "$max_red" =~ ^[1-9][0-9]*$ ]] || usage
# How often a batch says again what it is waiting for when nothing has changed.
progress_secs="${AC_TRAIN_PROGRESS_SECS:-300}"
# (No leading zero: bash would read 08 as an octal number, and fail on it.)
[[ "$progress_secs" =~ ^(0|[1-9][0-9]*)$ ]] || usage

# Resolved now: where this script is, which may not be the repository it works on.
here="$(cd "$(dirname "$0")" && pwd)"
# The justfile this script belongs to: its recipes run the scripts beside it.
own_justfile="$(cd "$here/.." && pwd)/justfile"
root="$(git rev-parse --show-toplevel)"
cd "$root"
log="$(mktemp)"
temp_worktree=""
temp_branch=""
local_note=""

remove_temp_worktree() {
    if [[ -n "$temp_worktree" ]]; then
        git worktree remove --force "$temp_worktree" >/dev/null 2>&1 || true
        temp_worktree=""
    fi
    if [[ -n "$temp_branch" ]]; then
        git branch -q -D "$temp_branch" >/dev/null 2>&1 || true
        temp_branch=""
    fi
}
# The train branch of the batch under way, once pushed, and its worktree.
train_branch=""
train_worktree=""
# Whether the train branch's browser tests are still to be judged.
browser_due=0
# Cancels the browser tests of a train that ends without their answer: nothing
# waits for them any more.
cancel_browser_tests() {
    [[ "$browser_due" == 1 ]] || return 0
    browser_due=0
    local run status="" conclusion="" id=""
    if run="$(browser_tests_run)" && [[ -n "$run" ]]; then
        { IFS= read -r status; IFS= read -r conclusion; IFS= read -r id; } <<<"$run" || true
    fi
    [[ "$status" != "completed" ]] || return 0
    if [[ -z "$id" ]] || ! gh run cancel "$id" >/dev/null 2>&1; then
        echo "merge-train: couldn't cancel the browser tests of $train_branch; cancel their run by hand" >&2
    fi
}

# Deletes the train branch on GitHub and the worktree it was built in. Through
# the API: nothing is pushed, so no hook has anything to check.
remove_train() {
    if [[ -n "$train_worktree" ]]; then
        git worktree remove --force "$train_worktree" >/dev/null 2>&1 || true
        train_worktree=""
    fi
    cancel_browser_tests
    if [[ -n "$train_branch" ]]; then
        gh api -X DELETE "repos/{owner}/{repo}/git/refs/heads/$train_branch" >/dev/null 2>&1 \
            || echo "merge-train: couldn't delete $train_branch; delete it by hand" >&2
        git update-ref -d "refs/remotes/$remote/$train_branch" >/dev/null 2>&1 || true
        train_branch=""
    fi
}
cleanup() { remove_temp_worktree; remove_train; rm -f "$log"; }
trap cleanup EXIT
# An interrupted train still runs the cleanup above.
trap 'exit 130' INT
trap 'exit 143' TERM

later=""
stop() {
    echo "merge-train: stopped at #$pr: $*" >&2
    [[ -z "$later" ]] || echo "merge-train: not started:$later" >&2
    exit 1
}
step() { echo "#$pr ${head:0:12} $1: $2"; }
show_log() { tail -n 20 "$log" >&2; }

# After a failed test run: the end of its log only names what failed. So first
# what the failing tests said (pytest's FAILURES and ERRORS sections, and each
# Rust panic), capped, then the end, and the whole log kept and named.
show_test_log() {
    local kept
    awk '
        /^=+ (FAILURES|ERRORS) =+$/ { section = 1 }
        /^=+ (warnings summary|short test summary info|reproduce with|tests coverage|slowest )/ { section = 0 }
        /panicked at / { after = 15 }
        section { print; next }
        after > 0 { print; after-- }
    ' "$log" | head -n 200 >&2 || true
    show_log
    if kept="$(mktemp "${TMPDIR:-/tmp}/ac-train-failed.XXXXXX")" && cp "$log" "$kept"; then
        echo "the whole output: $kept" >&2
    fi
}

# Sets state, draft, base, branch, head and merge_state; fails if gh does.
view() {
    local json
    json="$(gh pr view "$pr" --json state,isDraft,baseRefName,headRefName,headRefOid,mergeStateStatus 2>/dev/null)" || return 1
    { read -r state; read -r draft; read -r base; read -r branch; read -r head; read -r merge_state; } < <(
        jq -r '.state, .isDraft, .baseRefName, .headRefName, .headRefOid, .mergeStateStatus' <<<"$json"
    )
}

# mergeStateStatus can lag behind a merge, so ask how the commits compare.
behind_by() { gh api "repos/{owner}/{repo}/compare/$base...$head" --jq .behind_by 2>/dev/null; }

# Makes a temporary worktree for the PR on a branch of the train's own,
# merge-train/pr-<n>, at the head the remote has and tracking it. Never a local
# branch named like the PR's: that one is whoever's work it is, it may be behind
# the remote, and git lets one worktree have it. Sets checkout.
#
# The train marks what it makes: `branch.<name>.mergeTrain` in the git config
# and a file `merge-train` in the worktree's own git directory (not in the
# checkout, which has to stay clean). What a train that was killed left behind
# is removed only when it carries the mark; a branch or a directory of that name
# that doesn't is someone's, and stops the train.
# Where the train builds: a directory of its own, inside the one CARGO_TARGET_DIR
# names if it does, so that cleaning it takes nothing from what checkouts keep in
# theirs there (scripts/hooks/fast-tests.sh).
train_target() {
    local named="${CARGO_TARGET_DIR:-}" name
    if [[ -z "$named" ]]; then
        "$here/target-dir.sh" "$root" train
        return
    fi
    name="$("$here/target-dir.sh" --name "$root" train)" || return 1
    [[ "$named" == /* ]] || named="$root/$named"
    named="${named%/}"
    [[ "${named##*/}" == "$name" ]] || named="$named/$name"
    printf '%s\n' "$named"
}

# The cargo target directory the train's worktrees go under: CARGO_TARGET_DIR if
# it is set (a relative one is relative to the checkout the train runs in, as
# cargo's is), else the checkout's own target/.
target_dir() {
    case "${CARGO_TARGET_DIR:-}" in
        "") echo "$root/target" ;;
        /*) echo "$CARGO_TARGET_DIR" ;;
        *) echo "$root/$CARGO_TARGET_DIR" ;;
    esac
}

find_checkout() {
    local own="merge-train/pr-$pr" dir
    # Under the target directory: a test run builds there, and it is ignored by git
    # (or, with CARGO_TARGET_DIR, it is out of the checkout altogether).
    checkout="$(target_dir)/merge-train/pr-$pr"
    mkdir -p "$(dirname "$checkout")"
    git worktree prune >/dev/null 2>&1 || true
    if [[ -e "$checkout" ]]; then
        dir="$(git -C "$checkout" rev-parse --absolute-git-dir 2>/dev/null || true)"
        [[ -n "$dir" && "$dir" != "$(git rev-parse --absolute-git-dir)" && -f "$dir/merge-train" ]] \
            || stop "$checkout exists and isn't the train's; move it away, then run the train again"
        git worktree remove --force "$checkout" >"$log" 2>&1 || return 1
    fi
    if git show-ref --verify --quiet "refs/heads/$own"; then
        [[ "$(git config --get "branch.$own.mergeTrain" || true)" == "true" ]] \
            || stop "a branch $own exists and isn't the train's; rename or delete it, then run the train again"
        git branch -q -D "$own" >"$log" 2>&1 || return 1
    fi
    git fetch --quiet "$remote" "+refs/heads/$branch:refs/remotes/$remote/$branch" >"$log" 2>&1 || return 1
    if ! git worktree add -q --track -b "$own" "$checkout" "$remote/$branch" >"$log" 2>&1; then
        # Whatever of it got made is the train's own.
        git worktree remove --force "$checkout" >/dev/null 2>&1 || true
        git branch -q -D "$own" >/dev/null 2>&1 || true
        return 1
    fi
    temp_branch="$own"
    temp_worktree="$checkout"
    git config "branch.$own.mergeTrain" true || return 1
    : >"$(git -C "$checkout" rev-parse --absolute-git-dir)/merge-train" || return 1
}

rebase_in_progress() {
    (
        cd "$checkout"
        [[ -d "$(git rev-parse --git-path rebase-merge)" || -d "$(git rev-parse --git-path rebase-apply)" ]]
    )
}

# The train's own `just update-branch`, run in the branch's checkout. Sets
# expected to the new head.
update_branch() {
    [[ "$branch" != merge-train/* ]] \
        || stop "its branch is $branch, and merge-train/ is where the train keeps its own branches; rename the PR's branch"
    find_checkout || { show_log; remove_temp_worktree; stop "couldn't check out the head of $branch"; }
    if ! (
        cd "$checkout"
        # shellcheck disable=SC2030  # meant for this subshell alone
        CARGO_TARGET_DIR="$(train_target)" || exit 1
        [[ -n "$CARGO_TARGET_DIR" ]] || exit 1
        export CARGO_TARGET_DIR
        # The hook builds in this directory itself: it is cleaned just below.
        AC_TARGET_CLEANED="$(pwd -P):$CARGO_TARGET_DIR" || exit 1
        export AC_TARGET_CLEANED
        # A target shared between checkouts keeps what other (maybe removed)
        # checkouts built there, and the push's tests would run it: forget the
        # workspace's own artifacts first (see the script).
        # (Chained: errexit is off inside this `if`, and a failed clean must stop it.)
        # The recipe of the train's own justfile, which runs the script beside
        # it, in this checkout. Not the checkout's own `just update-branch`: a
        # PR's branch has the scripts as they were when it left main, and a
        # fault fixed since would run again on the very branches it bites.
        "$here/clean-workspace-artifacts.sh" . \
            && just --justfile "$own_justfile" --working-directory "$PWD" update-branch "$pr"
    ) >"$log" 2>&1 </dev/null; then
        if rebase_in_progress; then
            # The branch goes with the worktree, and with it update-branch's
            # note of where the rebase started.
            git -C "$checkout" rebase --abort >/dev/null 2>&1 || true
            remove_temp_worktree
            stop "the rebase onto $base stopped on a conflict or a commit it could not sign; nothing was pushed. Run 'just update-branch $pr' from its checkout to resolve it"
        fi
        show_log
        remove_temp_worktree
        stop "just update-branch refused"
    fi
    expected="$(git -C "$checkout" rev-parse HEAD)"
    remove_temp_worktree
    # Whoever has the branch locally sees why it no longer matches the remote.
    if git show-ref --verify --quiet "refs/heads/$branch" \
        && [[ "$(git rev-parse "refs/heads/$branch")" != "$expected" ]]; then
        local_note=" (the local branch $branch was left as it is, and is now behind $remote/$branch)"
    else
        local_note=""
    fi
}

# The PR's checks without those of a superseded run, one that a newer run of the
# same workflow (by its id: two workflows may share a name; a run that comes without
# one is a workflow of its own, and never superseded) has replaced on this head: a cancelled one says nothing, and a pass
# in one doesn't count for the commits now being tested. The newer run is the one
# whose latest attempt started last (`startedAt` is the start of the latest
# attempt: a run that was re-run starts again), and the run id only breaks a tie,
# or decides when no start is known. A re-run of the older run is the current one,
# and its checks, which `gh pr checks` reports, count. Prints nothing if the runs
# can't be read, which the caller treats as pending.
current_checks() {
    local listed runs
    # gh exits non-zero while checks are pending, and on a network error.
    listed="$(gh pr checks "$pr" --json name,bucket,link 2>/dev/null || true)"
    runs="$(gh run list --commit "$head" --limit 100 --json databaseId,workflowDatabaseId,workflowName,startedAt 2>/dev/null)" || return 1
    jq -c --argjson runs "$runs" '
        ($runs | group_by(.workflowDatabaseId // ("run:" + (.databaseId | tostring)))
            | map(max_by([(.startedAt // ""), .databaseId]).databaseId)) as $newest
        | ($runs | map(.databaseId)) as $known
        | map(select(
            (((.link // "") | capture("/actions/runs/(?<id>[0-9]+)") | .id | tonumber)? // null) as $id
            | ($id == null) or ($known | index($id) | not) or ($newest | index($id) != null)
        ))' <<<"$listed" 2>/dev/null
}

# Prints how scripts/changes.py classifies the commits about to be merged: the
# base branch's copy of it, never the PR's own. Fails when that can't be
# established.
classify_change() {
    local paths script
    git fetch --quiet "$remote" "+refs/heads/$base:refs/remotes/$remote/$base" >/dev/null 2>&1 || return 1
    if ! git cat-file -e "$expected^{commit}" 2>/dev/null; then
        git fetch --quiet "$remote" "refs/heads/$branch" >/dev/null 2>&1 || return 1
    fi
    # --no-renames lists both paths of a rename, as the CI job does.
    paths="$(git diff --no-renames --name-only "refs/remotes/$remote/$base...$expected" 2>/dev/null)" || return 1
    [[ -n "$paths" ]] || return 1
    script="$(git show "refs/remotes/$remote/$base:scripts/changes.py" 2>/dev/null)" || return 1
    python3 -I -c "$script" classify <<<"$paths" 2>/dev/null
}

# The code scanning checks: the result check and one per language analysed.
scans='^(CodeQL|Analyze \([a-z-]+\))$'
# The check that says code scanning has reported on the head.
scan_result='CodeQL'
# Checks the ruleset doesn't require and the train waits for all the same.
waited='^integration \(.+\)$'
# macOS, for a PR merged by itself (not in a batch, not through a merge queue).
# CI leaves the macOS job out of a pull request's run when a batch can test it,
# so such a PR's own run has to include it and pass: `just merge` refuses
# otherwise, and the train says so as soon as it can tell. The run includes it
# when no batch will take the PR or it has the `macos` label. A change that
# needed no platform job (the `platforms` job skipped) needs no macOS result.
macos_checks=('platforms / test (macos-arm64-rust)' 'platforms / test (macos-arm64-python)')
linux_arm_check='platforms / test (linux-arm64)'
platforms_job='platforms'
# The names as a JSON array, for jq.
macos_json() {
    jq -cn '$ARGS.positional' --args "${macos_checks[@]}"
}
need_macos=0
no_macos() {
    stop "its run has no macOS jobs, which CI leaves out of a pull request that a batch can test. Merge it with 'just merge-train --batch $pr', whose run tests it on macOS; or add the 'macos' label to it and push or re-run its CI, then run the train again"
}
# Prints "pass" when the checks ($2) have at least one of the name ($1) and
# every one of them passed; otherwise the bucket of the first that didn't (a
# bucket that isn't a string is printed as its JSON, "null" for none), or
# "missing" when there is none. A name can be listed twice (a re-run, a job of
# that name in another workflow), and the first one listed is not the answer.
all_passed() {
    jq -r --arg n "$1" '[.[] | select(.name == $n) | .bucket]
        | if length == 0 then "missing"
          elif all(.[]; . == "pass") then "pass"
          else (map(select(. != "pass"))[0] | tostring) end' <<<"$2" 2>/dev/null || echo missing
}
# Succeeds when the checks show a run whose platform jobs started without the
# macOS ones: the Linux arm64 job is there and neither macOS job is.
macos_left_out() {
    jq -e --argjson mac "$(macos_json)" --arg linux "$linux_arm_check" \
        'any(.[]; .name == $linux) and (any(.[]; .name as $n | $mac | index($n) != null) | not)' <<<"$1" >/dev/null 2>&1
}
# Prints "pass" when both macOS jobs passed, "skipped" when the platform jobs
# were skipped for the change, "pending" while a macOS job runs, and "none"
# otherwise. A name can be listed twice: every check of it has to have passed,
# or to be skipped.
macos_state() {
    jq -r --argjson mac "$(macos_json)" --arg job "$platforms_job" '
        [.[] | select(.name as $n | $mac | index($n) != null)] as $m | [.[] | select(.name == $job)] as $p
        | if ($m | length) > 0 then (if ([$m[].name] | unique | length) == ($mac | length) and all($m[]; .bucket == "pass") then "pass" elif any($m[]; .bucket == "pending") then "pending" else "none" end)
          elif ($p | length) > 0 and all($p[]; .bucket == "skipping") then "skipped"
          else "none" end' <<<"$1" 2>/dev/null
}

# Sets unawaited to the pattern of the code scanning checks whose pending state
# doesn't hold the merge, and says so; sets scan_needed to 0 when the scan
# needn't have reported at all. Anything not established waits for all of them.
choose_unawaited() {
    local flags
    unawaited='^$'
    scan_needed=1
    flags="$(classify_change)" || return 0
    if grep -q '^run_[a-z]*=false$' <<<"$flags" && ! grep -q '^run_[a-z]*=true$' <<<"$flags"; then
        unawaited="$scans"
        scan_needed=0
        step checks "documents only: not waiting for pending CodeQL"
    elif grep -qx 'rust=false' <<<"$flags"; then
        unawaited='^Analyze \(rust\)$'
        step checks "no Rust change: not waiting for pending Analyze (rust)"
    fi
}

# What the unsuccessful jobs of a run say, given its jobs and the required
# checks ($gate): "clear" when there are none, "unstarted" when the only reason
# is a job that was cancelled with no runner and no step (the required check,
# which is the gate over the other jobs, may have failed with it), "ran" when
# anything that did run is at fault.
# shellcheck disable=SC2016  # jq variables, not shell ones
run_verdict='
    def unstarted: .conclusion == "cancelled" and (.runner_name // "") == "" and (.steps // [] | length) == 0;
    [.jobs[] | select(.conclusion | IN(null, "success", "skipped", "neutral") | not)]
    | if length == 0 then "clear"
      elif any(.[]; unstarted)
           and all(.[]; unstarted or (.conclusion == "failure" and (.name as $n | $gate | index($n) != null)))
      then "unstarted"
      else "ran" end'

# Called when a check failed or was cancelled. Succeeds when the only reason is a
# job that never started, cancelled with no runner and no step: it re-runs such a
# run's unsuccessful jobs once the run has ended, or leaves it to a later poll.
# Fails when anything that did run is at fault, so the train stops. What can't be
# read is left to a later poll too; nothing here lets a check through. The
# required check is the gate over other jobs, so its failure is judged by them.
rerun_unstarted() {
    local gate runs run info jobs verdict attempt
    gate="$(jq -Rn '[inputs | select(length > 0 and (startswith("#") | not))]' <"$root/.github/required-checks.txt")" || return 1
    # Every such check is a job of an Actions run, and any that failed is the gate.
    runs="$(jq -r --argjson gate "$gate" '
        [.[] | select(.bucket == "fail" or .bucket == "cancel")]
        | if all(.[]; (.bucket == "cancel" or (.name as $n | $gate | index($n)))
                      and ((.link // "") | test("/actions/runs/[0-9]+/job/[0-9]+")))
          then [.[].link | capture("/actions/runs/(?<id>[0-9]+)/").id] | unique[]
          else empty end' <<<"$1")" || return 1
    [[ -n "$runs" ]] || return 1
    for run in $runs; do
        info="$(gh api "repos/{owner}/{repo}/actions/runs/$run" 2>/dev/null)" || continue
        jobs="$(gh api "repos/{owner}/{repo}/actions/runs/$run/jobs?per_page=100" 2>/dev/null)" || continue
        verdict="$(jq -r --argjson gate "$gate" "$run_verdict" <<<"$jobs" 2>/dev/null)" || continue
        [[ "$verdict" != "ran" ]] || return 1
        # "clear": the check shown is from before a re-run.
        [[ "$verdict" == "unstarted" ]] || continue
        # GitHub re-runs jobs only once their run has ended.
        [[ "$(jq -r .status <<<"$info")" == "completed" ]] || continue
        attempt="$(jq -r .run_attempt <<<"$info")"
        # Asked already: the new attempt isn't showing yet.
        [[ "$rerun_asked " != *" $run:$attempt "* ]] || continue
        ((reruns < max_reruns)) || stop "a job still got no runner after $max_reruns re-runs: $failed"
        if ! gh run rerun "$run" --failed >"$log" 2>&1 </dev/null; then
            show_log
            stop "couldn't re-run run $run, which has a job that never got a runner: $failed"
        fi
        reruns=$((reruns + 1))
        rerun_asked+=" $run:$attempt"
        step checks "a job never got a runner; re-ran run $run ($reruns of $max_reruns)"
    done
}

# Polls until the gates are green and nothing has failed: every required check
# passed, code scanning reported and none of its checks is pending. Other checks
# may still be running, and are named. Right after a push GitHub may still show
# the old head, or only some of the new one's checks, so green alone isn't
# enough.
wait_for_checks() {
    local start="$SECONDS" checks failed pending required missing check bucket
    local unawaited scan_needed gate running reruns=0 rerun_asked="" lacking="" told="" polls=0 left_out_seen=0 on_macos
    gate="$(jq -Rn '[inputs | select(length > 0 and (startswith("#") | not))]' <"$root/.github/required-checks.txt")" \
        || stop "couldn't read .github/required-checks.txt"
    choose_unawaited
    while :; do
        polls=$((polls + 1))
        if view; then
            if [[ "$head" == "$expected" ]]; then
                rebased=0
            elif [[ "$rebased" == 0 ]]; then
                stop "head moved to ${head:0:12} during the wait; someone else pushed to it"
            fi
            checks="$(current_checks || true)"
            if [[ "$rebased" == 0 ]] && jq -e 'type == "array"' <<<"$checks" >/dev/null 2>&1; then
                failed="$(jq -r '[.[] | select(.bucket == "fail" or .bucket == "cancel") | .name] | join(", ")' <<<"$checks")"
                if [[ -n "$failed" ]]; then
                    rerun_unstarted "$checks" || stop "failed checks: $failed"
                fi
                # Twice in a row: right after a push one reading may list only
                # some of a run's jobs.
                if [[ "$need_macos" == 1 ]] && macos_left_out "$checks"; then
                    ((left_out_seen == 0)) || no_macos
                    left_out_seen=1
                else
                    left_out_seen=0
                fi
                # What holds the merge while pending: a required check, an
                # integration job, or a code scanning check that scans
                # something the PR changes.
                pending="$(jq -r --arg skip "$unawaited" --arg scans "$scans" --arg waited "$waited" --argjson gate "$gate" \
                    --argjson mac "$([[ "$need_macos" == 1 ]] && macos_json || echo '[]')" \
                    '[.[] | select(.bucket == "pending" and (.name as $n
                        | ($gate | index($n) != null) or ($n | test($waited)) or ($mac | index($n) != null)
                          or (($n | test($scans)) and ($n | test($skip) | not))))]
                     | length' <<<"$checks")"
                missing=0
                required=0
                lacking=""
                while IFS= read -r check; do
                    [[ -z "$check" || "$check" == \#* ]] && continue
                    required=1
                    bucket="$(all_passed "$check" "$checks")"
                    [[ "$bucket" == "pass" ]] || { missing=1; lacking="${lacking:+$lacking, }$check ($bucket)"; }
                done <"$root/.github/required-checks.txt"
                if [[ "$scan_needed" == 1 ]]; then
                    bucket="$(all_passed "$scan_result" "$checks")"
                    [[ "$bucket" == "pass" ]] || { missing=1; lacking="${lacking:+$lacking, }$scan_result ($bucket)"; }
                fi
                # A wait that makes no progress says what it waits for: when the
                # list changes, and every fourth poll while it doesn't.
                if [[ -n "$lacking" ]] && { [[ "$lacking" != "$told" ]] || ((polls % 4 == 0)); }; then
                    step checks "waiting for $lacking"
                    told="$lacking"
                fi
                if [[ -z "$failed" && "$pending" == 0 && "$missing" == 0 && "$required" == 1 ]]; then
                    if [[ "$need_macos" == 1 ]]; then
                        on_macos="$(macos_state "$checks")" || on_macos=none
                        case "$on_macos" in
                            pass) ;;
                            skipped) step checks "macOS: not needed, the platform jobs were skipped for this change" ;;
                            *) no_macos ;;
                        esac
                    fi
                    running="$(jq -r --arg scans "$scans" --arg waited "$waited" \
                        '[.[] | select(.bucket == "pending" and (.name | (test($scans) or test($waited)) | not)) | .name] | join(", ")' <<<"$checks")"
                    [[ -z "$running" ]] || step checks "not waiting for what the gates don't need: $running"
                    return 0
                fi
            elif [[ "$rebased" == 0 ]] && ((polls % 4 == 0)); then
                # gh pr checks or gh run list failed, or answered with nothing usable.
                step checks "the checks can't be read; still waiting"
            fi
        fi
        if ((SECONDS - start >= timeout_secs)); then
            stop "timed out after ${timeout_secs}s waiting for checks${lacking:+; still waiting for $lacking}"
        fi
        sleep "$poll_secs"
    done
}

# Polls the merge queue until the PR has landed. Stops when it is closed, when it
# is out of the queue without having merged (three polls in a row, since the
# queue's state can lag behind an enqueue), or when it waits longer than
# queue_timeout_secs. A PR that left the queue says which merge queue run
# failed, when it can be found.
wait_for_landing() {
    local start="$SECONDS" gone=0 repo answer pr_state queued run
    repo="$(gh repo view --json owner,name --jq '.owner.login + "/" + .name' 2>/dev/null)" || stop "couldn't read the repository"
    # shellcheck disable=SC2016  # GraphQL variables, not shell ones
    local query='query($owner: String!, $name: String!, $pr: Int!) {
      repository(owner: $owner, name: $name) { pullRequest(number: $pr) { state isInMergeQueue } }
    }'
    while :; do
        if answer="$(gh api graphql -F owner="${repo%%/*}" -F name="${repo##*/}" -F pr="$pr" -f query="$query" \
            --jq '.data.repository.pullRequest | [.state, .isInMergeQueue] | @tsv' 2>/dev/null)"; then
            IFS=$'\t' read -r pr_state queued <<<"$answer"
            case "$pr_state" in
                MERGED) return 0 ;;
                CLOSED) stop "PR was closed without merging" ;;
            esac
            if [[ "$queued" == "true" ]]; then
                gone=0
            else
                gone=$((gone + 1))
                if ((gone >= 3)); then
                    run="$(gh run list --event merge_group --limit 30 --json headBranch,conclusion,url \
                        --jq "[.[] | select(.headBranch | contains(\"/pr-$pr-\"))][0] | if . == null then \"\" else .conclusion + \" \" + .url end" 2>/dev/null || true)"
                    stop "left the merge queue without merging${run:+; the merge queue run: $run}"
                fi
            fi
        fi
        if ((SECONDS - start >= queue_timeout_secs)); then
            stop "timed out after ${queue_timeout_secs}s in the merge queue"
        fi
        sleep "$poll_secs"
    done
}

# Everything for one PR in a repository with a merge queue, ending in its landing.
run_pr_queue() {
    view || stop "gh pr view failed"
    [[ "$state" == "OPEN" ]] || stop "PR is $state"
    [[ "$draft" == "false" ]] || stop "PR is a draft"
    [[ "$merge_state" != "DIRTY" ]] || stop "branch has merge conflicts with $base; run 'just update-branch $pr' from its checkout to resolve them"
    expected="$head"
    rebased=0
    wait_for_checks
    step checks green
    if ! just merge "$pr" >"$log" 2>&1 </dev/null; then
        show_log
        stop "just merge refused"
    fi
    step merge "in the merge queue"
    wait_for_landing
    step merge merged
}

# Everything for one PR in a repository without one, ending in `just merge`.
run_pr_direct() {
    local round behind
    for ((round = 1; round <= max_rounds; round++)); do
        view || stop "gh pr view failed"
        [[ "$state" == "OPEN" ]] || stop "PR is $state"
        [[ "$draft" == "false" ]] || stop "PR is a draft"
        [[ "$merge_state" != "DIRTY" ]] || stop "branch has merge conflicts with $base; run 'just update-branch $pr' from its checkout to resolve them"
        behind="$(behind_by)" || stop "couldn't compare the branch with $base"
        expected="$head"
        rebased=0
        need_macos=1
        if [[ "$behind" == 0 ]]; then
            step update-branch "not behind"
        else
            update_branch
            rebased=1
            head="$expected"
            step update-branch "rebased onto $base$local_note"
        fi
        wait_for_checks
        step checks green
        behind="$(behind_by)" || stop "couldn't compare the branch with $base"
        if [[ "$behind" == 0 ]]; then
            if ! just merge "$pr" >"$log" 2>&1 </dev/null; then
                show_log
                stop "just merge refused"
            fi
            step merge merged
            return 0
        fi
        step checks "main moved during the wait"
    done
    stop "main kept moving; it moved during each of $max_rounds waits"
}

# -- batches ---------------------------------------------------------------------

merged_prs=""
unmerged_prs=""
left_out=""
batches=0
why_left_out="conflicts with main or with the PRs before it in its batch"
# Says which PRs were left out of their batch, if any were.
report_left_out() {
    [[ -z "$left_out" ]] \
        || echo "merge-train: left out:$left_out ($why_left_out; each needs 'just update-branch <pr>' from its checkout)" >&2
}
# Stops a batch train: why, what landed and what did not.
stop_batch() {
    echo "merge-train: stopped: $*" >&2
    [[ -z "$merged_prs" ]] || echo "merge-train: merged:$merged_prs" >&2
    report_left_out
    [[ -z "$unmerged_prs" ]] || echo "merge-train: not merged:$unmerged_prs" >&2
    exit 1
}
# Leaves the PR in $pr out of its batch: it doesn't merge as things are, and
# the batch goes on without it.
leave_out() {
    left_out+=" #$pr"
    echo "#$pr left out: it $why_left_out; run 'just update-branch $pr' from its checkout"
}
# Takes a PR off the list of those not merged yet.
landed() {
    local other rest=""
    merged_prs+=" #$1"
    for other in $unmerged_prs; do
        [[ "$other" == "#$1" ]] || rest+=" $other"
    done
    unmerged_prs="$rest"
}

# Whether the PR in $pr, at $head on $branch, may be part of a batch (see the
# header); stops the train if not. Nothing here is guessed: what can't be read
# keeps the PR out.
serial_hint="merge it with the train without --batch, which tests it as a pull request"
# What admit has let in, one line per PR: "<pr> <head>". A PR is judged once for
# a head: a later batch of the same run (after a split) doesn't ask again.
admitted=""
# The title of each PR admit has read, one line per PR: "<pr><TAB><title>".
titles=""
title_of() { awk -F'\t' -v n="$1" '$1 == n { print substr($0, length($1) + 2) }' <<<"$titles"; }
admit() {
    local who path changed=0 workflow=0 cross bot login title
    [[ "$(awk -v n="$pr" '$1 == n { print $2 }' <<<"$admitted")" != "$head" ]] || return 0
    # Two lines: where it comes from, then its title.
    who="$(gh pr view "$pr" --json isCrossRepository,author,title \
        --jq '([(.isCrossRepository | tostring), (.author.is_bot | tostring), (.author.login // "")] | @tsv), .title' 2>/dev/null)" \
        || stop_batch "couldn't read where #$pr comes from"
    { IFS=$'\t' read -r cross bot login; IFS= read -r title; } <<<"$who" || true
    [[ "$cross" == "false" ]] || stop_batch "#$pr comes from a fork and can't be part of a batch; $serial_hint"
    if [[ "$bot" != "false" || -z "$login" || "$login" == app/* || "$login" == *"[bot]" ]]; then
        stop_batch "#$pr is by a bot (${login:-unknown}) and can't be part of a batch; $serial_hint"
    fi
    git fetch --quiet "$remote" "+refs/heads/main:refs/remotes/$remote/main" \
        "+refs/heads/$branch:refs/remotes/$remote/$branch" >"$log" 2>&1 \
        || { show_log; stop_batch "couldn't fetch main and the branch of #$pr"; }
    [[ "$(git rev-parse "refs/remotes/$remote/$branch")" == "$head" ]] \
        || stop_batch "the branch of #$pr is not at the head GitHub reports (${head:0:12})"
    # --no-renames lists both paths of a rename. -z gives each path as it is,
    # ended by a NUL: without it git puts a path with a non-ASCII byte, a quote,
    # a backslash or a control character in quotes, and it would no longer
    # start with `.github/`.
    git diff --no-renames --name-only -z "refs/remotes/$remote/main...$head" >"$log" 2>/dev/null \
        || stop_batch "couldn't list what #$pr changes"
    while IFS= read -r -d '' path; do
        changed=1
        [[ "$path" != .github/* ]] || workflow=1
    done <"$log"
    [[ "$changed" == 1 ]] || stop_batch "#$pr changes nothing"
    [[ "$workflow" == 0 ]] \
        || stop_batch "#$pr changes files under .github/ and can't be part of a batch; $serial_hint"
    [[ -n "$title" ]] || stop_batch "couldn't read the title of #$pr"
    admitted="$(awk -v n="$pr" '$1 != n && NF' <<<"$admitted")
$pr $head"
    titles="$(awk -F'\t' -v n="$pr" '$1 != n && NF' <<<"$titles")
$pr	$title"
}

# The head and the branch recorded for each PR of a batch: one line per PR,
# "<pr> <head> <branch>". (No associative array: macOS has bash 3.2.)
pinned=""
pin_of() { awk -v n="$1" '$1 == n { print $2 }' <<<"$pinned"; }
branch_of() { awk -v n="$1" '$1 == n { print $3 }' <<<"$pinned"; }
record_pin() {
    pinned="$(awk -v n="$1" '$1 != n && NF' <<<"$pinned")
$1 $2 $3"
}

# One reading of the checks of $pr at $head, without waiting: succeeds when
# nothing has failed or was cancelled, every required check has passed and no
# gate (a required check, code scanning, an integration job) is pending. For a
# head whose gates an earlier batch already waited for. Anything else, a reading
# that fails among it, is for the full wait to judge.
still_green() {
    local checks gate
    checks="$(current_checks || true)"
    jq -e 'type == "array"' <<<"$checks" >/dev/null 2>&1 || return 1
    gate="$(jq -Rn '[inputs | select(length > 0 and (startswith("#") | not))]' <"$root/.github/required-checks.txt")" || return 1
    jq -e --argjson gate "$gate" --arg scans "$scans" --arg waited "$waited" '
        . as $checks
        | ($gate | length > 0)
          and all($checks[]; .bucket != "fail" and .bucket != "cancel")
          and all($gate[]; . as $n | any($checks[]; .name == $n and .bucket == "pass"))
          and all($checks[]; (.bucket == "pending"
                and (.name as $n | ($gate | index($n) != null) or ($n | test($scans)) or ($n | test($waited)))) | not)
    ' <<<"$checks" >/dev/null 2>&1
}

# Waits for the gates of each PR of the batch on its own head, and records that
# head and its branch (pin_of, branch_of).
pin_batch() {
    local recorded
    for pr in "$@"; do
        view || stop_batch "gh pr view failed for #$pr"
        [[ "$state" == "OPEN" ]] || stop_batch "#$pr is $state"
        [[ "$draft" == "false" ]] || stop_batch "#$pr is a draft"
        [[ "$base" == "main" ]] || stop_batch "#$pr targets $base, not main"
        # GitHub already knows it conflicts with main.
        if [[ "$merge_state" == "DIRTY" ]]; then
            [[ " $left_out " == *" #$pr "* ]] || leave_out
            continue
        fi
        recorded="$(pin_of "$pr")"
        if [[ -n "$recorded" && "$recorded" != "$head" ]]; then
            stop_batch "#$pr was pushed to during the train (head ${head:0:12}, recorded ${recorded:0:12})"
        fi
        if [[ "$recorded" == "$head" ]] && still_green; then
            # An earlier batch of this run waited for the gates of this head,
            # and one more reading of its checks shows nothing has changed.
            step checks "green, as recorded for an earlier batch and read again"
            continue
        fi
        # A new head, or a check that has failed, was cancelled or is running
        # again since (a re-run): the full wait, which stops on a failure.
        expected="$head"
        rebased=0
        later=""
        wait_for_checks
        step checks green
        # Again, on the head that is recorded: the one the batch is built from.
        admit
        record_pin "$pr" "$head" "$branch"
    done
}

# Builds the train branch for the PRs given, in a temporary worktree: main plus
# one signed commit per PR. A PR that doesn't merge into what is there (main and
# the PRs before it) is left out, and the ones after it are tried on what is
# there without it. Sets built to the PRs the branch holds and train_tip to its
# tip; pushes nothing when it holds none.
build_train() {
    local start name dir title pin from target status
    built=""
    git fetch --quiet "$remote" "+refs/heads/main:refs/remotes/$remote/main" >"$log" 2>&1 \
        || { show_log; stop_batch "couldn't fetch main"; }
    start="$(git rev-parse "refs/remotes/$remote/main")"
    # The time, which batch of this run it is, and its first PR.
    batches=$((batches + 1))
    name="train/$(date -u +%Y%m%d-%H%M%S)-$batches-$1"
    dir="$(target_dir)/merge-train/${name//\//-}"
    mkdir -p "$(dirname "$dir")"
    git worktree add -q --detach "$dir" "$start" >"$log" 2>&1 || { show_log; stop_batch "couldn't make a worktree for $name"; }
    train_worktree="$dir"
    for pr in "$@"; do
        [[ " $left_out " != *" #$pr "* ]] || continue
        pin="$(pin_of "$pr")"
        from="$(branch_of "$pr")"
        [[ -n "$pin" && -n "$from" ]] || stop_batch "#$pr has no recorded head"
        # admit fetched this head, and pin_batch has just seen that GitHub still
        # has it as the PR's head; `just merge` refuses any other.
        git cat-file -e "$pin^{commit}" 2>/dev/null || stop_batch "the recorded head of #$pr (${pin:0:12}) is not here"
        title="$(title_of "$pr")"
        [[ -n "$title" ]] || stop_batch "#$pr has no recorded title"
        status=0
        git -C "$dir" merge --squash --no-commit "$pin" >"$log" 2>&1 || status=$?
        if [[ "$status" == 1 ]]; then
            # A conflict. The worktree goes back to what the branch holds, and
            # the next PR is tried on that.
            git -C "$dir" reset -q --hard >"$log" 2>&1 || { show_log; stop_batch "couldn't reset the worktree of $name"; }
            git -C "$dir" clean -q -fd >/dev/null 2>&1 || true
            leave_out
            continue
        elif [[ "$status" != 0 ]]; then
            show_log
            stop_batch "couldn't merge #$pr into $name (git merge, status $status)"
        fi
        if git -C "$dir" diff --cached --quiet; then
            stop_batch "#$pr changes nothing on top of main and the PRs before it"
        fi
        # An ordinary signed commit: the hooks run on it as on any other.
        if ! git -C "$dir" commit -q -S -m "$title (#$pr)" -m "Train-PR: $pr
Train-Head: $pin" >"$log" 2>&1 </dev/null; then
            show_log
            stop_batch "couldn't commit #$pr to $name (a hook refused it, or the commit could not be signed); nothing was pushed"
        fi
        built+=" $pr"
    done
    [[ -n "$built" ]] || return 0
    train_tip="$(git -C "$dir" rev-parse HEAD)"
    # As for a rebase: the push's tests never run a binary another checkout
    # built in a shared target. (Chained: errexit is off inside this `if`.)
    # shellcheck disable=SC2031  # the caller's value, not the rebase subshell's
    target="$(train_target)"
    [[ -n "$target" ]] || stop_batch "there is no safe build directory under /tmp (see above); set CARGO_TARGET_DIR"
    status=0
    (
        cd "$dir" && CARGO_TARGET_DIR="$target" "$here/clean-workspace-artifacts.sh" . || exit 1
        # The fast tier runs here, before the push opens its connection to
        # GitHub, as for `just pr` and `just update-branch`: the pre-push hook
        # waits its turn for the suite lock, and a push that waited a quarter of
        # an hour with one open was lost after its tests passed. The hook then
        # skips the tier for exactly this commit (scripts/test-before-push.sh).
        # Its build waits for no other push's: a build lock of its own.
        # The hook builds in the train's directory itself, which was just cleaned.
        AC_TARGET_CLEANED="$(pwd -P):$target" || exit 1
        export AC_TARGET_CLEANED
        CARGO_TARGET_DIR="$target" AC_BUILD_LOCK="${AC_SUITE_LOCK:-/tmp/ac-suite.lock}.build-train" \
            "$here/test-before-push.sh" "$remote" "$name" || exit 3
        # shellcheck source=scripts/ssh-keepalive.sh
        source "$here/ssh-keepalive.sh" || exit 1
        # The pre-push hooks run. Three of their checks are about one pull
        # request (its changelog fragment, its docs, its README) and can be
        # waived by a label on it, which this branch hasn't got: each PR's own
        # run made them (the `quick-checks` job, part of the required check), so
        # they are skipped here the way CI skips them on anything but a pull
        # request. The fast tier still runs.
        CARGO_TARGET_DIR="$target" SKIP_CHANGELOG=true SKIP_DOCS=true SKIP_README=true \
            git push "$remote" "HEAD:refs/heads/$name"
    ) >"$log" 2>&1 </dev/null || status=$?
    if [[ "$status" == 3 ]]; then
        show_test_log
        stop_batch "the fast tier failed on $name; nothing was pushed"
    elif [[ "$status" != 0 ]]; then
        show_log
        stop_batch "couldn't push $name"
    fi
    train_branch="$name"
    echo "batch $name ${train_tip:0:12} built on ${start:0:12}:${built// / #}"
    start_browser_tests "$start"
}

# What the browser member and its package are built from, and their tests. A
# train that changes any of it also needs browser-tests, which ci.yml leaves
# out: a pull request runs them only when it changes a part of it, and the tree
# that lands may differ from what each pull request had.
browser_paths=(runtime-wasm runtime core relay sdk/web harness/src harness/browser
    scripts/browser-tests.sh scripts/web.sh scripts/packaged-page.sh
    Cargo.lock rust-toolchain.toml)

# Starts browser-tests on the train branch when what it changes on $1, its
# start, calls for them.
start_browser_tests() {
    local status=0
    browser_due=0
    git diff --quiet "$1" "$train_tip" -- "${browser_paths[@]}" >"$log" 2>&1 || status=$?
    [[ "$status" != 0 ]] || return 0
    [[ "$status" == 1 ]] || { show_log; stop_batch "couldn't tell what $train_branch changes"; }
    if ! gh workflow run browser-tests.yml --ref "$train_branch" >"$log" 2>&1 </dev/null; then
        show_log
        stop_batch "couldn't start browser-tests on $train_branch"
    fi
    browser_due=1
    echo "batch $train_branch: it changes what the browser member is built from; started browser-tests on it"
}

# The newest browser-tests run started for the train tip, one field a line:
# status, conclusion, id, attempt, url. Nothing while there is none.
browser_tests_run() {
    local runs
    runs="$(gh run list --workflow browser-tests.yml --branch "$train_branch" --limit 20 \
        --json databaseId,attempt,status,conclusion,event,headSha,url 2>/dev/null)" || return 1
    jq -r --arg sha "$train_tip" '[.[] | select(.event == "workflow_dispatch" and .headSha == $sha)]
        | if length == 0 then empty else max_by(.databaseId)
        | .status, (.conclusion // ""), .databaseId, (.attempt // 1), .url end' <<<"$runs" 2>/dev/null
}

# Succeeds on a run's jobs when each engine's job is there and passed: a run
# is a success also with a job skipped or gone.
# shellcheck disable=SC2016  # jq variables, not shell ones
browsers_passed='
    .jobs as $jobs
    | all(("chromium", "firefox", "webkit") as $engine
        | [$jobs[] | select(.name == "browsers (\($engine))")];
        length > 0 and all(.[]; .conclusion == "success"))'

# Waits for the train's browser tests, if it has them due. Succeeds when they
# passed or weren't due, fails when they didn't (train_run is then their URL);
# stops on a timeout. A job that never got a runner is run again, as for ci.
# A run whose jobs were only cancelled, one at its time limit, says nothing
# about the batch: the train stops, since splitting it couldn't help.
wait_for_browser_tests() {
    [[ "$browser_due" == 1 ]] || return 0
    local start="$SECONDS" run status conclusion id attempt url jobs verdict
    local reruns=0 asked="" said_at="" cut unread=0 passed
    while :; do
        status="" conclusion="" id="" attempt="" url=""
        if run="$(browser_tests_run)" && [[ -n "$run" ]]; then
            {
                IFS= read -r status
                IFS= read -r conclusion
                IFS= read -r id
                IFS= read -r attempt
                IFS= read -r url
            } <<<"$run" || true
        fi
        if [[ "$status" == "completed" && "$conclusion" == "success" ]]; then
            passed=""
            if jobs="$(gh api "repos/{owner}/{repo}/actions/runs/$id/jobs?per_page=100" 2>/dev/null)"; then
                passed="$(jq -r "$browsers_passed" <<<"$jobs" 2>/dev/null || true)"
            fi
            case "$passed" in
                true)
                    browser_due=0
                    echo "batch $train_branch browser-tests: green ($url)"
                    return 0
                    ;;
                false)
                    browser_due=0
                    stop_batch "browser-tests of $train_branch is a success without a passed job for each of chromium, firefox and webkit; the batch was not judged ($url)"
                    ;;
            esac
            unread=$((unread + 1))
            if ((unread >= 3)); then
                browser_due=0
                stop_batch "couldn't read the jobs of browser-tests of $train_branch; the batch was not judged ($url)"
            fi
            sleep "$poll_secs"
            continue
        fi
        if [[ "$status" == "completed" && "$asked " != *" $attempt "* ]]; then
            verdict=""
            if jobs="$(gh api "repos/{owner}/{repo}/actions/runs/$id/jobs?per_page=100" 2>/dev/null)"; then
                verdict="$(jq -r --argjson gate '[]' "$run_verdict" <<<"$jobs" 2>/dev/null || true)"
            fi
            case "$verdict" in
                ran)
                    browser_due=0
                    # The names of the jobs that were cancelled, if none failed.
                    cut="$(jq -r '[.jobs[] | select(.conclusion | IN(null, "success", "skipped", "neutral") | not)]
                        | if all(.[]; .conclusion == "cancelled")
                          then map(.name | gsub("[\u0000-\u001f\u007f]"; "?")) | join(", ")
                          else empty end' <<<"$jobs" 2>/dev/null || true)"
                    [[ -z "$cut" ]] \
                        || stop_batch "browser-tests of $train_branch didn't finish: cancelled before the end, at the time limit or by hand: $cut. No job failed; see the log for a test that did. The batch was not judged ($url)"
                    train_run="$url"
                    echo "batch $train_branch browser-tests: failed ($url)"
                    return 1
                    ;;
                unstarted)
                    ((reruns < max_reruns)) || stop_batch "browser-tests of $train_branch still got no runner after $max_reruns re-runs ($url); the batch was not judged"
                    if ! gh run rerun "$id" --failed >"$log" 2>&1 </dev/null; then
                        show_log
                        stop_batch "couldn't re-run run $id, the browser tests of $train_branch, which never got a runner"
                    fi
                    reruns=$((reruns + 1))
                    asked+=" $attempt"
                    echo "batch $train_branch browser-tests: never got a runner; re-ran run $id ($reruns of $max_reruns)"
                    ;;
            esac
        fi
        if [[ -z "$said_at" ]] || ((SECONDS - said_at >= progress_secs)); then
            echo "batch $train_branch browser-tests: waiting for ${url:-a run to start}"
            said_at="$SECONDS"
        fi
        if ((SECONDS - start >= timeout_secs)); then
            stop_batch "timed out after ${timeout_secs}s waiting for browser-tests on $train_branch"
        fi
        sleep "$poll_secs"
    done
}

# What a run in progress is waiting for, from its jobs and the time ($now, in
# seconds): what to compare with the last time, a tab, then what to say. A
# longer wait of the same job is no change.
# shellcheck disable=SC2016  # jq variables, not shell ones
run_progress='
    # A job name goes to the terminal: no control character of it does.
    def shown: gsub("[\u0000-\u001f\u007f]"; "?");
    .jobs as $all
    | [$all[] | select(.status != "completed")] as $left
    | [$left[] | select(.status != "in_progress")] as $queued
    | (($left | length | tostring) + " of " + ($all | length | tostring) + " jobs left") as $count
    | if ($left | length) == 0 then ["done", "its jobs are done; waiting for it to end"]
      elif ($queued | length) > 0 then
        ($queued | min_by(.created_at)) as $oldest
        | [$count + " queued " + ($oldest.name | shown),
           $count + "; queued longest: " + ($oldest.name | shown) + ", "
             + ((($now - ($oldest.created_at | fromdate)) / 60) | floor | tostring) + " min"]
      else
        ([$left[].name | shown] | join(", ")) as $names
        | [$count + " running " + $names, $count + ", none queued; running: " + $names]
      end
    | @tsv'

# Says what wait_for_train is waiting for, when that has changed since it last
# said so or progress_secs have passed: a run can take half an hour when one of
# its jobs waits for a runner, and silence looks like a hang. Uses the caller's
# status and id, and its said and said_at.
say_progress() {
    local jobs both what line
    if [[ -z "$status" ]]; then
        what="no run"
        line="waiting for a ci run on ${train_tip:0:12} to start"
    elif jobs="$(gh api "repos/{owner}/{repo}/actions/runs/$id/jobs?per_page=100" 2>/dev/null)" \
        && both="$(jq -r --argjson now "$(date -u +%s)" "$run_progress" <<<"$jobs" 2>/dev/null)" \
        && [[ "$both" == *$'\t'* ]]; then
        what="$id ${both%%$'\t'*}"
        line="waiting for run $id: ${both#*$'\t'}"
    else
        what="$id unreadable"
        line="waiting for run $id (its jobs can't be read just now)"
    fi
    if [[ "$what" != "$said" ]] || ((SECONDS - said_at >= progress_secs)); then
        echo "batch $train_branch checks: $line"
        said="$what"
        said_at="$SECONDS"
    fi
}

# Polls the `ci` run of the push of the train tip. Succeeds when it passed,
# fails when it didn't (train_run is then its URL); stops on a timeout. A run
# that didn't pass only because a job never got a runner says nothing about the
# batch: its unsuccessful jobs are run again, up to max_reruns times, and a run
# whose jobs can't be read is waited for. Only a run in which something that
# ran went wrong is a failed one.
wait_for_train() {
    local start="$SECONDS" runs newest status conclusion id attempt gate jobs verdict
    local reruns=0 asked="" said="" said_at="$SECONDS"
    gate="$(jq -Rn '[inputs | select(length > 0 and (startswith("#") | not))]' <"$root/.github/required-checks.txt")" \
        || stop_batch "couldn't read .github/required-checks.txt"
    while :; do
        status="unknown"
        if runs="$(gh run list --commit "$train_tip" --workflow ci --limit 50 \
            --json databaseId,attempt,status,conclusion,event,headBranch,url 2>/dev/null)"; then
            newest="$(jq -r --arg b "$train_branch" '[.[] | select(.event == "push" and .headBranch == $b)]
                | if length == 0 then empty else max_by(.databaseId)
                | .status, .conclusion, .databaseId, (.attempt // 1), .url end' <<<"$runs" 2>/dev/null || true)"
            # One field a line: a run that hasn't ended has an empty conclusion,
            # and read on tabs takes two in a row for one, which moved every
            # field after it up (the attempt was taken for the run).
            status="" conclusion="" id="" attempt="" train_run=""
            {
                IFS= read -r status
                IFS= read -r conclusion
                IFS= read -r id
                IFS= read -r attempt
                IFS= read -r train_run
            } <<<"$newest" || true
            if [[ "$status" == "completed" && "$conclusion" == "success" ]]; then
                return 0
            fi
            if [[ "$status" == "completed" && "$asked " != *" $attempt "* ]]; then
                verdict=""
                if jobs="$(gh api "repos/{owner}/{repo}/actions/runs/$id/jobs?per_page=100" 2>/dev/null)"; then
                    verdict="$(jq -r --argjson gate "$gate" "$run_verdict" <<<"$jobs" 2>/dev/null || true)"
                fi
                case "$verdict" in
                    ran) return 1 ;;
                    unstarted)
                        ((reruns < max_reruns)) || stop_batch "a job of $train_branch still got no runner after $max_reruns re-runs ($train_run); the batch was not judged"
                        if ! gh run rerun "$id" --failed >"$log" 2>&1 </dev/null; then
                            show_log
                            stop_batch "couldn't re-run run $id of $train_branch, which has a job that never got a runner"
                        fi
                        reruns=$((reruns + 1))
                        asked+=" $attempt"
                        echo "batch $train_branch checks: a job never got a runner; re-ran run $id ($reruns of $max_reruns)"
                        ;;
                esac
            fi
            # Still to come, or still going: say so now and then.
            [[ "$status" == "completed" ]] || say_progress
        fi
        if ((SECONDS - start >= timeout_secs)); then
            stop_batch "timed out after ${timeout_secs}s waiting for CI on $train_branch"
        fi
        sleep "$poll_secs"
    done
}

# One batch: build, test, merge. Succeeds when every PR given has merged; fails
# when the train branch's run failed (nothing merged). Anything else stops.
# The commits this train has put on main, in order, less those whose runs it
# has already cancelled.
merged_commits=""
# Adds the commit the PR in $pr became. One that can't be read is left out: its
# runs, and those of the one before it, then go on.
note_merged_commit() {
    local oid
    oid="$(gh pr view "$pr" --json mergeCommit --jq .mergeCommit.oid 2>/dev/null)" || return 0
    [[ ! "$oid" =~ ^[0-9a-f]{40}$ ]] || merged_commits+=" $oid"
}
# Cancels the runs on main of every commit in merged_commits but the last.
cancel_superseded() {
    local oid run runs
    # shellcheck disable=SC2086  # a list of commit ids
    set -- $merged_commits
    while (($# > 1)); do
        oid="$1"
        shift
        runs="$(gh run list --commit "$oid" --branch main --limit 20 --json databaseId,workflowName,status 2>/dev/null \
            | jq -r '.[] | select(.status != "completed" and (.workflowName == "ci" or .workflowName == "CodeQL")) | .databaseId')" \
            || { echo "merge-train: couldn't list the runs of ${oid:0:12} on main" >&2; continue; }
        for run in $runs; do
            if gh run cancel "$run" >/dev/null 2>&1; then
                echo "cancelled run $run of ${oid:0:12}, which main has moved past"
            else
                echo "merge-train: couldn't cancel run $run of ${oid:0:12}" >&2
            fi
        done
    done
    merged_commits="$*"
}

try_batch() {
    local name why
    pin_batch "$@"
    # Asked again: code scanning comments only once its check has run.
    for pr in "$@"; do
        "$here/review-threads.sh" "$pr" || stop_batch "#$pr is refused"
    done
    build_train "$@"
    if [[ -z "$built" ]]; then
        # Every PR of it was left out: nothing to test or merge.
        remove_train
        return 0
    fi
    name="$train_branch"
    if ! wait_for_train || ! wait_for_browser_tests; then
        echo "batch $name checks: failed ($train_run)"
        remove_train
        return 1
    fi
    echo "batch $name checks: green ($train_run)"
    # shellcheck disable=SC2086  # a list of PR numbers
    for pr in $built; do
        head="$(pin_of "$pr")"
        if ! just merge "$pr" "$name" >"$log" 2>&1 </dev/null; then
            show_log
            # It may have merged and then found main somewhere else.
            if view && [[ "$state" == "MERGED" ]]; then
                landed "$pr"
                # `just merge` says which it is: main differs, or couldn't be read.
                why="$(grep -m1 -E "^(INCIDENT:|couldn't confirm )" "$log" || true)"
                [[ -n "$why" ]] \
                    || why="couldn't confirm what landed on main; stop all merges. #$pr merged, but just merge failed afterwards: check main against the tree CI tested on $name before any other merge"
                stop_batch "$why"
            fi
            stop_batch "just merge refused #$pr of $name; main is at a step of the tested branch if a PR of this batch merged before it"
        fi
        # What `just merge` checked, line by line.
        sed 's/^/    /' "$log"
        landed "$pr"
        step merge merged
        note_merged_commit
    done
    remove_train
    cancel_superseded
}

# The whole list, in batches. A failed batch is split in two.
run_batches() {
    local -a groups=()
    local group reds=0 half strict
    local -a members
    unmerged_prs="$(printf ' #%s' "$@")"
    # While the ruleset requires an up-to-date branch GitHub refuses every PR of
    # a batch but the first, after the first has merged: don't start one.
    strict="$(gh api "repos/{owner}/{repo}/rules/branches/main" --jq \
        '[.[] | select(.type == "required_status_checks") | .parameters.strict_required_status_checks_policy] | any' \
        2>/dev/null)" || stop_batch "couldn't read the rules of main"
    case "$strict" in
        false) ;;
        true) stop_batch "the ruleset of main requires an up-to-date branch, so GitHub would refuse a batch after its first PR; apply the ruleset that doesn't (just apply-ruleset), or run the train without --batch" ;;
        *) stop_batch "couldn't read the rules of main" ;;
    esac
    # Every PR of the list, before anything is built or merged.
    for pr in "$@"; do
        view || stop_batch "gh pr view failed for #$pr"
        admit
    done
    while (($# > 0)); do
        groups+=("${*:1:batch_size}")
        shift "$(($# < batch_size ? $# : batch_size))"
    done
    while ((${#groups[@]} > 0)); do
        group="${groups[0]}"
        # (An empty array's "${a[@]}" is an unbound variable before bash 4.4.)
        if ((${#groups[@]} > 1)); then
            groups=("${groups[@]:1}")
        else
            groups=()
        fi
        read -r -a members <<<"$group"
        if try_batch "${members[@]}"; then
            continue
        fi
        # What the train branch carried: without the PRs left out of it.
        read -r -a members <<<"$built"
        reds=$((reds + 1))
        if ((${#members[@]} == 1)); then
            stop_batch "#${members[0]} fails CI on top of main: $train_run. It goes back to its owner"
        fi
        ((reds < max_red)) || stop_batch "$reds train runs failed; not splitting further. The last batch:$(printf ' #%s' "${members[@]}") ($train_run)"
        half=$(((${#members[@]} + 1) / 2))
        echo "batch split:$(printf ' #%s' "${members[@]:0:half}") |$(printf ' #%s' "${members[@]:half}")"
        if ((${#groups[@]} > 0)); then
            groups=("${members[*]:0:half}" "${members[*]:half}" "${groups[@]}")
        else
            groups=("${members[*]:0:half}" "${members[*]:half}")
        fi
    done
    if [[ -n "$left_out" ]]; then
        # Not a clean run: those PRs are still open, and their owners have work.
        [[ -z "$merged_prs" ]] || echo "merge-train: merged:$merged_prs" >&2
        report_left_out
        exit 1
    fi
    echo "merge-train: merged:$merged_prs"
}

# Whether main has a merge queue, asked once: it doesn't change during a run.
set +e
"$here/has-merge-queue.sh"
queue_status=$?
set -e
case "$queue_status" in
    0) run_pr() { run_pr_queue; } ;;
    1) run_pr() { run_pr_direct; } ;;
    *)
        echo "merge-train: couldn't find out whether main has a merge queue" >&2
        exit 1
        ;;
esac

# A thread the ruleset would refuse the merge for, asked of every PR before any
# of them is rebased, built or pushed.
for pr in "$@"; do
    "$here/review-threads.sh" "$pr" || { echo "merge-train: stopped: #$pr is refused; nothing was done" >&2; exit 1; }
done

if [[ "$batch" == 1 ]]; then
    [[ "$queue_status" == 1 ]] || { echo "merge-train: main has a merge queue, which batches itself; run it without --batch" >&2; exit 2; }
    run_batches "$@"
    exit 0
fi

remaining=("$@")
for ((i = 0; i < ${#remaining[@]}; i++)); do
    pr="${remaining[i]}"
    head=""
    later=""
    for next in "${remaining[@]:i+1}"; do
        later+=" #$next"
    done
    run_pr
done
echo "merge-train: merged:$(printf ' #%s' "${remaining[@]}")"
