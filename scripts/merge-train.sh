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
# The rebase (no queue) runs in the worktree that has the PR's branch, or in a
# temporary one under target/ when none does, since update-branch signs locally.
# A rebase that stops on a conflict is aborted, so the branch stays as it was.
# Before each rebase the workspace's artifacts in a shared cargo target
# (CARGO_TARGET_DIR) are cleaned, so the push's tests never run a binary another
# checkout built (scripts/clean-workspace-artifacts.sh).
#
# The wait is for the gates, not for every check: the required checks
# (.github/required-checks.txt) and the code scanning ones (`CodeQL` and each
# `Analyze (<language>)`) have to pass, and `CodeQL` has to have reported; the
# integration jobs (`integration (<half>)`) are waited for as well, since they
# test security behaviour end to end (the malicious relay among it). A check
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
# usage: scripts/merge-train.sh <pr-number> [<pr-number>...]
set -euo pipefail

# Hooks and wrappers export these; they would point git at the wrong repo.
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_PREFIX GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES

usage() { echo "usage: just merge-train <pr-number> [<pr-number>...]" >&2; exit 2; }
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

# Resolved now: where this script is, which may not be the repository it works on.
here="$(cd "$(dirname "$0")" && pwd)"
root="$(git rev-parse --show-toplevel)"
cd "$root"
log="$(mktemp)"
temp_worktree=""
temp_branch=""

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
cleanup() { remove_temp_worktree; rm -f "$log"; }
trap cleanup EXIT

later=""
stop() {
    echo "merge-train: stopped at #$pr: $*" >&2
    [[ -z "$later" ]] || echo "merge-train: not started:$later" >&2
    exit 1
}
step() { echo "#$pr ${head:0:12} $1: $2"; }
show_log() { tail -n 20 "$log" >&2; }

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

# Sets checkout to the worktree that has the branch, or to a temporary one.
find_checkout() {
    local line path="" found=""
    while IFS= read -r line; do
        case "$line" in
            "worktree "*) path="${line#worktree }" ;;
            "branch refs/heads/$branch") [[ ! -d "$path" ]] || found="$path" ;;
        esac
    done < <(git worktree list --porcelain)
    if [[ -n "$found" ]]; then
        checkout="$found"
        return 0
    fi
    # Under target/: a test run builds there, and it is ignored by git.
    checkout="$root/target/merge-train/pr-$pr"
    mkdir -p "$(dirname "$checkout")"
    if git show-ref --verify --quiet "refs/heads/$branch"; then
        git worktree add -q "$checkout" "$branch" >"$log" 2>&1 || return 1
    else
        git fetch --quiet "$remote" "+refs/heads/$branch:refs/remotes/$remote/$branch" >"$log" 2>&1 || return 1
        git worktree add -q --track -b "$branch" "$checkout" "$remote/$branch" >"$log" 2>&1 || return 1
        temp_branch="$branch"
    fi
    temp_worktree="$checkout"
}

rebase_in_progress() {
    (
        cd "$checkout"
        [[ -d "$(git rev-parse --git-path rebase-merge)" || -d "$(git rev-parse --git-path rebase-apply)" ]]
    )
}

# `just update-branch` in the branch's checkout. Sets expected to the new head.
update_branch() {
    find_checkout || { show_log; stop "couldn't check out $branch"; }
    if rebase_in_progress; then
        stop "a rebase is in progress in $checkout; finish or abort it, then run the train again"
    fi
    if ! (
        cd "$checkout"
        [[ -z "$temp_worktree" ]] || export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$root/target}"
        # A target shared between checkouts keeps what other (maybe removed)
        # checkouts built there, and the push's tests would run it: forget the
        # workspace's own artifacts first (see the script).
        # (Chained: errexit is off inside this `if`, and a failed clean must stop it.)
        "$here/clean-workspace-artifacts.sh" . && just update-branch "$pr"
    ) >"$log" 2>&1 </dev/null; then
        if rebase_in_progress; then
            git -C "$checkout" rebase --abort >/dev/null 2>&1 || true
            git -C "$checkout" config --unset "branch.$branch.updateBranchRemoteTip" || true
            remove_temp_worktree
            stop "the rebase onto $base stopped on a conflict or a commit it could not sign; nothing was pushed. Run 'just update-branch $pr' from its checkout to resolve it"
        fi
        show_log
        remove_temp_worktree
        stop "just update-branch refused"
    fi
    expected="$(git -C "$checkout" rev-parse HEAD)"
    remove_temp_worktree
}

# The PR's checks without those of a superseded run, one that a newer run of the
# same workflow has replaced on this head: a cancelled one says nothing, and a pass
# in one doesn't count for the commits now being tested. Prints nothing if the
# runs can't be read, which the caller treats as pending.
current_checks() {
    local listed runs
    # gh exits non-zero while checks are pending, and on a network error.
    listed="$(gh pr checks "$pr" --json name,bucket,link 2>/dev/null || true)"
    runs="$(gh run list --commit "$head" --limit 100 --json databaseId,workflowName 2>/dev/null)" || return 1
    jq -c --argjson runs "$runs" '
        ($runs | group_by(.workflowName) | map(max_by(.databaseId).databaseId)) as $newest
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
        verdict="$(jq -r --argjson gate "$gate" '
            def unstarted: .conclusion == "cancelled" and (.runner_name // "") == "" and (.steps // [] | length) == 0;
            [.jobs[] | select(.conclusion | IN(null, "success", "skipped", "neutral") | not)]
            | if length == 0 then "clear"
              elif any(.[]; unstarted)
                   and all(.[]; unstarted or (.conclusion == "failure" and (.name as $n | $gate | index($n) != null)))
              then "unstarted"
              else "ran" end' <<<"$jobs" 2>/dev/null)" || continue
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
    local unawaited scan_needed gate running reruns=0 rerun_asked=""
    gate="$(jq -Rn '[inputs | select(length > 0 and (startswith("#") | not))]' <"$root/.github/required-checks.txt")" \
        || stop "couldn't read .github/required-checks.txt"
    choose_unawaited
    while :; do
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
                # What holds the merge while pending: a required check, an
                # integration job, or a code scanning check that scans
                # something the PR changes.
                pending="$(jq -r --arg skip "$unawaited" --arg scans "$scans" --arg waited "$waited" --argjson gate "$gate" \
                    '[.[] | select(.bucket == "pending" and (.name as $n
                        | ($gate | index($n) != null) or ($n | test($waited))
                          or (($n | test($scans)) and ($n | test($skip) | not))))]
                     | length' <<<"$checks")"
                missing=0
                required=0
                while IFS= read -r check; do
                    [[ -z "$check" || "$check" == \#* ]] && continue
                    required=1
                    bucket="$(jq -r --arg n "$check" '[.[] | select(.name == $n)][0].bucket // "missing"' <<<"$checks")"
                    [[ "$bucket" == "pass" ]] || missing=1
                done <"$root/.github/required-checks.txt"
                if [[ "$scan_needed" == 1 ]]; then
                    bucket="$(jq -r --arg n "$scan_result" '[.[] | select(.name == $n)][0].bucket // "missing"' <<<"$checks")"
                    [[ "$bucket" == "pass" ]] || missing=1
                fi
                if [[ -z "$failed" && "$pending" == 0 && "$missing" == 0 && "$required" == 1 ]]; then
                    running="$(jq -r --arg scans "$scans" --arg waited "$waited" \
                        '[.[] | select(.bucket == "pending" and (.name | (test($scans) or test($waited)) | not)) | .name] | join(", ")' <<<"$checks")"
                    [[ -z "$running" ]] || step checks "not waiting for what the gates don't need: $running"
                    return 0
                fi
            fi
        fi
        if ((SECONDS - start >= timeout_secs)); then
            stop "timed out after ${timeout_secs}s waiting for checks"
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
        if [[ "$behind" == 0 ]]; then
            step update-branch "not behind"
        else
            update_branch
            rebased=1
            head="$expected"
            step update-branch "rebased onto $base"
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
