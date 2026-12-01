#!/usr/bin/env bash
# Merge an ordered list of PRs unattended, with the same gates as by hand.
#
# For each PR in turn: `just update-branch` if it is behind its base, wait for
# its checks, then `just merge`. The train stops at the first PR that has a
# rebase conflict, fails a check, times out or is refused, and leaves that PR
# and the ones after it alone. Every merge goes through `just merge` and every
# rebase through `just update-branch`, so nothing here can skip their gates.
#
# The rebase runs in the worktree that has the PR's branch, or in a temporary
# one under target/ when none does, since update-branch signs locally. A rebase
# that stops on a conflict is aborted, so the branch stays as it was.
#
# Two waits are shorter, both for pending CodeQL checks that scan nothing the
# PR changes: for a PR that changes only documents, none are waited for; for one
# that changes no Rust, `Analyze (rust)` isn't. A failed one still stops the
# train.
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
poll_secs="${AC_TRAIN_POLL_SECS:-30}"
remote="${AC_REMOTE:-origin}"
# How many times one PR may be rebased because main moved during its wait.
max_rounds=3
# How many times one wait may re-run jobs that never got a runner.
max_reruns=3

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
        just update-branch "$pr"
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

# Sets unawaited to the pattern of the check names whose pending state doesn't
# hold the merge, and says so. Anything not established waits for every check.
choose_unawaited() {
    local flags
    unawaited='^$'
    flags="$(classify_change)" || return 0
    if grep -q '^run_[a-z]*=false$' <<<"$flags" && ! grep -q '^run_[a-z]*=true$' <<<"$flags"; then
        unawaited='^(CodeQL|Analyze \([a-z-]+\))$'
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

# Polls until every check has finished, every required one passed and nothing
# failed. Right after a push GitHub may still show the old head, or only some
# of the new one's checks, so green alone isn't enough.
wait_for_checks() {
    local start="$SECONDS" checks failed pending required missing check bucket
    local unawaited reruns=0 rerun_asked=""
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
                pending="$(jq -r --arg skip "$unawaited" \
                    '[.[] | select(.bucket == "pending" and (.name | test($skip) | not))] | length' <<<"$checks")"
                missing=0
                required=0
                while IFS= read -r check; do
                    [[ -z "$check" || "$check" == \#* ]] && continue
                    required=1
                    bucket="$(jq -r --arg n "$check" '[.[] | select(.name == $n)][0].bucket // "missing"' <<<"$checks")"
                    [[ "$bucket" == "pass" ]] || missing=1
                done <"$root/.github/required-checks.txt"
                if [[ -z "$failed" && "$pending" == 0 && "$missing" == 0 && "$required" == 1 ]]; then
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

# Everything for one PR, ending in `just merge`.
run_pr() {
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
