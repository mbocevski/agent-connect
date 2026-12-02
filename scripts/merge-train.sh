#!/usr/bin/env bash
# Merge an ordered list of PRs unattended, with the same gates as by hand.
#
# For each PR in turn: wait for its checks, then `just merge`, which puts it in
# GitHub's merge queue, then wait for it to land. The queue tests the PR on top
# of main in a run of its own (the `merge_group` event) and merges it only when
# that passes, so nothing here rebases a PR. The train stops at the first PR
# that has a merge conflict, fails a check, times out, is refused, or leaves the
# queue without merging (a failed run of the queue's), and leaves that PR and
# the ones after it alone. Every merge goes through `just merge`, so nothing here
# can skip its gates. A merge conflict is resolved by hand with
# `just update-branch`.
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
# How long a PR may sit in the merge queue before the train gives up on it.
queue_timeout_secs="${AC_TRAIN_QUEUE_TIMEOUT_SECS:-5400}"
poll_secs="${AC_TRAIN_POLL_SECS:-30}"
remote="${AC_REMOTE:-origin}"
# How many times one wait may re-run jobs that never got a runner.
max_reruns=3

root="$(git rev-parse --show-toplevel)"
cd "$root"
log="$(mktemp)"
trap 'rm -f "$log"' EXIT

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
# failed. Right after a push GitHub may show only some of the new head's checks,
# so green alone isn't enough.
wait_for_checks() {
    local start="$SECONDS" checks failed pending required missing check bucket
    local unawaited reruns=0 rerun_asked=""
    choose_unawaited
    while :; do
        if view; then
            [[ "$head" == "$expected" ]] || stop "head moved to ${head:0:12} during the wait; someone else pushed to it"
            checks="$(current_checks || true)"
            if jq -e 'type == "array"' <<<"$checks" >/dev/null 2>&1; then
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

# Everything for one PR, ending in its landing.
run_pr() {
    view || stop "gh pr view failed"
    [[ "$state" == "OPEN" ]] || stop "PR is $state"
    [[ "$draft" == "false" ]] || stop "PR is a draft"
    [[ "$merge_state" != "DIRTY" ]] || stop "branch has merge conflicts with $base; run 'just update-branch $pr' from its checkout to resolve them"
    expected="$head"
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
