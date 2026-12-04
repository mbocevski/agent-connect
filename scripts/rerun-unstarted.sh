#!/usr/bin/env bash
# Re-run a push-to-main CI run that went red only because GitHub gave a job no
# runner: the job was cancelled after waiting, with no runner and no step, so
# it says nothing about the commit. Called by .github/workflows/rerun-unstarted.yml
# with the id of a `ci` run that has just completed.
#
# It re-runs the run's failed jobs (`gh run rerun --failed`) only when all of
# these hold, and otherwise says why not and exits 0:
#
# * the run is of this repository's `ci` workflow, for a push to `main` (not a
#   pull request, a merge queue entry, a manual run or a fork's);
# * it completed with `failure`;
# * it has been re-run fewer than MAX_RERUNS times (the attempt number is at
#   most MAX_RERUNS: attempt 1 is the original);
# * every job that failed or was cancelled never got a runner and ran no step.
#   A job that ran any step, or any other kind of failure, is left red: this
#   adds no way past a check.
#
# Needs `actions: write`. A call that can't be answered (the API fails, or the
# job list may be cut off) exits non-zero and re-runs nothing.
#
# usage: scripts/rerun-unstarted.sh <run-id>
#        GH_REPO=<owner>/<repo> (set by the workflow), MAX_RERUNS (default 3)
set -euo pipefail

id="${1:?usage: rerun-unstarted.sh <run-id>}"
[[ "$id" =~ ^[1-9][0-9]*$ ]] || { echo "rerun-unstarted: bad run id" >&2; exit 2; }
repo="${GH_REPO:?GH_REPO is not set}"
max="${MAX_RERUNS:-3}"
workflow_path=".github/workflows/ci.yml"

skip() { echo "rerun-unstarted: run $id: $*; nothing to re-run"; exit 0; }

run_json="$(gh api "repos/$repo/actions/runs/$id")"
field() { jq -r "$1" <<<"$run_json"; }

[[ "$(field .path)" == "$workflow_path" ]] || skip "not a run of $workflow_path"
[[ "$(field .event)" == "push" ]] || skip "not a push run ($(field .event))"
[[ "$(field .head_branch)" == "main" ]] || skip "not a run for main ($(field .head_branch))"
[[ "$(field .head_repository.full_name)" == "$repo" ]] || skip "not this repository's commit"
[[ "$(field .status)" == "completed" ]] || skip "not completed"
[[ "$(field .conclusion)" == "failure" ]] || skip "conclusion is $(field .conclusion), not failure"
attempt="$(field .run_attempt)"
[[ "$attempt" =~ ^[0-9]+$ ]] || skip "no attempt number"
((attempt <= max)) || skip "already re-run $((attempt - 1)) times (the cap is $max)"

jobs_json="$(gh api "repos/$repo/actions/runs/$id/jobs?per_page=100&filter=latest")"
total="$(jq -r '.total_count' <<<"$jobs_json")"
listed="$(jq -r '.jobs | length' <<<"$jobs_json")"
[[ "$total" == "$listed" ]] || { echo "rerun-unstarted: run $id: $listed of $total jobs listed; not guessing" >&2; exit 1; }

verdict="$(jq -r '
    def bad: .conclusion | IN("failure", "cancelled", "timed_out");
    def unstarted: .conclusion == "cancelled" and (.runner_name // "") == "" and ((.steps // []) | length) == 0;
    [.jobs[] | select(bad)] as $failed
    | if ($failed | length) == 0 then "none"
      elif all($failed[]; unstarted) then "unstarted"
      else "real" end' <<<"$jobs_json")"

case "$verdict" in
    unstarted)
        names="$(jq -r '[.jobs[] | select(.conclusion | IN("failure", "cancelled", "timed_out")) | .name] | join(", ")' <<<"$jobs_json")"
        echo "rerun-unstarted: run $id (attempt $attempt): never got a runner: $names; re-running them"
        gh run rerun "$id" --repo "$repo" --failed
        ;;
    real) skip "a failed job did run or failed for its own reason" ;;
    *) skip "no failed job" ;;
esac
