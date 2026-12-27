#!/usr/bin/env bash
# Refuses a pull request with an unresolved review thread, a code-scanning
# comment included: the ruleset of main refuses its merge, and `gh pr checks`
# doesn't show it. `just merge` and `just merge-train` ask this before they do
# any work on a PR. It only reads: nothing here replies to or resolves a thread.
#
# Exit status: 0 when every thread is resolved; 1 when one isn't, naming the
# file and line of each, or when the threads can't be read.
#
# usage: scripts/review-threads.sh <pr-number>
set -euo pipefail

pr="${1:?usage: scripts/review-threads.sh <pr-number>}"
fail() { echo "review threads: $*" >&2; exit 1; }
unreadable="couldn't read the review threads of #$pr"

repo="$(gh repo view --json owner,name --jq '.owner.login + "/" + .name')" || fail "$unreadable"
# shellcheck disable=SC2016  # GraphQL variables, not shell ones
query='query($owner: String!, $name: String!, $pr: Int!, $endCursor: String) {
  repository(owner: $owner, name: $name) {
    pullRequest(number: $pr) {
      reviewThreads(first: 100, after: $endCursor) {
        pageInfo { hasNextPage endCursor }
        nodes { isResolved path line originalLine }
      }
    }
  }
}'
pages="$(gh api graphql --paginate -F owner="${repo%%/*}" -F name="${repo##*/}" -F pr="$pr" -f query="$query")" \
    || fail "$unreadable"
# One document per page. A page without the list of threads is not "none".
open="$(jq -rs 'if length == 0 then error("no answer") else .[] end
    | .data.repository.pullRequest.reviewThreads.nodes
    | if type == "array" then .[] else error("no threads listed") end
    | select(.isResolved != true)
    | (.line // .originalLine) as $line
    | "  " + .path + (if $line then ":" + ($line | tostring) else "" end)' <<<"$pages" 2>/dev/null)" \
    || fail "$unreadable"
if [[ -n "$open" ]]; then
    echo "$open" >&2
    fail "#$pr has unresolved review threads at the places above, which the ruleset refuses to merge; answer or fix them and resolve them on the PR's page"
fi
