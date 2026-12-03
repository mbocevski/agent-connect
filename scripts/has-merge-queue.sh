#!/usr/bin/env bash
# Whether the repository has a merge queue on `main`.
#
# Exit status: 0 if it has one, 1 if it has none (GitHub offers merge queues
# to organisation-owned repositories only, so a personal repository has none),
# 2 if that couldn't be found out. `just merge` and `just merge-train` use it
# to choose between putting a PR in the queue and merging it directly; neither
# guesses when it can't tell.
#
# usage: scripts/has-merge-queue.sh
set -euo pipefail

repo="$(gh repo view --json owner,name --jq '.owner.login + "/" + .name' 2>/dev/null)" || exit 2
# shellcheck disable=SC2016  # GraphQL variables, not shell ones
query='query($owner: String!, $name: String!) {
  repository(owner: $owner, name: $name) { mergeQueue(branch: "main") { id } }
}'
answer="$(gh api graphql -F owner="${repo%%/*}" -F name="${repo##*/}" -f query="$query" 2>/dev/null)" || exit 2
# `mergeQueue` is null when there is none; anything else that doesn't hold an
# id is an answer this script doesn't understand.
case "$(jq -r 'if (.data.repository | type) != "object" then "unreadable"
               elif .data.repository.mergeQueue == null then "none"
               elif (.data.repository.mergeQueue.id // "") != "" then "queue"
               else "unreadable" end' <<<"$answer" 2>/dev/null || echo unreadable)" in
    queue) exit 0 ;;
    none) exit 1 ;;
    *) exit 2 ;;
esac
