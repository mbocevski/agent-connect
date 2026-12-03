#!/usr/bin/env bash
# Sync every ruleset in .github/rulesets/*.json to the GitHub repo, matched by
# name. Required status checks come from .github/required-checks.txt.
# Rulesets need a public repo or a paid plan.
set -euo pipefail

root="$(git rev-parse --show-toplevel)"
repo="$(gh repo view --json nameWithOwner --jq .nameWithOwner)"
checks="$(grep -Ev '^\s*(#|$)' "$root/.github/required-checks.txt" | jq -R '{context: .}' | jq -s .)"

# A merge queue (if the repository has one) builds the squash commit from these:
# the PR title (with its number) and an empty body, and the branch goes once it
# has merged. A direct merge passes the same title and body itself.
gh api -X PATCH "repos/$repo" \
    -f squash_merge_commit_title=PR_TITLE -f squash_merge_commit_message=BLANK \
    -F allow_squash_merge=true -F delete_branch_on_merge=true >/dev/null
echo "set the squash commit settings on $repo"

for file in "$root"/.github/rulesets/*.json; do
    body="$(jq --argjson checks "$checks" \
        '(.rules[] | select(.type == "required_status_checks") | .parameters.required_status_checks) = $checks' \
        "$file")"
    name="$(jq -r .name <<<"$body")"
    existing="$(gh api "repos/$repo/rulesets" --jq ".[] | select(.name == \"$name\") | .id" || true)"
    if [[ -n "$existing" ]]; then
        gh api -X PUT "repos/$repo/rulesets/$existing" --input - <<<"$body" >/dev/null
        echo "updated ruleset '$name' on $repo"
    else
        gh api -X POST "repos/$repo/rulesets" --input - <<<"$body" >/dev/null
        echo "created ruleset '$name' on $repo"
    fi
done
