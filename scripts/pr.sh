#!/usr/bin/env bash
# Push the current branch and open (or show) its PR, with the given labels
# (`just pr skip-changelog`). Every label has to exist in the repository, and
# that is checked before anything is pushed. On a PR that is already open the
# labels are added to it.
#
# usage: scripts/pr.sh [label...]
set -euo pipefail

labels=("$@")
here="$(cd "$(dirname "$0")" && pwd)"

branch="$(git rev-parse --abbrev-ref HEAD)"
if [[ "$branch" == "main" ]]; then
    echo "error: create a branch first (git switch -c <type>/<topic>)" >&2
    exit 1
fi

if [[ ${#labels[@]} -gt 0 ]]; then
    known="$(gh label list --limit 200 --json name --jq '.[].name')"
    for label in "${labels[@]}"; do
        if ! grep -qxF -- "$label" <<<"$known"; then
            echo "error: the repository has no label '$label'" >&2
            exit 1
        fi
    done
fi

# A skip label given here goes on the pull request below, and waives its check
# for this push too: the pre-push hook reads the labels from the pull request
# (scripts/hooks/with-pr-labels.sh), and on the first push there is none yet.
# A variable that is set already is left as it is.
for label in ${labels[@]+"${labels[@]}"}; do
    case "$label" in
        skip-changelog) [[ -n "${SKIP_CHANGELOG+set}" ]] || export SKIP_CHANGELOG=true ;;
        skip-docs) [[ -n "${SKIP_DOCS+set}" ]] || export SKIP_DOCS=true ;;
        skip-readme) [[ -n "${SKIP_README+set}" ]] || export SKIP_README=true ;;
    esac
done

# A push that GitHub will refuse as non-fast-forward, said now and not after the
# tests. The remote is asked: what was fetched may be old. This script never
# forces; `just update-branch` refuses such a branch too.
listed="$(git ls-remote origin "refs/heads/$branch")" \
    || { echo "error: couldn't ask GitHub where $branch is" >&2; exit 1; }
remote_head="$(awk -v ref="refs/heads/$branch" '$2 == ref { print $1 }' <<<"$listed")"
if [[ -n "$remote_head" ]] && ! git merge-base --is-ancestor "$remote_head" HEAD 2>/dev/null; then
    printf '%s\n' \
        "error: $branch on GitHub is at $remote_head, which HEAD doesn't contain, so the push would be refused." \
        "If you rebased or amended the branch here, push it with the lease pinned to that commit:" \
        "  GIT_SSH_COMMAND='ssh -o ServerAliveInterval=20 -o ServerAliveCountMax=6' \\" \
        "    git push --force-with-lease=refs/heads/$branch:$remote_head origin HEAD:refs/heads/$branch" \
        "If someone else pushed it: git fetch origin, rebase your commits onto origin/$branch, and run this again." >&2
    exit 1
fi

# The tests first, with no connection to GitHub open: waiting for the suite lock
# with one open loses the push (scripts/test-before-push.sh).
"$here/test-before-push.sh" origin "$branch"

# shellcheck source=scripts/ssh-keepalive.sh
source "$here/ssh-keepalive.sh"
git push -u origin "$branch"

label_args=() add_args=()
for label in ${labels[@]+"${labels[@]}"}; do
    label_args+=(--label "$label")
    add_args+=(--add-label "$label")
done

open_url="$(gh pr list --head "$branch" --state open --json url --jq '.[0].url // empty')"
if [[ -n "$open_url" ]]; then
    if [[ ${#labels[@]} -gt 0 ]]; then
        gh pr edit "$open_url" "${add_args[@]}"
        echo "labels added; the changelog and docs checks read them when they run," >&2
        echo "so re-run those jobs if they already failed (gh run rerun <id> --failed)" >&2
    fi
    echo "$open_url"
    exit 0
fi
# The title and body come from the branch's own first commit, so a branch with
# several commits still gets a Conventional title (--fill would use the branch
# name). A branch stacked on another open PR's branch also holds that PR's
# commits; its own start after the newest one that is another open PR's head.
# Only this repository's own PRs count: the head of a fork's PR can be any commit
# of this branch (its commits are public), and must not move the pick. A listing
# that is cut off or can't be read is not guessed from.
open_prs="$(gh pr list --state open --limit 200 --json headRefOid,isCrossRepository)" \
    || { echo "error: couldn't list the open PRs" >&2; exit 1; }
if [[ "$(jq length <<<"$open_prs")" -ge 200 ]]; then
    echo "error: 200 or more open PRs; the listing may be cut off, so the title can't be chosen safely" >&2
    exit 1
fi
tips="$(jq -r '.[] | select(.isCrossRepository | not) | .headRefOid' <<<"$open_prs")"
first=""
after_tip=0
while IFS= read -r sha; do
    [[ -n "$sha" ]] || continue
    if [[ "$after_tip" == 1 ]]; then
        first="$sha"
        after_tip=0
    elif [[ -z "$first" ]]; then
        first="$sha"
    fi
    if grep -qxF -- "$sha" <<<"$tips"; then
        # The commits after this one are the branch's own; none yet if it is the head.
        first=""
        after_tip=1
    fi
done < <(git rev-list --reverse "refs/remotes/origin/main..HEAD")
[[ -n "$first" ]] || first="$(git rev-parse HEAD)"
title="$(git log -1 --format=%s "$first")"
body="$(git log -1 --format=%b "$first")"
# A release PR goes into its release branch (scripts/release-branch.sh makes
# both); everything else into main.
base="main"
if [[ "$branch" =~ ^release-prep/([0-9]+\.[0-9]+\.[0-9]+((a|b|rc)[0-9]+)?)$ ]]; then
    base="release/${BASH_REMATCH[1]}"
fi
gh pr create --title "$title" --body "$body" --base "$base" --head "$branch" ${label_args[@]+"${label_args[@]}"}
