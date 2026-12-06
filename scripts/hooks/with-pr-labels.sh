#!/usr/bin/env bash
# pre-push: run a check with the skip labels of the branch's pull request
# applied, as CI applies them.
#
# The changelog and docs checks are waived per pull request by a label
# (`skip-changelog`, `skip-docs`, `skip-readme`). CI reads the labels; the
# pre-push hook knew only the variables SKIP_CHANGELOG, SKIP_DOCS and
# SKIP_README, so every later push of a labelled pull request failed once and
# was pushed again with a variable set. This looks up the open pull request of
# the branch being pushed and sets, for the command it runs, the variable of
# each of those labels it carries.
#
# A variable that is set already is left as it is, whatever the labels say:
# `SKIP_DOCS=true git push` still waives, and `SKIP_DOCS=false` still insists.
# When the labels can't be read (no `gh`, no network, not logged in, no open
# pull request yet) nothing is waived and the check runs as it would without
# this script.
#
# An answer that waives something is kept for half a minute, beside the
# repository's own files, so that the two checks of one push ask GitHub once.
# An answer that waives nothing is not kept.
#
# usage: scripts/hooks/with-pr-labels.sh <command> [args...]
set -uo pipefail

[[ $# -ge 1 ]] || { echo "usage: scripts/hooks/with-pr-labels.sh <command> [args...]" >&2; exit 2; }

# The branch on the remote that the push updates, as the hook runner names it,
# or the one checked out when the script is run by hand.
branch="${PRE_COMMIT_REMOTE_BRANCH:-}"
branch="${branch#refs/heads/}"
[[ -n "$branch" ]] || branch="$(git rev-parse --abbrev-ref HEAD 2>/dev/null || true)"

labels=""
if [[ "$branch" =~ ^[A-Za-z0-9][A-Za-z0-9._/-]*$ && "$branch" != "HEAD" && "$branch" != "main" ]]; then
    kept="$(git rev-parse --git-path ac-pr-labels 2>/dev/null || true)"
    now="$(date +%s)"
    if [[ -n "$kept" && -r "$kept" ]]; then
        { IFS= read -r stamp; IFS= read -r of; labels="$(cat)"; } <"$kept" || true
        if [[ "${of:-}" != "$branch" || ! "${stamp:-}" =~ ^[0-9]+$ ]] || ((now - stamp < 0 || now - stamp >= 30)); then
            labels=""
            kept_is_fresh=0
        else
            kept_is_fresh=1
        fi
    else
        kept_is_fresh=0
    fi
    if [[ "$kept_is_fresh" == 0 ]]; then
        # Open pull requests of this repository's own branch of that name.
        if found="$(gh pr list --head "$branch" --state open --limit 1 --json labels,isCrossRepository \
            --jq '.[] | select(.isCrossRepository | not) | .labels[].name' 2>/dev/null)"; then
            labels="$found"
            # Kept only when it waives something: an answer of "no label" is
            # asked for again, so that a label added after a refused push
            # counts on the very next one.
            if [[ -n "$kept" ]] && grep -qxE 'skip-(changelog|docs|readme)' <<<"$labels"; then
                printf '%s\n%s\n%s\n' "$now" "$branch" "$labels" >"$kept" 2>/dev/null || true
            fi
        else
            labels=""
        fi
    fi
fi

waive() {
    local label="$1" variable="$2"
    # Set already, to anything, even to nothing: the caller's word stands.
    ! printenv "$variable" >/dev/null 2>&1 || return 0
    if grep -qxF -- "$label" <<<"$labels"; then
        export "$variable=true"
        echo "with-pr-labels: the pull request of $branch has the $label label: $variable=true"
    fi
}
waive skip-changelog SKIP_CHANGELOG
waive skip-docs SKIP_DOCS
waive skip-readme SKIP_README

exec "$@"
