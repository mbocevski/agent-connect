#!/usr/bin/env bash
# pre-push: every commit this push puts on top of <remote>/main is signed.
#
# The ruleset on main asks for signed commits, but nothing before a merge
# looked: a commit made without its signature (a signing key that wasn't
# unlocked, a temporary directory gone while gpg ran) looks like any other until
# the ruleset refuses it, or never, when the PR is squash-merged. What passes
# is a commit that carries a signature this check has no reason to refuse:
# G (good), U (good, but this machine doesn't trust the key) and E (the key
# isn't in this machine's keyring, as for a commit GitHub or Dependabot
# signed). N (none), B (bad), X and Y (expired) and R (revoked) stop the push.
# E is hygiene, not a forgery check: git decides it before it looks at the
# content, so a signature block copied from a key this machine lacks passes;
# what reaches main is checked by GitHub.
#
# Fails closed: a commit that can't be listed (git log failing at a malformed
# signature header, a pushed ref that names nothing) stops the push.
#
# The hook runner (prek) calls a pre-push hook once, with the first pushed ref
# only (PRE_COMMIT_TO_REF) and nothing on stdin: a push of several refs is
# refused before this hook by scripts/hooks/one-ref-push.sh. Reads
# PRE_COMMIT_TO_REF and PRE_COMMIT_REMOTE_NAME.
set -uo pipefail

new="${PRE_COMMIT_TO_REF:-HEAD}"
remote="${PRE_COMMIT_REMOTE_NAME:-origin}"

fail() {
    echo "signed-commits: $*" >&2
    exit 1
}

# A branch being deleted pushes nothing.
if [[ "$new" =~ ^0+$ ]]; then
    exit 0
fi
[[ "$remote" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || fail "'$remote' is not a remote name this hook accepts"
main="refs/remotes/$remote/main"
git rev-parse --quiet --verify "$main^{commit}" >/dev/null 2>&1 ||
    fail "there is no $remote/main here to tell the new commits by: git fetch $remote"

git rev-parse --quiet --verify "$new^{commit}" >/dev/null 2>&1 ||
    fail "'$new', the ref this push carries, names no commit"
if ! listing="$(git log --format='%H %G? %s' "$main..$new" 2>&1)"; then
    fail "can't list the commits of $new (a malformed signature header makes git log fail): ${listing%%$'\n'*}"
fi

unsigned=""
while read -r sha state subject; do
    [[ -z "$sha" ]] && continue
    case "$state" in
    G | U | E) ;;
    *) unsigned+="  ${sha:0:12} [$state] $subject"$'\n' ;;
    esac
done <<<"$listing"

if [[ -n "$unsigned" ]]; then
    echo "error: these commits are not signed with a key that checks out:" >&2
    printf '%s' "$unsigned" >&2
    echo "       sign them again: git rebase --exec 'git commit --amend --no-edit -S' $remote/main" >&2
    exit 1
fi
