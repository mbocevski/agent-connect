#!/usr/bin/env bash
# pre-push: every commit this push puts on top of <remote>/main is signed.
#
# The ruleset on main asks for signed commits, but nothing before a merge
# looked: a commit made without its signature (a signing key that wasn't
# unlocked, a missing temporary directory for gpg) looks like any other until
# the ruleset refuses it, or never, when the PR is squash-merged. What passes
# is a commit that carries a signature this check has no reason to refuse:
# G (good), U (good, but this machine doesn't trust the key) and E (the key
# isn't in this machine's keyring, as for a commit GitHub or Dependabot
# signed). N (none), B (bad), X and Y (expired) and R (revoked) stop the push.
#
# Reads what is pushed from the environment the hook runner gives a pre-push
# hook: PRE_COMMIT_TO_REF (the commit pushed) and PRE_COMMIT_REMOTE_NAME.
set -uo pipefail

new="${PRE_COMMIT_TO_REF:-HEAD}"
remote="${PRE_COMMIT_REMOTE_NAME:-origin}"

# A branch being deleted pushes nothing.
if [[ "$new" =~ ^0+$ ]]; then
    exit 0
fi
if [[ ! "$remote" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]]; then
    echo "signed-commits: '$remote' is not a remote name this hook accepts" >&2
    exit 1
fi
main="refs/remotes/$remote/main"
if ! git rev-parse --quiet --verify "$main^{commit}" >/dev/null 2>&1; then
    echo "signed-commits: there is no $remote/main here to tell the new commits by: git fetch $remote" >&2
    exit 1
fi

unsigned=""
while read -r sha state subject; do
    case "$state" in
    G | U | E) ;;
    *) unsigned+="  ${sha:0:12} [$state] $subject"$'\n' ;;
    esac
done < <(git log --format='%H %G? %s' "$main..$new")

if [[ -n "$unsigned" ]]; then
    echo "error: these commits are not signed with a key that checks out:" >&2
    printf '%s' "$unsigned" >&2
    echo "       sign them again: git rebase --exec 'git commit --amend --no-edit -S' $remote/main" >&2
    exit 1
fi
