#!/usr/bin/env bash
# Bring a PR branch up to date with its base by rebasing locally and
# re-signing every commit, then push it.
#
# Why not GitHub's "Update branch" button or `gh pr update-branch --rebase`:
# GitHub rewrites the commits without your signature, and the `main` ruleset
# requires signed commits, so the PR can't merge afterwards.
#
# Run it from a checkout or worktree of the PR's head branch with a clean
# tree: a branch of that name, or one under another name that tracks the PR's
# branch on the remote (the merge train uses one of its own, so that it never
# touches a branch someone is working on). On conflicts it stops and tells you
# how to continue; it never resolves anything itself.
#
# The hooks that run are the checkout's own, the PR's: its commit hooks when
# each commit is re-signed, and its pre-push hook, the fast tier among it, when
# the branch is pushed. They are the code under test and they run as you, so
# update only a PR you have reviewed.
#
# usage: scripts/update-branch.sh <pr-number>
set -euo pipefail

# Hooks and wrappers export these; they would point git at the wrong repo.
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_PREFIX GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES

pr="${1:?usage: just update-branch <pr-number>}"
# Resolved now: the rebase below rewrites the files of this checkout.
here="$(cd "$(dirname "$0")" && pwd)"
remote="${AC_REMOTE:-origin}"
fail() { echo "update-branch: $*" >&2; exit 1; }

pr_json="$(gh pr view "$pr" --json state,headRefName,baseRefName,isCrossRepository)"
field() { jq -r "$1" <<<"$pr_json"; }

[[ "$(field .state)" == "OPEN" ]] || fail "PR #$pr is $(field .state)"
[[ "$(field .isCrossRepository)" == "false" ]] || fail "PR #$pr comes from a fork; update it from the fork's checkout"
branch="$(field .headRefName)"
base="$(field .baseRefName)"
# The base's name goes into a shell command the rebase runs (the re-signing
# step, below): nothing but a plain branch name is put there, and it is
# refused here, before git is asked anything about it.
[[ "$remote" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ && "$base" =~ ^[A-Za-z0-9][A-Za-z0-9._/-]*$ && "$base" != *..* ]] \
    || fail "'$remote/$base' is not a name this script puts into a command"

git_dir="$(git rev-parse --git-dir)"
if [[ -d "$git_dir/rebase-merge" || -d "$git_dir/rebase-apply" ]]; then
    fail "a rebase is already in progress; finish it (git rebase --continue) or abort it (git rebase --abort), then re-run"
fi

current="$(git rev-parse --abbrev-ref HEAD)"
upstream="$(git rev-parse --abbrev-ref --symbolic-full-name '@{upstream}' 2>/dev/null || true)"
[[ "$current" == "$branch" || ("$current" != "HEAD" && "$upstream" == "$remote/$branch") ]] \
    || fail "PR #$pr is branch '$branch' but this checkout is on '$current', which doesn't track $remote/$branch; switch to it (git switch $branch) or run this from that worktree"
[[ -z "$(git status --porcelain)" ]] || fail "working tree is not clean; commit or stash your changes first"

git fetch --quiet "$remote"
prev="$(git rev-parse --verify --quiet "refs/remotes/$remote/$branch")" \
    || fail "$remote/$branch does not exist; push the branch first (just pr)"
git rev-parse --verify --quiet "refs/remotes/$remote/$base" >/dev/null \
    || fail "$remote/$base does not exist"

# Never overwrite remote commits we haven't got locally.
# After a rebase that stopped on conflicts the old remote tip is no longer an
# ancestor of HEAD, so the tip recorded before the rebase started is accepted
# as long as the remote still points at it.
# Kept with the local branch in use, so a branch of the train's and a person's
# branch for the same PR never share one.
marker="branch.$current.updateBranchRemoteTip"
if ! git merge-base --is-ancestor "$prev" HEAD && [[ "$(git config --get "$marker" || true)" != "$prev" ]]; then
    fail "$remote/$branch has commits that are not in your local branch; pull them first"
fi
git config "$marker" "$prev"

# Every commit ahead of base needs a good signature (G = good, U = good but the
# key isn't locally trusted). Anything else would be blocked by the ruleset.
unsigned_commits() {
    git log --format='%h %G?' "refs/remotes/$remote/$base..HEAD" | awk '$2 != "G" && $2 != "U"'
}

# Re-signing is a step after each commit the rebase replays, and it amends
# whatever HEAD is then. When a commit is not replayed after all (the rebase
# dropped it because the base has its change already, or it was skipped at a
# conflict), HEAD is still the commit before it, which for the first one is the
# base's own tip: amending that would put a rewritten copy of a commit of the
# base at the bottom of the branch. So a commit the base has is never amended.
# And a commit whose whole change the base already has is dropped
# (--empty=drop), as when the PR this branch was stacked on has been
# squash-merged: kept, it would be an empty commit, which the re-signing step
# can't amend, and the rebase would stop on it.
resign="git merge-base --is-ancestor HEAD refs/remotes/$remote/$base || git commit --amend --no-edit -S"

if git merge-base --is-ancestor "refs/remotes/$remote/$base" HEAD && [[ -z "$(unsigned_commits)" ]]; then
    echo "already based on $remote/$base and fully signed"
elif ! git rebase --force-rebase --empty=drop --exec "$resign" "refs/remotes/$remote/$base"; then
    printf '%s\n' \
        "" \
        "update-branch: rebase stopped (conflicts, or a commit could not be signed)." \
        "  1. Resolve the conflicts and 'git add' the files." \
        "  2. git rebase --continue   (the remaining commits are re-signed as they replay)" \
        "  3. just update-branch $pr  (verifies signatures and pushes)" \
        "To give up: git rebase --abort" >&2
    exit 1
fi

bad="$(unsigned_commits)"
if [[ -n "$bad" ]]; then
    echo "$bad" >&2
    fail "the commits above are not signed; check user.signingkey and gpg-agent, then re-run"
fi

if [[ "$(git rev-parse HEAD)" == "$prev" ]]; then
    git config --unset "$marker"
    echo "nothing to push; $branch is at $(git rev-parse --short HEAD)"
    exit 0
fi

# The tests first, with no connection to GitHub open: waiting for the suite lock
# with one open loses the push (scripts/test-before-push.sh).
"$here/test-before-push.sh" "$remote" "$branch"

# shellcheck source=scripts/ssh-keepalive.sh
source "$here/ssh-keepalive.sh"
git push "--force-with-lease=refs/heads/$branch:$prev" "$remote" "HEAD:refs/heads/$branch"
git config --unset "$marker"
echo "updated $branch; new head $(git rev-parse HEAD)"
