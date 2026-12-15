#!/usr/bin/env bash
# Start a release: make its branch from the commit of main it will ship
# (CONTRIBUTING.md, Releases).
#
# A release is cut on `release/<version>`, so that main goes on taking merges
# while it is made. This finds the newest commit of origin/main whose files
# passed a full nightly (scripts/release_base.py), or checks the one named,
# and makes two branches at it:
#   - `release/<version>` on GitHub, which the ruleset protects as it does main
#     and which takes one pull request, the release's own;
#   - `release-prep/<version>` here, for that pull request's one commit.
# It changes no file and checks nothing out; it prints what comes next.
#
# The branch on GitHub is made through the API: it points at a commit that is
# on main already, so there is nothing to push.
#
# Refuses when the version already has a tag or a release branch, or when no
# commit of main since the last release has a green nightly.
#
# usage: scripts/release-branch.sh <version> [<commit>]   (version without the v)
set -euo pipefail

usage() { echo "usage: just release-branch <version> [<commit>]" >&2; exit 2; }
[[ $# -ge 1 && $# -le 2 ]] || usage
version="$1"
named="${2:-}"
here="$(cd "$(dirname "$0")" && pwd)"
cd "$(git rev-parse --show-toplevel)"
fail() { echo "release-branch refused: $*" >&2; exit 1; }

[[ "$version" != v* ]] || fail "give the version without the v"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+((a|b|rc)[0-9]+)?$ ]] || fail "'$version' is not a release's version (1.2.3, 1.2.3a4, b or rc)"
[[ "$named" != -* ]] || usage
tag="v$version"
branch="release/$version"
prep="release-prep/$version"

git fetch --quiet --tags origin main || fail "cannot fetch main and the tags from origin"
git rev-parse --quiet --verify "refs/tags/$tag" >/dev/null && fail "$version is released: the tag $tag exists"
listed="$(git ls-remote origin "refs/tags/$tag" "refs/heads/$branch")" || fail "cannot list the tags and branches on origin"
[[ "$listed" != *"refs/tags/$tag"* ]] || fail "$version is released: the tag $tag exists on origin"
[[ "$listed" != *"refs/heads/$branch"* ]] || fail "$branch exists on origin; a release branch is made once and never moved"
git rev-parse --quiet --verify "refs/heads/$prep" >/dev/null && fail "the branch $prep exists here; delete it if it is left over from an attempt that made no release branch"

if [[ -n "$named" ]]; then
    base="$(python3 "$here/release_base.py" "$named")" || fail "$named can't be the release's base"
else
    base="$(python3 "$here/release_base.py")" || fail "no commit of main can be the release's base"
fi
[[ "$base" =~ ^[0-9a-f]{40}$ ]] || fail "couldn't read the release's base"

gh api -X POST "repos/{owner}/{repo}/git/refs" -f "ref=refs/heads/$branch" -f "sha=$base" >/dev/null \
    || fail "GitHub did not make $branch at $base"
git fetch --quiet origin "+refs/heads/$branch:refs/remotes/origin/$branch" || fail "$branch was made on origin but can't be fetched"
[[ "$(git rev-parse "refs/remotes/origin/$branch")" == "$base" ]] || fail "$branch on origin is not at $base"
git branch --no-track "$prep" "$base"

cat <<EOF
$branch is on origin at $base, and $prep is here at the same commit.
Next, in a checkout of $prep (git worktree add <dir> $prep):
  1. just set-version $version
  2. just changelog-cut $version      (and docs/releases/$version.md, when the notes need one)
  3. commit it all as 'chore: release $version'
  4. just pr macos                    (opens the pull request against $branch; the
                                      label puts the macOS job in its run)
  5. just merge <pr-number>           (once its checks are green, macOS among them)
  6. when the ci run of that merge has passed on $branch: the dry run
     (gh workflow run release.yml --ref $branch), then, from a checkout of
     origin/main, just release-tag $version
  7. just release-forward $version    (in a branch from main: brings the release to main)
EOF
