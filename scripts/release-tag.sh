#!/usr/bin/env bash
# Tag a release: the only documented way to make a `v*` tag, which publishes
# (CONTRIBUTING.md, Releases).
#
# Tags the head of origin/release/<version>: the release commit, on the commit
# of main the release was cut from. main may have moved on since; nothing here
# depends on where it is now.
#
# Refuses unless: HEAD is origin/main with no local changes (the checks are this
# checkout's scripts), the head of the release branch is the release commit of
# the version and sits on a commit of main with nothing but a release's own
# changes (scripts/check_release_commit.py), the tag doesn't exist, the ci run
# of the push to the release branch passed on that commit, its macOS job
# included (scripts/check_release_ci.py), and the commit's base has a green
# nightly (scripts/check_nightly.py). Then it makes the signed annotated tag,
# verifies the signature and pushes it.
#
# usage: scripts/release-tag.sh <version>   (version without the v, e.g. 0.1.0a6)
set -euo pipefail

version="${1:?usage: just release-tag <version>}"
[[ $# -eq 1 ]] || { echo "usage: just release-tag <version>" >&2; exit 2; }
here="$(cd "$(dirname "$0")" && pwd)"
cd "$(git rev-parse --show-toplevel)"
fail() { echo "release-tag refused: $*" >&2; exit 1; }

[[ "$version" != v* ]] || fail "give the version without the v"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+((a|b|rc)[0-9]+)?$ ]] || fail "'$version' is not a release's version (1.2.3, 1.2.3a4, b or rc)"
tag="v$version"
branch="release/$version"
# The tags too: the release has to come after every one there is.
git fetch --quiet --tags origin main
git fetch --quiet origin "+refs/heads/$branch:refs/remotes/origin/$branch" 2>/dev/null \
    || fail "there is no $branch on origin; a release is cut on its branch (just release-branch $version)"
main="$(git rev-parse --verify 'refs/remotes/origin/main^{commit}')"
[[ "$(git rev-parse HEAD)" == "$main" ]] || fail "HEAD is not origin/main; check it out first"
[[ -z "$(git status --porcelain --untracked-files=no)" ]] || fail "the working tree has local changes"
commit="$(git rev-parse --verify --quiet "refs/remotes/origin/$branch^{commit}")" || fail "origin/$branch has no commit"
python3 "$here/check_release_commit.py" "$commit" "$version" || fail "$commit, the head of $branch, is not the release commit of $version"
git rev-parse --quiet --verify "refs/tags/$tag" >/dev/null && fail "the tag $tag exists here"
remote="$(git ls-remote --tags origin "refs/tags/$tag")" || fail "cannot list the tags on origin"
[[ -z "$remote" ]] || fail "the tag $tag exists on origin"
python3 "$here/check_release_ci.py" "$commit" "$version" || fail "no green ci run, macOS included, of the push to $branch on $commit"
python3 "$here/check_nightly.py" "$commit" || fail "no green nightly for $commit"

git tag -s "$tag" -m "AgentConnect $version" "$commit"
# A tag that isn't verified or pushed is removed, so the next try starts clean.
trap 'git tag -d "$tag" >/dev/null' EXIT
git tag -v "$tag"
git push origin "refs/tags/$tag"
trap - EXIT
echo "pushed $tag at $commit, the head of $branch; the release workflow publishes it"
