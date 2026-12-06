#!/usr/bin/env bash
# Tag a release: the only documented way to make a `v*` tag, which publishes
# (CONTRIBUTING.md, Releases).
#
# Tags origin/main's tip, or the release commit named, which may be behind it:
# other changes can merge after the release PR.
#
# Refuses unless: HEAD is origin/main with no local changes, the commit is the
# release commit of the version (scripts/check_release_commit.py), the tag
# doesn't exist, `ci` passed on the commit (scripts/check_ci.py) and it has a
# green nightly (scripts/check_nightly.py).
# Then it makes the signed annotated tag, verifies the signature and pushes it.
#
# usage: scripts/release-tag.sh <version> [commit]   (version without the v, e.g. 0.1.0a6)
set -euo pipefail

version="${1:?usage: just release-tag <version> [commit]}"
here="$(cd "$(dirname "$0")" && pwd)"
cd "$(git rev-parse --show-toplevel)"
fail() { echo "release-tag refused: $*" >&2; exit 1; }

[[ "$version" != v* ]] || fail "give the version without the v"
tag="v$version"
git fetch --quiet origin main
main="$(git rev-parse --verify 'refs/remotes/origin/main^{commit}')"
[[ "$(git rev-parse HEAD)" == "$main" ]] || fail "HEAD is not origin/main; check it out first"
[[ -z "$(git status --porcelain --untracked-files=no)" ]] || fail "the working tree has local changes"
commit="$(git rev-parse --verify --quiet "${2:-$main}^{commit}")" || fail "no commit ${2:-}"
python3 "$here/check_release_commit.py" "$commit" "$version" || fail "$commit is not the release commit of $version"
git rev-parse --quiet --verify "refs/tags/$tag" >/dev/null && fail "the tag $tag exists here"
remote="$(git ls-remote --tags origin "refs/tags/$tag")" || fail "cannot list the tags on origin"
[[ -z "$remote" ]] || fail "the tag $tag exists on origin"
python3 "$here/check_ci.py" "$commit" || fail "ci has not passed on $commit"
python3 "$here/check_nightly.py" "$commit" || fail "no green nightly for $commit"

git tag -s "$tag" -m "AgentConnect $version" "$commit"
# A tag that isn't verified or pushed is removed, so the next try starts clean.
trap 'git tag -d "$tag" >/dev/null' EXIT
git tag -v "$tag"
git push origin "refs/tags/$tag"
trap - EXIT
echo "pushed $tag at $commit; the release workflow publishes it"
