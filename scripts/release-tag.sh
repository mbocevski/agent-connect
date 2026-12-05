#!/usr/bin/env bash
# Tag a release: the only documented way to make a `v*` tag, which publishes
# (CONTRIBUTING.md, Releases).
#
# Refuses unless: HEAD is origin/main with no local changes, every package
# carries the version, CHANGELOG.md has its section, the tag doesn't exist, and
# the release commit has a green nightly (scripts/check_nightly.py). Then it
# makes the signed annotated tag, verifies the signature and pushes it.
#
# usage: scripts/release-tag.sh <version>   (without the v, e.g. 0.1.0a6)
set -euo pipefail

version="${1:?usage: just release-tag <version>}"
here="$(cd "$(dirname "$0")" && pwd)"
cd "$(git rev-parse --show-toplevel)"
fail() { echo "release-tag refused: $*" >&2; exit 1; }

[[ "$version" != v* ]] || fail "give the version without the v"
tag="v$version"
git fetch --quiet origin main
commit="$(git rev-parse --verify 'refs/remotes/origin/main^{commit}')"
[[ "$(git rev-parse HEAD)" == "$commit" ]] || fail "HEAD is not origin/main; check it out first"
[[ -z "$(git status --porcelain --untracked-files=no)" ]] || fail "the working tree has local changes"
python3 "$here/check_version.py" --release "$version" >/dev/null || fail "the packages don't carry $version"
section="$("$here/changelog-section.sh" "$version")"
[[ -n "${section//[[:space:]]/}" ]] || fail "CHANGELOG.md has no [$version] section"
git rev-parse --quiet --verify "refs/tags/$tag" >/dev/null && fail "the tag $tag exists here"
remote="$(git ls-remote --tags origin "refs/tags/$tag")" || fail "cannot list the tags on origin"
[[ -z "$remote" ]] || fail "the tag $tag exists on origin"
python3 "$here/check_nightly.py" "$commit" || fail "no green nightly for $commit"

git tag -s "$tag" -m "AgentConnect $version" "$commit"
# A tag that isn't verified or pushed is removed, so the next try starts clean.
trap 'git tag -d "$tag" >/dev/null' EXIT
git tag -v "$tag"
git push origin "refs/tags/$tag"
trap - EXIT
echo "pushed $tag at $commit; the release workflow publishes it"
