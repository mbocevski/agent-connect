#!/usr/bin/env bash
# After a release: bring it to main and move main on to the next development
# version (CONTRIBUTING.md, Releases).
#
# A release is cut on its own branch, so main never carries the release commit:
# when `v<version>` is tagged, main still says `<version>.devN` and still has
# the changelog fragments the release shipped. Run in a new branch at
# origin/main with nothing changed, this edits the working tree to what main
# should be after the release:
#   - CHANGELOG.md gets the release's section: the release commit's change to
#     the file, merged into main's copy;
#   - the changelog.d fragments the release shipped are removed. One added to
#     main since the release was cut stays, for the next release; one that was
#     shipped and has changed on main since stops this, to be settled by hand;
#   - docs/releases/<version>.md is added, when the release has one;
#   - the version moves to the release's and then on to the next development
#     version, as `just set-version <version>` and `just next-dev` do it, so
#     the README's install command and the packages' links name the release;
#     the lock files follow (`just _lock-versions`).
# It commits nothing. If it can't finish, it leaves the tree as it found it.
#
# The nightly fails (`check_version.py --post-release`) while main carries a
# development version that the newest release tag has passed, so this step
# can't be forgotten.
#
# usage: scripts/release-forward.sh <version>   (version without the v)
set -euo pipefail

[[ $# -eq 1 ]] || { echo "usage: just release-forward <version>" >&2; exit 2; }
version="$1"
here="$(cd "$(dirname "$0")" && pwd)"
cd "$(git rev-parse --show-toplevel)"
fail() { echo "release-forward refused: $*" >&2; exit 1; }

[[ "$version" != v* ]] || fail "give the version without the v"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+((a|b|rc)[0-9]+)?$ ]] || fail "'$version' is not a release's version (1.2.3, 1.2.3a4, b or rc)"
tag="v$version"
notes="docs/releases/$version.md"

git fetch --quiet origin main || fail "cannot fetch main from origin"
git fetch --quiet origin "+refs/tags/$tag:refs/tags/$tag" 2>/dev/null || fail "$version is not released: origin has no tag $tag"
release="$(git rev-parse --verify --quiet "refs/tags/$tag^{commit}")" || fail "the tag $tag names no commit"
base="$(git rev-parse --verify --quiet "$release^1")" || fail "the release commit $release has no parent"
main="$(git rev-parse --verify 'refs/remotes/origin/main^{commit}')"
git merge-base --is-ancestor "$base" "$main" || fail "the release's base ${base:0:12} is not on origin/main"

[[ "$(git rev-parse --abbrev-ref HEAD)" != "main" ]] || fail "create a branch first (git switch -c chore/forward-$version origin/main)"
[[ "$(git rev-parse HEAD)" == "$main" ]] || fail "HEAD is not origin/main; start from a new branch at it"
[[ -z "$(git status --porcelain)" ]] || fail "the working tree has changes or untracked files"
if [[ -n "$(bash "$here/changelog-section.sh" "$version" 2>/dev/null | tr -d '[:space:]')" ]]; then
    fail "CHANGELOG.md on main has a [$version] section already: the release was brought to main"
fi

tmp="$(mktemp -d)"
made_notes=0
undo() {
    git reset --quiet --hard HEAD
    [[ "$made_notes" == 0 ]] || rm -f "$notes"
}
trap 'rm -rf "$tmp"' EXIT
give_up() {
    undo
    fail "$*"
}

# The changelog: what the release commit did to the file, on main's copy.
git show "$base:CHANGELOG.md" >"$tmp/base" || give_up "the release's base has no CHANGELOG.md"
git show "$release:CHANGELOG.md" >"$tmp/release" || give_up "the release commit has no CHANGELOG.md"
git merge-file --quiet CHANGELOG.md "$tmp/base" "$tmp/release" \
    || give_up "CHANGELOG.md changed on main since the release was cut, and the release's section doesn't merge into it; add the [$version] section of $tag by hand"

# The fragments the release shipped. Paths are read NUL-separated: git quotes
# an unusual one when it lists them a line each.
changed=()
while IFS= read -r -d '' path; do
    [[ -e "$path" ]] || continue
    if [[ "$(git rev-parse "HEAD:$path")" == "$(git rev-parse "$base:$path")" ]]; then
        git rm --quiet -- "$path"
    else
        changed+=("$path")
    fi
done < <(git diff --name-only -z --diff-filter=D "$base" "$release" -- changelog.d)
if [[ ${#changed[@]} -gt 0 ]]; then
    give_up "these fragments were shipped in $version and have changed on main since: ${changed[*]}. Decide what each still says that the release didn't, then run this again"
fi

if git cat-file -e "$release:$notes" 2>/dev/null; then
    [[ ! -e "$notes" ]] || give_up "$notes exists on main already"
    mkdir -p "$(dirname "$notes")"
    made_notes=1
    git show "$release:$notes" >"$notes" || give_up "couldn't read $notes of the release"
fi

# The version: to the release's, so that the README and the packages' pages
# name it, then on to the next development version.
python3 "$here/set_version.py" "$version" >/dev/null || give_up "couldn't set $version on main"
python3 "$here/set_version.py" --next-dev >/dev/null || give_up "couldn't move main on from $version"
just _lock-versions || give_up "couldn't update the lock files"
next="$(python3 "$here/check_version.py")" || give_up "the versions don't agree after the move"

git add -A
echo "main's files are now as after $version, at $next. Look the change over (git diff --cached), then:"
echo "  git commit -m 'chore: start $next'"
echo "  just pr skip-changelog"
