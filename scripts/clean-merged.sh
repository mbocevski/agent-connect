#!/usr/bin/env bash
# List, and with --yes remove, the local branches and worktrees whose pull
# request has merged.
#
# `just merge` deletes a merged PR's branch on GitHub and nothing on this
# machine, so local branches and their worktrees stay until someone removes
# them. This removes the ones it can show to be finished with, and nothing else.
#
# Without --yes it only lists: what it would remove, and what it keeps and why.
# It removes only what --mine selects, so that each person cleans up their own:
# a pattern (a shell glob) is matched against the branch name and against the
# worktree's path, relative to the repository's main checkout where it is
# inside it. --yes without --mine is refused.
#
# A branch is removed only if all of this holds:
#   - GitHub has a merged pull request of this repository for it, found by the
#     branch (`gh pr list --head`), never guessed from its name, and no open one;
#   - nothing on it would be lost: its tip is the merged PR's head or an
#     ancestor of it, or its whole change against main is the change the PR's
#     squash commit made, to the byte, whitespace included (a branch the merge
#     train rebased before merging looks like that: other commits, the same
#     change);
#   - it is not main, and not the branch of the checkout this runs in.
# A worktree that has the branch is removed with it, but only if:
#   - it is not the repository's main checkout;
#   - it has no uncommitted change and no untracked file, and no rebase, merge
#     or other operation under way;
#   - no process has it, or a directory in it, as its working directory
#     (/proc/*/cwd). Where that can't be read (no /proc), no worktree is removed.
#     (AC_CLEAN_PROC, for the tests, names another directory to read in place of
#     /proc; a run with it set says so, and one that names no directory is
#     refused.)
# Anything else is kept, and the reason printed. Files git ignores in a removed
# worktree (build output, a Python environment) go with it.
#
# usage: scripts/clean-merged.sh [--yes] [--mine PATTERN]...
set -euo pipefail

# Hooks and wrappers export these; they would point git at the wrong repo.
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_PREFIX GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES

usage() {
    echo "usage: just clean-merged [--yes] [--mine PATTERN]..." >&2
    exit 2
}

# Delete a build directory that one of the two functions below has judged.
delete_dir() {
    local dir="$1"
    if command -v ionice >/dev/null 2>&1; then
        nice -n 19 ionice -c3 rm -rf -- "$dir"
    else
        nice -n 19 rm -rf -- "$dir"
    fi
    echo "clean-merged: removed its build directory $dir"
}

# Remove a worktree's build directory under the per-user root, at idle
# priority. Only a directory the hook derives is removed: one component under
# a root that scripts/target-dir.sh finds safe (a real directory of yours that
# others can't write to), named a name and a checksum, itself a real directory
# of yours and not a link. Anything else is left alone.
remove_cache() {
    local dir="$1" root
    [[ -n "$dir" ]] || return 0
    root="$("$scripts/target-dir.sh" --no-create --root)" || {
        echo "clean-merged: left its build directory $dir: the root is not safe to delete under" >&2
        return 0
    }
    [[ -n "$root" ]] || return 0 # no root, nothing built under it
    [[ "$dir" == "$root"/* && "${dir#"$root"/}" =~ ^[^/]+-[0-9]+$ && -d "$dir" && ! -L "$dir" && -O "$dir" ]] || return 0
    delete_dir "$dir"
}

# Remove the build directories the hook made inside a CARGO_TARGET_DIR that was
# named: those listed for the worktree ($1, one path a line) whose name is the
# worktree's own ($2, its name and the checksum of its path). The list is only
# a list: a directory of another name, one that isn't yours, and one that is
# reached through a link are left alone.
remove_named_caches() {
    local dir
    while IFS= read -r dir; do
        [[ -n "$2" && "$dir" == /* && "${dir##*/}" == "$2" && -d "$dir" && ! -L "$dir" && -O "$dir" ]] || continue
        [[ "$(cd "$dir" 2>/dev/null && pwd -P)" == "$dir" ]] || continue
        delete_dir "$dir"
    done <<<"$1"
}

scripts="$(cd "$(dirname "$0")" && pwd)"
yes=0
patterns=()
while (($# > 0)); do
    case "$1" in
        --yes) yes=1 ;;
        --mine)
            [[ $# -ge 2 && -n "$2" ]] || usage
            patterns+=("$2")
            shift
            ;;
        *) usage ;;
    esac
    shift
done
if [[ "$yes" == 1 && ${#patterns[@]} -eq 0 ]]; then
    echo "clean-merged: --yes needs --mine PATTERN: say which branches or worktrees are yours" >&2
    exit 2
fi

remote="${AC_REMOTE:-origin}"
# Where the working directories of processes are read from: /proc. Reading them
# from anywhere else turns the "a process is in it" rule into whatever that
# place says, so AC_CLEAN_PROC, which the tests use, is never taken quietly: it
# has to name a directory that exists, and every run says that it is in effect.
proc="/proc"
if [[ -n "${AC_CLEAN_PROC:-}" ]]; then
    if [[ ! -d "$AC_CLEAN_PROC" ]]; then
        echo "clean-merged: AC_CLEAN_PROC is set to '$AC_CLEAN_PROC', which is not a directory; unset it (it replaces /proc, where the check for a process in a worktree looks)" >&2
        exit 2
    fi
    proc="$AC_CLEAN_PROC"
    echo "clean-merged: WARNING: AC_CLEAN_PROC is set: looking for processes in '$proc', not in /proc. A worktree a process is working in may be removed. Unset it unless you are testing this script." >&2
fi

here="$(git rev-parse --show-toplevel)"
# The main checkout: the first worktree git lists.
main_checkout="$(git worktree list --porcelain | sed -n '1s/^worktree //p')"
[[ -n "$main_checkout" ]] || { echo "clean-merged: couldn't find the main checkout" >&2; exit 1; }

git fetch --quiet "$remote" "+refs/heads/main:refs/remotes/$remote/main" 2>/dev/null \
    || { echo "clean-merged: couldn't fetch main from $remote" >&2; exit 1; }

# Whether --mine selects this branch or worktree. Without --mine everything is
# listed, and nothing can be removed.
selected() {
    local branch="$1" path="$2" pattern relative="$2"
    ((${#patterns[@]} > 0)) || return 0
    [[ -z "$path" || "$path" != "$main_checkout"/* ]] || relative="${path#"$main_checkout"/}"
    for pattern in "${patterns[@]}"; do
        # shellcheck disable=SC2053  # a glob on purpose
        if [[ "$branch" == $pattern || (-n "$path" && ("$path" == $pattern || "$relative" == $pattern)) ]]; then
            return 0
        fi
    done
    return 1
}

# The worktree that has the branch checked out, or nothing.
worktree_of() {
    local line path=""
    while IFS= read -r line; do
        case "$line" in
            "worktree "*) path="${line#worktree }" ;;
            "branch refs/heads/$1")
                printf '%s\n' "$path"
                return 0
                ;;
        esac
    done < <(git worktree list --porcelain)
}

# Why nothing on the branch would be lost with it, given its merged PRs as JSON
# lines "number head merge-commit"; fails, saying nothing, when that can't be
# shown.
finished_with() {
    local branch="$1" prs="$2" tip number head merged base ours theirs
    tip="$(git rev-parse "refs/heads/$branch")"
    while read -r number head merged; do
        [[ -n "$number" ]] || continue
        if [[ "$tip" == "$head" ]]; then
            echo "#$number merged at this commit"
            return 0
        fi
        # The PR's head may not be here any more: its branch is gone on GitHub.
        git cat-file -e "$head^{commit}" 2>/dev/null \
            || git fetch --quiet "$remote" "refs/pull/$number/head" 2>/dev/null || true
        if git cat-file -e "$head^{commit}" 2>/dev/null && git merge-base --is-ancestor "$tip" "$head"; then
            echo "#$number merged with this commit in it"
            return 0
        fi
        # The same change under other commits: what the branch adds to main is
        # what the PR's squash commit added.
        [[ -n "$merged" && "$merged" != "null" ]] || continue
        git cat-file -e "$merged^{commit}" 2>/dev/null || continue
        base="$(git merge-base "$tip" "refs/remotes/$remote/main" 2>/dev/null)" || continue
        # --verbatim: every byte of the change counts, whitespace too. (--stable
        # alone passes over whitespace, and a re-indented line of Python is
        # another program.) A git without it compares nothing: the branch stays.
        ours="$(git diff "$base" "$tip" | git patch-id --verbatim 2>/dev/null | cut -d' ' -f1)" || continue
        theirs="$(git diff "$merged~1" "$merged" | git patch-id --verbatim 2>/dev/null | cut -d' ' -f1)" || continue
        if [[ "$ours" =~ ^[0-9a-f]{40,64}$ && "$ours" == "$theirs" ]]; then
            echo "#$number merged the same change"
            return 0
        fi
    done <<<"$prs"
    return 1
}

# Why the worktree can't be removed, or nothing when it can.
worktree_problem() {
    local path="$1" entry cwd dir
    [[ "$path" != "$main_checkout" ]] || { echo "it is the main checkout"; return 0; }
    [[ "$path" != "$here" ]] || { echo "it is the checkout this runs in"; return 0; }
    [[ -d "$path" ]] || { echo "its directory is missing (git worktree prune would forget it)"; return 0; }
    if [[ -n "$(git -C "$path" status --porcelain 2>/dev/null || echo unreadable)" ]]; then
        echo "it has uncommitted changes or untracked files"
        return 0
    fi
    dir="$(git -C "$path" rev-parse --absolute-git-dir 2>/dev/null)" || { echo "it can't be read"; return 0; }
    for entry in rebase-merge rebase-apply MERGE_HEAD CHERRY_PICK_HEAD REVERT_HEAD BISECT_LOG; do
        [[ ! -e "$dir/$entry" ]] || { echo "an operation is under way in it ($entry)"; return 0; }
    done
    [[ -d "$proc" ]] || { echo "can't tell whether a process is in it (no $proc)"; return 0; }
    for entry in "$proc"/[0-9]*; do
        cwd="$(readlink "$entry/cwd" 2>/dev/null)" || continue
        if [[ "$cwd" == "$path" || "$cwd" == "$path"/* ]]; then
            echo "process ${entry##*/} has it as its working directory"
            return 0
        fi
    done
}

removed=0
kept=0
candidates=0
say() { printf '%-7s %s%s: %s\n' "$1" "$2" "${3:+ ($3)}" "$4"; }

while IFS= read -r branch; do
    [[ -n "$branch" ]] || continue
    path="$(worktree_of "$branch")"
    shown="$path"
    [[ -z "$path" || "$path" != "$main_checkout"/* ]] || shown="${path#"$main_checkout"/}"
    selected "$branch" "$path" || continue
    if [[ "$branch" == "main" ]]; then
        continue
    fi
    # Every PR of this repository from a branch of this name; a list that can't
    # be read, or that may be cut off, is not guessed from.
    if ! listed="$(gh pr list --head "$branch" --state all --limit 50 \
        --json number,state,headRefOid,mergeCommit,isCrossRepository 2>/dev/null)"; then
        say keep "$branch" "$shown" "couldn't ask GitHub about its pull requests"
        kept=$((kept + 1))
        continue
    fi
    if ! summary="$(jq -r '
        [.[] | select(.isCrossRepository | not)] as $own
        | [($own | length), ([$own[] | select(.state == "OPEN")] | length),
           ([$own[] | select(.state == "MERGED")] | length),
           ([$own[] | select(.state == "OPEN") | "#" + (.number | tostring)] | join(" "))] | @tsv' \
        <<<"$listed" 2>/dev/null)"; then
        say keep "$branch" "$shown" "couldn't read GitHub's answer about its pull requests"
        kept=$((kept + 1))
        continue
    fi
    IFS=$'\t' read -r total open merged_count open_numbers <<<"$summary"
    if [[ "$total" -ge 50 ]]; then
        say keep "$branch" "$shown" "50 or more pull requests have this branch name; the list may be cut off"
        kept=$((kept + 1))
        continue
    fi
    # A branch without a merged PR is not this script's business: say nothing
    # unless it was asked for by name.
    if [[ "$merged_count" == 0 ]]; then
        if ((${#patterns[@]} > 0)); then
            say keep "$branch" "$shown" "no merged pull request"
            kept=$((kept + 1))
        fi
        continue
    fi
    candidates=$((candidates + 1))
    if [[ "$open" != 0 ]]; then
        say keep "$branch" "$shown" "it has an open pull request ($open_numbers)"
        kept=$((kept + 1))
        continue
    fi
    prs="$(jq -r '.[] | select((.isCrossRepository | not) and .state == "MERGED")
        | [(.number | tostring), .headRefOid, (.mergeCommit.oid // "null")] | join(" ")' <<<"$listed")"
    if ! why="$(finished_with "$branch" "$prs")"; then
        say keep "$branch" "$shown" "it has commits that are not in its merged pull request"
        kept=$((kept + 1))
        continue
    fi
    if [[ -n "$path" ]]; then
        problem="$(worktree_problem "$path")"
        if [[ -n "$problem" ]]; then
            say keep "$branch" "$shown" "$problem"
            kept=$((kept + 1))
            continue
        fi
    elif [[ "$(git -C "$here" rev-parse --abbrev-ref HEAD 2>/dev/null)" == "$branch" ]]; then
        say keep "$branch" "" "it is the branch of the checkout this runs in"
        kept=$((kept + 1))
        continue
    fi
    if [[ "$yes" == 0 ]]; then
        say "would" "remove $branch" "$shown" "$why"
        removed=$((removed + 1))
        continue
    fi
    cache="" named="" name=""
    if [[ -n "$path" ]]; then
        # Where the pre-push hook builds for this worktree when no target
        # directory is named (tens of gigabytes), found before the worktree goes.
        cache="$("$scripts/target-dir.sh" --no-create "$path" || true)"
        # And where it built inside a directory that was named: the list goes
        # with the worktree.
        name="$("$scripts/target-dir.sh" --name "$path" || true)"
        named="$(cat "$(git -C "$path" rev-parse --absolute-git-dir)/ac-target-dirs" 2>/dev/null || true)"
        # Without --force: git refuses a worktree with changes, a second lock on
        # what was checked above.
        if ! git worktree remove "$path" 2>/dev/null; then
            say keep "$branch" "$shown" "git would not remove the worktree"
            kept=$((kept + 1))
            continue
        fi
        remove_cache "$cache"
        remove_named_caches "$named" "$name"
    fi
    if ! git branch -q -D "$branch" 2>/dev/null; then
        say keep "$branch" "" "git would not delete the branch"
        kept=$((kept + 1))
        continue
    fi
    say removed "$branch" "$shown" "$why"
    removed=$((removed + 1))
done < <(git for-each-ref --format='%(refname:short)' refs/heads)

if [[ "$yes" == 1 ]]; then
    echo "clean-merged: removed $removed, kept $kept"
elif ((${#patterns[@]} > 0)); then
    echo "clean-merged: would remove $removed, would keep $kept; nothing was removed (add --yes)"
else
    echo "clean-merged: $removed could be removed, $kept kept; nothing was removed (--mine PATTERN --yes removes yours)"
fi
