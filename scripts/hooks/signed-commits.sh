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
# signature header, a pushed ref that names nothing) stops the push, and so does
# a push whose refs can't be established.
#
# The hook runner (prek) calls a pre-push hook once, with the first pushed ref
# only (PRE_COMMIT_TO_REF) and nothing on stdin, so the other refs of
# `git push origin a b` are read from the `git push` command that runs this
# hook; a push of every branch, of a mirror or of a pattern can't be told and
# stops. Reads PRE_COMMIT_TO_REF and PRE_COMMIT_REMOTE_NAME; AC_PUSH_ARGS (the
# push's arguments, one per line) replaces the lookup, for tests.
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

# The arguments of the nearest ancestor `git push`, one per line.
push_args() {
    local pid="$PPID" args first i sub
    while [[ "$pid" =~ ^[0-9]+$ && "$pid" -gt 1 ]]; do
        if [[ -r "/proc/$pid/cmdline" ]]; then
            args="$(tr '\0' '\n' <"/proc/$pid/cmdline")"
        else
            args="$(ps -o args= -p "$pid" 2>/dev/null | tr ' ' '\n')"
        fi
        first="$(printf '%s\n' "$args" | head -n1)"
        if [[ "${first##*/}" == "git" ]]; then
            sub=""
            i=0
            local skip=0 a
            while IFS= read -r a; do
                i=$((i + 1))
                [[ "$i" -eq 1 ]] && continue
                if [[ "$skip" -eq 1 ]]; then
                    skip=0
                    continue
                fi
                case "$a" in
                -c | -C) skip=1 ;;
                -*) ;;
                *)
                    sub="$a"
                    break
                    ;;
                esac
            done <<<"$args"
            if [[ "$sub" == "push" ]]; then
                # everything after `push`
                printf '%s\n' "$args" | awk 'f{print} $0=="push"{f=1}'
                return 0
            fi
        fi
        pid="$(ps -o ppid= -p "$pid" 2>/dev/null | tr -d ' ')"
    done
    return 1
}

# The commits each pushed ref carries: the ref the runner named, and the
# source of every refspec of the push.
tips=("$new")
if [[ -n "${AC_PUSH_ARGS+x}" ]]; then
    pushed="$AC_PUSH_ARGS"
elif pushed="$(push_args)"; then
    :
else
    pushed=""
    [[ -z "${PRE_COMMIT_TO_REF:-}" ]] || fail "can't tell which refs this push carries (no git push found above this hook): push one branch with just pr"
fi
if [[ -n "$pushed" ]]; then
    positional=()
    while IFS= read -r a; do
        case "$a" in
        --all | --mirror | --branches) fail "$a pushes refs this hook can't list: push the branches by name" ;;
        --repo | -o | --push-option | --receive-pack | --exec) fail "$a takes a value this hook doesn't read: push with just pr" ;;
        -*) ;;
        *) positional+=("$a") ;;
        esac
    done <<<"$pushed"
    # positional[0] is the remote; the rest are refspecs.
    for ((i = 1; i < ${#positional[@]}; i++)); do
        spec="${positional[$i]#+}"
        case "$spec" in
        *'*'*) fail "the refspec '$spec' is a pattern: push the branches by name" ;;
        esac
        src="${spec%%:*}"
        [[ -n "$src" ]] && tips+=("$src") # `:dst` deletes
    done
fi

unsigned=""
for tip in "${tips[@]}"; do
    git rev-parse --quiet --verify "$tip^{commit}" >/dev/null 2>&1 ||
        fail "'$tip', a ref this push carries, names no commit"
    if ! listing="$(git log --format='%H %G? %s' "$main..$tip" 2>&1)"; then
        fail "can't list the commits of $tip (a malformed signature header makes git log fail): ${listing%%$'\n'*}"
    fi
    while read -r sha state subject; do
        [[ -z "$sha" ]] && continue
        case "$state" in
        G | U | E) ;;
        *) unsigned+="  ${sha:0:12} [$state] $subject"$'\n' ;;
        esac
    done <<<"$listing"
done

if [[ -n "$unsigned" ]]; then
    echo "error: these commits are not signed with a key that checks out:" >&2
    printf '%s' "$unsigned" >&2
    echo "       sign them again: git rebase --exec 'git commit --amend --no-edit -S' $remote/main" >&2
    exit 1
fi
