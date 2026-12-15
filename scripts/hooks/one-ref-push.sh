#!/usr/bin/env bash
# pre-push: a push carries one ref.
#
# The hook runner (prek) calls each pre-push hook once, with the first pushed
# ref only (PRE_COMMIT_TO_REF, and nothing on stdin), so in
# `git push origin a b` the checks see `a` and `b` goes out unchecked. This hook
# runs first and refuses a push it can't see all of: more than one refspec,
# every branch (--all, --branches), a mirror, every tag, a pattern, or one whose
# `git push` it can't find. Push one branch at a time (`just pr` does).
#
# The refs are read from the arguments of the nearest ancestor `git push`
# (/proc, or ps where there is no /proc). Without PRE_COMMIT_TO_REF nothing
# is being pushed (the hook was run by hand) and it passes. AC_PUSH_ARGS (the
# push's arguments after `git push`, one per line) replaces the lookup, for
# tests. With no refspec on the command line, the configuration decides: a
# `remote.<name>.push`, a mirror remote, or a push.default that pushes more than
# the current branch (matching, nothing, anything unknown), stops the push too.
# push.followTags adds annotated tags to a push; they point into the pushed
# history, whose commits the other hooks check, so it isn't refused.
set -uo pipefail

fail() {
    echo "one-ref-push: $*; push one branch at a time (just pr)" >&2
    exit 1
}

[[ -n "${PRE_COMMIT_TO_REF:-}" ]] || exit 0

# The arguments after `git push` of the nearest ancestor `git push`.
push_args() {
    local pid="$PPID" args first a sub skip i
    while [[ "$pid" =~ ^[0-9]+$ && "$pid" -gt 1 ]]; do
        if [[ -r "/proc/$pid/cmdline" ]]; then
            args="$(tr '\0' '\n' <"/proc/$pid/cmdline")"
        else
            args="$(ps -o args= -p "$pid" 2>/dev/null | tr ' ' '\n')"
        fi
        first="$(printf '%s\n' "$args" | head -n1)"
        if [[ "${first##*/}" == "git" ]]; then
            sub=""
            skip=0
            i=0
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
                printf '%s\n' "$args" | awk 'f{print} $0=="push" && !f{f=1}'
                return 0
            fi
        fi
        pid="$(ps -o ppid= -p "$pid" 2>/dev/null | tr -d ' ')"
    done
    return 1
}

if [[ -n "${AC_PUSH_ARGS+x}" ]]; then
    pushed="$AC_PUSH_ARGS"
elif ! pushed="$(push_args)"; then
    fail "can't tell which refs this push carries (no git push found above this hook)"
fi

positional=()
while IFS= read -r a; do
    [[ -z "$a" ]] && continue
    case "$a" in
    --all | --branches | --mirror | --tags | --follow-tags) fail "$a pushes refs this hook can't list" ;;
    --repo | -o | --push-option | --receive-pack | --exec) fail "$a takes a value this hook can't read" ;;
    -*) ;;
    *) positional+=("$a") ;;
    esac
done <<<"$pushed"

# positional[0] is the remote; the rest are refspecs.
if [[ "${#positional[@]}" -gt 2 ]]; then
    fail "this push carries ${#positional[@]} refspecs minus the remote, and the other hooks see only the first"
fi
if [[ "${#positional[@]}" -eq 2 ]]; then
    if [[ "${positional[1]}" == *'*'* ]]; then
        fail "the refspec '${positional[1]}' is a pattern"
    fi
    exit 0
fi

# No refspec on the command line: git pushes what the configuration says, which
# can be several refs.
remote="${PRE_COMMIT_REMOTE_NAME:-${positional[0]:-origin}}"
if [[ -n "$(git config --get-all "remote.$remote.push" 2>/dev/null)" ]]; then
    fail "remote.$remote.push in the git configuration names the refs this push carries"
fi
if [[ "$(git config --bool "remote.$remote.mirror" 2>/dev/null || true)" == "true" ]]; then
    fail "remote.$remote.mirror pushes every ref"
fi
default="$(git config push.default 2>/dev/null || true)"
case "$default" in
"" | simple | current | upstream | tracking) ;;
*) fail "push.default=$default pushes more than the current branch" ;;
esac
