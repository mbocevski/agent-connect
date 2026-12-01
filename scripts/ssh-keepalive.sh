# shellcheck shell=bash
# Sourced before a `git push`. git connects to the remote before it runs the
# pre-push hooks, and ours run for minutes: without keepalives the far end
# closes the idle SSH connection and the push fails (exit 141). Anyone who has
# said how git should run ssh (GIT_SSH_COMMAND, GIT_SSH or core.sshCommand)
# keeps their choice.
if [[ -z "${GIT_SSH_COMMAND:-}" && -z "${GIT_SSH:-}" && -z "$(git config --get core.sshCommand || true)" ]]; then
    export GIT_SSH_COMMAND='ssh -o ServerAliveInterval=20 -o ServerAliveCountMax=6'
fi
