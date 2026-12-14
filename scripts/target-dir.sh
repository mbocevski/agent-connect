#!/usr/bin/env bash
# The cargo target directory a checkout builds in when CARGO_TARGET_DIR isn't
# set: /tmp/ac-target/<its directory's name>-<a checksum of its full path>.
# The pre-push hook builds there, and clean-merged.sh removes it with the
# worktree. The path is in the name so that two checkouts called alike (or one
# named like another tool's directory under /tmp/ac-target) never share a
# target and reuse each other's binaries.
#
# usage: scripts/target-dir.sh <checkout> [name]
# `name` replaces the directory's name in the result (the merge train, whose
# builds are shared by checkouts that come and go, uses "train").
set -euo pipefail

checkout="${1:?usage: target-dir.sh <checkout> [name]}"
path="$(cd "$checkout" && pwd -P)"
sum="$(printf '%s' "$path" | cksum | cut -d' ' -f1)"
printf '/tmp/ac-target/%s-%s\n' "${2:-$(basename "$path")}" "$sum"
