#!/usr/bin/env bash
# Write the file that goes with the relay and directory binaries of a release:
# the project's notice and licence, and the texts of the code compiled in. The
# two are built by one cargo command, which gives their crates the features of
# both, so they share the file.
# Usage: scripts/binary-licences.sh <out-file> [python]
set -euo pipefail

out=${1:?usage: binary-licences.sh <out-file> [python]}
texts=$(mktemp)
trap 'rm -f "$texts"' EXIT
"${2:-python3}" scripts/third_party_notices.py agentconnect-relay,agentconnect-directory \
	"$(rustc --print host-tuple)" third-party-licences/records.toml "$texts"
{
	cat NOTICE
	echo
	cat LICENSE
	echo
	cat "$texts"
} >"$out"
