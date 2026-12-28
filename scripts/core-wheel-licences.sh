#!/usr/bin/env bash
# Write the licence texts of the code compiled into the core wheel to where
# maturin takes them from (license-files in core-py/pyproject.toml). The wheel's
# build runs it, with the toolchain that builds the wheel, and removes the file
# afterwards: the sdist holds no compiled code.
# Usage: scripts/core-wheel-licences.sh [python]
set -euo pipefail

cd "$(dirname "$0")/.."
"${1:-python3}" scripts/third_party_notices.py agentconnect-core-py "$(rustc --print host-tuple)" \
	third-party-licences/records.toml core-py/third-party-licences/THIRD-PARTY-LICENCES.txt
