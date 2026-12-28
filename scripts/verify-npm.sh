#!/usr/bin/env bash
# Verify the npm package of a published release: that it carries provenance
# naming REPO's release workflow at the release's tag, and that the registry's
# signatures and attestations check out (`npm audit signatures`). `just
# release-verify` runs it. While the npm package (sdk/web) is private, a release
# doesn't publish it: there is nothing to verify, and it says so.
#
# usage: scripts/verify-npm.sh <release-version> <owner/repo> [<root>]
set -euo pipefail

if [[ $# -lt 2 || $# -gt 3 ]]; then
    echo "usage: $0 <release-version> <owner/repo> [<root>]" >&2
    exit 2
fi
version=$1 repo=$2
root="${3:-$(cd "$(dirname "$0")/.." && pwd)}"
here="$(cd "$(dirname "$0")" && pwd)"
manifest="$root/sdk/web/package.json"

fail() { echo "verify-npm: $*" >&2; exit 1; }

if [[ ! -f "$manifest" ]]; then
    echo "verify-npm: no npm package (sdk/web) in this checkout; nothing to verify"
    exit 0
fi

if [[ "$(jq -r '.private' "$manifest")" == true ]]; then
    echo "verify-npm: the npm package (sdk/web) is private, so no release has it; nothing to verify"
    exit 0
fi

name="$(jq -er '.name' "$manifest")" || fail "sdk/web/package.json has no name"
semver="$(python3 -I -c 'import sys; sys.path.insert(0, sys.argv[1]); import npm_dist; print(npm_dist.semver(sys.argv[2]))' "$here" "$version")" \
    || fail "not a release version: $version"
spec="$name@$semver"

# The registry serves a version's attestations at this path; a scoped name's
# slash is escaped.
encoded="${name//\//%2f}"
attestations="$(curl -fsSL --max-time 30 "https://registry.npmjs.org/-/npm/v1/attestations/$encoded@$semver")" \
    || fail "$spec has no attestations at the registry (published without provenance, or not published)"

statement="$(jq -er '[.attestations[]? | select(.predicateType == "https://slsa.dev/provenance/v1")][0]
        | .bundle.dsseEnvelope.payload' <<<"$attestations" | base64 -d)" \
    || fail "$spec has no SLSA provenance attestation"

got="$(jq -er '.predicate.buildDefinition.externalParameters.workflow
        | [.repository, .path, .ref] | @tsv' <<<"$statement")" || fail "$spec's provenance names no workflow"
want="$(printf 'https://github.com/%s\t.github/workflows/release.yml\trefs/tags/v%s' "$repo" "$version")"
[[ "$got" == "$want" ]] || fail "$spec's provenance names '$got', expected '$want'"

jq -e --arg subject "pkg:npm/${name/#@/%40}@$semver" '[.subject[].name] | index($subject) != null' <<<"$statement" >/dev/null \
    || fail "$spec's provenance is about another package"

# The signatures: npm verifies the registry's signature and the attestations
# of what it installs. Nothing of the package runs.
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
(
    cd "$work"
    printf '{"name":"verify","version":"0.0.0","private":true}\n' >package.json
    npm install --ignore-scripts --no-audit --no-fund --save-exact "$spec" >/dev/null
    npm audit signatures
) || fail "npm audit signatures failed for $spec"

echo "verify-npm: $spec has provenance from $repo's release workflow at refs/tags/v$version"
