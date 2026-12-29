#!/bin/sh
# Build the page in <page> as somebody would who uses the browser package: pack
# sdk/web (scripts/web.sh builds it first), install the packed file under its
# name, and bundle the page's main.js (harness/browser/bundler). The result,
# ready to be served, is in <out>/dist.
#
# usage: scripts/packaged-page.sh <page> <out>
#
# npm fetches the bundler at the versions and digests in its package-lock.json
# and runs no package's scripts. Nothing is installed in the repository, and
# nothing is published.
set -eu

page="$1"
out="$2"
rm -rf "$out"
mkdir -p "$out/packed"
cp -R harness/browser/bundler/. "$out"
cp -R "$page" "$out/page"
npm pack ./sdk/web --ignore-scripts --silent --pack-destination "$out/packed" >&2

cd "$out"
npm ci --ignore-scripts --no-audit --no-fund
npm install --no-save --ignore-scripts --no-audit --no-fund ./packed/*.tgz
node build.mjs
cp page/*.html page/*.css dist/
