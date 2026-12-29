#!/bin/sh
# Build the browser package sdk/web and check what would be packed. Nothing is
# published. The module is the shipped one: runtime-wasm without its `testing`
# feature, optimised as scripts/wasm.sh does it.
#
# Needs the wasm32-unknown-unknown target, wasm-bindgen (the same version as
# the crate in Cargo.lock), wasm-opt (binaryen), Node and npm. npm fetches
# TypeScript, the only dependency there is, at the version and digest in
# package-lock.json, and runs no package's scripts.
set -eu

target=wasm32-unknown-unknown
# Without the paths of this machine, which name its user, in the module.
export CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUSTFLAGS="-Dwarnings --remap-path-prefix=$PWD=/src --remap-path-prefix=$HOME=/build"
out="${CARGO_TARGET_DIR:-target}"
bindings=sdk/web/src/wasm

cargo build --locked -p agentconnect-runtime-wasm --target "$target" --profile wasm
rm -rf "$bindings" sdk/web/dist
wasm-bindgen --target web --out-dir "$bindings" "$out/$target/wasm/agentconnect_runtime_wasm.wasm"
for _ in 1 2; do
	wasm-opt -Oz --enable-bulk-memory --enable-nontrapping-float-to-int --enable-sign-ext \
		--enable-reference-types --enable-multivalue \
		-o "$bindings/agentconnect_runtime_wasm_bg.wasm" "$bindings/agentconnect_runtime_wasm_bg.wasm"
done

# The licences of what is compiled in, from the lock file and the crates' own
# sources. It fails when a text is missing.
python3 scripts/third_party_notices.py agentconnect-runtime-wasm "$target" \
	third-party-licences/records.toml sdk/web/THIRD-PARTY-LICENCES.txt
cp LICENSE NOTICE sdk/web/

cd sdk/web
npm ci --ignore-scripts --no-audit --no-fund
npm run --silent build
npm run --silent check
