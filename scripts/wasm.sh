#!/bin/sh
# Build runtime-wasm for the browser (ADR-011, phase 4), as spike B measured
# it: the `wasm` profile, wasm-bindgen, then `wasm-opt -Oz`. Then load it in
# Node, and fail if it gives out a name that runtime-wasm/exports.json doesn't
# list or its brotli size passes the budget. Then
# run the browser transport's tests in Node against the relay, and the harness's
# scenarios that a browser member runs.
#
# Needs the wasm32-unknown-unknown target, wasm-bindgen (the same version as
# the crate in Cargo.lock), wasm-opt (binaryen), Node and uv, and the harness's
# binaries (`just build-relay-dev`).
set -eu

# The whole member: the core (MLS with its post-quantum suite), SQLite with its
# cipher, and the runtime with its local API. It measured 2.15 MB brotli when this
# limit was set, and what was about to be merged added 50 KB. The same code in
# another order can be 12 KB more. Before raising it, look for what a browser
# doesn't need.
BUDGET=2270000

target=wasm32-unknown-unknown
# A warning on this target fails the build, as clippy's does for the native one
# (code only the native build uses has to be gated, or it is dead code here).
# Without the paths of this machine, which name its user, in the module.
export CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUSTFLAGS="-Dwarnings --remap-path-prefix=$PWD=/src --remap-path-prefix=$HOME=/build"
out="${CARGO_TARGET_DIR:-target}"
bindings="$out/runtime-wasm/nodejs"

# The browser build has no native TLS: aws-lc (C code) must not be in its tree.
tree="$(cargo tree --locked -p agentconnect-runtime-wasm --target "$target")"
if printf '%s\n' "$tree" | grep -E 'aws-lc|rustls'; then
    echo "wasm: the browser build's dependency tree contains aws-lc or rustls" >&2
    exit 1
fi
cargo build --locked -p agentconnect-runtime-wasm --target "$target" --profile wasm
rm -rf "$bindings"
wasm-bindgen --target nodejs --out-dir "$bindings" "$out/$target/wasm/agentconnect_runtime_wasm.wasm"
# Twice: the second pass still finds about 11 KB brotli.
for _ in 1 2; do
	wasm-opt -Oz --enable-bulk-memory --enable-nontrapping-float-to-int --enable-sign-ext \
		--enable-reference-types --enable-multivalue \
		-o "$bindings/agentconnect_runtime_wasm_bg.wasm" "$bindings/agentconnect_runtime_wasm_bg.wasm"
done
node runtime-wasm/tests/smoke.mjs "$bindings" "$BUDGET"

# The browser transport against the relay's own server and against servers
# that misbehave (tests/transport.mjs), through the test-only exports.
testing="$out/runtime-wasm/nodejs-testing"
cargo build --locked -p agentconnect-runtime-wasm --target "$target" --features testing
cargo build --locked -p agentconnect-relay
rm -rf "$testing"
wasm-bindgen --target nodejs --out-dir "$testing" "$out/$target/debug/agentconnect_runtime_wasm.wasm"
node runtime-wasm/tests/transport.mjs "$testing" "$out/debug/agentconnect-relay"
node runtime-wasm/tests/keystore.mjs "$testing"
node runtime-wasm/tests/storage.mjs "$testing"
node runtime-wasm/tests/node.mjs "$testing" "$out/debug/agentconnect-relay"
node runtime-wasm/tests/supervisor.mjs
node runtime-wasm/tests/calls.mjs

# The harness's scenarios that the browser member runs (harness/CONTRACT.md).
AC_WASM_TEST_BINDINGS="$testing" scripts/ram-tmp.sh uv run --all-packages --frozen \
    pytest -q -n auto -m browser_member harness/tests
