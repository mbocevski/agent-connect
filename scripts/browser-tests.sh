#!/bin/sh
# The browser member's headless-browser set (ADR-011 phase 4): build
# runtime-wasm for the web with its test exports, install Chromium for
# Playwright, and run harness/browser/tests against the harness relay.
#
# Needs the wasm32-unknown-unknown target, wasm-bindgen (the same version as
# the crate in Cargo.lock) and the `browser` dependency group (uv installs
# it). Playwright downloads the browser build its pinned version names from
# its own CDN over HTTPS into its cache (~/.cache/ms-playwright), not into
# the repository.
set -eu

target=wasm32-unknown-unknown
out="${CARGO_TARGET_DIR:-target}"
web="$out/runtime-wasm/web-testing"

cargo build --locked -p agentconnect-runtime-wasm --target "$target" --features testing
rm -rf "$web"
wasm-bindgen --target web --out-dir "$web" "$out/$target/debug/agentconnect_runtime_wasm.wasm"
uv run --frozen --all-packages --group browser playwright install chromium
AC_WASM_WEB="$(realpath "$web")" uv run --frozen --all-packages --group browser \
	pytest -q harness/browser/tests "$@"
