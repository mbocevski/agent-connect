#!/bin/sh
# The browser member's headless-browser set (ADR-011 phase 4): build
# runtime-wasm for the web, as it is shipped (but not optimised) and with its
# test exports, install Chromium, Firefox
# and WebKit for Playwright, and run harness/browser/tests against the
# harness relay (AC_BROWSERS, comma-separated, narrows the engines). The engines
# run side by side, each engine's tests one after the other.
#
# Needs the wasm32-unknown-unknown target, wasm-bindgen (the same version as
# the crate in Cargo.lock), wasm-opt (binaryen), Node and npm, and the
# `browser` dependency group (uv installs it). Playwright downloads the browser
# build its pinned version names from its own CDN over HTTPS into its cache
# (~/.cache/ms-playwright), not into the repository.
set -eu

# A name that is no engine would skip every test, and pass.
engines=${AC_BROWSERS-chromium,firefox,webkit}
case ",$engines," in
*,,*) unknown=yes ;;
*) unknown=$(printf '%s\n' "$engines" | tr ',' '\n' | grep -vxE 'chromium|firefox|webkit' || true) ;;
esac
if [ -n "$unknown" ]; then
	echo "browser-tests: AC_BROWSERS='$engines' isn't a list of chromium, firefox and webkit" >&2
	exit 2
fi

target=wasm32-unknown-unknown
out="${CARGO_TARGET_DIR:-target}"
web="$out/runtime-wasm/web-testing"
shipped="$out/runtime-wasm/web-shipped"
page="$out/runtime-wasm/packaged-page"

cargo build --locked -p agentconnect-runtime-wasm --target "$target"
rm -rf "$shipped"
wasm-bindgen --target web --out-dir "$shipped" "$out/$target/debug/agentconnect_runtime_wasm.wasm"
cargo build --locked -p agentconnect-runtime-wasm --target "$target" --features testing
rm -rf "$web"
wasm-bindgen --target web --out-dir "$web" "$out/$target/debug/agentconnect_runtime_wasm.wasm"
# The example page over the browser package, which is optimised and packed as a
# release has it, built by a bundler (test_example.py).
scripts/web.sh
scripts/packaged-page.sh sdk/web/example "$page"
printf '%s\n' "$engines" | tr ',' '\n' |
	xargs uv run --frozen --all-packages --group browser playwright install
# The browsers' profiles, and with them the members' databases, are in RAM: a
# first opening flushes often, which takes many seconds on a busy disk.
AC_WASM_WEB="$(realpath "$web")" AC_WASM_SHIPPED="$(realpath "$shipped")" \
	AC_PACKAGED_PAGE="$(realpath "$page/dist")" scripts/ram-tmp.sh \
	uv run --frozen --all-packages --group browser \
	pytest -q -n 3 --dist loadgroup harness/browser/tests "$@"
