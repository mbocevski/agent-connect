#!/usr/bin/env bash
# Spike B: the size of the core as WebAssembly, after wasm-bindgen and
# wasm-opt -Oz, raw, gzip -9 and brotli -q 11; then a twiggy breakdown of a
# build that keeps function names. Usage: size.sh [core-wasm|core-wasm-trim]
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
crate="$here/${1:-core-wasm}"
out="$here/out/${1:-core-wasm}"
mkdir -p "$out"
cd "$crate"

target=wasm32-unknown-unknown
cargo build --release --target "$target" --quiet
cargo build --profile release-names --target "$target" --quiet

bindgen() { # <in.wasm> <out dir>
    wasm-bindgen --target web --out-dir "$2" "$1" ${3:+"$3"}
}
bindgen "target/$target/release/agentconnect_core_wasm.wasm" "$out/web"
bindgen "target/$target/release-names/agentconnect_core_wasm.wasm" "$out/names" --keep-debug

wasm-opt -Oz --enable-bulk-memory --enable-nontrapping-float-to-int --enable-sign-ext \
    --enable-mutable-globals --enable-reference-types --enable-multivalue \
    "$out/web/agentconnect_core_wasm_bg.wasm" -o "$out/core.opt.wasm"
wasm-opt -Oz -g --enable-bulk-memory --enable-nontrapping-float-to-int --enable-sign-ext \
    --enable-mutable-globals --enable-reference-types --enable-multivalue \
    "$out/names/agentconnect_core_wasm_bg.wasm" -o "$out/core.names.wasm"
# The page loads the optimized module.
cp "$out/core.opt.wasm" "$out/web/agentconnect_core_wasm_bg.wasm"

size() { stat -c %s "$1"; }
raw_cargo=$(size "target/$target/release/agentconnect_core_wasm.wasm")
raw=$(size "$out/core.opt.wasm")
gz=$(gzip -9 -c "$out/core.opt.wasm" | wc -c)
br=$(brotli -q 11 -c "$out/core.opt.wasm" | wc -c)
js=$(size "$out/web/agentconnect_core_wasm.js")
printf 'cargo release .wasm:      %8d\n' "$raw_cargo"
printf 'after wasm-opt -Oz (raw): %8d\n' "$raw"
printf '  gzip -9:                %8d\n' "$gz"
printf '  brotli -q 11:           %8d\n' "$br"
printf 'wasm-bindgen glue (.js):  %8d\n' "$js"

twiggy top -n 40 "$out/core.names.wasm" > "$out/twiggy-top.txt"
twiggy dominators -d 3 -r 60 "$out/core.names.wasm" > "$out/twiggy-dominators.txt"
twiggy garbage "$out/core.names.wasm" > "$out/twiggy-garbage.txt" || true
echo "twiggy reports in $out"
