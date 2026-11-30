#!/usr/bin/env bash
# Spike B: build the OPFS storage module once per cipher, for the pages in
# web/, and print each module's size (wasm-opt -Oz; raw, gzip, brotli).
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
cd "$here/storage"
for cipher in mc sqlcipher; do
    out="$here/out/storage-$cipher"
    mkdir -p "$out"
    cargo build --release --target wasm32-unknown-unknown --features "$cipher" \
        --target-dir "target-$cipher" --quiet
    wasm-bindgen --target web --out-dir "$out" \
        "target-$cipher/wasm32-unknown-unknown/release/spike_storage.wasm"
    wasm-opt -Oz --enable-bulk-memory --enable-nontrapping-float-to-int --enable-sign-ext \
        --enable-mutable-globals --enable-reference-types --enable-multivalue \
        "$out/spike_storage_bg.wasm" -o "$out/spike_storage_bg.wasm"
    w="$out/spike_storage_bg.wasm"
    printf '%-10s raw %8d  gzip %8d  brotli %8d\n' "$cipher" "$(stat -c %s "$w")" \
        "$(gzip -9 -c "$w" | wc -c)" "$(brotli -q 11 -c "$w" | wc -c)"
done
