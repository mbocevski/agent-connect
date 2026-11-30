# Spike B: the core and encrypted storage as WebAssembly

Throwaway code for ADR-011's spike B; the result is
`docs/spikes/browser-wasm.md` on `main`. Not a workspace member, never
merged.

| Path | What |
|---|---|
| `core-wasm/` | A copy of `core/src` without the SQLite storage, built for `wasm32-unknown-unknown`; `src/spike.rs` is the MLS smoke test |
| `core-wasm-trim/` | The same sources with the provider trimmed to one ciphersuite (`.cargo/config.toml` patches it in) |
| `provider-trim/` | A copy of `openmls_libcrux_crypto` at the workspace's patch commit, trimmed by `trim.py` |
| `storage/` | SQLite for the browser (rusqlite 0.43, `sqlite-wasm-rs`, the `sahpool` OPFS VFS), one build per cipher (`mc`, `sqlcipher`); `dump_schema.py` writes `schema/` |
| `web/` | The pages: `smoke.html` (MLS), `storage.html` (schemas, encryption, crash test) and their workers |
| `size.sh`, `by_crate.py` | Sizes after `wasm-opt -Oz` and a `twiggy` breakdown by crate |
| `build-storage.sh` | Builds both storage modules and prints their sizes |
| `run.py`, `report.py` | Runs a page in headless browsers (Playwright) and summarizes `storage.html`'s result |

## Rerun

Tools: `rustup target add wasm32-unknown-unknown`, then
`cargo install --locked wasm-bindgen-cli --version 0.2.129 twiggy wasm-opt`.
Run from this directory:

```sh
./size.sh core-wasm && ./size.sh core-wasm-trim && ./build-storage.sh
python3 by_crate.py <(twiggy top -n 100000 --format csv out/core-wasm/core.names.wasm)
uv run --no-project --with playwright python run.py "web/smoke.html?build=core-wasm" chromium firefox
uv run --no-project --with playwright python run.py "web/storage.html?kills=30&repeats=3" chromium firefox | python3 report.py
```

WebKit runs in the Playwright image, with a profile on disk (WebKit has no
OPFS in an ephemeral context):

```sh
docker run --rm --init -e SPIKE_PERSISTENT=1 -v "$PWD":/spike:ro -w /spike \
  mcr.microsoft.com/playwright/python:v1.65.2-noble sh -c \
  'pip install -q --break-system-packages playwright==1.65.2; python3 run.py "web/storage.html?kills=30&repeats=3" webkit' | python3 report.py
```

`storage/schema/` comes from `uv run python spikes/browser-wasm/storage/dump_schema.py`
at the repository root.
