// The browser build in Node (ADR-011, phase 4): the module loads, gives out
// the listed names and no others, opens no member outside a worker, holds none of
// SQLite's extensions that nothing uses, and its size stays within the budget.
//
// usage: node runtime-wasm/tests/smoke.mjs <dir of the nodejs bindings> <budget in brotli bytes>

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { join, resolve } from "node:path";
import { brotliCompressSync, constants } from "node:zlib";

import * as exported from "./exports.mjs";

const [given, budget] = process.argv.slice(2);
assert.ok(given && budget, "usage: smoke.mjs <bindings dir> <budget>");
// Against the working directory: `require` reads a bare relative path as a
// package name, and a `./` one relative to this file.
const dir = resolve(given);

const runtime = createRequire(import.meta.url)(join(dir, "agentconnect_runtime_wasm.js"));
const wasm = readFileSync(join(dir, "agentconnect_runtime_wasm_bg.wasm"));
exported.bindings(runtime);
exported.file(wasm);
// Node isn't a browser's dedicated worker, so no member opens here, and none is
// deleted.
for (const refused of [runtime.openMember("smoke", "{}", false), runtime.deleteMember("smoke")]) {
  await assert.rejects(refused, (e) => {
    assert.deepEqual([e.message, e.why], ["a member opens only in a dedicated worker", "settings"]);
    return true;
  });
}

// .cargo/config.toml leaves them out; the names are texts in SQLite's code. JSON
// functions stay, which the runtime uses, so its name shows that this finds one.
const has = (name) => wasm.includes(name);
assert.ok(has("json_extract"));
assert.deepEqual(["fts5", "rtree", "dbstat", "sqlite_dbpage", "sqlite_stmt", "acosh"].filter(has), []);

const brotli = brotliCompressSync(wasm, {
  params: { [constants.BROTLI_PARAM_QUALITY]: constants.BROTLI_MAX_QUALITY },
}).length;
console.log(`runtime-wasm: ${wasm.length} bytes, ${brotli} brotli (budget ${budget})`);
assert.ok(brotli <= Number(budget), `the module grew past its budget: ${brotli} > ${budget} brotli bytes`);
console.log("smoke: the browser build loads and gives out what is listed");
