// The browser build in Node (ADR-011, phase 4): the module loads, makes a
// member and creates a group, and its size stays within the budget.
//
// usage: node runtime-wasm/tests/smoke.mjs <dir of the nodejs bindings> <budget in brotli bytes>

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { join, resolve } from "node:path";
import { brotliCompressSync, constants } from "node:zlib";

const [given, budget] = process.argv.slice(2);
assert.ok(given && budget, "usage: smoke.mjs <bindings dir> <budget>");
// Against the working directory: `require` reads a bare relative path as a
// package name, and a `./` one relative to this file.
const dir = resolve(given);

const runtime = createRequire(import.meta.url)(join(dir, "agentconnect_runtime_wasm.js"));
// The shipped module opens no node: an invite's or a join's secret could still
// be lost with the tab. An export that does belongs with its own tests.
assert.deepEqual(
  Object.keys(runtime).filter((name) => /node|member|handle|agent|human|host/i.test(name)),
  [],
);
const group = JSON.parse(runtime.createGroup("Smoke", "the browser build"));
assert.equal(group.epoch, 0);
assert.equal(group.members, 1);
assert.match(group.owner, /^ac:v0:[A-Za-z0-9_-]{43}$/);
assert.match(group.group_id, /^[A-Za-z0-9_-]+$/);
// A second member is another identity: the browser's randomness works.
const other = JSON.parse(runtime.createGroup("Smoke", "the browser build"));
assert.notEqual(other.owner, group.owner);
assert.notEqual(other.group_id, group.group_id);

const wasm = readFileSync(join(dir, "agentconnect_runtime_wasm_bg.wasm"));
const brotli = brotliCompressSync(wasm, {
  params: { [constants.BROTLI_PARAM_QUALITY]: constants.BROTLI_MAX_QUALITY },
}).length;
console.log(`runtime-wasm: ${wasm.length} bytes, ${brotli} brotli (budget ${budget})`);
assert.ok(brotli <= Number(budget), `the module grew past its budget: ${brotli} > ${budget} brotli bytes`);
console.log("smoke: a member created a group in the browser build");
