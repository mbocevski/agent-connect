// The browser keystore in Node (ADR-011 phase 4b): WebCrypto is Node's own,
// and an in-memory store stands in for IndexedDB, which Node lacks (the
// headless-browser set uses the real one). Keys come back after a reopen,
// the host refuses to connect until they are flushed, a lost wrapping key or
// a swapped blob is lost state, the wrapping key gives up no bytes, and a
// randomness source that returns without filling is refused.
//
// usage: node runtime-wasm/tests/keystore.mjs <dir of the testing bindings>

import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { join, resolve } from "node:path";

const [given] = process.argv.slice(2);
assert.ok(given, "usage: keystore.mjs <bindings dir>");
// Against the working directory, as smoke.mjs does.
const dir = resolve(given);
const wasm = createRequire(import.meta.url)(join(dir, "agentconnect_runtime_wasm.js"));
let n = 0;
const fresh = () => `keystore-test-${n++}`;

assert.deepEqual(JSON.parse(await wasm.keystoreRoundTrip(fresh(), true)), {
  unflushed_before_flush: true,
  same_identity: true,
  same_instance: true,
  same_db_key: true,
  unflushed_after_reopen: false,
});

const gate = JSON.parse(await wasm.keystoreGate(fresh(), true));
assert.match(gate.before[0], /unflushed/);
assert.match(gate.before[1], /unflushed/);
assert.deepEqual(gate.after, [null, null]);

assert.match(
  await wasm.keystoreDamaged(fresh(), true, "forget_key"),
  /lost state: the wrapping key is gone, but 2 wrapped secrets remain/,
);
assert.match(await wasm.keystoreDamaged(fresh(), true, "swap"), /lost state: a wrapped secret doesn't open/);

const refusals = JSON.parse(await wasm.keystoreRefusals(fresh(), true));
assert.match(refusals.human, /keeps no "human_identity"/);
assert.equal(refusals.exportable, false);
assert.match(refusals.after_close, /closed/);

// A getRandomValues that returns without filling: no key is made.
const real = globalThis.crypto.getRandomValues;
globalThis.crypto.getRandomValues = (array) => array;
try {
  await assert.rejects(wasm.keystoreRoundTrip(fresh(), true), /randomness source is broken/);
} finally {
  globalThis.crypto.getRandomValues = real;
}
console.log("keystore: keys are wrapped, kept, refused and checked as they should be");
