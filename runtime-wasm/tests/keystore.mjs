// The browser keystore in Node (ADR-011 phase 4b): WebCrypto is Node's own,
// and an in-memory store stands in for IndexedDB, which Node lacks (the
// headless-browser set uses the real one). Keys come back after a reopen,
// the host refuses to connect until they are flushed, a lost wrapping key or
// a swapped blob is lost state, the wrapping key gives up no bytes, a name
// changed during a flush stays unflushed, a broken randomness source is
// refused, and ksWrap overwrites its plaintext copy.
//
// usage: node runtime-wasm/tests/keystore.mjs <dir of the testing bindings>

import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { join, resolve } from "node:path";

import { ksNewKey, ksWrap } from "../js/keystore.js";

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
// A stored wrapping key this keystore never makes is refused, not used.
for (const kind of ["extractable_key", "wrong_algorithm", "wrong_usages"]) {
  assert.match(
    await wasm.keystoreDamaged(fresh(), true, kind),
    /the stored wrapping key isn't one this keystore makes/,
    kind,
  );
}

// Two opens of a new keystore at once (two tabs): one wrapping key is
// stored, and both use it.
assert.deepEqual(JSON.parse(await wasm.keystoreFirstKeyRace(fresh(), true)), {
  opened: true,
  kept_first: true,
  kept_second: true,
});

const refusals = JSON.parse(await wasm.keystoreRefusals(fresh(), true));
assert.match(refusals.human, /keeps no "human_identity"/);
assert.equal(refusals.exportable, false);
assert.match(refusals.after_close, /closed/);

// A deleted secret is said to be gone only once its record is: a worker that
// ends before that has it again, and is told so when it deletes it again.
const unwritten = "keystore: the deletion isn't written yet";
assert.deepEqual(JSON.parse(await wasm.keystoreDeletes(fresh(), true)), {
  answers: [unwritten, unwritten, false],
  hidden: true,
  other: true,
  kept: true,
  last: unwritten,
  gone: true,
});

// A keystore closed while it writes loses nothing that was durable.
assert.deepEqual(JSON.parse(await wasm.keystoreCloseDuringFlush(fresh(), true)), {
  failed: true,
  kept: ["db_key_first", "db_key_second", "identity", "invite/a"],
});

// A name changed while a flush writes it stays unflushed, and the next
// flush writes the newer value.
assert.deepEqual(JSON.parse(await wasm.keystoreFlushRace(fresh(), true)), {
  dirty_after_first: true,
  dirty_after_second: false,
  kept_newer: true,
});

// A broken randomness source: no key is made. Each fake breaks one of the
// check's conditions alone.
const real = globalThis.crypto.getRandomValues.bind(globalThis.crypto);
const broken = {
  // Returns without filling: every draw all zeros, and the two equal.
  "no-op": () => (array) => array,
  // Fills every draw the same way: equal, but not zeros.
  constant: () => (array) => array.fill(0x5a),
  // Leaves the first draw all zeros and fills the rest: not equal.
  "zeros once": () => {
    let calls = 0;
    return (array) => (calls++ === 0 ? array : real(array));
  },
};
for (const [what, fake] of Object.entries(broken)) {
  globalThis.crypto.getRandomValues = fake();
  try {
    await assert.rejects(
      wasm.keystoreRoundTrip(fresh(), true),
      /randomness source is broken/,
      `${what}: not refused`,
    );
  } finally {
    globalThis.crypto.getRandomValues = real;
  }
}

// ksWrap overwrites the plaintext copy it was given, whether it wraps it or
// fails to.
const plain = Uint8Array.from(real(new Uint8Array(32)));
assert.ok(plain.some((b) => b !== 0));
await ksWrap(await ksNewKey(), "db_key", plain);
assert.ok(plain.every((b) => b === 0), "ksWrap left its copy");
const failing = Uint8Array.from(real(new Uint8Array(32)));
await assert.rejects(ksWrap(null, "db_key", failing));
assert.ok(failing.every((b) => b === 0), "ksWrap left its copy after a failure");
console.log("keystore: keys are wrapped, kept, refused and checked as they should be");
