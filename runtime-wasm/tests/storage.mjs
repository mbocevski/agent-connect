// The browser storage in Node (ADR-011 phase 4a), over SQLite's memory VFS
// (the headless-browser set runs it on OPFS): the daemon database is made
// and prepared as natively, kept across a reopen, a wrong key and a file at
// a newer version are refused, the host opens no storage while the keystore
// has unflushed writes, and a randomness source broken after the keystore
// opened is refused before a file opens, and the MLS store's migrations run.
//
// usage: node runtime-wasm/tests/storage.mjs <dir of the testing bindings>

import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { join, resolve } from "node:path";

const [given] = process.argv.slice(2);
assert.ok(given, "usage: storage.mjs <bindings dir>");
// Against the working directory, as smoke.mjs does.
const dir = resolve(given);
const wasm = createRequire(import.meta.url)(join(dir, "agentconnect_runtime_wasm.js"));
let n = 0;
const fresh = () => `storage-test-${n++}`;

// The daemon database's schema version (`SCHEMA_VERSION`, TESTING.md).
const version = 10;
assert.deepEqual(JSON.parse(await wasm.storageMemory(fresh())), {
  version,
  kept: true,
  wrong_key: "the database key doesn't open this file",
  newer:
    `the database was written by a newer AgentConnect (database schema ${version + 1}; ` +
    `this version knows ${version}): ` +
    "run the newer version. A copy of the data directory from " +
    "before the upgrade can be restored only if the newer version has sent and " +
    "received nothing and no group has changed since",
  left_at: version + 1,
  still_kept: true,
});

const gate = JSON.parse(await wasm.storageGate(fresh()));
assert.match(gate.before, /unflushed/);
// Flushed, the host goes on to the files (which this test's VFS refuses).
assert.match(gate.after, /no file manager here/);

assert.match(await wasm.storageRandomness(fresh(), true), /randomness source is broken/);

// OpenMLS's migrations, which a new MLS store runs, read the time: in
// WebAssembly that needs the browser's clock (time's wasm-bindgen feature).
assert.equal(wasm.mlsStoreMigrates(), "migrated");

// A rollback never leaves the schema unreadable. Without the drop of the
// cached pages about one in 5,000 does, so a run of this many rarely passes.
assert.equal(wasm.storageRollbacks(fresh(), 20_000) ?? null, null);

// Node has no storage manager: nothing is persistent there.
assert.equal(await wasm.storagePersisted(), false);

console.log("storage: the daemon database is made, kept and refused as it should be");
