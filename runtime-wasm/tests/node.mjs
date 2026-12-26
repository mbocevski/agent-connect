// The node in the browser build, in Node (ADR-011 phase 4): it opens on the
// browser's keystore and SQLite's memory VFS, takes nobody for the human,
// and refuses a config that asks for what only a native host has. The
// shipped module opens no node yet: only these test exports do.
//
// usage: node runtime-wasm/tests/node.mjs <dir of the testing bindings>

import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { join, resolve } from "node:path";

const [given] = process.argv.slice(2);
assert.ok(given, "usage: node.mjs <bindings dir>");
// Against the working directory, as smoke.mjs does.
const dir = resolve(given);
const wasm = createRequire(import.meta.url)(join(dir, "agentconnect_runtime_wasm.js"));
let n = 0;
const fresh = () => `node-test-${n++}`;

const routes = JSON.parse(await wasm.nodeAdmission(fresh()));
const human = routes.filter((r) => r.human).map((r) => r.route);
// The table is read: the short code, the approvals and the removals are in it.
for (const route of [
  "POST /v0/groups/{gid}/members/{identity}/verify",
  "POST /v0/approvals/{rid}/approve",
  "POST /v0/groups/{gid}/members/{identity}/remove",
]) {
  assert.ok(human.includes(route), `${route} isn't the human's`);
}
for (const r of routes) {
  assert.equal(r.agent, r.human ? "human_only" : null, r.route);
  assert.equal(r.other, "auth_failed", r.route);
  assert.equal(r.none, "auth_failed", r.route);
}

const opens = (extra) => wasm.nodeOpens(fresh(), JSON.stringify(extra));
assert.equal(await opens({}), "opened");
assert.match(await opens({ a2a: { card_keys_file: "keys.json" } }), /`a2a.card_keys_file` isn't supported here/);
assert.match(
  await opens({
    isolation: { enabled: true, group: "agents", agent_users: ["agent"], human_users: ["human"], agent_dir: "/agents" },
  }),
  /`isolation.enabled` isn't supported here/,
);
console.log(`node: opened in the browser build; ${human.length} routes reserved for the human refuse everyone`);
