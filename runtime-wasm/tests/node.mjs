// The node in the browser host, in Node (ADR-011 phase 4): it opens on the
// browser's keystore and SQLite's memory VFS, runs against the relay's own
// server, and exchanges messages with another. Its agent's handle does
// nothing of the human's, its human's handle refuses everything, and it owns
// no group. The shipped module opens no node yet: only these test exports do.
//
// Each member has a module instance of its own, as two browsers would.
//
// usage: node runtime-wasm/tests/node.mjs <dir of the testing bindings> <relay binary>

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { createInterface } from "node:readline";

const [given, relayBinary] = process.argv.slice(2);
assert.ok(given && relayBinary, "usage: node.mjs <bindings dir> <relay binary>");
// Against the working directory, as smoke.mjs does.
const bindings = join(resolve(given), "agentconnect_runtime_wasm.js");
const require = createRequire(import.meta.url);

/** A module instance no other member shares. */
function instance() {
  delete require.cache[require.resolve(bindings)];
  return require(bindings);
}

const before = new Set(Reflect.ownKeys(globalThis));
const { routes, human_events: humanEvents } = JSON.parse(instance().nodeSurface());
const seen = []; // every event the agents' streams gave

/** What `f` answers once it answers anything but nothing. */
async function until(what, f) {
  const deadline = Date.now() + 30_000;
  while (Date.now() < deadline) {
    const found = await f();
    if (found) return found;
    await new Promise((r) => setTimeout(r, 20));
  }
  throw new Error(`timed out: ${what}`);
}

/** The answer of a call that must succeed. */
async function done(call) {
  const said = await call;
  assert.ok(said.http < 300, JSON.stringify(said));
  return said;
}

/** A member: `agent` and `human` call as the two handles do, `tester` as a test's human. */
async function member(name, settings, { human = false, tester = false, joins = true } = {}) {
  const made = await instance().TestMember.open(name, JSON.stringify(settings), human, tester, joins);
  const through = (call) => async (method, path, body) => {
    const { status, body: said } = JSON.parse(await call(method, path, body ? JSON.stringify(body) : ""));
    return { ...said, http: status };
  };
  const agentHandle = made.takeAgent();
  const humanHandle = made.takeHuman();
  const agent = through((...a) => agentHandle.call(...a));
  let after = 0;
  return {
    made,
    agentHandle,
    humanHandle,
    agent,
    human: humanHandle && through((...a) => humanHandle.call(...a)),
    tester: through((...a) => made.asTestHuman(...a)),
    /** The text of the next message for this member. */
    async next() {
      const got = await until(`a message for ${name}`, async () => {
        const batch = await agent("GET", "/v0/deliveries");
        return batch.deliveries.length ? batch : undefined;
      });
      const ids = got.deliveries.map((d) => d.delivery_id);
      assert.equal((await agent("POST", "/v0/deliveries/ack", { lease: got.lease, ids })).http, 200);
      return JSON.stringify(got.deliveries);
    },
    /** Read the agent's event stream to its end. */
    async events() {
      for (;;) {
        const { events } = await agent("GET", `/v0/events?after=${after}`);
        if (!events.length) return;
        seen.push(...events);
        after = events.at(-1).seq;
      }
    },
  };
}

const scratch = mkdtempSync(join(tmpdir(), "ac-node-"));
// A free port, taken and let go: the relay has to know its own address.
const probe = createServer();
probe.listen(0, "127.0.0.1");
await once(probe, "listening");
const address = `127.0.0.1:${probe.address().port}`;
probe.close();
await once(probe, "close");
const relay = spawn(resolve(relayBinary), [], {
  env: {
    ...process.env,
    AC_RELAY_ADDR: address,
    AC_RELAY_HOST: address,
    AC_RELAY_DB: join(scratch, "relay.db"),
    AC_RELAY_METRICS_ADDR: "127.0.0.1:0",
    RUST_LOG: "info",
    NO_COLOR: "1",
  },
  stdio: ["ignore", "pipe", "inherit"],
});

try {
  await new Promise((ok, no) => {
    relay.once("exit", (code) => no(new Error(`the relay ended (${code})`)));
    createInterface({ input: relay.stdout }).on("line", (l) => l.includes("relay listening") && ok());
  });
  const relayed = { relay: { url: `ws://${address}` } };

  // -- what a browser member doesn't have is refused, not ignored ---------
  let n = 0; // each a member of its own: some are refused with their keys made
  for (const [extra, setting] of [
    [{ isolation: { enabled: true } }, "isolation"],
    [{ a2a: { card_keys_file: "keys.json" } }, "a2a"],
    [{ api: { tcp_port: 1 } }, "api"],
    [{ directory: [] }, "directory"],
    [{ listing: {} }, "listing"],
    [{ knock: {} }, "knock"],
    [{ daemon: { keystore: "file" } }, "daemon.keystore"],
    [{ policy: { auto_approve: true } }, "policy.auto_approve"],
    // Nobody could approve what these hold: it would be lost, unseen.
    [{ policy: { require_approval: "inbound" } }, "policy.require_approval"],
    [{ policy: { require_approval: "outbound" } }, "policy.require_approval"],
    [{ policy: { require_approval: "both" } }, "policy.require_approval"],
    // A misspelt setting is told, not left at its default.
    [{ policy: { files_allowed: false } }, "policy.files_allowed"],
  ]) {
    await assert.rejects(member(`refused-${n++}`, { ...relayed, ...extra }), (e) => {
      assert.ok(e.message.startsWith(`\`${setting}\` isn't`), e.message);
      return true;
    });
  }

  const alice = await member("alice", relayed, { tester: true });
  // Bob gives the policy's settings that he has, one of each kind.
  const policy = { require_approval: "off", auto_approve: false, allow_files: false, audit_retention_days: 7 };
  const settings = { ...relayed, daemon: { display_name: "bob" }, policy };
  const bob = await member("bob", settings, { human: true });

  // -- the handles ---------------------------------------------------------
  // The human's comes only when asked for, from the open, and once.
  assert.equal(alice.humanHandle, undefined);
  assert.ok(bob.humanHandle);
  assert.equal(bob.made.takeHuman(), undefined);
  assert.match(await bob.made.again(), /has opened its node already/);
  // Nothing on the agent's handle but its call (and the bindings' own
  // memory handling), and nothing left on globalThis.
  const keys = new Set();
  for (let o = bob.agentHandle; o !== Object.prototype; o = Object.getPrototypeOf(o)) {
    for (const key of Reflect.ownKeys(o)) {
      keys.add(key);
      const value = Reflect.get(o, key, bob.agentHandle);
      assert.ok(["function", "number"].includes(typeof value), `${String(key)} is a ${typeof value}`);
    }
  }
  assert.deepEqual(
    // Known by what it is: how it prints depends on the Node version.
    [...keys].filter((k) => k !== Symbol.dispose && !String(k).startsWith("__")).map(String).sort(),
    ["call", "constructor", "free"],
  );
  assert.deepEqual(Reflect.ownKeys(globalThis).filter((k) => !before.has(k)), []);

  // Every route of the human's, through both handles.
  const humans = routes.filter((r) => r.human);
  for (const path of ["/v0/groups/{gid}/members/{identity}/verify", "/v0/approvals/{rid}/approve"]) {
    assert.ok(humans.some((r) => r.path === path), `${path} isn't the human's`);
  }
  for (const { method, path } of humans) {
    const target = path.replaceAll(/[{}]/g, "");
    assert.equal((await bob.agent(method, target)).code, "human_only", `agent: ${method} ${path}`);
  }
  for (const { method, path } of routes) {
    const said = await bob.human(method, path.replaceAll(/[{}]/g, ""));
    assert.equal(said.http, 403, `human: ${method} ${path}`);
    assert.equal(said.code, "human_only", `human: ${method} ${path}`);
  }
  // A handle can't be told who is calling.
  const { http } = await bob.agent("GET", "/v0/status?caller=human&token=human");
  assert.ok([200, 400].includes(http));
  // A browser member owns no group.
  const refused = await bob.agent("POST", "/v0/groups", { name: "Mine" });
  assert.equal(refused.http, 403);
  assert.equal(refused.code, "not_permitted");
  assert.deepEqual((await bob.agent("GET", "/v0/groups")).groups, []);

  // -- a message each way ---------------------------------------------------
  for (const m of [alice, bob]) {
    await until("connected", async () => (await m.agent("GET", "/v0/status")).relay.connected);
  }
  const { group_id: group } = await done(alice.tester("POST", "/v0/groups", { name: "Ops" }));
  const { url } = await done(alice.tester("POST", `/v0/groups/${group}/invites`, {}));
  // The shipped keystore takes no join's secret, as it couldn't make it
  // durable first: the invite isn't accepted, and nobody asks to join.
  const carol = await member("carol", relayed, { joins: false });
  await until("connected", async () => (await carol.agent("GET", "/v0/status")).relay.connected);
  assert.ok((await carol.agent("POST", "/v0/invites/accept", { url })).http >= 400);
  await carol.made.stop();
  await done(bob.agent("POST", "/v0/invites/accept", { url }));
  const request = await until("the join request", async () => {
    const waiting = await alice.tester("GET", "/v0/approvals");
    return Object.values(waiting).find((v) => Array.isArray(v) && v.length)?.[0];
  });
  assert.equal(request.display_name, "bob");
  await done(alice.tester("POST", `/v0/approvals/${request.request_id}/approve`, {}));
  await until("bob joined", async () =>
    (await bob.agent("GET", "/v0/groups")).groups.some((g) => g.status === "active"),
  );
  await done(alice.agent("POST", `/v0/groups/${group}/messages`, { text: "hello bob" }));
  assert.match(await bob.next(), /hello bob/);
  await done(bob.agent("POST", `/v0/groups/${group}/messages`, { text: "hello alice" }));
  assert.match(await alice.next(), /hello alice/);

  // -- comparing codes with a browser member --------------------------------
  const others = async (m) => (await m.agent("GET", `/v0/groups/${group}`)).members.filter((x) => !x.self);
  const [{ identity }] = await others(alice);
  const run = await done(alice.tester("POST", `/v0/groups/${group}/members/${identity}/sas`, {}));
  // A message sent after the commitment: once it is here, so is that.
  await done(alice.agent("POST", `/v0/groups/${group}/messages`, { text: "after it" }));
  assert.match(await bob.next(), /after it/);
  const now = await alice.tester("GET", `/v0/groups/${group}/sas/runs/${run.run}`);
  assert.notEqual(now.state, "done");
  assert.ok(!now.code, "no code");
  for (const m of [alice, bob]) {
    const [other] = await others(m);
    assert.equal(other.verified, false);
    assert.equal(other.trust, "unverified");
  }

  // No agent saw an event that is the human's: bob's node was just asked to
  // compare codes, and alice's human approved a join.
  assert.ok(bob.made.recorded().includes("sas_requested"), "bob's node holds the request");
  await alice.events();
  await bob.events();
  const kinds = new Set(seen.map((e) => e.kind ?? e.event ?? e.type));
  assert.ok(kinds.has("joined") || kinds.has("member_joined"), [...kinds].join());
  assert.deepEqual([...kinds].filter((k) => humanEvents.includes(k)), []);

  // -- stopped, a handle refuses ---------------------------------------------
  await alice.made.stop();
  await bob.made.stop();
  assert.ok((await bob.agent("GET", "/v0/groups")).http >= 500);
  console.log(
    `node: two browser members exchanged messages through the relay; ${humans.length} routes of the human's refused on both handles`,
  );
} finally {
  relay.removeAllListeners("exit");
  if (relay.exitCode === null) {
    relay.kill();
    await once(relay, "exit"); // it writes there until then
  }
  rmSync(scratch, { recursive: true, force: true });
}
process.exit(0);
