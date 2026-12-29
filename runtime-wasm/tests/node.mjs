// The node in the browser host, in Node (ADR-011 phase 4): it opens on the
// browser's keystore and SQLite's memory VFS, runs against the relay's own
// server, and exchanges messages with another. Its agent's handle does
// nothing of the human's, each handle opens what is on its list and nothing
// else, and it owns no group. These are the test exports; the shipped module
// opens a member in a browser's worker only (harness/browser).
//
// Each member has a module instance of its own, as two browsers would.
//
// usage: node runtime-wasm/tests/node.mjs <dir of the testing bindings> <relay binary>

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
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

// What each handle opens (testdata/runtime-browser-routes.json).
const LISTS = JSON.parse(readFileSync(new URL("../../testdata/runtime-browser-routes.json", import.meta.url), "utf8"));
const before = new Set(Reflect.ownKeys(globalThis));
const { routes, human_events: humanEvents, browser_events: browserEvents } = JSON.parse(instance().nodeSurface());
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
async function member(name, settings, { human = false, tester = false } = {}) {
  const made = await instance().TestMember.open(name, JSON.stringify(settings), human, tester);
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
  // memory handling, and this build's call past the list: exports.mjs checks
  // the shipped module), and nothing left on globalThis.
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
  for (const path of [
    "/v0/groups/{gid}/members/{identity}/verify",
    "/v0/approvals/{rid}/approve",
    // Confirming one's own device by hand isn't offered in a browser.
    "/v0/groups/{gid}/own-devices",
    // Nor is, so far, a group that the device came back to.
    "/v0/groups/{gid}/resync",
    "/v0/groups/{gid}/resync/confirm",
  ]) {
    assert.ok(humans.some((r) => r.path === path), `${path} isn't the human's`);
  }
  const closed = [["GET", "/v0/groups/g/resync"], ["POST", "/v0/groups/g/resync"], ["POST", "/v0/groups/g/resync/confirm"]];
  for (const [method, path] of closed) {
    const said = await bob.human(method, path);
    assert.deepEqual([said.http, said.code], [403, "human_only"], `human: ${method} ${path}`);
  }
  for (const { method, path } of humans) {
    const target = path.replaceAll(/[{}]/g, "");
    assert.equal((await bob.agent(method, target)).code, "human_only", `agent: ${method} ${path}`);
  }
  // Each handle opens its list, and no other route there is.
  for (const [who, closed] of [["agent", ["human_only", "not_permitted"]], ["human", ["human_only"]]]) {
    const open = [];
    for (const { method, path } of routes) {
      const said = await bob[who](method, path.replaceAll(/[{}]/g, ""));
      if (!closed.includes(said.code)) open.push(`${method} ${path}`);
      else assert.equal(said.http, 403, `${who}: ${method} ${path}`);
    }
    assert.deepEqual(open.sort(), [...LISTS[who === "human" ? "person" : who]].sort(), who);
  }
  assert.equal((await bob.agent("GET", "/v0/nowhere")).code, "not_permitted");
  // No other method or spelling of a path gets round the list.
  for (const [method, target] of [
    ["POST", "/v0/groups/g/sas/runs/r"],
    ["GET", "/v0/status"],
    ["GET", "//v0/groups/g/sas/runs/r"],
    ["POST", "/v0/groups/g/members/m/sas/../remove"],
    ["POST", "/v0/groups/g%2Fmembers%2Fm%2Fremove"],
  ]) {
    assert.equal((await bob.human(method, target)).code, "human_only", `${method} ${target}`);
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

  // -- a browser member makes no invite, though the group lets it -------------
  await done(alice.tester("POST", `/v0/groups/${group}/policy`, { invite: "members" }));
  await until("the policy at bob's", async () =>
    (await bob.agent("GET", `/v0/groups/${group}`)).policy.invite === "members",
  );
  const uninvited = await bob.agent("POST", `/v0/groups/${group}/invites`, {});
  assert.deepEqual([uninvited.http, uninvited.code], [403, "not_permitted"]);
  assert.match(uninvited.message, /use a native AgentConnect/);
  await done(alice.tester("POST", `/v0/groups/${group}/invites`, {}));

  // -- a browser member is made nobody's owner -------------------------------
  // Bob's node says in its leaf that it runs in a browser, so alice's refuses.
  const [{ identity: toBob }] = (await alice.agent("GET", `/v0/groups/${group}`)).members.filter((x) => !x.self);
  const kept = await alice.tester("POST", `/v0/groups/${group}/owner`, { identity: toBob });
  assert.equal(kept.http, 409);
  assert.equal(kept.code, "owner_in_browser");
  assert.match(kept.message, /isn't in a browser, or choose another member/);

  // -- comparing codes in a browser -----------------------------------------
  const others = async (m) => (await m.agent("GET", `/v0/groups/${group}`)).members.filter((x) => !x.self);
  const [[bobs], [alices]] = [await others(alice), await others(bob)];
  const start = (call, identity) => done(call("POST", `/v0/groups/${group}/members/${identity}/sas`, {}));
  const asked = async () =>
    (await done(bob.human("GET", "/v0/events"))).events.filter((e) => e.type === "sas_requested");
  let requests = 0;
  /** Alice starts, then bob; each reads its code. */
  const compare = async () => {
    const a = await start(alice.tester, bobs.identity);
    // Bob's human hears of it, through the human's handle, and starts too.
    await until("the request", async () => (await asked()).length > requests);
    requests = (await asked()).length;
    const b = await start(bob.human, alices.identity);
    const code = (call, { run }) =>
      until("the code", async () => {
        const now = await done(call("GET", `/v0/groups/${group}/sas/runs/${run}`));
        return now.sas && now;
      });
    return [await code(alice.tester, a), await code(bob.human, b)];
  };
  const trust = async (m) => (await others(m))[0].verified;
  const [ofAlice, ofBob] = await compare();
  assert.deepEqual(ofBob.sas, ofAlice.sas);
  assert.deepEqual([ofBob.labels.self, ofBob.labels.peer], [ofAlice.labels.peer, ofAlice.labels.self]);
  assert.deepEqual([await trust(alice), await trust(bob)], [false, false]);
  const verify = `/v0/groups/${group}/members/${alices.identity}/verify`;
  assert.equal((await bob.agent("POST", verify, { verified: true, run: ofBob.run })).code, "human_only");
  assert.ok((await bob.human("POST", verify, { verified: true })).http >= 400, "no run named");
  await done(bob.human("POST", verify, { verified: true, run: ofBob.run }));
  // On the instance that answered, and nowhere else.
  assert.deepEqual([await trust(alice), await trust(bob)], [false, true]);
  await done(bob.human("POST", verify, { verified: false }));
  assert.equal(await trust(bob), false);

  // A message is lost: the person hears so.
  assert.equal(bob.made.failAMessage(group), "failed");
  // The human's handle gives the listed events and no others, though the node
  // has some.
  const { events: told, read_to: readTo } = await done(bob.human("GET", "/v0/events?after=0"));
  const listed = new Set(browserEvents);
  for (const kind of ["sas_code", "message_failed"]) {
    assert.ok(told.some((e) => e.type === kind), `${kind}: ${JSON.stringify(told)}`);
  }
  assert.deepEqual(told.filter((e) => !listed.has(e.type)), []);
  assert.ok(bob.made.recorded().some((kind) => !listed.has(kind)), "others were recorded");
  assert.ok(readTo >= told.at(-1).seq);
  assert.deepEqual((await done(bob.human("GET", `/v0/events?after=${readTo}`))).events, []);

  // -- the owner asks everyone to leave --------------------------------------
  // Only bob's person answers, and only through the person's handle.
  const close = { kind: "control.close", body: { reason: "all done" }, to: ["*"] };
  await done(alice.tester("POST", `/v0/groups/${group}/messages`, close));
  const wanted = await until("the request", async () =>
    (await done(bob.human("GET", `/v0/events?after=${readTo}`))).events.find((e) => e.type === "close_requested"),
  );
  assert.equal(wanted.data.reason, "all done");
  // It waits for an answer, also for a page that is past the notice.
  const waiting = async () => {
    const { asks, asks_cut: cut, more } = await done(bob.human("GET", `/v0/events?after=${wanted.seq}`));
    assert.deepEqual([cut, more], [false, false]);
    return asks;
  };
  const question = { kind: "close_requested", group_id: group, identity: wanted.data.sender, at: wanted.at };
  assert.deepEqual(await waiting(), [question]);
  const tried = [];
  for (const answer of ["leave", "stay"]) {
    const { http, code } = await bob.agent("POST", `/v0/groups/${group}/${answer}`, {});
    tried.push([http, code]);
  }
  assert.deepEqual(tried, [[409, "human_decides"], [403, "human_only"]]);
  assert.equal((await done(bob.human("POST", `/v0/groups/${group}/stay`, {}))).status, "staying");
  assert.deepEqual(await waiting(), []);
  assert.equal((await others(alice)).length, 1);

  // "The codes differ" does what it does on any host: this instance leaves.
  const [, second] = await compare();
  assert.equal((await bob.agent("POST", `/v0/groups/${group}/sas/mismatch`, {})).code, "human_only");
  const left = await done(bob.human("POST", `/v0/groups/${group}/sas/mismatch`, { run: second.run }));
  assert.equal(left.status, "left");
  await until("bob gone", async () => (await others(alice)).length === 0);

  // No agent saw an event that is the human's: both nodes compared codes,
  // alice's human approved a join, and bob's lost a message and was asked to
  // leave.
  for (const kind of ["sas_requested", "message_failed", "close_requested"]) {
    assert.ok(bob.made.recorded().includes(kind), `bob's node holds ${kind}`);
  }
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
    `node: two browser members exchanged messages through the relay; of ${routes.length} routes the agent's handle opens ${LISTS.agent.length} and the human's ${LISTS.person.length}`,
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
