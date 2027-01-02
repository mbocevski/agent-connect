// A member's life as an application sees it (dist/index.js), with made-up
// workers and a made-up time.

import assert from "node:assert/strict";
import { beforeEach, mock, test } from "node:test";

import { DELAYS_MS, HELP, SLOW_MS } from "../../../runtime-wasm/js/supervisor.js";
import { AgentConnectError, openMember } from "../dist/index.js";

const ME = `ac:v0:${"m".repeat(43)}`;
const ok = (body) => ({ status: 200, body });
const settled = () => new Promise((done) => setImmediate(done));

let workers, online, identity, hangs, broken, closing, routes, happened, purged;

// A worker that opens at once and answers what the package asks.
class Worker extends EventTarget {
  calls = [];
  ended = false;
  constructor(url, options) {
    super();
    if (broken) throw new Error("no worker");
    [this.url, this.options] = [url, options];
    workers.push(this);
  }
  say(...data) {
    if (!this.ended) this.dispatchEvent(new MessageEvent("message", { data }));
  }
  postMessage([id, name, args]) {
    if (id === "end") return void setTimeout(() => this.say("gone"), closing);
    this.calls.push([name, ...args]);
    this.last = id;
    if (hangs === name) return;
    const said = {
      open: identity,
      status: { status: 200, body: { relay: { connected: online } } },
      stop: undefined,
      events: ok({
        events: happened.filter(({ seq }) => seq > args[0]).slice(0, 200),
        gap: args[0] < purged,
        oldest_available: purged + 1,
      }),
      ...routes,
    }[name];
    queueMicrotask(() => this.say(id, true, said));
  }
  terminate() {
    this.ended = true;
  }
  names() {
    return this.calls.map(([name]) => name);
  }
}

beforeEach(() => {
  [workers, online, identity, hangs, broken, closing] = [[], false, ME, undefined, false, 0];
  [routes, happened, purged] = [{}, [], 0];
  globalThis.Worker = Worker;
  mock.timers.reset();
  mock.timers.enable({ apis: ["setTimeout"] });
});

const OPTIONS = { relay: "wss://relay.example.org", name: "main", displayName: "Ada" };

function opening(more = {}) {
  const told = [];
  const member = openMember({ ...OPTIONS, onState: (state) => told.push(state), ...more });
  member.catch(() => {});
  return { member, told };
}
async function opened(more) {
  const { member, told } = opening(more);
  workers[0].say("ready");
  await settled();
  return { member: await member, told, worker: workers[0] };
}
const after = async (ms) => {
  mock.timers.tick(ms);
  await settled();
};
const refused = (promise, code) =>
  assert.rejects(promise, (e) => e instanceof AgentConnectError && e.name === "AgentConnectError" && e.code === code);

test("it opens the member in a worker of its own", async () => {
  const { member, told, worker } = await opened();
  assert.equal(member.identity, ME);
  assert.match(String(worker.url), /\/dist\/worker\.js$/);
  assert.deepEqual(worker.options, { type: "module" });
  assert.deepEqual(worker.calls[0], [
    "open",
    "main",
    { relay: { url: "wss://relay.example.org" }, daemon: { display_name: "Ada" } },
    false,
    undefined,
  ]);
  assert.deepEqual(told.map((t) => t.state), ["starting", "running"]);
  assert.equal(told[1].connected, false);
});

test("it tells when the relay is reached and when it is lost, once each", async () => {
  const { told } = await opened();
  await after(5000);
  assert.equal(told.length, 2);
  online = true;
  await after(5000);
  await after(5000);
  online = false;
  await after(5000);
  assert.deepEqual(told.slice(1).map((t) => [t.state, t.connected]), [
    ["running", false],
    ["running", true],
    ["running", false],
  ]);
});

test("a member whose worker ends goes on in a new one", async () => {
  const { member, told, worker } = await opened();
  worker.say("ended", "panicked");
  assert.deepEqual(told.at(-1), { state: "restarting", reason: "panicked", inMs: DELAYS_MS[0] });
  await after(DELAYS_MS[0]);
  workers[1].say("ready");
  await settled();
  assert.equal(told.at(-1).state, "running");
  assert.equal(member.identity, ME);
  const asked = worker.calls.length;
  await after(60_000);
  assert.equal(worker.calls.length, asked, "the old worker is asked nothing more");
});

test("it gives up with a reason and what helps, and goes on when asked", async () => {
  const { member, told, worker } = await opened();
  worker.say("ended", "lost");
  assert.deepEqual(told.at(-1), { state: "gave_up", reason: "lost", help: HELP.lost });
  await after(600_000);
  assert.equal(workers.length, 1);
  member.restart();
  assert.deepEqual(told.at(-1), { state: "starting", help: null });
  workers[1].say("ready");
  await settled();
  assert.equal(told.at(-1).state, "running");
});

test("a start that takes long says so and goes on", async () => {
  const { member, told } = opening();
  await after(SLOW_MS);
  assert.deepEqual(told.at(-1), { state: "starting", help: HELP.slow });
  workers[0].say("ready");
  assert.equal((await member).identity, ME);
});

test("a member that can't be opened is an error with what helps, and nothing is left", async () => {
  const { member, told } = opening();
  workers[0].say("ended", "settings");
  await refused(member, "settings");
  await assert.rejects(member, { message: HELP.settings });
  assert.equal(told.at(-1).state, "gave_up");
  await after(600_000);
  assert.ok(workers[0].ended);
  assert.equal(workers.length, 1);
});

test("a first start is tried again before it is an error", async () => {
  const { member, told } = opening();
  workers[0].say("ended", "held");
  assert.equal(told.at(-1).reason, "held");
  await after(DELAYS_MS[0]);
  workers[1].say("ready");
  assert.equal((await member).identity, ME);
});

test("where no worker can be made, it is an error", async () => {
  broken = true;
  await refused(openMember(OPTIONS), "worker");
});

const ofOpen = (worker) => worker.calls.find(([name]) => name === "open");

test("each start names the member that the first one opened", async () => {
  const { member, told, worker } = await opened();
  assert.equal(ofOpen(worker)[4], undefined, "the application named none");
  worker.say("ended", "panicked");
  await after(DELAYS_MS[0]);
  workers[1].say("ready");
  await settled();
  assert.equal(ofOpen(workers[1])[4], ME);
  // The browser deleted everything meanwhile.
  workers[1].say("ended", "gone");
  assert.deepEqual(told.at(-1), { state: "gave_up", reason: "gone", help: HELP.gone });
  await after(600_000);
  assert.equal(workers.length, 2);
  assert.equal(member.identity, ME);
});

test("an identity that the application remembers is the one that is opened", async () => {
  const { worker } = await opened({ identity: ME });
  assert.equal(ofOpen(worker)[4], ME);
  for (const why of ["gone", "another"]) {
    const { member } = opening({ identity: ME });
    workers.at(-1).say("ended", why);
    await refused(member, why);
  }
  assert.equal(workers.length, 3, "trying again changes nothing");
});

test("a member that isn't the one that was named is never taken for it", async () => {
  const other = `ac:v0:${"o".repeat(43)}`;
  identity = other;
  const first = opening({ identity: ME });
  workers[0].say("ready");
  await refused(first.member, "another");
  await after(0);
  assert.ok(workers[0].ended);

  identity = ME;
  const { member, told } = opening();
  workers[1].say("ready");
  const it = await member;
  workers[1].say("ended", "panicked");
  identity = other;
  await after(DELAYS_MS[0]);
  workers[2].say("ready");
  await settled();
  assert.deepEqual([told.at(-1).state, told.at(-1).reason], ["gave_up", "another"]);
  assert.equal(it.identity, ME);
  await after(0);
  assert.ok(workers[2].ended);
});

test("each option is read once, wherever it comes from", async () => {
  const reads = {};
  class Options {}
  for (const [name, value] of Object.entries({ ...OPTIONS, identity: ME })) {
    Object.defineProperty(Options.prototype, name, {
      get: () => ((reads[name] = (reads[name] ?? 0) + 1) === 1 ? value : undefined),
    });
  }
  const member = openMember(new Options());
  workers[0].say("ready");
  assert.equal((await member).identity, ME);
  assert.deepEqual(ofOpen(workers[0]).slice(1), [
    "main",
    { relay: { url: "wss://relay.example.org" }, daemon: { display_name: "Ada" } },
    false,
    ME,
  ]);
  assert.deepEqual(reads, { relay: 1, name: 1, displayName: 1, identity: 1 });
  await refused(openMember({ __proto__: { identity: undefined }, ...OPTIONS }), "bad_request");
});

test("an identity that got lost on the way is no wish for a new member", async () => {
  for (const wrong of [undefined, null, "", "main", ME.slice(0, -1), `${ME}\n`, [ME], { toString: () => ME }]) {
    await refused(openMember({ ...OPTIONS, identity: wrong }), "bad_request");
  }
  assert.equal(workers.length, 0);
});

test("the browser is asked once to keep what is stored, when the member is open", async () => {
  let asked = 0;
  const cases = [
    [{ persist: async () => (asked++, true) }, true],
    [{ persist: async () => (asked++, false) }, false],
    [{ persist: async () => { throw new Error("no"); } }, null],
    [{ persist: () => { throw new Error("no"); } }, null],
    [{}, null],
    [undefined, null],
  ];
  try {
    for (const [storage, kept] of cases) {
      Object.defineProperty(globalThis.navigator, "storage", { value: storage, configurable: true });
      const { member } = opening();
      await settled();
      assert.equal(asked, 0, "not before it is open");
      workers.at(-1).say("ready");
      const it = await member;
      assert.equal(await it.persisted, kept);
      workers.at(-1).say("ended", "panicked");
      await after(DELAYS_MS[0]);
      workers.at(-1).say("ready");
      await settled();
      assert.equal(asked, kept === null ? 0 : 1);
      asked = 0;
    }
    // Firefox asks the person, who may take their time.
    Object.defineProperty(globalThis.navigator, "storage", { value: { persist: () => new Promise(() => {}) }, configurable: true });
    const { member } = opening();
    workers.at(-1).say("ready");
    assert.equal((await member).identity, ME);
  } finally {
    delete globalThis.navigator.storage;
  }
});

test("stop ends the member tidily and for good", async () => {
  const { member, told, worker } = await opened();
  const before = told.length;
  const [one, two] = [member.stop(), member.stop()];
  await settled();
  await after(0);
  await Promise.all([one, two]);
  assert.equal(worker.names().filter((name) => name === "stop").length, 1);
  await settled();
  assert.ok(worker.ended);
  member.restart();
  await after(600_000);
  assert.equal(workers.length, 1);
  assert.equal(told.length, before);
});

test("nothing is asked any more once it is stopped, whatever was on its way", async () => {
  const { member, worker } = await opened();
  mock.timers.tick(5000);
  assert.equal(worker.names().at(-1), "status");
  const stopping = member.stop();
  await settled();
  await after(0);
  await stopping;
  const timers = mock.method(globalThis, "setTimeout");
  await after(60_000);
  assert.equal(timers.mock.callCount(), 0);
  timers.mock.restore();
});

test("stop is done only when the files are closed, during a restart too", async () => {
  closing = 500;
  for (const first of [(member) => member.restart(), () => {}]) {
    workers = [];
    const { member, worker } = await opened();
    first(member);
    let done = false;
    const stopping = member.stop().then(() => (done = true));
    await settled();
    await after(400);
    assert.deepEqual([done, worker.ended], [false, false]);
    await after(100);
    await stopping;
    assert.ok(worker.ended);
  }
});

test("a member that answers nothing isn't told as connected", async () => {
  online = true;
  const { told, worker } = await opened();
  await settled();
  assert.deepEqual([told.at(-1).connected, told.at(-1).answers], [true, true]);
  hangs = "status";
  await after(2000);
  const asked = worker.calls.length;
  await after(9000);
  assert.equal(told.at(-1).connected, true);
  await after(1000);
  const { state, connected, answers, help } = told.at(-1);
  assert.deepEqual([state, connected, answers], ["running", false, false]);
  assert.match(help, /start it again/);
  // Told once, and it isn't asked again and again.
  const before = told.length;
  await after(60_000);
  assert.deepEqual([told.length, worker.calls.length], [before, asked]);
  // It was only busy.
  hangs = undefined;
  worker.say(worker.last, true, { status: 200, body: { relay: { connected: true } } });
  await settled();
  assert.deepEqual([told.at(-1).connected, told.at(-1).answers], [true, true]);
  await after(2000);
  assert.equal(worker.calls.length, asked + 1);
});

test("stop ends a worker that doesn't answer", async () => {
  const { member, worker } = await opened();
  hangs = "stop";
  let done = false;
  const stopping = member.stop().then(() => (done = true));
  await after(1000);
  assert.equal(done, false);
  await after(60_000);
  await after(0);
  await stopping;
  assert.ok(worker.ended);
});

test("a member that is stopped as it waits for its next start doesn't start", async () => {
  const { member, worker } = await opened();
  worker.say("ended", "panicked");
  const stopping = member.stop();
  await after(0);
  await stopping;
  await after(600_000);
  assert.equal(workers.length, 1);
});

test("a misspelled or missing option is refused before anything starts", async () => {
  for (const wrong of [
    { onstate: () => {} },
    { name: undefined },
    { relay: new URL("wss://relay.example.org") },
    { displayName: 7 },
    { onState: "log" },
  ]) {
    await refused(openMember({ ...OPTIONS, ...wrong }), "bad_request");
  }
  await refused(openMember(), "bad_request");
  assert.equal(workers.length, 0);
});

test("an application whose onState fails doesn't stop the member", async () => {
  const thrown = [];
  const real = globalThis.reportError;
  globalThis.reportError = (e) => thrown.push(e.message);
  try {
    const { member } = await opened({ onState: () => { throw new Error("mine"); } });
    assert.equal(member.identity, ME);
  } finally {
    globalThis.reportError = real;
  }
  assert.deepEqual(thrown, ["mine", "mine"]);
});

// -- groups ---------------------------------------------------------------------

const ROW = { group_id: "g", status: "active", name: "Eve's", members: 2, out_of_sync: false, stale: true };
const INFO = {
  ...ROW,
  purpose: "to talk",
  paused: null,
  leaving: null,
  close_pending: false,
  policy: { require_verified: true },
  trust_state: { self: "unverified", members: 2 },
  members: [
    { identity: ME, fingerprint: "1234", short_id: "1234-0000-0000-0000", role: "owner", self: true, verified: false, display_name: "Ada", instances: [] },
    { identity: "ac:v0:other", fingerprint: "5678", short_id: "5678-0000-0000-0000", role: "new", self: false, verified: true, display_name: null, instances: [{ verified: true }, { verified: false }] },
  ],
};

test("groups say what others wrote under untrusted only", async () => {
  routes = { groups: ok({ groups: [ROW, { ...ROW, status: "something" }] }), group: ok(INFO) };
  const { member } = await opened();
  const [one, two] = await member.groups();
  assert.deepEqual(one, {
    id: "g",
    status: "active",
    members: 2,
    outOfSync: false,
    stale: true,
    untrusted: { name: "Eve's" },
  });
  assert.equal(two.status, "other");
  const info = await member.groupInfo("g");
  assert.deepEqual([info.members, info.needsComparison, info.paused, info.leaving, info.closeRequested], [2, true, null, false, false]);
  routes.group = ok({ ...INFO, close_pending: true, paused: { by: "ac:v0:other", reason: "peer-word", since: 1_740_000_000 } });
  const pausedInfo = await member.groupInfo("g");
  assert.equal(pausedInfo.closeRequested, true);
  assert.deepEqual(pausedInfo.paused, { by: "ac:v0:other", reason: "other", since: new Date(1_740_000_000_000) });
  assert.deepEqual(info.untrusted, { name: "Eve's", purpose: "to talk" });
  assert.deepEqual(info.people[1], {
    identity: "ac:v0:other",
    fingerprint: "5678",
    shortId: "5678-0000-0000-0000",
    role: "member",
    self: false,
    verified: true,
    verifiedNameRecorded: true,
    devices: { verified: 1, all: 2 },
    untrusted: { name: null, nameWhenVerified: null, lastKnownName: null, previousName: null },
  });
  routes.group = ok({
    ...INFO,
    members: [
      INFO.members[0],
      {
        ...INFO.members[1],
        display_name: "Marko",
        name_when_verified: "Priya",
        last_known_name: "Vera",
        previous_display_name: "Priya",
        verified_name_recorded: false,
      },
    ],
  });
  const renamed = await member.groupInfo("g");
  assert.deepEqual(renamed.people[1].untrusted, {
    name: "Marko",
    nameWhenVerified: "Priya",
    lastKnownName: "Vera",
    previousName: "Priya",
  });
  assert.equal(renamed.people[1].verifiedNameRecorded, false);
});

test("an invite is read and accepted", async () => {
  const meta = {
    group_name: "G",
    purpose: "",
    inviter_name: "Eve",
    expires_at: 1_800_000_000,
    uses_left: 1,
  };
  routes = {
    inspect: ok({ meta, warning: "the runtime's words", untrusted: true }),
    accept: ok({ invite_id: "i", status: "pending", meta }),
  };
  const { member, worker } = await opened();
  const invite = await member.inspectInvite("https://relay.example.org/i/x");
  assert.deepEqual(invite.untrusted, { groupName: "G", purpose: "", inviterName: "Eve" });
  assert.equal(invite.expiresAt.getTime(), 1_800_000_000_000);
  assert.deepEqual([invite.usesLeft, invite.members], [1, null]);
  assert.match(invite.warning, /new one/);
  assert.deepEqual(await member.acceptInvite("https://relay.example.org/i/x"), { inviteId: "i" });
  assert.deepEqual(worker.calls.at(-1), ["accept", "https://relay.example.org/i/x"]);
});

test("a message is sent, and says if it waits", async () => {
  const { member, worker } = await opened();
  for (const [status, stale, state] of [["queued", false, "queued"], ["queued", true, "waiting"], ["held", true, "held"]]) {
    routes = { send: ok({ msg_id: "m", status, stale }) };
    assert.deepEqual(await member.send("g", "hello", { replyTo: ["a"] }), { id: "m", state });
  }
  assert.deepEqual(worker.calls.at(-1), ["send", "g", "hello", { replyTo: ["a"] }]);
});

test("a member leaves, or hears that the person has to say so", async () => {
  const { member } = await opened();
  routes = { leave: ok({ status: "leaving" }) };
  assert.equal(await member.leave("g"), "leaving");
  routes = { leave: { status: 409, body: { code: "human_decides", message: "" } } };
  assert.equal(await member.leave("g"), "asks_person");
  routes = { leave: { status: 404, body: { code: "not_found", message: "" } } };
  await refused(member.leave("g"), "not_found");
});

test("an error has a code of the list and never the runtime's text", async () => {
  const { member } = await opened();
  const cases = {
    bad_request: "bad_request",
    invite_not_open: "invite_over",
    expired: "invite_over",
    relay_unreachable: "offline",
    rate_limited: "busy",
    unknown_recipient: "unknown_recipient",
    ambiguous_recipient: "unknown_recipient",
    something_new: "other",
    toString: "other",
  };
  for (const [code, expected] of Object.entries(cases)) {
    routes = { accept: { status: 409, body: { code, message: "SECRET" } } };
    const error = await member.acceptInvite("SECRET").catch((e) => e);
    assert.ok(error instanceof AgentConnectError);
    assert.equal(error.code, expected, code);
    assert.doesNotMatch(`${error.message} ${error.stack} ${JSON.stringify(error)}`, /SECRET/);
    assert.equal(error.cause, undefined);
  }
});

test("a call says whether it may have been carried out", async () => {
  const { member, worker } = await opened();
  hangs = "send";
  const lost = refused(member.send("g", "hello"), "interrupted");
  await settled();
  worker.say("ended", "panicked");
  await lost;
  await refused(member.send("g", "hello"), "not_running");
});

// -- the hint about groups ------------------------------------------------------

test("onGroups is called once for each start, and once for several changes", async () => {
  let hints = 0;
  happened = Array.from({ length: 300 }, (_, n) => ({ seq: n + 1, group_id: "g" }));
  const { worker } = await opened({ onGroups: () => hints++ });
  await after(10_000);
  assert.equal(hints, 1);
  happened.push({ seq: 301, group_id: "g" }, { seq: 302, group_id: "g" });
  await after(2000);
  await after(2000);
  assert.equal(hints, 2);
  happened.push({ seq: 303, group_id: null });
  await after(2000);
  assert.equal(hints, 2, "it was about no group");
  worker.say("ended", "panicked");
  await after(DELAYS_MS[0]);
  workers[1].say("ready");
  await settled();
  await after(4000);
  assert.equal(hints, 3);
});

test("events that are gone are one hint, not one each time", async () => {
  let hints = 0;
  await opened({ onGroups: () => hints++ });
  await after(2000);
  purged = 9;
  for (let n = 0; n < 5; n++) await after(2000);
  assert.equal(hints, 2);
  happened = [{ seq: 10, group_id: "g" }];
  await after(2000);
  assert.equal(hints, 3);
});

test("a failing onGroups stops nothing", async () => {
  const reported = [];
  globalThis.reportError = (e) => reported.push(e);
  const { told } = await opened({ onGroups: () => { throw new Error("mine"); } });
  online = true;
  await after(2000);
  assert.equal(reported.length, 1);
  assert.equal(told.at(-1).connected, true);
});

// -- messages -------------------------------------------------------------------

test("messages are asked for only with a handler, and not after stop", async () => {
  const { worker } = await opened();
  await after(4000);
  assert.ok(!worker.names().includes("deliveries"));

  const got = [];
  const message = {
    event: "message",
    msg_id: "m",
    group: { id: "g" },
    sender: { identity: "ac:v0:other" },
    a2a: { parts: [{ text: "hi" }] },
  };
  routes = { deliveries: ok({ lease: "l", more: false, deliveries: [{ delivery_id: "7", message }] }) };
  routes.acknowledge = ok({ acked: 1, refused: [] });
  const { member } = await openedAgain({
    onMessage: (m) => {
      got.push(m.untrusted.text);
      hangs = "deliveries";
    },
  });
  assert.deepEqual(got, ["hi"]);
  assert.deepEqual(workers[1].calls.find(([name]) => name === "acknowledge"), ["acknowledge", "l", ["7"]]);
  const stopped = member.stop();
  await settled();
  await after(0);
  await stopped;
  const asked = workers[1].names().length;
  await after(60_000);
  assert.equal(workers[1].names().length, asked);
});

async function openedAgain(more) {
  const { member } = opening(more);
  workers.at(-1).say("ready");
  await settled();
  await settled();
  return { member: await member };
}
