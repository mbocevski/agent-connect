// A member's life as an application sees it (dist/index.js), with made-up
// workers and a made-up time.

import assert from "node:assert/strict";
import { beforeEach, mock, test } from "node:test";

import { DELAYS_MS, HELP, SLOW_MS } from "../../../runtime-wasm/js/supervisor.js";
import { AgentConnectError, openMember } from "../dist/index.js";

const ME = "ac:v0:me";
const settled = () => new Promise((done) => setImmediate(done));

let workers, online, identity, hangs, broken, closing;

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

test("a worker that opens another member isn't taken for this one", async () => {
  const { member, told, worker } = await opened();
  worker.say("ended", "panicked");
  identity = "ac:v0:another";
  await after(DELAYS_MS[0]);
  workers[1].say("ready");
  await settled();
  assert.equal(told.at(-1).state, "gave_up");
  assert.equal(told.at(-1).reason, "lost");
  assert.equal(member.identity, ME);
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
