// The page's side of a member's worker (js/supervisor.js) and the worker's own
// (js/worker.js), with made-up workers and a made-up time.
import assert from "node:assert/strict";

import { CallError, DELAYS_MS, END_MS, HELP, SLOW_MS, SOUND_MS, Supervisor, noCodes } from "../js/supervisor.js";
import { storageLock } from "../js/storage.js";
import { serve } from "../js/worker.js";

const settled = () => new Promise((done) => setImmediate(done));

function made({ open = async () => {}, tell = () => {}, refuse = () => false, human, hangs = false, page } = {}) {
  // `slow` are the timers of a start that takes long, `timers` all others.
  const workers = [], told = [], timers = [], slow = [];
  const time = { at: 0 };
  const supervisor = new Supervisor({
    start() {
      if (refuse()) throw new Error("no worker");
      const worker = new EventTarget();
      Object.assign(worker, {
        sent: [],
        ended: false,
        asked: false,
        // Asked to end, a worker lets go and says so, unless it hangs.
        postMessage: (m, ports) => {
          if (m[0] === "end") {
            worker.asked = true;
            if (!hangs) worker.dispatchEvent(new MessageEvent("message", { data: ["gone"] }));
            return;
          }
          worker.sent.push(m);
          if (ports) worker.port = ports[0];
        },
        terminate: () => (worker.ended = true),
        say: async (...data) => {
          worker.dispatchEvent(new MessageEvent("message", { data }));
          await settled();
        },
      });
      workers.push(worker);
      return worker;
    },
    open,
    human,
    page,
    tell: (state) => {
      told.push(state);
      tell(state, supervisor);
    },
    time: {
      now: () => time.at,
      after: (ms, f) => {
        const timer = { ms, f, in: ms === SLOW_MS ? slow : timers };
        timer.in.push(timer);
        return timer;
      },
      cancel: (timer) => timer.in.splice(timer.in.indexOf(timer), 1),
    },
  });
  const next = async () => {
    const { ms, f } = timers.shift();
    time.at += ms;
    f();
    await settled();
  };
  return { supervisor, workers, told, timers, slow, time, next };
}

// What an application without the person's handle hears once the node is open.
const RUNNING = { state: "running", why: "no_codes", help: noCodes() };

const refused = (call, code) =>
  assert.rejects(call, (e) => e instanceof CallError && e.code === code);

// A call's way there and back, and none before the node is open.
{
  const { supervisor, workers: [w], told } = made();
  await refused(supervisor.call("early"), "not_running");
  assert.deepEqual(w.sent, []);
  await w.say("ready");
  assert.deepEqual(told, [RUNNING]);
  const good = supervisor.call("a", 1);
  const bad = assert.rejects(supervisor.call("b"), /^Error: no$/);
  const [[one, ...first], [two]] = w.sent;
  assert.deepEqual(first, ["a", [1]]);
  await w.say(two, false, "no");
  await w.say(one, true, "yes");
  assert.equal(await good, "yes");
  await bad;
}

// A module that ended: its worker goes, a call under way is told that nobody
// knows, none is made twice, and what the old worker still says is ignored.
{
  const { supervisor, workers, told, next } = made();
  await workers[0].say("ready");
  const open = refused(supervisor.call("send"), "interrupted");
  await workers[0].say("ended", "panicked");
  await open;
  assert.ok(workers[0].ended);
  assert.deepEqual(told.at(-1), { state: "restarting", why: "panicked", inMs: DELAYS_MS[0] });
  await refused(supervisor.call("send"), "not_running");
  await workers[0].say("ended", "panicked");
  assert.equal(told.length, 2);
  assert.equal(workers.length, 1);
  await next();
  await workers[1].say("ready");
  assert.deepEqual(told.at(-1), RUNNING);
  assert.deepEqual(workers[1].sent, [], "nothing is sent again");
}

// A fault that comes back at every start: later each time, then no more, until
// someone asks. A node that doesn't open and a script that fails count too.
{
  let opens = 0;
  const { supervisor, workers, told, timers, next } = made({
    open: async () => { if (++opens === 2) throw Object.assign(new Error("no"), { why: "held" }); },
  });
  const faults = ["damaged", "held", "worker"];
  for (let n = 0; n <= DELAYS_MS.length; n++) {
    const why = faults[n] ?? "panicked";
    const w = workers.at(-1);
    if (why === "worker") w.dispatchEvent(new Event("error"));
    else await w.say("ready");
    if (why !== "worker" && why !== "held") await w.say("ended", why);
    assert.ok(w.ended);
    const inMs = DELAYS_MS[n];
    assert.deepEqual(told.at(-1), inMs ? { state: "restarting", why, inMs } : { state: "gave_up", why, help: HELP[why] });
    if (inMs) await next();
  }
  assert.deepEqual(timers, []);
  await refused(supervisor.call("a"), "not_running");
  const before = workers.length;
  supervisor.restart();
  assert.equal(workers.length, before + 1);
  await workers.at(-1).say("ready");
  assert.deepEqual(told.at(-1), RUNNING);
}

// What no other try changes is told at once, and a word nobody knows is
// "other". A person can still ask.
{
  for (const [why, state, as] of [["lost", "gave_up", "lost"], ["version", "gave_up", "version"],
    ["gone", "gave_up", "gone"], ["another", "gave_up", "another"],
    ["settings", "gave_up", "settings"], ["toString", "restarting", "other"], [undefined, "restarting", "other"]]) {
    const { supervisor, workers, told } = made({ open: async () => { throw Object.assign(new Error("no"), { why }); } });
    await workers[0].say("ready");
    assert.deepEqual([told.length, told[0].state, told[0].why], [1, state, as]);
    supervisor.restart();
    assert.equal(workers.length, 2);
  }
}

// A worker that answers nothing and says nothing: the person asks for another,
// also while one is waited for, and there is never more than one.
{
  const { supervisor, workers, told, timers } = made();
  await workers[0].say("ready");
  const open = refused(supervisor.call("hang"), "interrupted");
  supervisor.restart();
  assert.deepEqual(told.at(-1), { state: "starting" });
  await open;
  assert.ok(workers[0].ended);
  await workers[1].say("ended", "panicked");
  assert.equal(timers.length, 1);
  supervisor.restart();
  assert.deepEqual(timers, []);
  assert.deepEqual(workers.map((w) => w.ended), [true, true, false]);
  await workers[2].say("ready");
  assert.deepEqual(told.at(-1), RUNNING);
}

// A worker lets go of its connection and files before it is ended, and the next
// one starts only then. One that hangs is ended by force after a while. Its own
// late word changes nothing about the next.
for (const answers of [true, false]) {
  const { supervisor, workers, told, timers, next } = made({ hangs: true });
  await workers[0].say("ready");
  const open = refused(supervisor.call("hang"), "interrupted");
  supervisor.restart();
  await open;
  assert.deepEqual(told.at(-1), { state: "starting" });
  assert.deepEqual([workers[0].asked, workers[0].ended, workers.length], [true, false, 1]);
  // Asked again meanwhile, it is still one that comes.
  supervisor.restart();
  assert.deepEqual(timers.map((t) => t.ms), [END_MS]);
  if (answers) await workers[0].say("gone"); else await next();
  assert.deepEqual([workers[0].ended, workers.length, timers.length], [true, 2, 0]);
  await workers[0].say("gone");
  await workers[1].say("ready");
  assert.deepEqual(told.at(-1), RUNNING);
  assert.ok(!workers[1].ended);
}
// Stopped for good, also while the next one waits: none comes. A module that
// broke is asked too, and one that isn't ready yet has nothing to let go of.
{
  const { supervisor, workers, next, timers } = made({ hangs: true });
  await workers[0].say("ready");
  supervisor.restart();
  let gone = false;
  supervisor.stop().then(() => (gone = true));
  await settled();
  assert.ok(!gone);
  await next();
  assert.deepEqual([workers[0].ended, workers.length, timers.length, gone], [true, 1, 0, true]);
  const broken = made({ hangs: true });
  await broken.workers[0].say("ready");
  await broken.workers[0].say("ended", "panicked");
  assert.deepEqual([broken.workers[0].asked, broken.workers[0].ended], [true, false]);
  const early = made({ hangs: true });
  await early.supervisor.stop();
  assert.deepEqual([early.workers[0].asked, early.workers[0].ended], [false, true]);
}
// The wait before another try can be over before the old worker is.
{
  const { workers, timers } = made({ hangs: true });
  await workers[0].say("ready");
  await workers[0].say("ended", "panicked");
  const again = timers.find((t) => t.ms === DELAYS_MS[0]);
  timers.splice(timers.indexOf(again), 1);
  again.f();
  assert.equal(workers.length, 1);
  await workers[0].say("gone");
  assert.deepEqual([workers[0].ended, workers.length], [true, 2]);
}

// A start that takes long, in loading or in opening: the page hears what helps
// and nothing is ended, so a slow one still gets there. The person can ask for
// another. One that opened, failed or was ended has nothing left to say.
for (const loaded of [false, true]) {
  let opened;
  const { supervisor, workers, told, slow } = made({ open: () => new Promise((done) => (opened = done)) });
  if (loaded) await workers[0].say("ready");
  assert.equal(slow.length, 1);
  slow.shift().f();
  assert.deepEqual(told, [{ state: "starting", why: "slow", help: HELP.slow }]);
  assert.equal(workers.length, 1);
  assert.ok(!workers[0].ended);
  await refused(supervisor.call("a"), "not_running");
  if (!loaded) await workers[0].say("ready");
  opened();
  await settled();
  assert.deepEqual(told.at(-1), RUNNING);
  supervisor.restart();
  assert.ok(workers[0].ended);
  assert.equal(slow.length, 1, "the new one's");
  supervisor.stop();
  assert.deepEqual(slow, []);
}
// Another one asked for while it opens: that one is told as slow in its own
// time, the old one never. One that fails after all says its own reason.
{
  let fail;
  const { supervisor, workers, told, slow } = made({ open: () => new Promise((_, no) => (fail = no)) });
  await workers[0].say("ready");
  const [old] = slow;
  supervisor.restart();
  assert.ok(workers[0].ended);
  assert.equal(slow.length, 1);
  assert.notEqual(slow[0], old, "the old one's is cancelled");
  await workers[1].say("ready");
  slow.shift().f();
  supervisor.restart();
  assert.deepEqual(told.at(-1), { state: "starting" }, "nothing of the notice is left");
  await workers[2].say("ready");
  slow.shift().f();
  assert.deepEqual(told.at(-1), { state: "starting", why: "slow", help: HELP.slow });
  fail(Object.assign(new Error("no"), { why: "damaged" }));
  await settled();
  assert.deepEqual(told.at(-1), { state: "restarting", why: "damaged", inMs: DELAYS_MS[0] });
  assert.notEqual(HELP.slow, HELP.held);
  assert.match(HELP.slow, /wait for it first/);
}
{
  const { workers, slow, next } = made();
  await workers[0].say("ended", "panicked");
  assert.deepEqual(slow, []);
  await next();
  assert.equal(slow.length, 1);
  await workers[1].say("ready");
  assert.deepEqual(slow, []);
}

// The application stops it, or asks for yet another, as it hears of a start:
// no worker is left over.
{
  const { supervisor, workers, told } = made({
    tell: ({ state }, it) => state === "starting" && it.stop(),
  });
  supervisor.restart();
  assert.ok(workers.every((w) => w.ended));
  await workers.at(-1).say("ready");
  assert.deepEqual(told, [{ state: "starting" }]);
  await refused(supervisor.call("a"), "not_running");
}
{
  let asked = false;
  const { supervisor, workers } = made({
    tell: ({ state }, it) => {
      if (state !== "starting" || asked) return;
      asked = true;
      it.restart();
    },
  });
  supervisor.restart();
  assert.deepEqual(workers.map((w) => w.ended), [true, true, false]);
}

// An error the page hears of itself: the script didn't load, or, after it did,
// the module broke (Firefox tells only the page of a full stack in a task).
for (const [loaded, why] of [[false, "worker"], [true, "panicked"]]) {
  const { workers: [w], told } = made();
  if (loaded) await w.say("ready");
  w.dispatchEvent(new Event("error"));
  assert.deepEqual([told.at(-1).state, told.at(-1).why], ["restarting", why]);
}

// No worker can be made: that is told and tried again like any other fault.
{
  let no = false;
  const { workers, told, next } = made({ refuse: () => no });
  await workers[0].say("ended", "panicked");
  no = true;
  await next();
  assert.deepEqual(told.at(-1), { state: "restarting", why: "worker", inMs: DELAYS_MS[1] });
  no = false;
  await next();
  await workers[1].say("ready");
  assert.deepEqual(told.at(-1), RUNNING);
}

// One that ran for long starts the row anew. One that was stopped stays so.
{
  const { supervisor, workers, told, timers, time, next } = made();
  await workers[0].say("ended", "panicked");
  await next();
  time.at += SOUND_MS;
  await workers[1].say("ended", "panicked");
  assert.equal(told.at(-1).inMs, DELAYS_MS[0]);
  supervisor.stop();
  assert.deepEqual(timers, []);
  supervisor.restart();
  assert.equal(workers.length, 2);
}

// Whoever reads of storage or of damage isn't led to delete the member.
for (const [why, help] of Object.entries(HELP)) {
  const risky = /stor(ed|age)|damage|room|space/i.test(help) && why !== "version";
  assert.equal(/Don't clear this site's data/.test(help), risky, why);
}
assert.match(HELP.storage, /may be full, or the data may be damaged/);

// The storage's lock: had, not had in time, refused, and a browser that never
// answers. One that comes after all isn't kept from the next owner.
{
  const real = Object.getOwnPropertyDescriptor(globalThis, "navigator");
  const asked = (request) =>
    Object.defineProperty(globalThis, "navigator", { value: { locks: { request } }, configurable: true });
  try {
    let kept;
    asked((_, __, had) => (kept = had()));
    const release = await storageLock("one", 1000);
    assert.equal(await Promise.race([kept, "still held"]), "still held");
    release();
    await kept;
    asked((_, { signal }) => new Promise((_, no) => signal.addEventListener("abort", () => no(signal.reason))));
    assert.equal(await storageLock("one", 1), null);
    asked(async () => { throw new TypeError("no"); });
    await assert.rejects(storageLock("one", 1000), TypeError);
    let late;
    asked((_, __, had) => { late = had; return new Promise(() => {}); });
    assert.equal(await storageLock("one", 1), null);
    assert.notEqual(await Promise.race([Promise.resolve(late()).then(() => "let go"), settled()]), undefined);
  } finally {
    Object.defineProperty(globalThis, "navigator", real);
  }
}

// The person's handle: a channel of its own, opened before anything else is
// sent, given only once the node is open and only to the one who asked at the
// start. Another at each worker; the old one is over with its worker.
{
  const got = [];
  let opened;
  const { supervisor, workers, told, next } = made({
    open: (call) => { call("open").catch(() => {}); return new Promise((done) => (opened = done)); },
    human: (handle) => got.push([handle, told.length]),
  });
  await workers[0].say("ready");
  assert.deepEqual(workers[0].sent.map((m) => m[0]), ["human", 1], "the port goes first");
  assert.deepEqual(got, [], "no handle of a node that isn't open");
  opened();
  await settled();
  assert.equal(got.length, 1);
  const [[first, before]] = got;
  assert.equal(before, 0, "it is there when the application hears of the start");
  assert.deepEqual(Reflect.ownKeys(first), ["call", "close"]);
  assert.ok(Object.isFrozen(first));
  // Nothing of it goes through the worker's own channel, either way.
  const heard = new Promise((done) => (workers[0].port.onmessage = (e) => done(e.data)));
  let done = false;
  const code = first.call("compare", "a").then((said) => { done = true; return said; });
  const [id, ...asked] = await heard;
  assert.deepEqual(asked, ["compare", ["a"]]);
  assert.equal(workers[0].sent.length, 2);
  await workers[0].say(id, true, "from another channel");
  assert.ok(!done);
  workers[0].port.postMessage([id, true, "the code"]);
  assert.equal(await code, "the code");
  // What the supervisor shows has no way to it.
  const shown = Reflect.ownKeys(Object.getPrototypeOf(supervisor));
  assert.deepEqual([Reflect.ownKeys(supervisor), shown.sort()], [[], ["call", "constructor", "restart", "stop"]]);

  const open = refused(first.call("compare"), "interrupted");
  await workers[0].say("ended", "panicked");
  await open;
  await refused(first.call("compare"), "not_running");
  await next();
  await workers[1].say("ready");
  opened();
  await settled();
  assert.equal(got.length, 2);
  await refused(first.call("compare"), "not_running");
  // Closed: over for good, the calls under way too, and the agent goes on.
  const [second] = got[1];
  const under = refused(second.call("compare"), "interrupted");
  const agents = supervisor.call("agent");
  second.close();
  second.close();
  await under;
  await refused(second.call("compare"), "not_running");
  const [agent] = workers[1].sent.at(-1);
  await workers[1].say(agent, true, "yes");
  assert.equal(await agents, "yes");
  assert.equal(got.length, 2, "no other one for this worker");
  supervisor.stop();
}
// Codes can't be compared without the person's handle. The application hears
// so for its person each time the node is open, and nothing of it with the
// handle. The text has more for a group whose messages wait for a comparison,
// and never anything that the group says.
{
  const without = made();
  await without.workers[0].say("ready");
  assert.deepEqual(without.told, [{ state: "running", why: "no_codes", help: noCodes() }]);
  await without.workers[0].say("ended", "panicked");
  await without.next();
  await without.workers[1].say("ready");
  assert.deepEqual(without.told.at(-1), without.told[0]);
  const withIt = made({ human: () => {} });
  await withIt.workers[0].say("ready");
  assert.deepEqual(withIt.told, [{ state: "running" }]);
  withIt.supervisor.stop();

  assert.match(noCodes(), /can't compare codes.*tell them so/);
  // As `GET /v0/groups/{gid}` has it. Receivers that are missing
  // (`delivery_held`) are another matter.
  const group = (require_verified, self, members = 2) => ({
    name: "Kept", purpose: "Kept", policy: { require_verified }, delivery_held: self === "verified",
    trust_state: { self, verified_members: 0, auto_members: 0, members },
  });
  const waits = noCodes(group(true, "unverified"));
  assert.ok(waits.startsWith(noCodes()) && waits.length > noCodes().length);
  assert.match(waits, /You can leave the group\.$/);
  assert.ok(!waits.includes("Kept"));
  // While the request is open, leaving is no way out, in any group.
  for (const strict of [true, false]) {
    const asked = noCodes({ ...group(strict, "unverified"), close_pending: true });
    assert.match(asked, /The owner has asked to close this group\. Only you can answer that, and this app has no way to\. The owner can remove you\.$/);
    assert.ok(asked.startsWith(noCodes()) && !asked.includes("You can leave"));
    assert.equal(asked.includes("holds messages back"), strict);
  }
  const others = [group(true, "verified"), group(true, "unverified", 1), group(false, "unverified"),
    group(undefined, "unverified"), {}];
  for (const other of others)
    assert.equal(noCodes(other), noCodes());
}
// One whose node doesn't open, as in a second tab, gets none.
{
  const got = [];
  const { workers } = made({
    open: async () => { throw Object.assign(new Error("no"), { why: "held" }); },
    human: (handle) => got.push(handle),
  });
  await workers[0].say("ready");
  assert.deepEqual([workers[0].ended, got], [true, []]);
}

// The worker's side.
{
  const scope = new EventTarget(), said = [];
  scope.postMessage = (m) => said.push(m);
  let answer;
  const ended = serve({
    add: async (a, b) => a + b,
    fail: () => { throw Object.assign(new Error("refused"), { why: "held" }); },
    slow: () => new Promise((done) => (answer = done)),
    trap: async () => { throw new WebAssembly.RuntimeError("unreachable"); },
  }, scope);
  const ask = async (...data) => {
    scope.dispatchEvent(new MessageEvent("message", { data }));
    await settled();
  };
  await ask(1, "add", [1, 2]);
  await ask(2, "fail", []);
  await ask(3, "slow", []);
  assert.deepEqual(said.splice(0), [["ready"], [1, true, 3], [2, false, "refused", "held"]]);
  // Not the module's: an error of the page's own script ends nothing.
  scope.dispatchEvent(Object.assign(new Event("error"), { error: new TypeError("x") }));
  assert.deepEqual(said, []);
  await ask(4, "trap", []);
  answer("late");
  ended("damaged");
  await ask(5, "add", [1, 2]);
  assert.deepEqual(said, [["ended", "panicked", undefined]], "said once, and nothing after it");
}
// Only what it was given can be called, and each call has an answer.
{
  const scope = new EventTarget(), said = [];
  scope.postMessage = (m) => said.push(structuredClone(m));
  serve({ unsendable: () => () => {}, add: (a, b) => a + b }, scope);
  for (const name of ["constructor", "valueOf", "toString", "missing", "unsendable", "add"]) {
    scope.dispatchEvent(new MessageEvent("message", { data: [name, name, [1, 2]] }));
    await settled();
  }
  assert.deepEqual(said, [["ready"],
    ...["constructor", "valueOf", "toString", "missing"].map((n) => [n, false, "no such call", undefined]),
    ["unsendable", false, "the answer can't be sent"], ["add", true, 3]]);
}
// A page's message to its own worker has no origin. One that has comes from
// elsewhere, as every page's does in a service worker: it opens no port and
// calls nothing, and the page's own first message still counts as the first.
{
  const scope = new EventTarget(), said = [];
  scope.postMessage = (m) => said.push(structuredClone(m));
  let calls = 0;
  serve({ add: (a, b) => { calls += 1; return a + b; } }, scope, { compare: () => "the code" });
  const ask = async (data, ports, origin) => {
    scope.dispatchEvent(new MessageEvent("message", { data, ports, origin }));
    await settled();
  };
  const opened = async (origin) => {
    const { port1, port2 } = new MessageChannel(), heard = [];
    port1.onmessage = (e) => heard.push(e.data);
    await ask(["human"], [port2], origin);
    port1.postMessage([1, "compare", []]);
    await new Promise((done) => setTimeout(done, 20));
    port1.close();
    port2.close();
    return heard;
  };
  for (const origin of ["https://app.example.org", "null"]) {
    assert.deepEqual(await opened(origin), []);
    await ask([2, "add", [1, 2]], [], origin);
  }
  assert.deepEqual([said, calls], [[["ready"]], 0]);
  assert.deepEqual(await opened(""), [[1, true, "the code"]]);
  await ask([3, "add", [1, 2]], [], "");
  assert.deepEqual([said, calls], [[["ready"], [3, true, 3]], 1]);
}
// The person's functions have no name on the worker's own channel, and only the
// first message can open the port for them.
for (const inTime of [true, false]) {
  const scope = new EventTarget(), said = [];
  scope.postMessage = (m) => said.push(structuredClone(m));
  serve({ add: (a, b) => a + b }, scope, { compare: () => "the code" });
  const ask = async (data, ports = []) => {
    scope.dispatchEvent(new MessageEvent("message", { data, ports }));
    await settled();
  };
  const opened = async () => {
    const { port1, port2 } = new MessageChannel(), heard = [];
    port1.onmessage = (e) => heard.push(e.data);
    await ask(["human"], [port2]);
    for (const name of ["compare", "add", "constructor"]) port1.postMessage([name, name, [1, 2]]);
    await new Promise((done) => setTimeout(done, 20));
    port1.close();
    port2.close();
    return heard;
  };
  if (!inTime) await ask([1, "add", [1, 2]]);
  const no = "no such call";
  assert.deepEqual(await opened(), inTime
    ? [["compare", true, "the code"], ["add", false, no, undefined], ["constructor", false, no, undefined]] : []);
  assert.deepEqual(await opened(), [], "a second one is never served");
  said.length = 0;
  await ask([2, "compare", []]);
  assert.deepEqual(said, [[2, false, no, undefined]]);
}
// In a page, other sites could call.
{
  const scope = new EventTarget(), said = [];
  scope.postMessage = (m) => said.push(m);
  globalThis.window = scope;
  try {
    assert.throws(() => serve({}, scope), /for a worker of its own/);
  } finally {
    delete globalThis.window;
  }
  assert.deepEqual(said, []);
}
// A full stack or memory, by each engine's error for it, in a call and in a task.
for (const [error, ends] of [
  [new WebAssembly.RuntimeError("unreachable"), true],
  [new RangeError("Maximum call stack size exceeded"), true],
  [Object.assign(new Error("too much recursion"), { name: "InternalError" }), true],
  [new Error("no"), false],
]) {
  for (const inTask of [false, true]) {
    const scope = new EventTarget(), said = [];
    scope.postMessage = (m) => said.push(m[0]);
    serve({ go: () => { throw error; } }, scope);
    const event = inTask ? Object.assign(new Event("error", { cancelable: true }), { error })
      : new MessageEvent("message", { data: [1, "go", []] });
    scope.dispatchEvent(event);
    await settled();
    assert.equal(said.includes("ended"), ends, `${error} ${inTask}`);
    assert.equal(event.defaultPrevented, inTask && ends, "the page hears of it once");
  }
}
console.log("supervisor: a worker that ended is replaced, later each time, and no call is made twice");

// Asked to end, the worker closes its connections and files, also a file that
// is being opened, and only then says so. It answers nothing more and opens
// nothing more.
{
  const closed = [], opening = [], said = [];
  class Socket { constructor(name) { this.name = name; } close() { closed.push(this.name); } }
  class Handle {
    createSyncAccessHandle() {
      return new Promise((done) => opening.push((name) => done({ close: () => closed.push(name) })));
    }
  }
  const scope = Object.assign(new EventTarget(), {
    postMessage: (m) => said.push(m), WebSocket: Socket, FileSystemFileHandle: Handle,
  });
  const ask = async (...data) => {
    scope.dispatchEvent(new MessageEvent("message", { data }));
    await settled();
  };
  serve({ add: (a, b) => a + b }, scope);
  new scope.WebSocket("socket");
  const file = new Handle().createSyncAccessHandle();
  opening.shift()("file");
  await file;
  const late = assert.rejects(new Handle().createSyncAccessHandle(), /has ended/);
  await ask("end");
  assert.deepEqual([closed, said], [["socket", "file"], [["ready"]]]);
  await ask(1, "add", [1, 2]);
  opening.shift()("late");
  await late;
  await settled();
  assert.deepEqual([closed, said], [["socket", "file", "late"], [["ready"], ["gone"]]]);
  await assert.rejects(new Handle().createSyncAccessHandle(), /has ended/);
  assert.throws(() => new scope.WebSocket("later"), /has ended/);
  assert.deepEqual(opening, []);
}

// The browser has lost its network: the page tells the worker that is loaded,
// and none that is ended or on its way out.
{
  const page = new EventTarget();
  const { supervisor, workers, next } = made({ page });
  const offline = () => page.dispatchEvent(new Event("offline"));
  const told = (w) => w.sent.filter(([what]) => what === "offline").length;
  offline();
  await workers[0].say("ready");
  assert.equal(told(workers[0]), 0, "one that isn't loaded has no connection");
  offline();
  offline();
  assert.equal(told(workers[0]), 2);
  await workers[0].say("ended", "storage");
  offline();
  await next();
  await workers[1].say("ready");
  offline();
  assert.deepEqual(workers.map(told), [2, 1]);
  await supervisor.stop();
  offline();
  assert.deepEqual(workers.map(told), [2, 1]);
  // Nobody could stop one that couldn't even begin: it leaves nothing behind.
  let listening = 0;
  const other = { addEventListener: () => (listening += 1), removeEventListener() {} };
  assert.throws(() => made({ page: other, refuse: () => true }), /no worker/);
  assert.equal(listening, 0);
}

// The worker closes its connections then, and the module hears at once that they
// broke: the relay, which can't be reached, would never answer the close. Its
// files stay open, and it goes on.
{
  const said = [], heard = [];
  class Socket extends EventTarget {
    readyState = 1;
    constructor(name) {
      super();
      this.name = name;
      this.addEventListener("close", ({ wasClean, code }) => heard.push([this.name, wasClean, code]));
    }
    close() { this.readyState = 2; }
  }
  class Handle { async createSyncAccessHandle() { return { close: () => heard.push("file") }; } }
  const scope = Object.assign(new EventTarget(), {
    postMessage: (m) => said.push(m), WebSocket: Socket, FileSystemFileHandle: Handle,
  });
  const ask = async (...data) => {
    scope.dispatchEvent(new MessageEvent("message", { data }));
    await settled();
  };
  serve({ add: (a, b) => a + b }, scope);
  const [one, two] = [new scope.WebSocket("one"), new scope.WebSocket("two")];
  await new Handle().createSyncAccessHandle();
  await ask("offline");
  assert.deepEqual(heard, [["one", false, 1006], ["two", false, 1006]]);
  assert.deepEqual([one.readyState, two.readyState], [2, 2]);
  // Each once, and a later one like the first.
  new scope.WebSocket("three");
  await ask("offline");
  assert.deepEqual(heard.slice(2), [["three", false, 1006]]);
  await ask(1, "add", [1, 2]);
  assert.deepEqual(said, [["ready"], [1, true, 3]]);
}
