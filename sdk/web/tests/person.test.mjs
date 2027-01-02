// The person's part (dist/person.js, dist/clicks.js) as an application gets it,
// with made-up workers, clicks and time.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { afterEach, beforeEach, mock, test } from "node:test";

import { DELAYS_MS } from "../../../runtime-wasm/js/supervisor.js";
import { EMOJI } from "../dist/emoji.js";
import { openMember } from "../dist/index.js";
import { NOTICES } from "../dist/texts.js";

const G = "g";
const EVIL = "<b>EVIL</b>";
const id = (letter) => `ac:v0:${letter.repeat(43)}`;
const [ME, PEER, OTHER] = [id("m"), id("p"), id("o")];
const ok = (body) => ({ status: 200, body });
const no = (status, code) => ({ status, body: { code, message: EVIL } });
const settled = async () => {
  for (let n = 0; n < 12; n++) await new Promise((done) => setImmediate(done));
};
const after = async (ms) => {
  mock.timers.tick(ms);
  await settled();
};

// -- a page with a person -------------------------------------------------------

let heard, active;
const LISTENERS = ["click", "keydown", "keyup"];
globalThis.addEventListener = (type, handler) => (heard[type] = handler);
globalThis.removeEventListener = (type, handler) => heard[type] === handler && delete heard[type];
Object.defineProperty(globalThis.navigator, "userActivation", { configurable: true, get: () => active });

const BUTTON = { id: "button" };
const FIELD = { id: "field" };
const event = (on, more) => ({ isTrusted: true, target: on, composedPath: () => [on], timeStamp: performance.now(), ...more });
const press = (on, more) => heard.keydown?.(event(on, more));
function click(more) {
  active = { isActive: true };
  heard.click?.(event(BUTTON, { detail: 1, ...more }));
}

// -- a member -------------------------------------------------------------------

let workers, agent, human, opens, hangs, deletes;

class Worker extends EventTarget {
  agents = [];
  humans = [];
  constructor() {
    super();
    workers.push(this);
  }
  say(...data) {
    this.dispatchEvent(new MessageEvent("message", { data }));
  }
  postMessage([call, name, args], [port] = []) {
    if (call === "human") {
      this.port = port;
      port.onmessage = ({ data: [n, asked, given] }) => {
        this.humans.push([asked, ...given]);
        if (asked === "deleteMember") return deletes(this, (...answered) => port.postMessage([n, ...answered]));
        const said = answer(human, asked, given);
        if (said !== undefined) port.postMessage([n, true, said]);
      };
      return;
    }
    if (call === "end") return void queueMicrotask(() => this.say("gone"));
    this.agents.push([name, ...args]);
    if (name === "open" && hangs) return;
    if (name === "open") return void queueMicrotask(() => this.say(call, true, ME));
    if (name === "stop") return void queueMicrotask(() => this.say(call, true));
    const said = answer(agent, name, args);
    if (said !== undefined) queueMicrotask(() => this.say(call, true, said));
  }
  terminate() {
    this.port?.close();
  }
  person(name) {
    return this.humans.filter(([asked]) => asked === name);
  }
}
const answer = (routes, name, args) => (typeof routes[name] === "function" ? routes[name](...args) : routes[name]);

const RUN = {
  run: "r1",
  group_id: G,
  peer: PEER,
  peer_name: EVIL,
  epoch: 1,
  state: "waiting",
  unpaired: false,
  peer_started: false,
  reason: null,
  warning: false,
  committer: null,
  next: null,
  warnings: 0,
  stopped: false,
  answerable: false,
  expires_at: 1,
};
const DONE = {
  ...RUN,
  state: "done",
  answerable: true,
  peer_instance: "bbbbbbbb00000000",
  sas: { decimal: "1234-5678-9012", emoji_indices: [0, 1, 2, 3, 4, 5, 63] },
  labels: { self: "aaaaaaaa", peer: "bbbbbbbb" },
};
const device = (instance_id, verified = false) => ({ instance_id, verified });
const GROUP = {
  members: [
    { identity: ME, self: true, instances: [device("aaaaaaaa00000000"), device("a2a2a2a200000000")] },
    { identity: PEER, self: false, instances: [device("bbbbbbbb00000000", true), device("b2b2b2b200000000")] },
  ],
};

let member, person, worker, states, got, handle, queue;

beforeEach(() => {
  [workers, heard, active, opens] = [[], {}, { isActive: false }, 0];
  [states, got, handle, queue] = [[], [], () => {}, []];
  [hangs, deletes] = [false, (_, answers) => answers(true)];
  globalThis.Worker = Worker;
  globalThis.reportError = () => {};
  mock.timers.reset();
  mock.timers.enable({ apis: ["setTimeout"] });
  agent = {
    status: ok({ relay: { connected: true } }),
    events: ok({ events: [], gap: false, oldest_available: 1 }),
    groups: ok({ groups: [{ group_id: G, status: "active" }] }),
    group: ok(GROUP),
    // What waits is given once; then the call waits too.
    deliveries: (wait) => (queue.length || !wait ? ok(batch()) : undefined),
    acknowledge: ok({ acked: 1, refused: [] }),
    giveBack: ok({ released: true }),
  };
  human = {
    compare: ok(DONE),
    comparison: ok(DONE),
    same: ok({ verified: true }),
    different: ok({ status: "left" }),
    cancel: ok({ ...RUN, state: "aborted", reason: "cancelled" }),
    events: ok({ events: [], gap: false, oldest_available: 1 }),
  };
});
afterEach(async () => {
  const stopped = member?.stop();
  for (let n = 0; n < 4; n++) await after(5000);
  await stopped;
  member = undefined;
});

let ids = 0;
const batch = () => ({ lease: `l${ids}`, more: false, untrusted: true, deliveries: queue.splice(0) });
const message = (text, group = G) => ({
  delivery_id: String(++ids),
  message: { event: "message", msg_id: `m${ids}`, group: { id: group }, sender: { identity: PEER }, a2a: { parts: [{ text }] } },
});

async function opened(more = {}) {
  const opening = openMember({
    relay: "wss://relay.example.org",
    name: "main",
    displayName: "Ada",
    onState: (state) => states.push(state),
    onMessage: (m) => {
      got.push(m.untrusted.text);
      return handle(m);
    },
    onPerson: (one) => {
      opens++;
      person = one;
    },
    ...more,
  });
  workers.at(-1).say("ready");
  await settled();
  member = await opening;
  worker = workers.at(-1);
}
// The worker ends, and the next one opens unless told otherwise.
async function restarted(open = true) {
  worker.say("ended", "panicked");
  await settled();
  if (!open) return;
  // The second in a row takes longer.
  await after(DELAYS_MS[1]);
  worker = workers.at(-1);
  worker.say("ready");
  await settled();
}
const refused = (promise, code) =>
  assert.rejects(promise, (e) => {
    assert.equal(e.code, code);
    assert.ok(!`${e.message} ${e.stack} ${JSON.stringify(e)}`.includes("EVIL"));
    return true;
  });
// All but what says of itself that a peer wrote it.
const ours = ({ untrusted: _, ...rest }) => JSON.stringify(rest);
async function compared() {
  click();
  return person.compare(G, PEER);
}

// -- who gets it ----------------------------------------------------------------

test("only onPerson gets the person's controls, once and before the member", async () => {
  await opened();
  assert.equal(opens, 1);
  assert.deepEqual(Object.keys(member).filter((name) => /same|compare|differ|stay|notice|person/i.test(name)), []);
  assert.ok(!JSON.stringify(states).includes("no_codes"));
  assert.ok(Object.isFrozen(person));
  const first = person;
  await restarted();
  assert.equal(opens, 1);
  click();
  assert.equal((await first.compare(G, PEER)).state, "code", "it goes on in the next worker");
});

test("without onPerson no handle is asked for, and nobody listens to clicks", async () => {
  await opened({ onPerson: undefined });
  assert.equal(worker.port, undefined);
  assert.deepEqual(worker.agents[0][3], false);
  assert.deepEqual(Object.keys(heard), ["offline"]);
});

test("after stop nothing is listened to and nothing answers", async () => {
  await opened();
  assert.deepEqual(Object.keys(heard).sort(), ["click", "keydown", "keyup", "offline"]);
  const comparison = await compared();
  const stopped = member.stop();
  await settled();
  await stopped;
  assert.deepEqual(heard, {});
  await refused(person.different(G), "not_running");
  await refused(comparison.different(), "not_running");
});

// -- clicks ---------------------------------------------------------------------

test("each call that needs a click fails without one, and asks nothing", async () => {
  await opened();
  const comparison = await compared();
  const before = worker.humans.length;
  for (const call of [
    () => person.compare(G, PEER),
    () => person.leave(G),
    () => person.stay(G),
    () => comparison.same(),
    () => comparison.otherStarted(),
    () => comparison.otherLabels("b2b2b2b2", "aaaaaaaa"),
  ]) {
    await refused(call(), "needs_click");
  }
  assert.equal(worker.humans.length, before);
});

test("the click that started a comparison doesn't answer it", async () => {
  await opened();
  click();
  const at = performance.now();
  const comparison = await person.compare(G, PEER);
  await refused(comparison.same(), "needs_click");
  // Heard late, but made before the code was there.
  click({ timeStamp: at });
  await refused(comparison.same(), "needs_click");
  click();
  await comparison.same();
});

test("one click answers one call", async () => {
  await opened();
  const [one, two] = [await compared(), await compared()];
  click();
  await one.same();
  await refused(two.same(), "needs_click");
});

test("a script's click, an old click and an old browser count for nothing", async () => {
  await opened();
  click({ isTrusted: false });
  await refused(person.stay(G), "needs_click");
  click();
  active = { isActive: false };
  await refused(person.stay(G), "needs_click");
  click();
  active = undefined;
  await refused(person.stay(G), "needs_click");
});

test("a click that comes from a key in another element isn't the person's answer", async () => {
  human.stay = ok({ status: "stays" });
  await opened();
  const now = performance.now();
  // Enter in a text field, also if the page was busy before the click.
  for (const late of [0, 300, 900]) {
    press(FIELD, { timeStamp: now });
    click({ detail: 0, timeStamp: now + late });
    await refused(person.stay(G), "needs_click");
  }
  // Enter or Space on the button, the mouse right after a key, and a click
  // without a key, as a screen reader makes it.
  for (const [on, key, detail] of [[BUTTON, now, 0], [FIELD, now, 1], [FIELD, now - 5000, 0]]) {
    press(on, { timeStamp: key });
    click({ detail, timeStamp: now });
    await person.stay(G);
  }
  // A script's key hides nothing.
  press(FIELD, { timeStamp: now });
  press(BUTTON, { timeStamp: now, isTrusted: false });
  click({ detail: 0, timeStamp: now });
  await refused(person.stay(G), "needs_click");
});

test("a key that is held down gives one answer, where it went down", async () => {
  human.stay = ok({ status: "stays" });
  await opened();
  const now = performance.now();
  const enter = (on, at, repeat) => {
    press(on, { timeStamp: now + at, repeat });
    click({ detail: 0, timeStamp: now + at });
  };
  enter(BUTTON, 0, false);
  await person.stay(G);
  for (const at of [500, 1500, 9000]) {
    enter(BUTTON, at, true);
    await refused(person.stay(G), "needs_click");
  }
  // Held in a text field as the focus moves to the button.
  press(FIELD, { timeStamp: now + 10_000 });
  for (const at of [10_500, 19_000]) {
    enter(BUTTON, at, true);
    await refused(person.stay(G), "needs_click");
  }
  // The same with Space, whose click comes as it is let go.
  heard.keyup(event(BUTTON, { timeStamp: now + 19_100 }));
  click({ detail: 0, timeStamp: now + 19_100 });
  await refused(person.stay(G), "needs_click");
  // It was held before the page had the focus.
  enter(BUTTON, 30_000, true);
  await refused(person.stay(G), "needs_click");
  // Somebody who is slow to let go of Space on the button.
  press(BUTTON, { timeStamp: now + 40_000 });
  press(BUTTON, { timeStamp: now + 42_000, repeat: true });
  heard.keyup(event(BUTTON, { timeStamp: now + 42_100 }));
  click({ detail: 0, timeStamp: now + 42_100 });
  await person.stay(G);
});

// -- a comparison ---------------------------------------------------------------

test("a comparison tells what the person has to know at each step", async () => {
  human.compare = ok(RUN);
  await opened();
  let now = await compared();
  assert.deepEqual([now.state, now.code, now.offerDifferent], ["waiting", null, false]);
  assert.match(now.help, /Waiting/);

  const step = async (run) => {
    human.comparison = ok(run);
    const next = now.next();
    await after(1000);
    now = await next;
  };
  await step({ ...RUN, unpaired: true, unpaired_text: EVIL });
  assert.deepEqual([now.state, now.offerDifferent], ["waiting", true]);
  assert.match(now.help, /whether they have started/);
  await step({ ...RUN, unpaired: true, unpaired_text: EVIL, peer_started: true });
  assert.match(now.help, /don't find each other/);
  await step({ ...RUN, state: "exchanging" });
  assert.deepEqual([now.state, now.offerDifferent], ["exchanging", false]);
  await step(DONE);
  assert.equal(now.state, "code");
  assert.match(now.help, /same code.*same two labels/);
  assert.equal(now.code.digits, "1234-5678-9012");
  assert.deepEqual([now.code.mine, now.code.theirs], ["aaaaaaaa", "bbbbbbbb"]);
  assert.deepEqual([now.code.emoji.length, now.code.emoji[0], now.code.emoji[6].name], [7, { picture: "🐶", name: "Dog" }, EMOJI[63][1]]);
  assert.deepEqual(now.untrusted, { name: EVIL, renamedTo: null });
  assert.ok(!ours(now).includes("EVIL"));
  assert.ok(Object.isFrozen(now));
});

test("next waits for a change, and a change of the group is followed", async () => {
  human.compare = ok(RUN);
  human.comparison = (_, run) => ok(run === "r1" ? { ...RUN, state: "aborted", reason: "epoch_changed", next: "r2" } : { ...RUN, run });
  await opened();
  const first = await compared();
  let now;
  void first.next().then((next) => (now = next));
  await after(1000);
  await after(5000);
  assert.equal(now, undefined, "it waits again: nothing for the person to do");
  // What is given up is the run that goes on, also by the older object.
  human.cancel = (_, run) => ok({ ...RUN, run, state: "aborted" });
  await first.cancel();
  assert.deepEqual(worker.person("cancel").at(-1), ["cancel", G, "r2"]);
  human.comparison = (_, run) => ok({ ...DONE, run });
  await after(1000);
  assert.equal(now.state, "code");
  click();
  await now.same();
  assert.deepEqual(worker.person("same"), [["same", G, PEER, "r2"]]);
});

test("what is given up is also the run that came after it", async () => {
  human.compare = ok(RUN);
  human.cancel = (_, run) => ok({ ...RUN, run, state: "aborted", next: run === "r1" ? "r2" : null });
  await opened();
  await (await compared()).cancel();
  assert.deepEqual(worker.person("cancel"), [["cancel", G, "r1"], ["cancel", G, "r2"]]);
});

test("the end of a comparison says why, and names who ended it by identity", async () => {
  await opened();
  const cases = [
    [{ reason: "peer_cancelled" }, /gave the comparison up/, false],
    [{ reason: EVIL }, /came to no end/, false],
    [{ reason: "toString" }, /came to no end/, false],
    [{ reason: "timed_out", unpaired_text: EVIL }, /never found each other/, true],
    [{ reason: "epoch_changed", warning: true, committer: OTHER, warning_text: EVIL }, /somebody in the middle/, true],
    [{ reason: "cancelled", stopped: true, stop_text: EVIL }, /gave this comparison up/, true],
  ];
  for (const [run, help, offer] of cases) {
    human.compare = ok({ ...RUN, state: "aborted", ...run });
    const now = await compared();
    assert.equal(now.state, "over");
    assert.match(now.help, help);
    assert.equal(now.offerDifferent, offer, JSON.stringify(run));
    assert.equal(now.endedBy, run.committer ?? null);
    assert.ok(!ours(now).includes("EVIL"));
  }
});

test("whose changes ended the comparisons before is told in every state, by identity", async () => {
  await opened();
  const committers = [OTHER, PEER];
  const stopped = { stopped: true, stop_text: EVIL, committers };
  const cases = [
    [{ ...RUN, ...stopped }, "waiting"],
    [{ ...RUN, ...stopped, unpaired: true, unpaired_text: EVIL }, "waiting"],
    [{ ...RUN, ...stopped, state: "exchanging" }, "exchanging"],
    [{ ...DONE, ...stopped }, "code"],
    [{ ...DONE, ...stopped, answerable: false }, "over"],
    [{ ...RUN, ...stopped, state: "aborted", reason: "epoch_changed", warning: true, committer: OTHER }, "over"],
  ];
  for (const [run, state] of cases) {
    human.compare = ok(run);
    const now = await compared();
    assert.equal(now.state, state);
    assert.deepEqual(now.stoppedBy, committers, state);
    assert.ok(!ours(now).includes("EVIL"));
  }
  for (const run of [RUN, DONE, { ...RUN, ...stopped, committers: [] }]) {
    human.compare = ok(run);
    assert.deepEqual((await compared()).stoppedBy, []);
  }
});

test("a code whose time is over isn't shown as one, nor as a comparison that waits", async () => {
  await opened();
  for (const run of [{ ...DONE, answerable: false }, { ...RUN, state: "done" }]) {
    human.compare = ok(DONE);
    const comparison = await compared();
    human.comparison = ok(run);
    const next = comparison.next();
    await after(1000);
    const now = await next;
    assert.deepEqual([now.state, now.code], ["over", null]);
    assert.match(now.help, /compare again/);
  }
});

test("a comparison is gone with its worker, and that is no alarm", async () => {
  await opened();
  const comparison = await compared();
  const next = comparison.next();
  human.comparison = no(404, "not_found");
  await restarted();
  await after(1000);
  assert.match((await next).help, /no sign of an attack/);
  human.same = no(404, "not_found");
  click();
  await refused(comparison.same(), "compare_again");
  await comparison.cancel();
});

test("compare passes its options on, and refuses others", async () => {
  await opened();
  click();
  await person.compare(G, PEER, { again: true, device: "b2b2b2b200000000" });
  assert.deepEqual(worker.humans.at(-1), ["compare", G, PEER, { instance: "b2b2b2b200000000", acknowledge: true }]);
  click();
  await refused(person.compare(G, PEER, { more: true }), "bad_request");
  human.compare = no(409, "sas_stopped");
  await refused(compared(), "comparison_stopped");
});

// -- same -----------------------------------------------------------------------

test("same confirms this very run and says which devices are left", async () => {
  await opened();
  const comparison = await compared();
  click();
  const same = { renamed: false, untrusted: { name: EVIL, renamedTo: null } };
  assert.deepEqual(await comparison.same(), { remaining: ["b2b2b2b200000000"], ...same });
  assert.deepEqual(worker.humans.at(-1), ["same", G, PEER, "r1"]);
  // Over then, without a word of being late.
  human.comparison = ok({ ...DONE, answerable: false });
  const next = comparison.next();
  await after(1000);
  assert.deepEqual([(await next).state, (await next).help], ["over", null]);
});

test("what is confirmed stays said so if the other devices can't be read", async () => {
  await opened();
  const comparison = await compared();
  agent.group = no(500, "internal");
  click();
  assert.equal((await comparison.same()).remaining, null);
});

test("a name that changes before the answer is told, and the answer counts for the one shown", async () => {
  await opened();
  const comparison = await compared();
  assert.deepEqual([comparison.renamed, comparison.untrusted], [false, { name: EVIL, renamedTo: null }]);
  // While the person compares: a state of its own, which the click has to follow.
  human.comparison = ok({ ...DONE, renamed_to: "Marko" });
  const next = comparison.next();
  await after(1000);
  const now = await next;
  assert.deepEqual([now.state, now.renamed, now.untrusted], ["code", true, { name: EVIL, renamedTo: "Marko" }]);
  // Too late to tell before: with the answer. It can have no name any more.
  for (const to of ["Mallory", null]) {
    human.same = ok({ verified: true, renamed_to: to });
    click();
    const { renamed, untrusted } = await comparison.same();
    assert.deepEqual([renamed, untrusted], [true, { name: EVIL, renamedTo: to }]);
  }
  // Nor is it forgotten when the worker ends.
  const last = now.next();
  await restarted();
  human.comparison = no(404, "not_found");
  await after(1000);
  assert.deepEqual([(await last).state, (await last).renamed, (await last).untrusted], ["over", true, now.untrusted]);
});

test("same that comes too late means: compare again", async () => {
  await opened();
  for (const code of ["stale_epoch", "not_done"]) {
    const comparison = await compared();
    human.same = no(409, code);
    click();
    await refused(comparison.same(), "compare_again");
  }
  human.compare = ok(RUN);
  const comparison = await compared();
  click();
  await refused(comparison.same(), "compare_again");
});

// -- codes that differ ----------------------------------------------------------

test("different needs no click, and from the call on no message is given out", async () => {
  let done;
  handle = () => new Promise((resolve, reject) => (done = { resolve, reject }));
  queue.push(message("1"), message("2"), message("3"));
  await opened();
  assert.deepEqual(got, ["1"]);
  const comparison = await compared();
  human.different = undefined; // no answer yet
  let recorded = false;
  void comparison.different().then(() => (recorded = true));
  done.resolve();
  await settled();
  assert.deepEqual([got, recorded], [["1"], false]);
  assert.deepEqual(worker.person("different"), [["different", G, "r1"]]);
  human.different = ok({ status: "left" });
  await restarted();
  assert.deepEqual([got, recorded], [["1"], true]);
});

test("a handler that fails after that doesn't get its message again", async () => {
  let fail;
  handle = () => new Promise((_, reject) => (fail = reject));
  queue.push(message("1"), message("2"));
  await opened();
  await person.different(G);
  fail(new Error("mine"));
  await settled();
  handle = () => {};
  await after(400_000);
  assert.deepEqual(got, ["1"]);
});

test("a group that is joined anew gives its messages without a reload", async () => {
  queue.push(message("old"));
  handle = () => { throw new Error("mine"); };
  await opened();
  await person.different(G);
  handle = () => {};
  queue.push(message("new"), message("other", "g2"));
  await restarted();
  assert.deepEqual(got, ["old", "new", "other"]);
});

test("an answer that was on its way when it was recorded gives nothing", async () => {
  const late = [];
  agent.deliveries = () => undefined;
  await opened();
  const real = worker.say.bind(worker);
  const post = worker.postMessage.bind(worker);
  worker.postMessage = (data, ports) => {
    if (data[1] === "deliveries") late.push(data[0]);
    post(data, ports);
  };
  await person.different(G);
  // The first call, which began before.
  real(3, true, ok({ lease: "l", more: false, deliveries: [message("late"), message("other", "g2")] }));
  real(2, true, ok({ lease: "l", more: false, deliveries: [message("late"), message("other", "g2")] }));
  await settled();
  assert.deepEqual(got, ["other"]);
  real(late[0], true, ok({ lease: "l", more: false, deliveries: [message("new")] }));
  await settled();
  assert.deepEqual(got, ["other", "new"]);
});

test("different is said again until it is recorded", async () => {
  await opened();
  const answers = [no(500, "internal"), no(409, "mismatch_in_progress"), ok({ status: "left" })];
  human.different = () => answers.shift();
  let recorded = false;
  const [one, two] = [person.different(G), person.different(G)];
  void one.then(() => (recorded = true));
  await settled();
  await after(1000);
  assert.equal(recorded, false);
  await after(2000);
  assert.equal(recorded, true);
  await two;
  assert.equal(worker.person("different").length, 3, "twice at once is one");
});

test("the next worker is told what the last one didn't record", async () => {
  await opened();
  const comparison = await compared();
  human.different = undefined;
  let recorded = false;
  void comparison.different().then(() => (recorded = true));
  await settled();
  human.different = ok({ status: "left" });
  await restarted();
  assert.equal(recorded, true);
  assert.deepEqual(worker.person("different"), [["different", G, "r1"]]);
});

test("a group that isn't there counts as left only if it was there", async () => {
  await opened();
  human.different = no(404, "not_found");
  agent.groups = ok({ groups: [] });
  await refused(person.different(G), "not_found");
  await (await compared()).different();
  // A fault first doesn't make a wrong id right.
  const answers = [no(500, "internal"), no(404, "not_found")];
  human.different = () => answers.shift();
  const wrong = refused(person.different("wrong"), "not_found");
  await settled();
  await after(1000);
  await wrong;
  // It was active, and is gone when it is said again.
  agent.groups = ok({ groups: [{ group_id: G, status: "active" }] });
  const more = [no(500, "internal"), no(404, "not_found")];
  human.different = () => more.shift();
  const right = person.different(G);
  await settled();
  agent.groups = ok({ groups: [] });
  await after(1000);
  await right;
  // Left already.
  agent.groups = ok({ groups: [{ group_id: G, status: "left" }] });
  human.different = no(404, "not_found");
  await person.different(G);
  human.different = no(400, "bad_request");
  await refused(person.different(7), "bad_request");
});

test("a group that had ended already gives nothing more, until it is joined anew", async () => {
  for (const again of ["different", "labels"]) {
    [got.length, queue.length] = [0, 0];
    agent.groups = ok({ groups: [{ group_id: G, status: "active" }] });
    let fail;
    handle = () => new Promise((_, reject) => (fail = reject));
    const old = [message("1"), message("2"), message("3")];
    queue.push(...old);
    await opened();
    const comparison = await compared();
    agent.groups = ok({ groups: [{ group_id: G, status: "removed" }] });
    human.different = no(404, "not_found");
    human.otherLabels = no(404, "not_found");
    if (again === "different") await comparison.different();
    else {
      click();
      assert.deepEqual(await comparison.otherLabels("b2b2b2b2", "aaaaaaaa"), { outcome: "left" });
    }
    handle = () => {};
    fail(new Error("mine"));
    // The runtime dropped nothing, and gives them again, with one that hadn't
    // been fetched before.
    const more = message("4");
    queue.push(...old, more);
    await restarted();
    await after(4000);
    assert.deepEqual(got, ["1"], again);
    // Joined anew: the old ones stay away, also when they come once more.
    agent.groups = ok({ groups: [{ group_id: G, status: "active" }] });
    queue.push(...old, more, message("new"));
    await restarted();
    await after(4000);
    assert.deepEqual(got, ["1", "new"], again);
    void member.stop();
    await settled();
  }
});

test("messages go on if different was refused", async () => {
  await opened();
  human.different = no(404, "not_found");
  agent.groups = ok({ groups: [] });
  await refused(person.different(G), "not_found");
  agent.deliveries = (wait) => (queue.length || !wait ? ok(batch()) : undefined);
  queue.push(message("1"));
  await restarted();
  assert.deepEqual(got, ["1"]);
});

test("stop gives different a little more time, and else says that it isn't done", async () => {
  await opened();
  human.different = no(500, "internal");
  const lost = refused(person.different(G), "interrupted");
  await settled();
  let stopped = false;
  void member.stop().then(() => (stopped = true));
  await after(4000);
  assert.equal(stopped, false);
  await after(1000);
  await lost;
  assert.equal(stopped, true);

  await opened();
  human.different = no(500, "internal");
  const said = person.different(G);
  await settled();
  human.different = ok({ status: "left" });
  void member.stop();
  await settled();
  await said;
});

test("stop waits for labels that the person is sure of, too", async () => {
  await opened();
  let comparison = await compared();
  human.otherLabels = no(500, "internal");
  human.different = no(500, "internal");
  click();
  const said = comparison.otherLabels("cccccccc", "dddddddd", { sure: true });
  human.different = ok({ status: "left" });
  void member.stop();
  await settled();
  assert.deepEqual(await said, { outcome: "left" });
  assert.equal(worker.person("different").length, 1);

  await opened();
  comparison = await compared();
  human.otherLabels = undefined;
  click();
  const lost = refused(comparison.otherLabels("cccccccc", "dddddddd", { sure: true }), "interrupted");
  await settled();
  let stopped = false;
  void member.stop().then(() => (stopped = true));
  await after(4000);
  assert.equal(stopped, false);
  await after(1000);
  await lost;
});

// -- other labels ---------------------------------------------------------------

test("labels that mirror are the same labels: nothing is sent", async () => {
  await opened();
  const comparison = await compared();
  const before = worker.humans.length;
  click();
  assert.deepEqual(await comparison.otherLabels(" BBBB bbbb", "AAAAAAAA"), { outcome: "mirrored" });
  click();
  await refused(comparison.otherLabels("bbbb", "aaaaaaaa"), "bad_request");
  assert.equal(worker.humans.length, before);
});

test("labels are sent only if both name a known device, or the person is sure", async () => {
  await opened();
  const comparison = await compared();
  for (const [theirs, mine] of [["cccccccc", "dddddddd"], ["b2b2b2b2", "dddddddd"], ["cccccccc", "a2a2a2a2"], ["a2a2a2a2", "b2b2b2b2"]]) {
    click();
    assert.deepEqual(await comparison.otherLabels(theirs, mine), { outcome: "check" });
  }
  assert.equal(worker.person("otherLabels").length, 0);
  human.otherLabels = ok({ outcome: "mismatch", status: "left" });
  await refused(comparison.otherLabels("cccccccc", "dddddddd", { sure: true }), "needs_click");
  click();
  assert.deepEqual(await comparison.otherLabels("cccccccc", "dddddddd", { sure: true }), { outcome: "left" });
  assert.deepEqual(worker.humans.at(-1), ["otherLabels", G, "r1", "cccccccc", "dddddddd"]);
});

test("devices that were paired crosswise: nobody is confirmed, and messages go on in order", async () => {
  let done;
  handle = () => new Promise((resolve) => (done = resolve));
  queue.push(message("1"), message("2"), message("3"));
  await opened();
  const comparison = await compared();
  let send;
  human.otherLabels = () => void (send = () => worker.port.postMessage([worker.last, true, ok({ outcome: "replicas", instance: "b2b2b2b200000000", text: EVIL })]));
  const real = worker.port.onmessage;
  worker.port.onmessage = (e) => {
    worker.last = e.data[0];
    real(e);
  };
  click();
  const said = comparison.otherLabels("b2b2b2b2", "aaaaaaaa");
  await settled();
  handle = () => {};
  done();
  await settled();
  assert.deepEqual(got, ["1"]);
  send();
  assert.deepEqual(await said, { outcome: "compare_with", device: "b2b2b2b200000000" });
  await settled();
  assert.deepEqual(got, ["1", "2", "3"]);
});

test("labels whose answer was lost: left, or for the person to say", async () => {
  for (const [status, outcome] of [["left", "left"], ["active", "unclear"]]) {
    await opened();
    const comparison = await compared();
    human.otherLabels = undefined;
    click();
    const said = comparison.otherLabels("b2b2b2b2", "a2a2a2a2");
    await settled();
    agent.groups = ok({ groups: [{ group_id: G, status }] });
    queue.push(message(outcome));
    await restarted();
    await after(1000);
    assert.deepEqual(await said, { outcome });
    assert.equal(worker.person("different").length, 0);
    assert.ok(!got.includes("unclear"), "blocked until the person says more");
    if (outcome === "unclear") {
      await compared();
      await settled();
      assert.ok(got.includes("unclear"));
    }
    void member.stop();
    await settled();
  }
});

test("sure labels whose answer was lost are codes that differ", async () => {
  await opened();
  const comparison = await compared();
  human.otherLabels = undefined;
  click();
  const said = comparison.otherLabels("cccccccc", "dddddddd", { sure: true });
  await settled();
  await restarted();
  await after(1000);
  assert.deepEqual(await said, { outcome: "left" });
  assert.deepEqual(worker.person("different"), [["different", G, "r1"]]);
});

test("different during that isn't undone by an answer about the labels", async () => {
  queue.push(message("1"), message("2"));
  let done;
  handle = () => new Promise((resolve) => (done = resolve));
  await opened();
  const comparison = await compared();
  human.different = undefined;
  human.otherLabels = ok({ outcome: "replicas", instance: "b2b2b2b200000000" });
  void comparison.different().catch(() => {});
  click();
  await comparison.otherLabels("b2b2b2b2", "aaaaaaaa");
  done();
  await settled();
  assert.deepEqual(got, ["1"]);
  human.different = ok({ status: "left" });
  await restarted();
});

// -- leaving, staying and notices -----------------------------------------------

test("the person leaves or stays", async () => {
  human.leave = ok({ status: "leaving" });
  human.stay = no(404, "not_found");
  await opened();
  click();
  await person.leave(G);
  click();
  await refused(person.stay(G), "not_found");
  assert.deepEqual(worker.humans, [["leave", G], ["stay", G]]);
});

const notice = (seq, type = "sas_requested", data = {}) => ({ seq, type, group_id: G, at: 1_800_000_000, data, event_id: "e" });

test("a notice has the package's text and an identity, nothing that a peer wrote", async () => {
  const events = [
    notice(1, "close_requested", { sender: PEER, reason: EVIL }),
    notice(2, "sas_requested", { identity: EVIL, peer: PEER, peer_name: EVIL }),
    notice(3, "mismatch_leave", { outcome: "no_owner" }),
    notice(4, EVIL, { text: EVIL }),
    notice(5, "toString", {}),
    notice(6, "sas_stopped", { peer: PEER, committers: [OTHER, EVIL, 7, PEER], text: EVIL }),
    notice(7, "sas_stopped", { peer: PEER, committers: EVIL }),
    notice(8, "member_renamed", { identity: PEER, from: EVIL, to: EVIL, verified: false }),
    notice(9, "member_renamed", { identity: PEER, from: EVIL, to: EVIL, verified: true }),
  ];
  human.events = ok({ events, gap: false, oldest_available: 1 });
  await opened();
  const { notices, more } = await person.notices();
  assert.equal(more, false);
  assert.deepEqual(notices.map((n) => [n.id, n.identity]), [[1, PEER], [2, PEER], [3, null], [4, null], [5, null], [6, PEER], [7, PEER], [8, PEER], [9, PEER]]);
  assert.deepEqual(notices.map((n) => n.stoppedBy), [[], [], [], [], [], [OTHER, PEER], [], [], []]);
  assert.match(notices[0].text, /asks everyone to leave/);
  assert.match(notices[2].text, /no owner any more/);
  assert.match(notices[7].text, /changed its name/);
  assert.match(notices[8].text, /that you confirmed changed its name/);
  assert.equal(notices[4].text, notices[3].text);
  assert.equal(notices[0].at.getTime(), 1_800_000_000_000);
  assert.ok(!JSON.stringify(notices.map((n) => ({ ...n, kind: "" }))).includes("EVIL"));
});

test("a notice about changes that nobody was seen to follow says what is at stake", async () => {
  const changes = { changes: 63, since: 1_700_000_000 };
  const data = [true, false, undefined, "true"].map((at_limit) => ({ ...changes, at_limit }));
  const events = data.map((d, n) => notice(n + 1, "changes_unseen", d));
  human.events = ok({ events, gap: false, oldest_available: 1 });
  await opened();
  const { notices } = await person.notices();
  const [atLimit, ...others] = notices.map((n) => n.text);
  for (const text of others) {
    assert.match(text, /may still read what the others send/);
    assert.equal(atLimit, `${text} If this member loses track of the group now, it may need a new invite.`);
  }
});

test("only what the page gives as seen is marked as read", async () => {
  await opened();
  let hints = 0;
  person.onNotices(() => hints++);
  human.events = (last) => ok({ events: [notice(5), notice(9)].filter(({ seq }) => seq > last), gap: false, oldest_available: 1 });
  await after(2000);
  assert.equal(hints, 1);
  await person.notices();
  await person.notices(5);
  await after(2000);
  await after(2000);
  assert.deepEqual(worker.person("events").map(([, last]) => last), [0, 0, 5, 5, 5]);
  assert.equal(hints, 1, "nothing new came");
  await refused(person.notices(-1), "bad_request");
});

test("the hint comes after each start, for what is new, and again while a page is full", async () => {
  await opened();
  let hints = 0;
  person.onNotices(() => hints++);
  await after(2000);
  await after(2000);
  assert.equal(hints, 1);
  human.events = ok({ events: [notice(7)], gap: false, oldest_available: 1 });
  await after(2000);
  await after(2000);
  assert.equal(hints, 2);
  await restarted();
  await after(2000);
  assert.equal(hints, 3);
  const full = Array.from({ length: 200 }, (_, n) => notice(n + 8));
  human.events = ok({ events: full, gap: false, oldest_available: 1 });
  assert.equal((await person.notices()).more, true);
  const real = performance.now.bind(performance);
  let later = 0;
  mock.method(performance, "now", () => real() + later);
  for (let n = 0; n < 6; n++) {
    later += 2000;
    await after(2000);
  }
  mock.restoreAll();
  assert.ok(hints >= 5, `${hints} hints`);
  assert.deepEqual([...new Set(worker.person("events").map(([, last]) => last))], [0]);
});

test("each notice that a browser shows has a text, and the emoji are the runtime's", () => {
  const read = (name) => JSON.parse(readFileSync(new URL(`../../../testdata/${name}`, import.meta.url), "utf8"));
  assert.deepEqual([...NOTICES].sort(), [...read("runtime-human-events.json").shown_in_browser].sort());
  assert.deepEqual(EMOJI, read("sas-emoji.json").map((e) => [e.emoji, e.description]));
});

// -- deleting the member ----------------------------------------------------------

// What `deleteMember` answers. It needs the port of the agent's worker to answer.
async function offered() {
  const offer = person.deleteMember();
  await settled();
  return offer;
}
// A click, then `confirm`, until it is done or waits for its worker.
async function confirmed(deletion, more) {
  await new Promise((done) => setImmediate(done));
  click(more);
  const done = deletion.confirm();
  done.catch(() => {});
  await settled();
  const deleting = workers.at(-1);
  if (deleting !== worker) deleting.say("ready");
  await settled();
  return { done, deleting };
}
const groupOf = (role) => ok({ members: [{ self: true, role }, { self: false, role: "member" }] });

test("a deletion says first what is lost, and then deletes with a click for it", async () => {
  await opened();
  agent.groups = ok({ groups: [{ group_id: G, status: "active", name: EVIL }, { group_id: "h", status: "left" }] });
  const deletion = await offered();
  assert.deepEqual([deletion.identity, deletion.groups], [ME, 1]);
  assert.ok(deletion.text.includes(ME) && deletion.text.includes("1 group") && deletion.text.includes("can't be undone"));
  assert.ok(!deletion.text.includes("own"), "it owns none");
  assert.doesNotMatch(deletion.text, /somebody else's/);
  assert.equal(workers.length, 1, "nothing is deleted yet");

  await refused(deletion.confirm(), "needs_click");
  click({ isTrusted: false });
  await refused(deletion.confirm(), "needs_click");
  assert.equal(workers.length, 1);

  const { done, deleting } = await confirmed(deletion);
  await done;
  assert.deepEqual(deleting.humans, [["deleteMember", "main", ME, false]]);
  assert.deepEqual(deleting.agents, []);
  assert.ok(worker.agents.some(([name]) => name === "stop"), "the member was stopped first");
  // It is over: nothing starts, and nothing is deleted again.
  await deletion.confirm();
  await refused(person.deleteMember(), "not_running");
  await after(10 * 60_000);
  assert.equal(workers.length, 2);
  assert.deepEqual(LISTENERS.filter((type) => heard[type]), []);
});

test("the click that asked for a deletion doesn't confirm it, nor its double click", async () => {
  await opened();
  click();
  const deletion = await offered();
  await refused(deletion.confirm(), "needs_click");
  await new Promise((done) => setImmediate(done));
  click({ detail: 2 });
  await refused(deletion.confirm(), "needs_click");
  const { done } = await confirmed(deletion, { detail: 0 });
  await done;
});

test("a deletion that is confirmed twice is one", async () => {
  await opened();
  const [first, second] = [await offered(), await offered()];
  let answers;
  deletes = (_, done) => (answers = done);
  const { done } = await confirmed(first);
  assert.equal(first.confirm(), first.confirm());
  const other = await confirmed(second);
  assert.equal(workers.length, 2);
  answers(true);
  await Promise.all([done, other.done]);
});

test("a deletion says whether a group loses its owner, and what isn't known", async () => {
  await opened();
  agent.group = groupOf("owner");
  assert.match((await offered()).text, /It owns a group, which is left without an owner/);
  agent.group = groupOf("admin");
  assert.doesNotMatch((await offered()).text, /own/);
  // It answers nothing more.
  agent.group = undefined;
  let offer = person.deleteMember();
  await settled();
  await after(5000);
  let deletion = await offer;
  assert.equal(deletion.groups, 1);
  assert.match(deletion.text, /If it owns a group/);
  agent.groups = undefined;
  offer = person.deleteMember();
  await settled();
  await after(5000);
  deletion = await offer;
  assert.equal(deletion.groups, null);
  assert.match(deletion.text, /If it owns a group/);
});

test("the person can delete a member that doesn't open", async () => {
  const opening = openMember({
    relay: "wss://relay.example.org", name: "main", displayName: "Ada", onPerson: (one) => (person = one),
  });
  opening.catch(() => {});
  worker = workers[0];
  // Nothing else works yet.
  click();
  await refused(person.compare(G, PEER), "not_running");
  await refused(person.different(G), "not_running");
  await refused(person.notices(), "not_running");
  worker.say("ended", "lost");
  await refused(opening, "lost");
  assert.deepEqual(LISTENERS.filter((type) => heard[type]), [], "no click is heard for nothing");

  const deletion = await offered();
  assert.deepEqual([deletion.identity, deletion.groups], [null, null]);
  assert.match(deletion.text, /"main".*isn't known/);
  assert.match(deletion.text, /may be somebody else's/);
  const { done, deleting } = await confirmed(deletion);
  await done;
  assert.deepEqual(deleting.humans, [["deleteMember", "main", undefined, false]]);
  assert.deepEqual(LISTENERS.filter((type) => heard[type]), []);
});

test("clicks are heard for a while only once the member is over", async () => {
  const opening = openMember({
    relay: "wss://relay.example.org", name: "main", displayName: "Ada", identity: ME, onPerson: (one) => (person = one),
  });
  opening.catch(() => {});
  worker = workers[0];
  // Asked for before the start failed.
  const deletion = await offered();
  assert.equal(deletion.identity, ME);
  worker.say("ended", "lost");
  await refused(opening, "lost");
  assert.deepEqual(LISTENERS.filter((type) => heard[type]), LISTENERS);
  await after(5 * 60_000);
  assert.deepEqual(LISTENERS.filter((type) => heard[type]), []);
  await refused(deletion.confirm(), "needs_click");
  const { done } = await confirmed(deletion);
  await done;
});

test("a member that is deleted as it opens never opens", async () => {
  hangs = true;
  const opening = openMember({
    relay: "wss://relay.example.org", name: "main", displayName: "Ada", onPerson: (one) => (person = one),
    onState: (state) => states.push(state),
  });
  opening.catch(() => {});
  worker = workers[0];
  worker.say("ready");
  await settled();
  const { done } = await confirmed(await offered());
  await done;
  await refused(opening, "gone");
  assert.deepEqual(states.map(({ state }) => state), ["starting"]);
});

test("a deletion that didn't happen says so, and one of unknown outcome can be repeated", async () => {
  await opened();
  for (const code of ["held", "another"]) {
    deletes = (_, answers) => answers(false, EVIL, code);
    const { done } = await confirmed(await offered());
    await assert.rejects(done, (e) => e.code === code && e.message.startsWith("Nothing was deleted.") && !e.message.includes("EVIL"));
  }
  for (const fails of [
    (_, answers) => answers(false, EVIL, "storage"),
    (_, answers) => answers(false, EVIL),
    (at) => at.say("ended", "panicked"),
    (at) => at.dispatchEvent(new Event("error")),
  ]) {
    deletes = fails;
    const { done } = await confirmed(await offered());
    await assert.rejects(done, (e) => e.code === "interrupted" && /Try again/.test(e.message));
  }
  // It answers nothing at all.
  deletes = () => {};
  const { done } = await confirmed(await offered());
  await after(30_000);
  await refused(done, "interrupted");
  // Its worker doesn't load.
  await new Promise((go) => setImmediate(go));
  const deletion = await offered();
  await new Promise((go) => setImmediate(go));
  click();
  const loading = deletion.confirm();
  await settled();
  workers.at(-1).dispatchEvent(new Event("error"));
  await refused(loading, "worker");

  deletes = (_, answers) => answers(true);
  await (await confirmed(await offered())).done;
});

test("a member that can't be read is deleted only once the person has read that", async () => {
  await opened();
  const first = await offered();
  assert.doesNotMatch(first.text, /can't be read/);
  const unread = (_, answers) => answers(false, EVIL, "damaged");
  deletes = unread;
  const { done } = await confirmed(first);
  await assert.rejects(done, (e) => e.code === "damaged" && /^Nothing was deleted\..*can't be read/.test(e.message));
  // What the person read before doesn't stand for it.
  await refused(first.confirm(), "damaged");

  const second = await offered();
  assert.equal(second.identity, null, "nobody knows which one it is");
  assert.match(second.text, /can't be read/);
  assert.ok(second.text.includes(ME) && second.text.includes('"main"') && second.text.includes("another"));
  await refused(second.confirm(), "needs_click");
  deletes = (_, answers) => answers(true);
  const last = await confirmed(second);
  await last.done;
  // Still by its name, so another one is refused if it can be read by then.
  assert.deepEqual(last.deleting.humans, [["deleteMember", "main", ME, true]]);
});

test("after stop() nothing deletes the member", async () => {
  await opened();
  const deletion = await offered();
  const stopped = member.stop();
  await new Promise((done) => setImmediate(done));
  click();
  await refused(deletion.confirm(), "not_running");
  await refused(person.deleteMember(), "not_running");
  await stopped;
  assert.equal(workers.length, 1);
  assert.deepEqual(LISTENERS.filter((type) => heard[type]), []);
});

test("codes that differ are recorded before the member is deleted", async () => {
  await opened();
  const deletion = await offered();
  let records;
  human.different = () => void (records = true);
  const said = person.different(G);
  said.catch(() => {});
  await settled();
  assert.ok(records);
  await new Promise((done) => setImmediate(done));
  click();
  const done = deletion.confirm();
  await after(4000);
  assert.equal(workers.length, 1, "it waits for it");
  await after(1000);
  workers.at(-1).say("ready");
  await settled();
  await done;
  await refused(said, "interrupted");
});
