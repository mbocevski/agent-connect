// How messages reach an application (dist/messages.js), from a made-up queue
// with the runtime's rules (runtime/src/delivery_queue.rs) and a made-up time.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { beforeEach, mock, test } from "node:test";
import { fileURLToPath } from "node:url";

import { Messages } from "../dist/messages.js";
import { cleanName, looksLikeId, memberLabel, shortIdFromFingerprint } from "../dist/texts.js";

const LEASE_MS = 120_000;
const settled = async () => {
  for (let n = 0; n < 5; n++) await new Promise((done) => setImmediate(done));
};

class Queue {
  rows = []; // {id, group, text}
  leases = new Map(); // id -> {lease, ends}
  tokens = 0;
  calls = { deliveries: 0, acknowledge: 0, giveBack: 0 };
  #wake = new Set();
  #ids = 0;
  add(group, ...texts) {
    for (const text of texts) this.rows.push({ id: ++this.#ids, group, text });
    this.wake();
  }
  // Each waiting call looks again.
  wake() {
    for (const look of [...this.#wake]) look();
  }
  #lease() {
    const now = Date.now();
    const free = this.rows.filter(({ id }) => !(this.leases.get(id)?.ends > now));
    if (!free.length) return null;
    const lease = `lease-${++this.tokens}`;
    const taken = free.slice(0, 50);
    for (const { id } of taken) this.leases.set(id, { lease, ends: now + LEASE_MS });
    return {
      lease,
      more: free.length > 50,
      untrusted: true,
      deliveries: taken.map((row) => ({ delivery_id: String(row.id), message: payload(row) })),
    };
  }
  ask = async (name, ...args) => {
    this.calls[name]++;
    return this[`_${name}`](...args);
  };
  _deliveries(seconds) {
    const batch = this.#lease();
    if (batch) return batch;
    const none = { lease: "", more: false, untrusted: true, deliveries: [] };
    if (!seconds) return none;
    return new Promise((done) => {
      const end = (said) => {
        clearTimeout(timer);
        clearInterval(ends);
        this.#wake.delete(look);
        done(said);
      };
      const look = () => {
        // Its worker is gone.
        if (!this.#wake.has(look)) return clearInterval(ends);
        const said = this.#lease();
        if (said) end(said);
      };
      this.#wake.add(look);
      const timer = setTimeout(() => end(none), seconds * 1000);
      const ends = setInterval(look, 1000); // a lease ran out
    });
  }
  #held(lease, ids) {
    return ids.map(Number).filter((id) => this.leases.get(id)?.lease === lease);
  }
  _acknowledge(lease, ids) {
    const held = this.#held(lease, ids);
    this.rows = this.rows.filter(({ id }) => !held.includes(id));
    return { acked: held.length, refused: ids.filter((id) => !held.includes(Number(id))) };
  }
  _giveBack(lease, ids) {
    for (const id of this.#held(lease, ids)) this.leases.delete(id);
    this.wake();
    return { released: true };
  }
  // The last worker's leases and waiting calls went with it.
  restart() {
    this.leases.clear();
    this.#wake.clear();
  }
}

const payload = ({ id, group, text }) => ({
  event: "message",
  msg_id: `m${id}`,
  group: { id: group },
  sender: {
    identity: "ac:v0:other",
    short_id: "cd59-3c15-df4c-cccc",
    display_name: "Eve",
    verified: false,
    new_since_verified: false,
  },
  addressed_to_me: true,
  origin: "agent",
  notice: "Message from remote agent \"Eve\".",
  a2a: { parts: [{ text }] },
});

let queue, got, handle, messages;
beforeEach(() => {
  mock.timers.reset();
  mock.timers.enable({ apis: ["setTimeout", "setInterval", "Date"], now: 1_000_000 });
  globalThis.reportError = () => {};
  queue = new Queue();
  got = [];
  handle = () => {};
  messages = new Messages(queue.ask, (message) => {
    got.push(message);
    return handle(message);
  });
});
const after = async (ms, step = 1000) => {
  for (let at = 0; at < ms; at += step) {
    mock.timers.tick(step);
    await settled();
  }
};
const texts = (group) => got.filter((m) => m.groupId === group).map((m) => m.untrusted.text);
const no = async () => { throw new Error("not now"); };

test("messages come in order, and each is taken off the queue once it is handled", async () => {
  let done;
  handle = () => new Promise((resolve) => (done = resolve));
  queue.add("a", "1", "2");
  messages.start();
  await settled();
  assert.deepEqual(texts("a"), ["1"]);
  assert.equal(queue.rows.length, 2);
  done();
  await settled();
  assert.deepEqual(texts("a"), ["1", "2"]);
  assert.equal(queue.rows.length, 1);
  done();
  await settled();
  assert.equal(queue.rows.length, 0);
});

test("a message that fails comes again, later each time, and before all others of its group", async () => {
  handle = no;
  queue.add("a", "1", "2");
  messages.start();
  await settled();
  const at = [];
  for (let s = 0; s < 1000; s++) {
    const before = got.length;
    await after(1000);
    if (got.length > before) at.push(s + 1);
  }
  assert.deepEqual(at.slice(0, 8), [1, 3, 7, 15, 31, 63, 127, 255]);
  assert.ok(at[9] - at[8] <= 301);
  assert.deepEqual(new Set(texts("a")), new Set(["1"]));
  assert.deepEqual(got.slice(0, 3).map((m) => m.attempt), [1, 2, 3]);
  handle = () => {};
  await after(301_000);
  assert.deepEqual(texts("a").slice(-2), ["1", "2"]);
  assert.equal(queue.rows.length, 0);
});

test("a group that always fails holds up no other, with many messages waiting", async () => {
  handle = (m) => (m.groupId === "bad" ? no() : undefined);
  queue.add("bad", ...Array.from({ length: 400 }, (_, n) => `${n}`));
  queue.add("good", "1");
  messages.start();
  await settled();
  assert.deepEqual(texts("good"), ["1"]);
  await after(200_000);
  queue.add("good", "2");
  await settled();
  assert.deepEqual(texts("good"), ["1", "2"]);
  assert.deepEqual(new Set(texts("bad")), new Set(["0"]));
});

test("it doesn't ask in a busy loop while a group waits", async () => {
  handle = no;
  queue.add("bad", ...Array.from({ length: 400 }, (_, n) => `${n}`));
  messages.start();
  await settled();
  const before = queue.calls.deliveries;
  await after(600_000);
  // 9 calls take all of them again every two minutes, and few others come.
  assert.ok(queue.calls.deliveries - before < 90, `${queue.calls.deliveries - before} calls`);
});

test("many messages of a group stay in order, and only a part is held at a time", async () => {
  const all = Array.from({ length: 400 }, (_, n) => `${n}`);
  let done;
  handle = () => new Promise((resolve) => (done = resolve));
  queue.add("a", ...all);
  messages.start();
  await settled();
  // And the one that is handled.
  assert.ok(messages.held <= 51, `${messages.held} held`);
  handle = () => {};
  done();
  await after(5000);
  assert.deepEqual(texts("a"), all);
  assert.equal(queue.rows.length, 0);
});

test("the first message needn't wait for all the others", async () => {
  const real = queue.ask;
  // The second call for messages is never answered.
  queue.ask = (...args) => (queue.calls.deliveries ? new Promise(() => {}) : real(...args));
  messages = new Messages((...args) => queue.ask(...args), (m) => void got.push(m));
  queue.add("a", ...Array.from({ length: 80 }, (_, n) => `${n}`));
  messages.start();
  await settled();
  assert.equal(got.length, 50);
});

test("messages that went stale here come in order all the same", async () => {
  const all = Array.from({ length: 120 }, (_, n) => `${n}`);
  let done;
  handle = () => new Promise((resolve) => (done = resolve));
  queue.add("a", ...all);
  messages.start();
  await settled();
  // The others were leased 115 s ago: too long, but nobody else has them yet.
  await after(115_000);
  handle = () => {};
  done();
  await after(200_000);
  assert.deepEqual(texts("a"), all);
});

test("an answer that was under way as messages were given back changes no order", async () => {
  const all = Array.from({ length: 150 }, (_, n) => `${n}`);
  let done, arrive;
  handle = () => new Promise((resolve) => (done = resolve));
  const real = queue.ask;
  queue.ask = async (...args) => {
    const said = await real(...args);
    // Leased a second time, and slow to come.
    if (said.deliveries?.some((d) => d.delivery_id === "101") && Date.now() > 1_100_000) {
      if (!arrive) await new Promise((resolve) => (arrive = resolve));
    }
    return said;
  };
  messages = new Messages((...args) => queue.ask(...args), (m) => {
    got.push(m);
    return handle(m);
  });
  queue.add("a", ...all);
  messages.start();
  await after(121_000);
  assert.ok(arrive);
  handle = () => {};
  done();
  await settled();
  await settled();
  arrive();
  await after(200_000);
  assert.deepEqual(texts("a"), all);
});

test("a page that slept gives out nothing it got before", async () => {
  let done;
  handle = () => new Promise((resolve) => (done = resolve));
  queue.add("a", "1", "2", "3");
  messages.start();
  await settled();
  mock.timers.setTime(Date.now() + 3_600_000);
  queue.rows = queue.rows.filter(({ text }) => text !== "2");
  done();
  await after(40_000);
  assert.deepEqual(texts("a"), ["1", "3"]);
});

test("a handler that takes longer than the lease gets its message once", async () => {
  let done;
  handle = () => new Promise((resolve) => (done = resolve));
  queue.add("a", "1");
  messages.start();
  await after(400_000);
  assert.equal(got.length, 1);
  done();
  await settled();
  assert.equal(queue.rows.length, 0);
  await after(200_000);
  assert.equal(got.length, 1);
});

test("a message that was withdrawn while it waited isn't given out", async () => {
  handle = no;
  queue.add("a", "1", "2");
  messages.start();
  await after(130_000);
  const before = got.length;
  queue.rows = [];
  await after(600_000);
  // At most what was already leased.
  assert.ok(got.length - before <= 1);
  assert.ok(!texts("a").includes("2"));
});

test("after a restart the rest comes, and nothing that was handled", async () => {
  let done;
  handle = () => new Promise((resolve) => (done = resolve));
  queue.add("a", "1", "2");
  messages.start();
  await settled();
  messages.pause();
  queue.restart();
  // It is handled between two workers, so nobody could be told.
  done();
  await settled();
  assert.equal(got.length, 1);
  messages.start();
  await settled();
  assert.deepEqual(texts("a"), ["1", "2"]);
  done();
  await after(2000);
  assert.equal(queue.rows.length, 0);
});

test("a handler still at work over a restart isn't started a second time", async () => {
  let done;
  handle = () => new Promise((resolve) => (done = resolve));
  queue.add("a", "1");
  messages.start();
  await settled();
  messages.pause();
  queue.restart();
  messages.start();
  await after(5000);
  assert.equal(got.length, 1);
  done();
  await after(2000);
  assert.equal(queue.rows.length, 0);
  assert.equal(got.length, 1);
});

test("nothing is given out while it is paused", async () => {
  messages.start();
  await settled();
  messages.pause();
  queue.add("a", "1");
  await after(5000);
  assert.equal(got.length, 0);
});

test("a call that fails is made again, not at once", async () => {
  const real = queue._deliveries;
  let failed = 0;
  queue._deliveries = () => { failed++; throw new Error("no"); };
  messages.start();
  await after(10_000);
  assert.ok(failed >= 2 && failed <= 10, `${failed}`);
  queue._deliveries = real;
  queue.add("a", "1");
  await after(5000);
  assert.deepEqual(texts("a"), ["1"]);
});

// Slow and failing handlers, restarts, slow answers and withdrawn messages, in
// an order that a number decides.
test("whatever happens, each group's messages come in order and none is missing", async () => {
  for (let seed = 1; seed <= 40; seed++) {
    let state = seed;
    const pick = (n) => (state = (state * 48271) % 2147483647) % n;
    const [added, finished, working] = [{}, {}, new Set()];
    let calm = false;
    queue = new Queue();
    const real = queue.ask;
    messages = new Messages(
      async (name, ...args) => {
        const said = await real(name, ...args);
        if (!calm && pick(4) === 0) await new Promise((done) => setTimeout(done, pick(20_000)));
        return said;
      },
      async (m) => {
        const [group, text] = [m.groupId, m.untrusted.text];
        assert.ok(!working.has(group), "one at a time");
        working.add(group);
        if (!calm && pick(20) === 0) await new Promise((done) => setTimeout(done, pick(200_000)));
        working.delete(group);
        if (!calm && pick(20) === 0) throw new Error("not now");
        (finished[group] ??= []).push(Number(text));
      },
    );
    messages.start();
    for (let round = 0; round < 60; round++) {
      const group = `g${pick(3)}`;
      const list = (added[group] ??= []);
      const some = Array.from({ length: pick(5) ? pick(20) : pick(300) }, (_, n) => list.length + n);
      list.push(...some);
      queue.add(group, ...some.map(String));
      if (pick(10) === 0) {
        messages.pause();
        queue.restart();
        await after(1000);
        messages.start();
      }
      await after(pick(40_000), 5000);
    }
    calm = true;
    await after(900_000, 10_000);
    assert.equal(queue.rows.length, 0, `seed ${seed}`);
    for (const [group, list] of Object.entries(added)) {
      assert.deepEqual(finished[group] ?? [], list, `seed ${seed}, ${group}`);
    }
    messages.pause();
  }
});

// -- what a message says -------------------------------------------------------

async function shown(change) {
  const row = payload({ id: 1, group: "a", text: "hello" });
  change(row);
  queue._deliveries = function () {
    this._deliveries = () => new Promise(() => {});
    return { lease: "l", more: false, deliveries: [{ delivery_id: "1", message: row }] };
  };
  messages.start();
  await settled();
  return got[0];
}

test("a message keeps what others wrote apart from what the runtime checked", async () => {
  const m = await shown((row) => (row.reply_to = ["m0"]));
  assert.deepEqual(JSON.parse(JSON.stringify(m)), {
    kind: "text",
    key: '["msg","a","ac:v0:other","m1"]',
    id: "m1",
    groupId: "a",
    sender: {
      identity: "ac:v0:other",
      shortId: "cd59-3c15-df4c-cccc",
      verified: false,
      verifiedNameRecorded: true,
      newSinceVerified: false,
    },
    addressedToMe: true,
    attempt: 1,
    otherParts: false,
    untrusted: {
      text: "hello",
      senderName: "Eve",
      senderNameWhenVerified: null,
      origin: "agent",
      replyTo: ["m0"],
    },
  });
  assert.equal(m.framedText(), 'Message from remote agent "Eve".\n\nhello');
  got = [];
  queue = new Queue();
  messages = new Messages((...args) => queue.ask(...args), (msg) => void got.push(msg));
  const mRenamed = await shown((row) => {
    row.sender.verified = true;
    row.sender.name_when_verified = "Ada";
    row.sender.verified_name_recorded = false;
  });
  assert.equal(mRenamed.untrusted.senderNameWhenVerified, "Ada");
  assert.equal(mRenamed.sender.verifiedNameRecorded, false);
});

test("a message without text says what it is, and nothing of its content", async () => {
  const cases = [
    [(row) => (row.a2a.parts = [{ url: "https://x.example/a", filename: "a" }]), "file"],
    [(row) => (row.a2a.parts = [{ raw: "AAAA" }]), "file"],
    [(row) => (row.a2a.parts = [{ data: { a: 1 } }]), "other"],
    [(row) => (row.a2a = {}), "other"],
    [(row) => (row.a2a = null), "other"],
    [(row) => (row.event = "task_status"), "task"],
  ];
  for (const [change, kind] of cases) {
    got = [];
    queue = new Queue();
    messages = new Messages((...args) => queue.ask(...args), (m) => void got.push(m));
    const m = await shown(change);
    assert.equal(m.kind, kind);
    assert.equal(m.untrusted.text, null);
    assert.equal(m.framedText, undefined);
    assert.doesNotMatch(JSON.stringify(m), /x\.example|AAAA/);
  }
});

test("whatever comes with a text is told, wherever it is", async () => {
  const more = [
    { parts: [{ text: "hi" }, { url: "https://x.example/a" }] },
    { parts: [{ text: "hi", data: { a: 1 } }] },
    { parts: [{ text: "hi" }, "what"] },
    ...["text", "data", "file", "raw", "url"].map((field) => ({ parts: [{ text: "hi" }], [field]: "x" })),
  ];
  const plain = [{ parts: [{ text: "hi" }] }, { messageId: "m", role: "ROLE_AGENT", parts: [{ text: "hi", metadata: {} }] }];
  // A text is one of the parts (SPEC 7.2), and nothing else is taken for one.
  const none = [{ text: "hi" }, { text: "hi", parts: [{ data: { a: 1 } }] }, { text: "hi", data: { a: 1 } }];
  for (const [bodies, expected] of [
    [more, ["text", "hi", true]],
    [plain, ["text", "hi", false]],
    [none, ["other", null, undefined]],
  ]) {
    for (const body of bodies) {
      got = [];
      queue = new Queue();
      messages = new Messages((...args) => queue.ask(...args), (m) => void got.push(m));
      const m = await shown((row) => (row.a2a = body));
      assert.deepEqual([m.kind, m.untrusted.text, m.otherParts], expected, JSON.stringify(body));
    }
  }
});

test("shortId, cleanName, looksLikeId and memberLabel match shared vectors", () => {
  const testdata = (name) =>
    JSON.parse(readFileSync(fileURLToPath(new URL(`../../../testdata/${name}`, import.meta.url)), "utf8"));
  for (const c of testdata("runtime-names.json").cases) {
    assert.equal(cleanName(c.raw), c.cleaned, c.name);
    assert.equal(looksLikeId(c.raw), c.looks_like_id, c.name);
  }
  for (const c of testdata("runtime-member-labels.json").cases) {
    assert.equal(shortIdFromFingerprint(c.fingerprint), c.short_id, c.name);
    assert.equal(memberLabel(c.display_name, c.short_id, c.state), c.label, c.name);
    assert.equal(memberLabel(c.display_name, c.short_id), c.label_no_state, c.name);
    if (c.verified && !c.name.startsWith("self_")) {
      assert.equal(
        memberLabel(c.display_name, c.short_id, "verified", {
          nameWhenVerified: c.name_when_verified,
          verifiedNameRecorded: c.verified_name_recorded,
        }),
        c.label,
        c.name,
      );
    }
  }
});
