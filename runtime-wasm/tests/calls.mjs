// What a page may ask of a member's worker (js/calls.js), with a made-up
// module: which routes its functions call, and what they refuse.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import { AGENT, PERSON, run } from "../js/calls.js";

const LISTS = JSON.parse(readFileSync(new URL("../../testdata/runtime-browser-routes.json", import.meta.url), "utf8"));
const id = (n) => Buffer.alloc(16, n).toString("base64url");
const [GROUP, RUN] = [id(1), id(2)];
const PEER = `ac:v0:${Buffer.alloc(32, 3).toString("base64url")}`;

// A call of each function, with something for every argument it has.
const CALLS = {
  agent: {
    status: [], groups: [], group: [GROUP], inspect: ["a link"], accept: ["a link"],
    send: [GROUP, "hello", { to: [PEER], replyTo: ["m"] }], leave: [GROUP], deliveries: [60],
    acknowledge: ["lease", ["d"]], giveBack: ["lease", ["d"]], events: [7],
  },
  person: {
    compare: [GROUP, PEER, { instance: "i", acknowledge: true }], comparison: [GROUP, RUN],
    otherStarted: [GROUP, RUN], otherLabels: [GROUP, RUN, "a", "b"], cancel: [GROUP, RUN],
    same: [GROUP, PEER, RUN], different: [GROUP, RUN], leave: [GROUP], stay: [GROUP], events: [7],
  },
};
const route = ([method, path]) =>
  `${method} ${path.split("?")[0].replace(GROUP, "{gid}").replace(PEER, "{identity}").replace(RUN, "{run}")}`;

// The functions use every route that the module opens, and no other.
for (const [who, calls] of [["agent", AGENT], ["person", PERSON]]) {
  assert.deepEqual(Object.keys(CALLS[who]).sort(), Object.keys(calls).sort());
  const used = Object.entries(CALLS[who]).map(([name, given]) => route(calls[name](...given)));
  assert.deepEqual(used.sort(), [...LISTS[who]].sort(), who);
}
assert.deepEqual(AGENT.send(GROUP, "hi", { to: [PEER] })[2], { text: "hi", to: [PEER], reply_to: undefined });
assert.deepEqual(PERSON.same(GROUP, PEER, RUN)[2], { verified: true, run: RUN });

// A worker of its own with a made-up module: `ask` as the page, `person` over
// the port.
function worker({ port = false } = {}) {
  const scope = new EventTarget();
  const waiting = new Map();
  const answered = ([n, ...said]) => waiting.get(n)?.(said);
  scope.postMessage = answered;
  const made = [], called = [];
  const handle = (who) => ({
    call: async (...request) => {
      called.push([who, ...request]);
      return JSON.stringify({ status: 200, body: { who } });
    },
  });
  let tell;
  run({
    onEnd: (f) => (tell = f),
    openMember: async (...given) => {
      made.push(given);
      return {
        identity: PEER, takeAgent: () => handle("agent"), takeHuman: () => (given[2] ? handle("human") : undefined),
        stop: async () => made.push("stopped"),
      };
    },
    deleteMember: async (...given) => void made.push(["deleted", ...given]),
  }, scope);
  const say = (data, ports = []) =>
    scope.dispatchEvent(Object.assign(new Event("message"), { data, ports, origin: "" }));
  const persons = { postMessage: answered };
  if (port) say(["human"], [persons]);
  let n = 0;
  const asked = (send) => (name, ...args) =>
    new Promise((done) => {
      waiting.set(++n, done);
      send([n, name, args]);
    });
  return { ask: asked(say), person: asked((data) => persons.onmessage({ data })), made, called, ended: tell };
}

const settings = { relay: { url: "wss://relay.example.org" } };
{
  const { ask, person, made, called } = worker({ port: true });
  for (const [who, name] of [[ask, "groups"], [person, "events"]]) {
    const [done, { status, body }] = await who(name);
    assert.deepEqual([done, status, body.code], [true, 503, "not_running"]);
  }
  assert.deepEqual(await ask("open", "main", settings, true, PEER), [true, PEER]);
  assert.deepEqual(made, [["main", JSON.stringify(settings), true, PEER]]);
  assert.deepEqual(await ask("groups"), [true, { status: 200, body: { who: "agent" } }]);
  assert.deepEqual(await person("stay", GROUP), [true, { status: 200, body: { who: "human" } }]);
  assert.deepEqual(called, [["agent", "GET", "/v0/groups", ""], ["human", "POST", `/v0/groups/${GROUP}/stay`, ""]]);

  // Nothing of the person's on the page's own channel, nor a route by name, nor
  // anything of the module's.
  for (const name of ["deleteMember", "stay", "compare", "same", "call", "openMember", "memory", "takeHuman", "constructor"]) {
    assert.deepEqual((await ask(name, "GET", "/v0/groups")).slice(0, 2), [false, "no such call"], name);
  }
  for (const name of ["open", "stop", "accept", "send"]) {
    assert.deepEqual((await person(name)).slice(0, 2), [false, "no such call"], name);
  }

  // What goes into a path has its exact form, and what is refused gets nowhere.
  called.length = 0;
  const wrong = [
    `${GROUP}/`, "../status", "..", ".", "", `${GROUP}?x=1`, `${GROUP}#x`, `${GROUP.slice(0, 19)}%2F`,
    `${GROUP.slice(0, 21)}/`, `${GROUP.slice(0, 21)}B`, `${GROUP}\n`, ` ${GROUP}`, `${GROUP}A`, [GROUP], { toString: () => GROUP },
    null, undefined, 1, PEER,
  ];
  const noPeer = [GROUP, `${PEER}/sas`, `${PEER}?`, PEER.replace("ac:v0:", "ac:v0:/"), PEER.slice(0, -1), `${PEER.slice(0, -1)}B`, [PEER]];
  const noPlace = [-1, 1.5, NaN, Infinity, 2 ** 53, "1", "1&group=x", null, [1]];
  const refused = [
    ...wrong.flatMap((x) => [[ask, "group", x], [ask, "send", x, "hello"], [ask, "leave", x], [person, "stay", x],
      [person, "leave", x], [person, "comparison", GROUP, x], [person, "cancel", GROUP, x], [person, "compare", x, PEER]]),
    ...noPeer.flatMap((x) => [[person, "compare", GROUP, x], [person, "same", GROUP, x, RUN]]),
    ...noPlace.flatMap((x) => [[ask, "events", x], [person, "events", x], [ask, "deliveries", x]]),
    [ask, "deliveries", 61], [ask, "send", GROUP, "hello", null],
    // A name that isn't one of the options: without `to` a message is for all.
    [ask, "send", GROUP, "hello", { To: [PEER] }], [ask, "send", GROUP, "hello", { to: [PEER], reply_to: ["m"] }],
    [person, "compare", GROUP, PEER, { acknowledged: true }],
  ];
  for (const [who, name, ...given] of refused) {
    const [done, said] = await who(name, ...given);
    assert.deepEqual([done, said.status, said.body?.code], [true, 400, "bad_request"], `${name} ${JSON.stringify(given)}`);
    assert.match(said.body.message, /^(this|the call) isn't /);
  }
  assert.deepEqual(called, []);

  assert.deepEqual(await ask("stop"), [true, undefined]);
  assert.equal(made.at(-1), "stopped");
  assert.equal((await ask("groups"))[1].status, 503);
}
// The person's calls and their port belong together: either without the other
// opens nothing.
for (const [port, asks] of [[false, true], [true, false], [false, undefined]]) {
  const { ask, made } = worker({ port });
  const [done, , why] = await ask("open", "main", settings, asks);
  assert.deepEqual([done, why, made], [false, "settings", []], `${port} ${asks}`);
}
{
  const { ask } = worker();
  assert.deepEqual(await ask("open", "main", settings, false), [true, PEER]);
}
// A deletion opens no member. No agent has it.
{
  const { ask, person, made } = worker({ port: true });
  assert.deepEqual((await ask("deleteMember", "main", PEER)).slice(0, 2), [false, "no such call"]);
  // Only `true` says that the person read that nobody knows which member it is.
  assert.deepEqual(await person("deleteMember", "main", PEER, "more"), [true, undefined]);
  assert.deepEqual(await person("deleteMember", "main", PEER, true, "more"), [true, undefined]);
  assert.deepEqual(made, [["deleted", "main", PEER, false], ["deleted", "main", PEER, true]]);
}
console.log("calls: a page asks for what is listed, and names no route");
