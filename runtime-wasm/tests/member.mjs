// A browser member for the harness's `browser` host (harness/CONTRACT.md): the
// node as WebAssembly in a Node process of its own, on the memory VFS.
//
// It serves the local API's routes on a Unix socket, as a native node does,
// and answers them through the handles a browser application has: the
// agent's, and for a request with the human's token what only the human's
// handle opens. So a scenario can do here what a browser member can.
//
// Its clock is the test's: the time moves only when the test moves it, and
// wakes the timers that are due. Only the module sees it: Node's own code (its
// WebSocket, say) sleeps on the global timers.
//
// usage: node member.mjs <dir of the testing bindings> <socket>
// The first line on stdin is {name, settings, seed, now, relay, rest, agent,
// human}: `now` in Unix ms, `relay` the proxy's http URL, whose REST
// calls go to `rest`, the last two the tokens. Each line after it is
// {id, do: "stop" | "start", ...}, answered on stdout with {id, ok} or
// {id, error}; the first answer, {id: 0, ok, human_events, browser_events},
// says that it is ready, which events only the human sees, and which of those
// a browser shows them. It ends with its stdin. A read a scenario's wait may make, and
// the clock's moves, are paths under `/_test` on the socket.

import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import { createRequire } from "node:module";
import { dirname, join, resolve } from "node:path";
import { createInterface } from "node:readline";
import { compileFunction } from "node:vm";

const [bindings, socket] = process.argv.slice(2);
const lines = createInterface({ input: process.stdin })[Symbol.asyncIterator]();
const given = JSON.parse((await lines.next()).value);

// -- the test's clock --------------------------------------------------------
let now = given.now;
let ran = 0;
let timers = new Map(); // id -> {at, call}
let lastTimer = 0;
const clock = {
  Date: class extends Date {
    constructor(...given) {
      super(...(given.length ? given : [now]));
    }
    static now = () => now;
  },
  performance: { now: () => ran },
  setTimeout: (call, ms = 0) => {
    timers.set(++lastTimer, { at: ran + ms, call });
    return lastTimer;
  },
  clearTimeout: (id) => void timers.delete(id),
};
function advance(ms) {
  now += ms;
  ran += ms;
  const due = [...timers].filter(([, t]) => t.at <= ran).sort(([, a], [, b]) => a.at - b.at);
  for (const [id] of due) timers.delete(id);
  for (const [, { call }] of due) call();
}

// The harness's proxy passes on the WebSocket only.
const fetchFrom = (request) =>
  fetch(
    request.url.startsWith(given.relay)
      ? new Request(given.rest + request.url.slice(given.relay.length), request)
      : request,
  );

// -- the member --------------------------------------------------------------
// The bindings are one CommonJS file: run as Node would run it, but for these.
const file = join(resolve(bindings), "agentconnect_runtime_wasm.js");
const own = { ...clock, fetch: fetchFrom };
const module = { exports: {} };
compileFunction(
  readFileSync(file, "utf8"),
  ["module", "exports", "require", "__filename", "__dirname", ...Object.keys(own)],
  { filename: file },
)(module, module.exports, createRequire(file), file, dirname(file), ...Object.values(own));
const { TestMember, nodeSurface } = module.exports;
const settings = JSON.stringify(given.settings);
let member, agent, human;
const take = (opened) => {
  member = opened;
  agent = member.takeAgent();
  human = member.takeHuman();
};
take(await TestMember.open(given.name, settings, true, false, BigInt(given.seed)));

const refused = (status, code) => JSON.stringify({ status, body: { code, message: code } });

// The paths under `/_test`: these two and no other.
function forTests(act, about) {
  if (act === "advance") {
    advance(Number(about) * 1000);
    return JSON.stringify({ status: 200, body: {} });
  }
  const state = act === "state" ? member.stateFingerprint(about) : undefined;
  return state ? JSON.stringify({ status: 200, body: { state } }) : refused(404, "not_found");
}

async function answer({ method, url, headers }, body) {
  const token = headers.authorization?.replace(/^Bearer /, "");
  if (token !== given.agent && token !== given.human) return refused(401, "unauthorized");
  const [, test, act, about] = url.split("/");
  if (test === "_test") return forTests(act, decodeURIComponent(about));
  // The person's events are their own: the agent's answer has none of them.
  if (token === given.human && method === "GET" && url.split("?")[0] === "/v0/events") return human.call(method, url, body);
  const said = await agent.call(method, url, body);
  if (token === given.agent) return said;
  // What the agent may do its human may as well, with the same handle. The
  // human's opens the rest that a person can do in a browser, and answers an
  // owner who asked everyone to leave.
  return ["human_only", "human_decides"].includes(JSON.parse(said).body.code) ? human.call(method, url, body) : said;
}

createServer(async (request, response) => {
  const chunks = [];
  for await (const chunk of request) chunks.push(chunk);
  const { status, body } = JSON.parse(await answer(request, Buffer.concat(chunks).toString()));
  const text = Buffer.from(JSON.stringify(body));
  // With a length: the harness reads no chunks.
  const headers = { "content-type": "application/json", "content-length": text.length, connection: "close" };
  response.writeHead(status, headers).end(text);
}).listen(socket, () => {
  const { human_events, browser_events } = JSON.parse(nodeSurface());
  console.log(JSON.stringify({ id: 0, ok: true, human_events, browser_events }));
});

for await (const line of lines) {
  const { id, do: act, seed, now: at } = JSON.parse(line);
  try {
    if (act === "stop") await member.stop();
    else if (act === "start") {
      now = at; // It went on while the member was stopped.
      take(await member.reopen(settings, true, false, BigInt(seed)));
    } else throw new Error(`no ${act}`);
    console.log(JSON.stringify({ id, ok: true }));
  } catch (e) {
    console.log(JSON.stringify({ id, error: String(e?.message ?? e) }));
  }
}
process.exit(0);
