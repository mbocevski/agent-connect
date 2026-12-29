// What a page may ask of a member that runs in this worker (ADR-011 §7):
// functions with names of their own, never a method or a path of the runtime's.
// Each takes ids and text, checks the form of what goes into a path, and builds
// the request itself. The module, its memory and the member's handles stay
// here: a page gets answers and nothing else.
//
// This holds against a page's mistake, not against a script in the page: that
// can start a worker of its own with the same module (SPEC §12).

import { serve } from "./worker.js";

// 16 and 32 bytes as unpadded base64url, in the one spelling each has.
const ID = /^[A-Za-z0-9_-]{21}[AQgw]$/;
const IDENTITY = /^ac:v0:[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/;

class Refused extends Error {}

// `text` for a path. The form leaves nothing to encode but the colons of an
// identity, which the runtime takes as they are.
function part(text, form, what) {
  if (typeof text !== "string" || !form.test(text)) throw new Refused(`this isn't ${what}`);
  return encodeURIComponent(text).replaceAll("%3A", ":");
}
const group = (id) => `/v0/groups/${part(id, ID, "a group's id")}`;
const member = (id, identity) => `${group(id)}/members/${part(identity, IDENTITY, "an identity")}`;
const comparison = (id, run) => `${group(id)}/sas/runs/${part(run, ID, "a comparison's id")}`;

function whole(n, most, what) {
  if (!Number.isSafeInteger(n) || n < 0 || n > most) throw new Refused(`this isn't ${what}`);
  return n;
}
// A misspelled option would do more than was asked: a message without `to` is
// for everyone.
function options(given, known) {
  if (Object.keys(given).some((name) => !known.includes(name))) throw new Refused("this isn't one of the call's options");
  return given;
}
const events = (after) => `/v0/events?after=${whole(after, Number.MAX_SAFE_INTEGER, "a place in the events")}`;

// The agent's: what an application does by itself.
export const AGENT = {
  status: () => ["GET", "/v0/status"],
  groups: () => ["GET", "/v0/groups"],
  group: (id) => ["GET", group(id)],
  inspect: (url) => ["POST", "/v0/invites/inspect", { url }],
  accept: (url) => ["POST", "/v0/invites/accept", { url }],
  send: (id, text, more = {}) => {
    const { to, replyTo } = options(more, ["to", "replyTo"]);
    return ["POST", `${group(id)}/messages`, { text, to, reply_to: replyTo }];
  },
  leave: (id) => ["POST", `${group(id)}/leave`],
  // Waits up to `seconds` for a message.
  deliveries: (seconds = 0) => ["GET", `/v0/deliveries?timeout=${whole(seconds, 60, "a wait of up to 60 s")}`],
  acknowledge: (lease, ids) => ["POST", "/v0/deliveries/ack", { lease, ids }],
  giveBack: (lease, ids) => ["POST", "/v0/deliveries/release", { lease, ids }],
  events: (after = 0) => ["GET", events(after)],
};

// The person's, for their own controls only: over the port that the page's
// first message brought (worker.js).
export const PERSON = {
  compare: (id, identity, more = {}) => {
    const { instance, acknowledge } = options(more, ["instance", "acknowledge"]);
    return ["POST", `${member(id, identity)}/sas`, { instance, acknowledge }];
  },
  comparison: (id, run) => ["GET", comparison(id, run)],
  otherStarted: (id, run) => ["POST", `${comparison(id, run)}/peer-started`],
  otherLabels: (id, run, self, peer) => ["POST", `${comparison(id, run)}/labels`, { self, peer }],
  cancel: (id, run) => ["POST", `${comparison(id, run)}/cancel`],
  same: (id, identity, run) => ["POST", `${member(id, identity)}/verify`, { verified: true, run }],
  different: (id, run) => ["POST", `${group(id)}/sas/mismatch`, { run }],
  leave: (id) => ["POST", `${group(id)}/leave`],
  stay: (id) => ["POST", `${group(id)}/stay`],
  // The next `after` marks what came before it as read.
  events: (after = 0) => ["GET", events(after)],
};

const answer = (status, code, message) => ({ status, body: { code, message } });

// Serves the shipped module's functions to the page that made this worker: `open`,
// `stop`, and the two lists above, each answered with {status, body}. The person's
// port has `deleteMember` too, for a worker that opens no member.
export function run({ openMember, deleteMember, onEnd }, scope = globalThis) {
  let opened, agent, human, port = false;
  // `handle` gives the one that is open by the time of the call.
  const asked = (calls, handle) =>
    Object.fromEntries(Object.entries(calls).map(([name, request]) => [name, async (...given) => {
      let method, path, body;
      try {
        [method, path, body] = request(...given);
      } catch (e) {
        // Of what was given it says nothing.
        return answer(400, "bad_request", e instanceof Refused ? e.message : "the call isn't one of these");
      }
      if (!handle()) return answer(503, "not_running", "the member isn't open");
      return JSON.parse(await handle().call(method, path, body ? JSON.stringify(body) : ""));
    }]));
  const own = {
    // The member `name`, opened or made: its identity. `person` says that the
    // page wants the person's calls, for which it has to have sent the port.
    // With `identity` it opens that member or none, and makes none.
    async open(name, settings, person, identity) {
      if (person !== port) {
        throw Object.assign(
          new Error(port ? "a port for the person came, but nobody asked for it" : "no port for the person came"),
          { why: "settings" },
        );
      }
      const made = await openMember(name, JSON.stringify(settings), person, identity);
      [agent, human] = [made.takeAgent(), made.takeHuman()];
      opened = made;
      return made.identity;
    },
    async stop() {
      [agent, human] = [];
      await opened?.stop();
    },
  };
  const agents = { ...own, ...asked(AGENT, () => agent) };
  const persons = { ...asked(PERSON, () => human), deleteMember: (name, identity, unread) => deleteMember(name, identity, unread === true) };
  onEnd(serve(agents, scope, persons, () => (port = true)));
}
