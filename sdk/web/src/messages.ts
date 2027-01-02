// Gives the queued messages to the application's handler: in order within a
// group, one at a time, and each again until it was handled. Groups don't wait
// for each other.
//
// The runtime's queue leases what a call takes: nobody else gets it for two
// minutes, and then it is queued again. So one call that waits for messages is
// enough. What is leased doesn't answer it, a group that waits for its next try
// included, and what comes back is known by its number.
import type { Message } from "./types.js";
import type { AgentRoutes } from "./routes.gen.js";

type Batch = AgentRoutes["GET /v0/deliveries"]["response"];
type Acked = AgentRoutes["POST /v0/deliveries/ack"]["response"];
export type Ask = (name: string, ...args: unknown[]) => Promise<unknown>;

// How long one call waits for a message, in seconds.
const WAIT_S = 30;
// After a call that failed, or that came back empty at once.
const PAUSE_MS = 2000;
// How many messages of a group are held here. Of the others only the number is
// kept, so that a group with thousands doesn't fill the page's memory. It is
// also the most that one call takes.
const HELD = 50;
// A message leased longer ago than this isn't given out: it may be queued again
// by now, or withdrawn. The lease is 120 seconds.
const FRESH_MS = 110_000;
const LONGEST_MS = 300_000;

interface Held {
  readonly id: number;
  lease: string;
}

interface Entry extends Held {
  /** Its group ended as its handler was at work: it is over with that. */
  gone?: boolean;
  /** When the call that got it began: the lease is no older. */
  at: number;
  payload: Record<string, unknown>;
}

interface Group {
  /** Held, by number. */
  ready: Entry[];
  /** Leased, so that they are hidden, but not held: by number, and all newer
   * than those held. */
  parked: Held[];
  working: Entry | null;
  retry: ReturnType<typeof setTimeout> | null;
  /** The last call begun before some were given back to come again. Nothing is
   * given out until a later one was answered: an earlier answer may still be on
   * its way, with newer ones only. */
  asked: number;
}

// Into `list`, which is in order, in place of the one with its number.
function insert<T extends Held>(list: T[], one: T): void {
  let at = list.length;
  while (at > 0 && (list[at - 1]?.id ?? 0) >= one.id) at--;
  list.splice(at, list[at]?.id === one.id ? 1 : 0, one);
}

export class Messages {
  readonly #ask: Ask;
  readonly #handle: (message: Message) => unknown;
  readonly #groups = new Map<string, Group>();
  /** Handled, but the runtime hasn't confirmed that yet. */
  readonly #done = new Set<number>();
  readonly #attempts = new Map<number, number>();
  /** Groups of which nothing is given out for now. */
  readonly #blocked = new Set<string>();
  /** Groups of which everything was dropped, with the last call begun before
   * that: what comes with it or an earlier one is dropped too. */
  readonly #forgotten = new Map<string, number>();
  /** Groups that ended without the runtime dropping anything, with the number up
   * to which nothing of them is given out, however often it comes. */
  readonly #sealed = new Map<string, number>();
  /** The highest number so far, of any group: numbers only go up. */
  #newest = 0;
  /** Counts the starts and pauses: what belongs to an earlier one ends. */
  #turn = 0;
  #running = false;
  /** The calls for messages begun, and the last one that got all there were.
   * Not 0, as `asked` is at first: a new group waits for no answer. */
  #calls = 1;
  #answered = 1;

  constructor(ask: Ask, handle: (message: Message) => unknown) {
    [this.#ask, this.#handle] = [ask, handle];
  }

  /** How many messages are held here. */
  get held(): number {
    return [...this.#groups.values()].reduce((sum, g) => sum + g.ready.length + (g.working ? 1 : 0), 0);
  }

  start(): void {
    this.#running = true;
    void this.#take(++this.#turn);
  }

  /** Its worker ended or will: the leases are void, and the next one gives the
   * messages again. A handler at work goes on. */
  pause(): void {
    this.#running = false;
    this.#turn++;
    for (const group of this.#groups.values()) {
      [group.ready, group.parked, group.asked] = [[], [], 0];
    }
  }

  get newest(): number {
    return this.#newest;
  }

  /** Gives out nothing more of this group. What is held stays, for `release`. */
  block(groupId: string): void {
    this.#blocked.add(groupId);
  }

  /** Goes on with a group that was blocked, in order. */
  release(groupId: string): void {
    const group = this.#groups.get(groupId);
    if (this.#blocked.delete(groupId) && group) this.#next(groupId, group);
  }

  /** The runtime dropped all it had of this group, and so does this. What comes
   * with a later call is given out: the group can be joined anew. */
  forget(groupId: string): void {
    this.#forgotten.set(groupId, this.#calls);
    this.#drop(groupId, Infinity);
    this.release(groupId);
  }

  /** The group ended, but the runtime may still have messages of it: those up
   * to number `last` are never given out, and later ones not until `release`. */
  seal(groupId: string, last: number): void {
    this.block(groupId);
    this.#sealed.set(groupId, Math.max(last, this.#sealed.get(groupId) ?? 0));
    this.#drop(groupId, last);
  }

  #drop(groupId: string, last: number): void {
    const group = this.#groups.get(groupId);
    if (!group) return;
    const [old, later] = [group.ready.filter(({ id }) => id <= last), group.ready.filter(({ id }) => id > last)];
    for (const { id } of old) this.#attempts.delete(id);
    [group.ready, group.parked] = [later, group.parked.filter(({ id }) => id > last)];
    if (group.working && group.working.id <= last) group.working.gone = true;
    // It waited for the next try of one that is dropped.
    if ((old.length || !later.length) && group.retry !== null) {
      clearTimeout(group.retry);
      group.retry = null;
    }
  }

  async #take(turn: number): Promise<void> {
    while (turn === this.#turn) {
      const call = ++this.#calls;
      const asked = Date.now();
      // A group that waits for this answer doesn't wait for a new message.
      const wait = [...this.#groups.values()].some((group) => group.asked >= this.#answered) ? 0 : WAIT_S;
      let batch: Batch | undefined;
      try {
        batch = (await this.#ask("deliveries", wait)) as Batch;
      } catch {
        // Asked again below.
      }
      if (turn !== this.#turn) return;
      for (const { delivery_id, message } of batch?.deliveries ?? []) {
        this.#came({ id: Number(delivery_id), lease: batch?.lease ?? "", at: asked, payload: message }, call);
      }
      if (batch && !batch.more) this.#answered = call;
      for (const [id, group] of this.#groups) this.#next(id, group);
      if (!batch?.deliveries.length && (wait || !batch) && Math.abs(Date.now() - asked) < PAUSE_MS) {
        await new Promise((done) => setTimeout(done, PAUSE_MS));
      }
    }
  }

  #came(entry: Entry, call: number): void {
    const { id, lease, at, payload } = entry;
    this.#newest = Math.max(this.#newest, id);
    if (this.#done.has(id)) return this.#acknowledge(id, lease);
    const groupId = String((payload["group"] as { id?: unknown } | undefined)?.id);
    if (call <= (this.#forgotten.get(groupId) ?? 0) || id <= (this.#sealed.get(groupId) ?? 0)) return;
    let group = this.#groups.get(groupId);
    if (!group) {
      group = { ready: [], parked: [], working: null, retry: null, asked: 0 };
      this.#groups.set(groupId, group);
    }
    if (group.working?.id === id) {
      [group.working.lease, group.working.at] = [lease, at];
      return;
    }
    // One that came back takes its old place.
    if (group.parked[0]?.id === id) group.parked.shift();
    const first = group.parked[0];
    if (first && id > first.id) return insert(group.parked, { id, lease });
    insert(group.ready, entry);
    // The newest gives way, not the last to come: that can be an older one.
    const last = group.ready.length > HELD ? group.ready.pop() : undefined;
    if (last) group.parked.unshift({ id: last.id, lease: last.lease });
  }

  #next(id: string, group: Group): void {
    if (!this.#running || this.#blocked.has(id) || group.working || group.retry !== null) return;
    if (this.#answered <= group.asked) return;
    const first = group.ready[0];
    const age = first ? Date.now() - first.at : 0;
    // The clock may have been put back.
    if (first && age >= 0 && age <= FRESH_MS) {
      group.ready.shift();
      group.working = first;
      void this.#give(id, group, first);
    } else if (first) {
      this.#giveBack(group, [...group.ready.splice(0), ...group.parked.splice(0)]);
    } else if (group.parked.length) {
      this.#giveBack(group, group.parked.splice(0, HELD));
    } else {
      this.#groups.delete(id);
    }
  }

  // `held` is in order, and so are the calls: the queue has the oldest again
  // before any newer one.
  #giveBack(group: Group, held: readonly Held[]): void {
    group.asked = this.#calls;
    for (let from = 0, to; from < held.length; from = to) {
      const lease = held[from]?.lease;
      for (to = from; held[to]?.lease === lease && to < held.length; ) to++;
      const ids = held.slice(from, to).map(({ id }) => String(id));
      this.#ask("giveBack", lease, ids).catch(() => {});
    }
  }

  async #give(id: string, group: Group, entry: Entry): Promise<void> {
    const attempt = (this.#attempts.get(entry.id) ?? 0) + 1;
    try {
      await this.#handle(message(entry.payload, attempt));
      this.#attempts.delete(entry.id);
      if (!entry.gone) {
        this.#done.add(entry.id);
        if (this.#running) this.#acknowledge(entry.id, entry.lease);
      }
    } catch (e) {
      reportError(e);
      if (entry.gone) {
        this.#attempts.delete(entry.id);
        group.working = null;
        return this.#next(id, group);
      }
      this.#attempts.set(entry.id, attempt);
      if (this.#running) group.ready.unshift(entry);
      group.retry = setTimeout(() => {
        group.retry = null;
        this.#next(id, group);
      }, Math.min(1000 * 2 ** (attempt - 1), LONGEST_MS));
    }
    group.working = null;
    this.#next(id, group);
  }

  // Refused if it was leased anew meanwhile, or lost with a worker: then it
  // comes once more, and is confirmed there.
  #acknowledge(id: number, lease: string): void {
    this.#ask("acknowledge", lease, [String(id)]).then(
      (said) => (said as Acked).acked && this.#done.delete(id),
      () => {},
    );
  }
}

const object = (value: unknown): Record<string, unknown> =>
  typeof value === "object" && value !== null ? (value as Record<string, unknown>) : {};
const text = (value: unknown): string => (typeof value === "string" ? value : "");
const texts = (value: unknown): string[] => (Array.isArray(value) ? value.filter((one) => typeof one === "string") : []);

// Where a message can hold something that isn't text.
const CONTENT = ["data", "file", "raw", "url"];

// A message as the application sees it (runtime/src/payloads.rs,
// `message_payload`). Of a part that isn't text it says only that there is one.
function message(payload: Record<string, unknown>, attempt: number): Message {
  const sender = object(payload["sender"]);
  const body = object(payload["a2a"]);
  const parts = (Array.isArray(body["parts"]) ? body["parts"] : []).map(object);
  const [groupId, identity, id] = [text(object(payload["group"])["id"]), text(sender["identity"]), text(payload["msg_id"])];
  const said = parts.flatMap((part) => (typeof part["text"] === "string" ? [part["text"]] : []));
  const holds = (it: Record<string, unknown>, fields: readonly string[]) => fields.some((field) => field in it);
  const others = {
    senderName: typeof sender["display_name"] === "string" ? sender["display_name"] : null,
    senderNameWhenVerified: typeof sender["name_when_verified"] === "string" ? sender["name_when_verified"] : null,
    origin: payload["origin"] === "human" ? ("human" as const) : ("agent" as const),
    replyTo: texts(payload["reply_to"]),
  };
  const common = {
    // The sender picks `id`, so the key names the sender too.
    key: JSON.stringify(["msg", groupId, identity, id]),
    id,
    groupId,
    sender: {
      identity,
      shortId: text(sender["short_id"]),
      verified: sender["verified"] === true,
      verifiedNameRecorded: sender["verified_name_recorded"] !== false,
      newSinceVerified: sender["new_since_verified"] === true,
    },
    addressedToMe: payload["addressed_to_me"] === true,
    attempt,
  };
  if (payload["event"] === "message" && said.length) {
    const all = said.join("\n");
    return {
      kind: "text",
      ...common,
      // Content beside the parts, or beside a part's text, isn't shown either.
      otherParts: said.length < parts.length || holds(body, ["text", ...CONTENT]) || parts.some((part) => holds(part, CONTENT)),
      untrusted: { text: all, ...others },
      framedText: () => `${text(payload["notice"])}\n\n${all}`,
    };
  }
  const file = parts.some((part) => holds(part, ["url", "raw", "file"]));
  const kind = text(payload["event"]).startsWith("task_") ? "task" : file ? "file" : "other";
  return { kind, ...common, untrusted: { text: null, ...others } };
}
