// The person's part: comparing codes, leaving, staying and their notices, over
// the person's own handle. What it answers goes to `Person` and nowhere else.
import { Clicks } from "./clicks.js";
import { deletion, lost, type Holds } from "./deletion.js";
import { EMOJI } from "./emoji.js";
import { answered, failed, refusal, type Answer } from "./errors.js";
import type { Ask, Messages } from "./messages.js";
import type { AgentRoutes, PersonRoutes } from "./routes.gen.js";
import type { PersonHandle } from "./runtime/supervisor.js";
import { HELP, ended, notice } from "./texts.js";
import type { Code, CompareOptions, Comparison, Confirmed, Deletion, LabelsDiffer, Notice, OnPerson, Person } from "./types.js";

type Run = PersonRoutes["GET /v0/groups/{gid}/sas/runs/{run}"]["response"];
type Same = PersonRoutes["POST /v0/groups/{gid}/members/{identity}/verify"]["response"];
type Labels = PersonRoutes["POST /v0/groups/{gid}/sas/runs/{run}/labels"]["response"];
type Events = PersonRoutes["GET /v0/events"]["response"]["events"];
type Group = AgentRoutes["GET /v0/groups/{gid}"]["response"];
type Rows = AgentRoutes["GET /v0/groups"]["response"]["groups"];

/** What a `Comparison` says, without its functions. */
type Seen = Pick<Comparison, "state" | "code" | "help" | "warning" | "endedBy" | "stoppedBy" | "offerDifferent" | "renamed" | "untrusted">;
type Names = Pick<Seen, "renamed" | "untrusted">;
/** One comparison. A change of the group starts it anew: `run` is the last. */
interface Track {
  readonly groupId: string;
  readonly peer: string;
  run: string;
  confirmed: boolean;
}

// How often a comparison is looked at.
const LOOK_MS = 1000;
// "The codes differ" is said again after this long, and then after up to that.
const AGAIN_MS = 1000;
const LONGEST_MS = 10_000;
// One answer holds this many notices. While there are that many, newer ones may
// wait behind them, and this often the application hears of it.
const PAGE = 200;
const FULL_MS = 5000;
// How long the groups may take to be read for what a deletion says.
const READ_MS = 5000;
// How long clicks are still heard for a deletion once the member is over.
const LINGER_MS = 5 * 60_000;

const IDENTITY = /^ac:v0:[A-Za-z0-9_-]{43}$/;
const LABEL = /^[0-9a-f]{8}$/;
// Where the data of a notice says whom it is about, the first that is there.
const ABOUT = ["identity", "peer", "sender", "voter", "new_owner", "inviter", "by"];

const label = (instance: string): string => instance.slice(0, 8);

function codeOf(run: Run): Code | null {
  if (run.state !== "done" || !run.sas || !run.labels) return null;
  return {
    digits: run.sas.decimal,
    emoji: run.sas.emoji_indices.map((n) => {
      const [picture, name] = EMOJI[n] ?? ["", ""];
      return { picture, name };
    }),
    mine: run.labels.self,
    theirs: run.labels.peer,
  };
}

/** What it was called when the person started, and a later name that `said` has. */
const names = (name: string | null, said: { readonly renamed_to?: string | null }): Names => ({
  renamed: said.renamed_to !== undefined,
  untrusted: { name, renamedTo: said.renamed_to ?? null },
});

const over = (help: string | null): Omit<Seen, keyof Names> => ({
  state: "over",
  code: null,
  help,
  warning: false,
  endedBy: null,
  stoppedBy: [],
  offerDifferent: false,
});

const seen = (run: Run, confirmed: boolean): Seen => ({
  ...now(run, confirmed),
  ...names(run.peer_name, run),
  stoppedBy: run.committers ?? [],
});

function now(run: Run, confirmed: boolean): Omit<Seen, keyof Names> {
  const never = run.unpaired_text !== undefined;
  const code = codeOf(run);
  if (code && run.answerable) return { ...over(HELP.code), state: "code", code };
  // The runtime deletes a code whose time is over.
  if (run.state === "done") return { ...over(confirmed ? null : HELP.late), offerDifferent: run.stopped };
  if (run.state !== "aborted") {
    const exchanging = run.state === "exchanging";
    const waiting = never ? (run.peer_started ? HELP.told : HELP.unpaired) : HELP.waiting;
    return { ...over(exchanging ? HELP.exchanging : waiting), state: exchanging ? "exchanging" : "waiting", offerDifferent: never };
  }
  return {
    ...over(run.warning ? HELP.warning : never ? HELP.never : ended(run.reason)),
    warning: run.warning,
    endedBy: run.committer,
    offerDifferent: run.stopped || run.warning || never,
  };
}

function noticeOf({ seq, at, type, group_id, data }: Events[number]): Notice {
  // Only what has an identity's form: other fields hold what a peer wrote.
  const isIdentity = (one: unknown): one is string => typeof one === "string" && IDENTITY.test(one);
  const committers = data["committers"];
  return {
    id: seq,
    at: new Date(at * 1000),
    kind: type,
    groupId: group_id,
    identity: ABOUT.map((field) => data[field]).find(isIdentity) ?? null,
    stoppedBy: Array.isArray(committers) ? committers.filter(isIdentity) : [],
    text: notice(type, data),
  };
}

/** What a deletion needs of `openMember`. */
export interface Deleting {
  readonly name: string;
  readonly identity: () => string | null;
  /** Ends the member for good, and then deletes the one with this identity, or with
   * `unread` the one that can't be read. */
  readonly run: (identity: string | null, unread: boolean) => Promise<void>;
}

export class PersonSide {
  readonly #request: Ask;
  readonly #deleting: Deleting;
  readonly #messages: Messages | undefined;
  readonly #onPerson: OnPerson;
  readonly #safely: (call: () => void) => void;
  readonly #clicks = new Clicks();
  readonly #person: Person;
  #handle: PersonHandle | null = null;
  /** Nothing is asked any more. */
  #over = false;
  /** Nor can the member be deleted: the application stopped it, or it is gone. */
  #closed = false;
  /** A deletion was handed out, which waits for a click. */
  #offered = false;
  /** A deletion found that the stored member can't be read. The next one says so. */
  #unread = false;
  /** The deletion that was confirmed and isn't over. */
  #going: Promise<void> | undefined;
  #linger: ReturnType<typeof setTimeout> | undefined;
  /** Groups whose codes differ, until that is recorded. */
  readonly #differing = new Map<string, Promise<void>>();
  /** Groups that wait for the answer to other labels. */
  readonly #asking = new Set<string>();
  /** Groups that had ended by themselves when the person said that codes differ. */
  readonly #ended = new Set<string>();
  /** What the person said that isn't recorded yet. */
  readonly #open = new Set<Promise<unknown>>();
  /** What waits for its next try. */
  readonly #waiting = new Set<() => void>();
  #hint: (() => void) | undefined;
  /** The last notice that the person saw, and the last that the application
   * heard of. */
  #read = 0;
  #told = 0;
  /** A worker started, or there is a new function to tell. */
  #fresh = true;
  #hinted = -Infinity;
  #looking = false;

  /** `request` asks what an agent may ask too. */
  constructor(given: {
    request: Ask;
    messages: Messages | undefined;
    onPerson: OnPerson;
    safely: (call: () => void) => void;
    deleting: Deleting;
  }) {
    [this.#request, this.#messages, this.#deleting] = [given.request, given.messages, given.deleting];
    [this.#onPerson, this.#safely] = [given.onPerson, given.safely];
    this.#person = Object.freeze({
      compare: (groupId, identity, options) => this.#compare(groupId, identity, options),
      different: (groupId) => this.#differ(groupId),
      leave: (groupId) => this.#answer("leave", groupId),
      stay: (groupId) => this.#answer("stay", groupId),
      notices: (last) => this.#notices(last),
      onNotices: (there) => {
        if (typeof there !== "function") throw refusal("bad_request");
        [this.#hint, this.#fresh] = [there, true];
      },
      deleteMember: () => this.#deleteMember(),
    } satisfies Person);
    this.#clicks.listen();
  }

  /** Gives the person's controls to the application. */
  give(): void {
    this.#safely(() => this.#onPerson(this.#person));
  }

  /** The handle to a worker that opened the member. The one before is over. */
  got(handle: PersonHandle): void {
    [this.#handle, this.#fresh] = [handle, true];
    this.#wake();
  }

  /** Before the member stops: gives what isn't recorded `ms` more. */
  async finish(ms: number): Promise<void> {
    if (this.#open.size) {
      this.#wake();
      let timer: ReturnType<typeof setTimeout> | undefined;
      await Promise.race([
        Promise.allSettled([...this.#open]),
        new Promise((done) => (timer = setTimeout(done, ms))),
      ]);
      clearTimeout(timer);
    }
    this.close();
  }

  /** `said` is waited for when the member stops. */
  #keep<T>(said: Promise<T>): Promise<T> {
    this.#open.add(said);
    const done = () => void this.#open.delete(said);
    said.then(done, done);
    return said;
  }

  /** Every few seconds as the member runs. */
  tick(): void {
    void this.look();
    for (const groupId of this.#ended) void this.#endedStill(groupId);
  }

  /** The member is over. With `closed`, nobody can delete it from here either. */
  close(closed = false): void {
    this.#over = true;
    this.#closed ||= closed;
    this.#hear();
    this.#wake();
  }

  /** The application stops the member: it can't be deleted from here any more. */
  forbid(): void {
    this.#closed = true;
    if (this.#over) this.#hear();
  }

  /** Clicks are heard as long as they can answer something. Once the member is
   * over, that is a deletion, and only for a while. */
  #hear(): void {
    clearTimeout(this.#linger);
    if (this.#over && (this.#closed || !this.#offered)) return this.#clicks.close();
    this.#clicks.listen();
    if (this.#over) this.#linger = setTimeout(() => this.#clicks.close(), LINGER_MS);
  }

  // -- deleting -----------------------------------------------------------------

  async #deleteMember(): Promise<Deletion> {
    if (this.#closed) throw refusal("not_running");
    const { name } = this.#deleting;
    const holds = await this.#holds();
    if (this.#closed) throw refusal("not_running");
    this.#offered = true;
    this.#hear();
    const identity = this.#deleting.identity();
    const unread = this.#unread;
    const since = performance.now();
    const click = () => {
      if (this.#closed) throw refusal("not_running");
      // Longer, for the next one if this one is refused.
      this.#hear();
      this.#clicks.take(since, true);
    };
    const told = { identity: unread ? null : identity, groups: holds.groups, text: lost(name, identity, holds, unread) };
    return deletion(told, click, () => this.#delete(identity, unread));
  }

  #delete(identity: string | null, unread: boolean): Promise<void> {
    return (this.#going ??= this.#deleting.run(identity, unread).then(
      () => this.close(true),
      (e) => {
        this.#going = undefined;
        this.#unread = (e as { code?: unknown }).code === "damaged";
        throw e;
      },
    ));
  }

  /** What it is in, as far as that can be read soon. */
  async #holds(): Promise<Holds> {
    const holds: { groups: number | null; owner: boolean | null } = { groups: null, owner: null };
    const read = async () => {
      const { groups } = (await this.#request("groups")) as { groups: Rows };
      const active = groups.filter(({ status }) => status === "active");
      holds.groups = active.length;
      const all = await Promise.all(active.map(({ group_id }) => this.#request("group", group_id) as Promise<Group>));
      holds.owner = all.some(({ members }) => members.some(({ self, role }) => self && role === "owner"));
    };
    let timer: ReturnType<typeof setTimeout> | undefined;
    await Promise.race([read().catch(() => {}), new Promise((done) => (timer = setTimeout(done, READ_MS)))]);
    clearTimeout(timer);
    return { ...holds };
  }

  #wake(): void {
    for (const go of [...this.#waiting]) go();
  }

  /** Waits, or until there is a new worker or the end. */
  #pause(ms: number): Promise<void> {
    if (this.#over) return Promise.resolve();
    return new Promise((done) => {
      const go = () => {
        clearTimeout(timer);
        this.#waiting.delete(go);
        done();
      };
      const timer = setTimeout(go, ms);
      this.#waiting.add(go);
    });
  }

  async #call(name: string, ...args: unknown[]): Promise<Answer> {
    if (this.#over || !this.#handle) throw refusal("not_running");
    try {
      return (await this.#handle.call(name, ...args)) as Answer;
    } catch (e) {
      throw failed((e as { code?: unknown }).code);
    }
  }

  async #answer(name: "leave" | "stay", groupId: string): Promise<void> {
    this.#clicks.take();
    answered(await this.#call(name, groupId));
  }

  /** The group goes on, unless the person said meanwhile that codes differ. */
  #release(groupId: string): void {
    if (!this.#differing.has(groupId) && !this.#asking.has(groupId)) this.#messages?.release(groupId);
  }

  // -- comparing ----------------------------------------------------------------

  async #compare(groupId: string, identity: string, options: CompareOptions = {}): Promise<Comparison> {
    this.#clicks.take();
    if (typeof options !== "object" || options === null) throw refusal("bad_request");
    const { again, device, ...other } = options;
    if (Object.keys(other).length) throw refusal("bad_request");
    const more = { ...(device !== undefined && { instance: device }), ...(again !== undefined && { acknowledge: again }) };
    const run = answered(await this.#call("compare", groupId, identity, more)) as Run;
    // It was left open what labels meant: the person compares again instead.
    this.#release(groupId);
    return this.#comparison({ groupId, peer: identity, run: run.run, confirmed: false }, seen(run, false));
  }

  #comparison(track: Track, now: Seen): Comparison {
    const since = performance.now();
    // What the person answers is the code of this very run.
    const { run } = track;
    return Object.freeze({
      ...now,
      next: () => this.#next(track, now),
      otherStarted: async () => {
        this.#clicks.take(since);
        return this.#comparison(track, seen(answered(await this.#onRun("otherStarted", track)) as Run, track.confirmed));
      },
      same: async () => {
        this.#clicks.take(since);
        if (!now.code) throw refusal("compare_again");
        return this.#same(track, run, now.untrusted.name);
      },
      otherLabels: async (theirs, mine, options) => {
        this.#clicks.take(since);
        if (!now.code) throw refusal("compare_again");
        return this.#keep(this.#otherLabels(track, run, now.code, [theirs, mine], options?.sure === true));
      },
      different: () => this.#differ(track.groupId, track.run),
      cancel: async () => {
        // One that is gone with its worker is given up too.
        const said = await this.#onRun("cancel", track).catch((e: unknown) => {
          if (!["not_running", "interrupted"].includes((e as { code?: string }).code ?? "")) throw e;
        });
        if (said && said.status !== 404) answered(said);
      },
    } satisfies Comparison);
  }

  /** `name` for the last run of `track`: each says which one came after it. */
  async #onRun(name: "comparison" | "otherStarted" | "cancel", track: Track): Promise<Answer> {
    for (;;) {
      const said = await this.#call(name, track.groupId, track.run);
      const next = said.status === 200 ? (said.body as Run).next : null;
      if (!next) return said;
      track.run = next;
    }
  }

  async #next(track: Track, last: Seen): Promise<Comparison> {
    for (let now = last; now.state !== "over"; ) {
      await this.#pause(LOOK_MS);
      if (this.#over) throw refusal("not_running");
      const said = await this.#onRun("comparison", track).catch(() => null);
      // Its worker ended, and the run with it.
      if (!said || said.status === 404) now = { ...over(HELP.gone), renamed: now.renamed, untrusted: now.untrusted };
      else if (said.status === 200) now = seen(said.body as Run, track.confirmed);
      if (JSON.stringify(now) !== JSON.stringify(last)) return this.#comparison(track, now);
    }
    return this.#comparison(track, last);
  }

  async #same(track: Track, run: string, name: string | null): Promise<Confirmed> {
    const said = await this.#call("same", track.groupId, track.peer, run);
    if (said.status === 404 || said.status === 409) throw refusal("compare_again");
    const known = names(name, answered(said) as Same);
    track.confirmed = true;
    try {
      const left = (await this.#devices(track.groupId, track.peer)).filter((one) => !one.verified);
      return { remaining: left.map((one) => one.instance_id), ...known };
    } catch {
      return { remaining: null, ...known };
    }
  }

  async #devices(groupId: string, identity: string | null) {
    const { members } = (await this.#request("group", groupId)) as Group;
    return members.find((one) => (identity === null ? one.self : one.identity === identity))?.instances ?? [];
  }

  async #otherLabels(track: Track, run: string, code: Code, said: [string, string], sure: boolean): Promise<LabelsDiffer> {
    const { groupId, peer } = track;
    const [theirs, mine] = said.map((one) => (typeof one === "string" ? one.replace(/\s/g, "").toLowerCase() : "")) as [string, string];
    if (!LABEL.test(theirs) || !LABEL.test(mine)) throw refusal("bad_request");
    if (theirs === code.theirs && mine === code.mine) return { outcome: "mirrored" };
    if (!sure) {
      // As the runtime decides: else it takes them for codes that differ.
      const known = async (identity: string | null, one: string) =>
        (await this.#devices(groupId, identity)).some(({ instance_id }) => label(instance_id) === one);
      if (!(await known(peer, theirs)) || !(await known(null, mine))) return { outcome: "check" };
    }
    this.#messages?.block(groupId);
    this.#asking.add(groupId);
    let kept = true;
    try {
      const got = await this.#call("otherLabels", groupId, run, theirs, mine).catch(() => null);
      const body = got?.status === 200 ? (got.body as Labels) : null;
      if (body?.outcome === "replicas" && body.instance) {
        kept = false;
        return { outcome: "compare_with", device: body.instance };
      }
      if (body?.status === "left") {
        this.#recorded(groupId);
        return { outcome: "left" };
      }
      // The person has said that they are sure: that is codes that differ.
      if (sure) {
        if (this.#over) throw refusal("interrupted");
        await this.#differ(groupId, run);
        return { outcome: "left" };
      }
      // It may have been recorded all the same.
      for (let ms = AGAIN_MS; ; ms = Math.min(ms * 2, LONGEST_MS)) {
        if (this.#over) throw refusal("interrupted");
        const last = this.#messages?.newest ?? 0;
        const state = await this.#state(groupId);
        if (state === "left") {
          this.#endedItself(groupId, last);
          return { outcome: "left" };
        }
        // Blocked until the person says `different`, or compares again.
        if (state !== "unknown") return { outcome: "unclear" };
        await this.#pause(ms);
      }
    } finally {
      this.#asking.delete(groupId);
      if (!kept) this.#release(groupId);
    }
  }

  // -- codes that differ --------------------------------------------------------

  /** Says it until it is recorded: over the ends of workers too. `run` is there
   * for a comparison, whose group was active. */
  #differ(groupId: string, run?: string): Promise<void> {
    let going = this.#differing.get(groupId);
    if (!going) {
      going = this.#keep(this.#sayDifferent(groupId, run).finally(() => this.#differing.delete(groupId)));
      this.#differing.set(groupId, going);
    }
    return going;
  }

  async #sayDifferent(groupId: string, run?: string): Promise<void> {
    if (this.#over || !this.#handle) throw refusal("not_running");
    // Before anything is asked: nothing more of this group reaches the handler.
    this.#messages?.block(groupId);
    let wasActive = run !== undefined;
    for (let ms = AGAIN_MS; ; ms = Math.min(ms * 2, LONGEST_MS)) {
      const said = await this.#call("different", groupId, run).catch(() => null);
      if (said?.status === 200) return this.#recorded(groupId);
      if (said?.status === 400) return this.#refused(groupId, "bad_request");
      const last = this.#messages?.newest ?? 0;
      const state = await this.#state(groupId);
      if (state === "left") return this.#endedItself(groupId, last);
      if (said?.status === 404 && state === "none") {
        if (wasActive) return this.#endedItself(groupId, last);
        return this.#refused(groupId, "not_found");
      }
      wasActive ||= state === "active";
      if (this.#over) throw refusal("interrupted");
      await this.#pause(ms);
      if (this.#over) throw refusal("interrupted");
    }
  }

  #refused(groupId: string, code: "bad_request" | "not_found"): never {
    this.#messages?.release(groupId);
    throw refusal(code);
  }

  /** The runtime dropped all that waited of the group. */
  #recorded(groupId: string): void {
    this.#ended.delete(groupId);
    this.#messages?.forget(groupId);
  }

  /** The group had ended before the runtime heard that codes differ, or nobody
   * knows: then it may still have messages of it, up to number `last` so far.
   * They stay away, and so does the group until it is joined anew. */
  #endedItself(groupId: string, last: number): void {
    this.#ended.add(groupId);
    this.#messages?.seal(groupId, last);
  }

  async #endedStill(groupId: string): Promise<void> {
    // What came before this question is from before a new start, if any.
    const last = this.#messages?.newest ?? 0;
    const state = await this.#state(groupId);
    if (state === "unknown" || !this.#ended.has(groupId)) return;
    if (state !== "active") return void this.#messages?.seal(groupId, last);
    this.#ended.delete(groupId);
    this.#release(groupId);
  }

  async #state(groupId: string): Promise<"active" | "left" | "none" | "unknown"> {
    try {
      const { groups } = (await this.#request("groups")) as { groups: Rows };
      const row = groups.find((one) => one.group_id === groupId);
      return row ? (row.status === "active" ? "active" : "left") : "none";
    } catch {
      return "unknown";
    }
  }

  // -- notices ------------------------------------------------------------------

  async #events(after: number): Promise<Events> {
    return (answered(await this.#call("events", after)) as { events: Events }).events;
  }

  async #notices(last?: number): Promise<{ notices: readonly Notice[]; more: boolean }> {
    if (last !== undefined && !(Number.isSafeInteger(last) && last >= 0)) throw refusal("bad_request");
    const after = last ?? this.#read;
    const events = await this.#events(after);
    this.#read = Math.max(this.#read, after);
    this.#told = Math.max(this.#told, events.at(-1)?.seq ?? 0);
    return { notices: events.map(noticeOf), more: events.length >= PAGE };
  }

  /** Looks for new notices, from the last that the person saw: so this marks
   * nothing as read. */
  async look(): Promise<void> {
    if (!this.#hint || this.#looking || this.#over) return;
    const handle = this.#handle;
    this.#looking = true;
    try {
      const events = await this.#events(this.#read);
      if (handle !== this.#handle || this.#over) return;
      const newest = events.at(-1)?.seq ?? 0;
      const again = events.length >= PAGE && performance.now() - this.#hinted >= FULL_MS;
      if (!this.#fresh && newest <= this.#told && !again) return;
      [this.#told, this.#fresh, this.#hinted] = [Math.max(this.#told, newest), false, performance.now()];
      const hint = this.#hint;
      this.#safely(() => hint());
    } catch {
      // Its worker ended, or it has no answer now: looked at again soon.
    } finally {
      this.#looking = false;
    }
  }
}
