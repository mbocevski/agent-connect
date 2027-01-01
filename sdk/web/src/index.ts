// What an application may use: what is exported here. Everything else in this
// package can change in any release.
import { Supervisor } from "./runtime/supervisor.js";
import { deleteStored } from "./deletion.js";
import { AgentConnectError, answered, failed, type Reason } from "./errors.js";
import { groupCalls } from "./groups.js";
import { Messages, type Ask } from "./messages.js";
import type { AgentRoutes } from "./routes.gen.js";
import type { State as Told } from "./runtime/supervisor.js";
import { PersonSide } from "./person.js";
import type { GroupInfo, GroupSummary, Invite, OnGroups, OnMessage, OnPerson, SendOptions, Sent } from "./types.js";

export { AgentConnectError } from "./errors.js";
export { memberLabel } from "./texts.js";
export type { CallCode, ErrorCode, Reason } from "./errors.js";
export type * from "./types.js";

/** What a member does now. Each `help` is a text to show to the person. */
export type State =
  /** It opens. `help` if that takes longer than usual. */
  | { readonly state: "starting"; readonly help: string | null }
  /** It is open. Without a connection to the relay it goes on trying. `answers`
   * is false once it has said nothing for ten seconds: it may be busy, or hang,
   * so offer the person `restart()`. `help` says that then, and else what this
   * application can't do for them. */
  | {
      readonly state: "running";
      readonly connected: boolean;
      readonly answers: boolean;
      readonly help: string;
    }
  /** Its worker ended, and the next one starts by itself. */
  | { readonly state: "restarting"; readonly reason: Reason; readonly inMs: number }
  /** It starts again only if the application asks for it. */
  | { readonly state: "gave_up"; readonly reason: Reason; readonly help: string };

export interface OpenOptions {
  /** The relay, such as `wss://relay.example.org`. It has to allow this origin. */
  readonly relay: string;
  /** Which member of this origin: up to 64 of `a` to `z`, `0` to `9` and `-`.
   * Another name is another member. */
  readonly name: string;
  /** What the others in a group see. */
  readonly displayName: string;
  /** The member that the application remembers. If it isn't what is stored here,
   * nothing is opened and nothing new is made. Leave it out for a new member. */
  readonly identity?: string;
  readonly onState?: (state: State) => void;
  /** Without it, messages wait in this browser: the newest 10,000. */
  readonly onMessage?: OnMessage;
  readonly onGroups?: OnGroups;
  /** Without it, nobody can compare codes here or see their notices. */
  readonly onPerson?: OnPerson;
}

export interface Member {
  /** Who this member is to everybody else: `ac:v0:…`. */
  readonly identity: string;
  /** Whether the browser keeps what is stored also when it runs short of room;
   * `null` if it doesn't say. Some ask the person first, so it can take long. */
  readonly persisted: Promise<boolean | null>;
  groups(): Promise<readonly GroupSummary[]>;
  groupInfo(groupId: string): Promise<GroupInfo>;
  /** Reads the invite and uses nothing up. */
  inspectInvite(url: string): Promise<Invite>;
  /** Asks to join. Someone in the group may have to approve; once this member is
   * in, the group is in `groups()`. */
  acceptInvite(url: string): Promise<{ readonly inviteId: string }>;
  send(groupId: string, text: string, options?: SendOptions): Promise<Sent>;
  /** `asks_person`: the owner asked everyone to leave, and only the person
   * answers that. */
  leave(groupId: string): Promise<"leaving" | "asks_person">;
  /** Starts it anew from what is stored: after it gave up, instead of waiting,
   * or because it answers nothing. */
  restart(): void;
  /** Stops it for good; `openMember` opens it again. A worker that doesn't
   * answer is ended by force after a few seconds. */
  stop(): Promise<void>;
}

const OPTIONS = ["relay", "name", "displayName", "identity", "onState", "onMessage", "onGroups", "onPerson"];
const IDENTITY = /^ac:v0:[A-Za-z0-9_-]{43}$/;
// How often it is asked whether it has its relay: nothing tells by itself.
const ASK_MS = 2000;
// How long it may take to answer that before it is told as not answering.
const SILENT_MS = 10_000;
const SILENT =
  "This member doesn't answer now. It may only be busy: wait a moment. If it stays like this, start it again.";
// How long a member may take to stop tidily.
const STOP_MS = 5000;

// Written so that a bundler finds the worker, and once, so that it makes one file.
const newWorker = () => new Worker(new URL("./worker.js", import.meta.url), { type: "module" });

const refuse = (what: string): never => {
  throw new AgentConnectError("bad_request", what);
};

function checked(options: OpenOptions): OpenOptions {
  if (typeof options !== "object" || options === null) refuse("openMember needs its options");
  // A misspelled one would be missing without anybody hearing of it.
  if (Object.keys(options).some((name) => !OPTIONS.includes(name))) {
    refuse(`openMember has these options: ${OPTIONS.join(", ")}`);
  }
  // Also one that is there without a value: the application lost it, and a new
  // member isn't what it wants.
  const named = "identity" in options;
  // What is checked is what is used: an option can be a getter, of a class too.
  const { relay, name, displayName, identity, onState, onMessage, onGroups, onPerson } = options;
  if ([relay, name, displayName].some((text) => typeof text !== "string")) {
    refuse("relay, name and displayName have to be texts");
  }
  if (named && (typeof identity !== "string" || !IDENTITY.test(identity))) {
    refuse("identity has to be what `identity` of a member gave; leave it out for a new one");
  }
  const functions = { onState, onMessage, onGroups, onPerson };
  for (const [one, given] of Object.entries(functions)) {
    if (given !== undefined && typeof given !== "function") refuse(`${one} has to be a function`);
  }
  return { relay, name, displayName, identity, ...functions } as OpenOptions;
}

// Only a page can ask for it, no worker.
async function persist(): Promise<boolean | null> {
  try {
    return (await globalThis.navigator?.storage?.persist?.()) ?? null;
  } catch {
    return null;
  }
}

function told(state: Told, connected: boolean, answers: boolean): State {
  switch (state.state) {
    case "running": {
      const help = answers ? ("help" in state ? state.help : "") : SILENT;
      return { state: "running", connected, answers, help };
    }
    case "starting":
      return { state: "starting", help: "help" in state ? state.help : null };
    case "restarting":
      return { state: "restarting", reason: state.why, inMs: state.inMs };
    case "gave_up":
      return { state: "gave_up", reason: state.why, help: state.help };
  }
}

/** Opens the member `name` of this origin, or makes it, in a worker of its own.
 * Fails if it gives up before it was open once; by then it has tried several
 * times, for up to a minute and a half, unless trying again changes nothing. */
export async function openMember(options: OpenOptions): Promise<Member> {
  const { relay, name, displayName, identity: remembered, onState, onMessage, onGroups, onPerson } = checked(options);
  return new Promise((resolve, reject) => {
    let identity = remembered;
    // Asked for when it is open for the first time: a start that fails asks nobody.
    let persisted: Promise<boolean | null> | undefined;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let running: Told | undefined;
    let connected = false;
    let answers = true;
    let stopping: Promise<void> | undefined;
    // The last event that was read, and whether a group changed since `onGroups`.
    let seen = 0;
    let changed = false;

    // The application's own mistake is reported as one, and stops nothing here.
    const safely = (call: () => void) => {
      try {
        call();
      } catch (e) {
        reportError(e);
      }
    };
    const say = (state: Told) => safely(() => onState?.(told(state, connected, answers)));
    const call: Ask = async (name, ...args) => {
      try {
        return await supervisor.call(name, ...args);
      } catch (e) {
        throw failed((e as { code?: unknown }).code);
      }
    };
    const request: Ask = async (name, ...args) => answered(await call(name, ...args));
    const messages = onMessage && new Messages(request, onMessage);
    const remove = async (mine: string | null, unread: boolean) => {
      // Before the first wait: nothing starts the member anew from here on.
      stopping ??= stop();
      await stopping;
      try {
        await deleteStored(newWorker, name, mine, unread);
      } catch (e) {
        // For whoever still waits for it to open.
        reject(e);
        throw e;
      }
      reject(new AgentConnectError("gone", "This member was deleted from this browser."));
    };
    const deleting = { name, identity: () => identity ?? null, run: remove };
    const person = onPerson && new PersonSide({ request, messages, onPerson, safely, deleting });
    // One answer holds a part of the events, so until there are no more.
    const readEvents = async () => {
      for (let more = true; more; ) {
        const { events, gap, oldest_available } = (await request("events", seen)) as AgentRoutes["GET /v0/events"]["response"];
        changed ||= gap || events.some((event) => event.group_id !== null);
        // Past those that are gone too, or each answer would tell of them.
        seen = Math.max(seen, events.at(-1)?.seq ?? 0, oldest_available - 1);
        more = events.length > 0;
      }
    };
    const ask = async () => {
      const mine = running;
      if (!mine) return;
      let now = connected;
      // It isn't ended for that: the next one would be as slow on a slow device.
      // Nor is it asked again: the answer still comes, or never.
      timer = setTimeout(() => {
        [connected, answers] = [false, false];
        say(mine);
      }, SILENT_MS);
      try {
        now = ((await request("status")) as AgentRoutes["GET /v0/status"]["response"]).relay.connected;
        if (onGroups) await readEvents();
      } catch {
        // Its worker ended, or it has no answer now.
      }
      // Another worker is there by now, or none.
      if (mine !== running) return;
      clearTimeout(timer);
      timer = setTimeout(ask, ASK_MS);
      if (now !== connected || !answers) {
        [connected, answers] = [now, true];
        say(mine);
      }
      // `onState` can stop it or start it anew.
      if (mine !== running) return;
      person?.tick();
      if (!changed) return;
      changed = false;
      safely(() => onGroups?.());
    };
    const tell = (state: Told) => {
      if (stopping) return;
      clearTimeout(timer);
      running = state.state === "running" ? state : undefined;
      [connected, answers] = [false, true];
      messages?.pause();
      const mine = running;
      say(state);
      // `onState` can stop it or start it anew.
      if (mine !== running) return;
      if (running) {
        persisted ??= persist();
        resolve(member);
        messages?.start();
        // One call for all that happened before.
        changed = true;
        void ask();
      } else if (state.state === "gave_up" && !persisted) {
        person?.close();
        stopping = supervisor.stop();
        reject(new AgentConnectError(state.why, state.help));
      }
    };

    let supervisor: Supervisor;
    try {
      supervisor = new Supervisor({
        start: newWorker,
        open: async (call) => {
          const settings = { relay: { url: relay }, daemon: { display_name: displayName } };
          // From the first start on it names the member: the browser can delete
          // everything meanwhile, and a new one isn't what goes on here.
          const opened = (await call("open", name, settings, person !== undefined, identity)) as string;
          if (opened !== (identity ??= opened)) throw Object.assign(new Error("another member"), { why: "another" });
        },
        tell,
        human: person ? (handle) => person.got(handle) : null,
      });
    } catch {
      person?.close(true);
      reject(new AgentConnectError("worker", "No worker can be made here."));
      return;
    }
    const member: Member = Object.freeze({
      get identity() {
        return identity as string;
      },
      get persisted() {
        return persisted as Promise<boolean | null>;
      },
      ...groupCalls(call),
      restart() {
        if (!stopping) supervisor.restart();
      },
      stop() {
        const stopped = (stopping ??= stop());
        person?.forbid();
        return stopped;
      },
    });
    const stop = async () => {
      clearTimeout(timer);
      running = undefined;
      messages?.pause();
      // The person said that codes differ, and that isn't recorded yet.
      await person?.finish(STOP_MS);
      let late: ReturnType<typeof setTimeout> | undefined;
      await Promise.race([
        // Its files are closed even if that fails, and there is nobody to ask again.
        supervisor.call("stop").catch(() => {}),
        new Promise((done) => (late = setTimeout(done, STOP_MS))),
      ]);
      clearTimeout(late);
      await supervisor.stop();
    };
    person?.give();
    say({ state: "starting" });
  });
}
