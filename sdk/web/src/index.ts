// What an application may use: what is exported here. Everything else in this
// package can change in any release.
import { Supervisor } from "./runtime/supervisor.js";
import type { AgentRoutes } from "./routes.gen.js";
import type { State as Told } from "./runtime/supervisor.js";

/** Why a member doesn't run. `help` says what to do about it. */
export type Reason =
  /** Its program failed. */
  | "panicked"
  /** The device or the browser has no room left. */
  | "full"
  /** The stored data can't be used now. */
  | "storage"
  /** Stored data is damaged. */
  | "damaged"
  /** Another tab or window runs this member. */
  | "held"
  /** Part of the stored data is gone, so this member can't go on. */
  | "lost"
  /** The stored data is from another version of this package. */
  | "version"
  /** The options are refused. */
  | "settings"
  /** The worker or the module didn't load. */
  | "worker"
  | "other";

export type ErrorCode = Reason | "bad_request";

/** What this package's functions fail with. Its message is for people, and
 * holds nothing that was given to the call. */
export class AgentConnectError extends Error {
  override readonly name = "AgentConnectError";
  readonly code: ErrorCode;
  constructor(code: ErrorCode, message: string) {
    super(message);
    this.code = code;
  }
}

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
  readonly onState?: (state: State) => void;
}

export interface Member {
  /** Who this member is to everybody else: `ac:v0:…`. */
  readonly identity: string;
  /** Starts it anew from what is stored: after it gave up, instead of waiting,
   * or because it answers nothing. */
  restart(): void;
  /** Stops it for good; `openMember` opens it again. A worker that doesn't
   * answer is ended by force after a few seconds. */
  stop(): Promise<void>;
}

const OPTIONS = ["relay", "name", "displayName", "onState"];
// How often it is asked whether it has its relay: nothing tells by itself.
const ASK_MS = 2000;
// How long it may take to answer that before it is told as not answering.
const SILENT_MS = 10_000;
const SILENT =
  "This member doesn't answer now. It may only be busy: wait a moment. If it stays like this, start it again.";
// How long a member may take to stop tidily.
const STOP_MS = 5000;

const refuse = (what: string): never => {
  throw new AgentConnectError("bad_request", what);
};

function checked(options: OpenOptions): OpenOptions {
  if (typeof options !== "object" || options === null) refuse("openMember needs its options");
  // A misspelled one would be missing without anybody hearing of it.
  if (Object.keys(options).some((name) => !OPTIONS.includes(name))) {
    refuse(`openMember has these options: ${OPTIONS.join(", ")}`);
  }
  const { relay, name, displayName, onState } = options;
  if ([relay, name, displayName].some((text) => typeof text !== "string")) {
    refuse("relay, name and displayName have to be texts");
  }
  if (onState !== undefined && typeof onState !== "function") refuse("onState has to be a function");
  return { ...options };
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
  const { relay, name, displayName, onState } = checked(options);
  return new Promise((resolve, reject) => {
    let identity: string | undefined;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let running: Told | undefined;
    let connected = false;
    let answers = true;
    let stopping: Promise<void> | undefined;

    // The application's own mistake is reported as one, and stops nothing here.
    const say = (state: Told) => {
      try {
        onState?.(told(state, connected, answers));
      } catch (e) {
        reportError(e);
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
        const { status, body } = (await supervisor.call("status")) as {
          status: number;
          body: AgentRoutes["GET /v0/status"]["response"];
        };
        if (status === 200) now = body.relay.connected;
      } catch {
        // Its worker ended, or it has no answer now.
      }
      // Another worker is there by now, or none.
      if (mine !== running) return;
      clearTimeout(timer);
      timer = setTimeout(ask, ASK_MS);
      if (now === connected && answers) return;
      [connected, answers] = [now, true];
      say(mine);
    };
    const tell = (state: Told) => {
      if (stopping) return;
      clearTimeout(timer);
      running = state.state === "running" ? state : undefined;
      [connected, answers] = [false, true];
      say(state);
      if (running) {
        resolve(member);
        void ask();
      } else if (state.state === "gave_up" && identity === undefined) {
        stopping = supervisor.stop();
        reject(new AgentConnectError(state.why, state.help));
      }
    };

    let supervisor: Supervisor;
    try {
      supervisor = new Supervisor({
        // Written so that a bundler finds the worker.
        start: () => new Worker(new URL("./worker.js", import.meta.url), { type: "module" }),
        open: async (call) => {
          const settings = { relay: { url: relay }, daemon: { display_name: displayName } };
          const opened = (await call("open", name, settings, false)) as string;
          // The browser deleted everything meanwhile, and this is a new member.
          if (opened !== (identity ??= opened)) throw Object.assign(new Error("another member"), { why: "lost" });
        },
        tell,
      });
    } catch {
      reject(new AgentConnectError("worker", "No worker can be made here."));
      return;
    }
    const member: Member = Object.freeze({
      get identity() {
        return identity as string;
      },
      restart() {
        if (!stopping) supervisor.restart();
      },
      stop() {
        return (stopping ??= stop());
      },
    });
    const stop = async () => {
      clearTimeout(timer);
      running = undefined;
      let late: ReturnType<typeof setTimeout> | undefined;
      await Promise.race([
        // Its files are closed even if that fails, and there is nobody to ask again.
        supervisor.call("stop").catch(() => {}),
        new Promise((done) => (late = setTimeout(done, STOP_MS))),
      ]);
      clearTimeout(late);
      await supervisor.stop();
    };
    say({ state: "starting" });
  });
}
