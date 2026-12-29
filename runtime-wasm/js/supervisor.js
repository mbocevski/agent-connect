// Keeps a member's worker running (ADR-011 phase 4). A module that panicked,
// or whose database can't be relied on, is never used again: its worker is
// ended, and a new one opens the node from what is stored.

// How long before each start after a worker that ended, and with that how
// many there are in a row: then it gives up.
export const DELAYS_MS = [1000, 2000, 5000, 15000, 60000];
// A worker that ran this long starts the row anew.
export const SOUND_MS = 10 * 60 * 1000;
// A start that takes longer than this is told as slow. It isn't ended: on a
// slow device the next one would take as long.
export const SLOW_MS = 30 * 1000;
// How long a worker has to close its connection and files before it is ended by
// force: one that hangs never does.
export const END_MS = 2000;

// "Free some storage" makes people clear the site's data, which is the member.
const KEEP = "Don't clear this site's data: that deletes your identity and groups on this device for good.";

// What helps, for each reason a member doesn't run. Nothing here deletes
// anything, and neither does a restart: what is stored stays as it is.
export const HELP = {
  panicked: "Try again. If it goes on, reload the page: a newer version may have the fix.",
  full: `This device or browser has no room left. Delete files or apps you don't need, then try again. ${KEEP}`,
  storage: `The stored data can't be used now. The device may be full, or the data may be damaged. Free space elsewhere on the device, restart the browser and try again. ${KEEP}`,
  damaged: `Stored data is damaged. Restart the browser and try again. If it stays like this, this member can't go on: ask to be invited again as a new one. ${KEEP}`,
  held: "Another tab or window runs this member. Go on there, or close it and try again. If that doesn't help, close the browser completely and open it again.",
  lost: `Part of this member's stored data is gone, so it can't go on: ask to be invited again as a new one. If you were deleting it, delete it again: that finishes it. ${KEEP}`,
  gone: "This member isn't in this browser any more, so it can't go on: ask to be invited again as a new one. If it runs in another browser or on another device, go on there.",
  another: `Another member is stored here, such as somebody else's who uses this browser. It stays as it is. Go on where your own member is, or ask to be invited again as a new one. ${KEEP}`,
  version: "The stored data is from another version. Reload the page to get the newest one, then try again.",
  settings: "The application's settings are refused: they have to be corrected.",
  worker: "The member's program didn't load. Check the connection, then reload the page.",
  slow: "Starting takes longer than usual. It goes on: wait for it first, since trying again starts from the beginning. If waiting doesn't help, close the browser completely and open it again.",
  other: "Try again. If it goes on, reload the page.",
};
// Trying again by itself changes nothing about these.
const HOPELESS = ["lost", "gone", "another", "version", "settings"];

// What a person reads whose application didn't ask for their handle (`human`
// below), so that nobody can compare codes with them here, and nobody shows
// them their notices. They tell the others themselves: a member that said it to
// them would be believed, and somebody in the middle could say the same. With a
// group's status (`GET /v0/groups/{gid}`) it adds why messages wait there, if
// they do for want of a comparison (SPEC §10.4), and that its owner asked
// everyone to leave (`close_pending`), which the agent can't answer.
export function noCodes(group) {
  const text =
    "This app can't compare codes. If somebody asks you to, tell them so, in person or on a call. " +
    "It also can't show you the notices meant only for you, such as that a message was lost.";
  const { self, members } = group?.trust_state ?? {};
  const says = [text];
  const waits = group?.policy?.require_verified && self !== "verified" && members > 1;
  if (waits)
    says.push("This group holds messages back until codes were compared with every device in it. This app can't do that, so messages don't arrive here.");
  if (group?.close_pending)
    says.push("The owner has asked to close this group. Only you can answer that, and this app has no way to. The owner can remove you.");
  else if (waits) says.push("You can leave the group.");
  return says.join(" ");
}

// Why a call got no answer: `interrupted` if it may have been carried out,
// `not_running` if it never reached a worker. Neither is tried again here.
export class CallError extends Error {
  constructor(code) {
    super(code === "interrupted"
      ? "the member's worker ended: the call may or may not have been carried out"
      : "the member isn't running: the call wasn't made");
    this.code = code;
  }
}

// `start` makes a worker that serves the module (worker.js); `open(call)`
// opens the node in it. `tell(state)` hears what the page should show:
//   {state: "running"}                        the node is open; after a
//                                             restart, what is stored counts
//   {state: "running", why: "no_codes", help} the same without `human`: `help`
//                                             is for the person (`noCodes`)
//   {state: "starting"}                       after `restart()`
//   {state: "starting", why: "slow", help}    it goes on, and may still open
//   {state: "restarting", why, inMs}
//   {state: "gave_up", why, help}             until `restart()`
// Else `why` and `help` are a word and its sentence of HELP.
//
// `human(handle)` is given only by an application that lets a person act for
// themselves: compare codes, leave a group or stay, and read the notices meant
// only for them. It gets the person's handle for each node that opened, before
// `running` is told: `handle.call(name, ...args)`, over a port that nothing else
// here holds, and `handle.close()`. A handle is over with its worker, and the
// next worker's comes only to this function. So nobody gets one from the
// supervisor, but give an agent no more than a function for its own calls, and
// nothing that the person's handle answered: some notices say what the policy
// did with a message, which a peer must not learn (SPEC §10.2).
// Closing it, or the page, answers no comparison: one that is under way times
// out, or is gone with the worker, and nobody is verified.
//
// `page` is where the browser says that its network is gone. A worker hears that in
// WebKit only, and would else go on for a minute with a connection that is dead.
// The browser may never say it, or be wrong: the member then connects again.
export class Supervisor {
  #start; #open; #tell; #time; #human;
  #port = null;
  #worker = null;
  #calls = new Map();
  #next = 1;
  #running = false;
  // The worker there is loaded, so it hears what it is asked.
  #ready = false;
  // Asked to end and not ended yet, and whether another is to begin then.
  #leaving = null;
  #gone = Promise.resolve();
  #waiting = false;
  #failures = 0;
  #since = 0;
  #timer = null;
  #slow = null;
  #stopped = false;
  #page;
  #offline = () => this.#ready && this.#worker?.postMessage(["offline"]);

  constructor({ start, open, tell, human = null, page = globalThis, time = {} }) {
    [this.#start, this.#open, this.#tell, this.#human] = [start, open, tell, human];
    this.#time = {
      now: () => performance.now(),
      after: (ms, f) => setTimeout(f, ms),
      cancel: (timer) => clearTimeout(timer),
      ...time,
    };
    this.#begin();
    this.#page = page;
    page.addEventListener?.("offline", this.#offline);
  }

  // Calls the export `name` in the worker.
  call(name, ...args) {
    if (!this.#running) return Promise.reject(new CallError("not_running"));
    return this.#send(this.#worker, name, args);
  }

  // Starts a new worker now, when the person asks for it: after it gave up,
  // instead of waiting, or because the one there answers nothing.
  restart() {
    if (this.#stopped) return;
    this.#cancel();
    this.#end();
    this.#failures = 0;
    // Told last: the application may stop it, or ask again, as it hears.
    if (this.#again()) this.#tell({ state: "starting" });
  }

  // Ends the worker for good. A node that should end tidily is stopped first.
  // Done when the worker is gone, also one that a restart had ended.
  stop() {
    this.#stopped = true;
    this.#page.removeEventListener?.("offline", this.#offline);
    this.#waiting = false;
    this.#cancel();
    this.#end();
    return this.#gone;
  }

  #cancel() {
    if (this.#timer !== null) this.#time.cancel(this.#timer);
    this.#timer = null;
  }

  // Begins once more, when the last worker is gone; a worker that can't even be
  // made is a fault like others.
  #again() {
    this.#waiting = this.#leaving !== null;
    if (this.#waiting) return true;
    try {
      this.#begin();
      return true;
    } catch {
      this.#failed("worker");
      return false;
    }
  }

  #begin() {
    this.#timer = null;
    this.#since = this.#time.now();
    const worker = this.#start();
    this.#worker = worker;
    this.#ready = false;
    this.#slow = this.#time.after(SLOW_MS, () => {
      this.#slow = null;
      this.#tell({ state: "starting", why: "slow", help: HELP.slow });
    });
    // What comes from a worker that was replaced counts for nothing.
    const failed = (why) => worker === this.#worker && this.#failed(why);
    // Before it is ready its script didn't load; after that the module broke.
    // Firefox tells only the page of a full stack in a task.
    let ready = false;
    worker.addEventListener("error", () => failed(ready ? "panicked" : "worker"));
    worker.addEventListener("messageerror", () => failed("worker"));
    worker.addEventListener("message", ({ data: [what, ...rest] }) => {
      if (worker !== this.#worker) return;
      if (what === "ended") {
        // Where a panic was, for whoever looks into it: never what it said.
        if (rest[1]) console.error(`the member's module panicked at ${rest[1]}`);
        return failed(rest[0]);
      }
      if (what === "ready") {
        ready = this.#ready = true;
        // Its first message: the worker takes no port later.
        const person = this.#human && this.#person(worker);
        return this.#open((name, ...args) => this.#send(worker, name, args)).then(
          () => {
            if (worker !== this.#worker) return;
            this.#settled();
            this.#running = true;
            if (person) this.#human(person);
            // The application may have stopped it as it heard.
            if (worker !== this.#worker) return;
            this.#tell(this.#human
              ? { state: "running" }
              : { state: "running", why: "no_codes", help: noCodes() });
          },
          (e) => failed(e.why),
        );
      }
      this.#answered([what, ...rest], worker);
    });
  }

  // The person's handle: a channel of its own to this worker.
  #person(worker) {
    const { port1: port, port2 } = new MessageChannel();
    worker.postMessage(["human"], [port2]);
    port.onmessage = ({ data }) => this.#answered(data, port);
    this.#port = port;
    return Object.freeze({
      call: (name, ...args) => (this.#running && port === this.#port
        ? this.#post(port, name, args)
        : Promise.reject(new CallError("not_running"))),
      close: () => {
        if (port !== this.#port) return;
        port.close();
        this.#port = null;
        this.#interrupt((to) => to === port);
      },
    });
  }

  // An answer counts only on the channel that its call went through.
  #answered([id, done, said, why], from) {
    const call = this.#calls.get(id);
    if (call?.to !== from) return;
    this.#calls.delete(id);
    if (done) call.resolve(said);
    else call.reject(Object.assign(new Error(said), { why }));
  }

  // The start is over: nothing more to say about how long it takes.
  #settled() {
    if (this.#slow !== null) this.#time.cancel(this.#slow);
    this.#slow = null;
  }

  #send(worker, name, args) {
    if (worker !== this.#worker) return Promise.reject(new CallError("not_running"));
    return this.#post(worker, name, args);
  }

  #post(to, name, args) {
    return new Promise((resolve, reject) => {
      const id = this.#next++;
      this.#calls.set(id, { to, resolve, reject });
      to.postMessage([id, name, args]);
    });
  }

  // Nobody knows what became of the calls to these.
  #interrupt(which) {
    for (const [id, { to, reject }] of [...this.#calls]) {
      if (!which(to)) continue;
      this.#calls.delete(id);
      reject(new CallError("interrupted"));
    }
  }

  // The browser ends a worker even in the middle of a loop, and only then
  // lets go of its lock and its files, maybe a moment later. The next worker
  // waits for them (storage.js, storage.rs), so two never have them. WebKit
  // may not end a loop that never leaves the module: that worker keeps them,
  // and the next ones say `held`, until the browser is closed.
  //
  // Before that it is asked to close them itself (worker.js), which cures a
  // fault of Firefox's. One that isn't loaded yet has none.
  #end() {
    const worker = this.#worker;
    this.#worker = null;
    this.#settled();
    this.#running = false;
    this.#port?.close();
    this.#port = null;
    this.#interrupt(() => true);
    if (worker && this.#ready) this.#leave(worker);
    else worker?.terminate();
  }

  #leave(worker) {
    let left;
    this.#gone = new Promise((done) => (left = done));
    const gone = () => {
      if (worker !== this.#leaving) return;
      this.#time.cancel(timer);
      this.#leaving = null;
      worker.terminate();
      left();
      if (this.#waiting) this.#again();
    };
    this.#leaving = worker;
    const timer = this.#time.after(END_MS, gone);
    worker.addEventListener("message", ({ data: [what] }) => what === "gone" && gone());
    worker.postMessage(["end"]);
  }

  #failed(why) {
    if (this.#time.now() - this.#since >= SOUND_MS) this.#failures = 0;
    this.#end();
    if (!Object.hasOwn(HELP, why)) why = "other";
    const inMs = HOPELESS.includes(why) ? undefined : DELAYS_MS[this.#failures++];
    if (inMs === undefined) return this.#tell({ state: "gave_up", why, help: HELP[why] });
    this.#timer = this.#time.after(inMs, () => this.#again());
    this.#tell({ state: "restarting", why, inMs });
  }
}
