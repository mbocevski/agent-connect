// Deleting a member from this browser: what the person is told first, and the
// worker that does it. That worker opens no member, and nothing starts it anew.
import { AgentConnectError } from "./errors.js";
import { HELP } from "./runtime/supervisor.js";
import type { Deletion } from "./types.js";

/** What is known of the member's groups: how many it is in, and whether it owns
 * one. `null` for what couldn't be read. */
export interface Holds {
  readonly groups: number | null;
  readonly owner: boolean | null;
}

// How long a deletion may take before it is told that nobody knows its outcome.
const DELETE_MS = 30_000;

const OWNS = {
  yes: " It owns a group, which is left without an owner who can act.",
  unknown: " If it owns a group, that group is left without an owner who can act.",
  no: "",
};

/** What the person reads before they confirm. With `unread`, what is stored couldn't
 * be read, so it may be another member than `identity`. */
export function lost(name: string, identity: string | null, { groups, owner }: Holds, unread: boolean): string {
  const doubt = unread
    ? `The member that is stored here can't be read, so nobody can tell whether it is ${identity} or another one, such as somebody else's who uses this browser. `
    : identity === null
      ? "Nobody has checked whose member this is: it may be somebody else's who uses this browser. "
      : "";
  const who = identity === null || unread ? `the member "${name}" of this site, whose identity isn't known,` : `the member ${identity}`;
  const many = groups === null ? "its groups" : groups === 1 ? "its place in 1 group" : `its place in ${groups} groups`;
  return (
    `${doubt}This deletes ${who} from this browser: its identity, ${many} and all its messages here. It can't be undone. ` +
    "The others still see it in their groups until somebody removes it, and nothing tells them. " +
    `To take part again you need a new invite to every group.${OWNS[owner === null ? "unknown" : owner ? "yes" : "no"]}`
  );
}

const unknown = () =>
  new AgentConnectError("interrupted", "It isn't known whether this member was deleted. Try again: that finishes it.");
const untouched = (code: "held" | "another" | "settings" | "worker") => new AgentConnectError(code, `Nothing was deleted. ${HELP[code]}`);
const unreadable = () =>
  new AgentConnectError(
    "damaged",
    "Nothing was deleted. What is stored here can't be read, so nobody can tell which member it is. Restart the browser and try again. If it stays like this, ask to delete it once more, and read what it says then.",
  );

/** Deletes the member `name` in a worker of its own from `start`: only the one
 * with `identity`, if that is known. With `unread`, also one that can't be read. */
export async function deleteStored(start: () => Worker, name: string, identity: string | null, unread: boolean): Promise<void> {
  let worker: Worker;
  try {
    worker = start();
  } catch {
    throw untouched("worker");
  }
  const { port1: port, port2 } = new MessageChannel();
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    await new Promise<void>((resolve, reject) => {
      // Once it was asked, only its answer says what became of the member.
      let asked = false;
      const failed = () => reject(asked ? unknown() : untouched("worker"));
      worker.addEventListener("error", failed);
      worker.addEventListener("messageerror", failed);
      worker.addEventListener("message", ({ data: [what] }: MessageEvent<[string]>) => {
        if (what !== "ready") return failed();
        if (asked) return;
        asked = true;
        worker.postMessage(["human"], [port2]);
        port.postMessage([1, "deleteMember", [name, identity ?? undefined, unread]]);
      });
      port.onmessage = ({ data: [, done, , why] }: MessageEvent<[number, boolean, unknown, unknown]>) => {
        if (done) resolve();
        else if (why === "held" || why === "another" || why === "settings") reject(untouched(why));
        else if (why === "damaged") reject(unreadable());
        else reject(unknown());
      };
      timer = setTimeout(failed, DELETE_MS);
    });
  } finally {
    clearTimeout(timer);
    port.close();
    worker.terminate();
  }
}

/** What the person is handed: `run` deletes, and `click` fails without a click of
 * theirs from after now. */
export function deletion(told: Pick<Deletion, "identity" | "groups" | "text">, click: () => void, run: () => Promise<void>): Deletion {
  let going: Promise<void> | undefined;
  return Object.freeze({
    ...told,
    confirm() {
      if (going) return going;
      try {
        click();
      } catch (e) {
        return Promise.reject(e);
      }
      return (going = run());
    },
  });
}
