// A member's worker (ADR-011 phase 4): answers the page's calls to the module,
// and says once when it has ended. The page (supervisor.js) then ends the
// worker, whatever it still does.
//
// The agent's calls and the person's come through channels of their own, and
// which one it is says who is calling. The page's first message may bring the
// person's: ["human"] with a port. No later one can, and nothing that is only
// for the person has a name on the worker's own channel.
//
// To the page: ["ready"], [id, true, result] or [id, false, message, why] for
// a call (`why`: the error's word, if it has one), ["ended", why, place], and
// ["gone"]. From it: [id, name, args], ["offline"] once the browser has lost its
// network, and ["end"], which "gone" answers.

// The connections and files that anything in this worker opens, to be closed
// before the page ends it. Firefox can lose the whole tab, with a fault of its
// own, if a worker is ended while it has them open and the next one opens its
// files. Gives `letGo`, which closes them and lets nothing more be opened: it is
// done when no file is on its way any more. And `cutOff`, which closes the
// connections alone.
function letsGo(scope) {
  const open = new Set(), sockets = new Set(), opening = new Set();
  let over = false;
  const refuse = () => {
    if (over) throw new Error("this worker has ended");
  };
  const { WebSocket: Socket, FileSystemFileHandle: File } = scope;
  if (Socket) {
    scope.WebSocket = class extends Socket {
      constructor(...args) {
        refuse();
        super(...args);
        open.add(this);
        sockets.add(this);
        this.addEventListener?.("close", () => {
          open.delete(this);
          sockets.delete(this);
        });
      }
    };
  }
  if (File) {
    const real = File.prototype.createSyncAccessHandle;
    File.prototype.createSyncAccessHandle = async function (...args) {
      refuse();
      const coming = real.apply(this, args);
      opening.add(coming);
      try {
        const handle = await coming;
        if (over) handle.close();
        refuse();
        open.add(handle);
        return handle;
      } finally {
        opening.delete(coming);
      }
    };
  }
  // The module hears at once that they broke. The browser would say so only after
  // it had waited for the relay to answer the close, which it can't.
  const cutOff = () => {
    for (const socket of [...sockets]) {
      socket.close();
      socket.dispatchEvent(Object.assign(new Event("close"), { code: 1006, wasClean: false }));
    }
  };
  const letGo = async () => {
    over = true;
    // Each on its own: one that can't be closed keeps no other open.
    for (const one of open) try { one.close(); } catch { /* it goes with the worker */ }
    await Promise.allSettled(opening);
  };
  return { letGo, cutOff };
}

// Serves `exports`, the functions the page may call by name, and `human`, those
// it may call through the person's port only. Both are short lists that name
// each function: never the whole module. Gives what the module is to call when
// it ends by itself (its `onEnd`). `withPort` hears that the person's port
// came, before any call is answered.
export function serve(exports, scope = globalThis, human = {}, withPort = () => {}) {
  // Only the page that made a dedicated worker can post to it. To a page's
  // window, any site that has a reference to it can.
  if (scope === globalThis.window) throw new Error("serve() is for a worker of its own");
  const { letGo, cutOff } = letsGo(scope);
  let over = false;
  const ended = (why, place) => {
    if (over) return;
    over = true;
    scope.postMessage(["ended", why, place]);
  };
  // A module that ran out of its stack or memory panics nowhere: the call or
  // the task it was in fails with the engine's own error. Firefox's for a full
  // stack is an InternalError, which other engines don't have.
  const trapped = (e) =>
    e instanceof WebAssembly.RuntimeError || e instanceof RangeError || e?.name === "InternalError";
  // Kept from the page, which hears of it by `ended`.
  const caught = (event, e) => {
    if (!trapped(e)) return;
    event.preventDefault();
    ended("panicked");
  };
  scope.addEventListener("error", (event) => caught(event, event.error));
  scope.addEventListener("unhandledrejection", (event) => caught(event, event.reason));
  const answer = async (functions, to, [id, name, args]) => {
    if (over) return;
    let said;
    try {
      // Not what every object has, such as `constructor`.
      if (!Object.hasOwn(functions, name)) throw new Error("no such call");
      said = [id, true, await functions[name](...args)];
    } catch (e) {
      if (trapped(e)) return ended("panicked");
      said = [id, false, String(e?.message ?? e), e?.why];
    }
    // An answer made while the module ended counts for nothing.
    if (over) return;
    try {
      to.postMessage(said);
    } catch {
      // It holds what no message can, such as a function.
      to.postMessage([id, false, "the answer can't be sent"]);
    }
  };
  let first = true;
  scope.addEventListener("message", ({ data, ports, origin }) => {
    // The page's messages to its own worker have none. One that has comes from
    // elsewhere, such as a service worker's, to which every page of the site can
    // post: not heard, nor taken for the first.
    if (origin !== "") return;
    // The node isn't told: for what is stored, this is the same as being ended
    // at any other moment.
    if (data[0] === "end") {
      over = true;
      return letGo().then(() => scope.postMessage(["gone"]));
    }
    if (data[0] === "offline") return cutOff();
    const opens = first && data[0] === "human";
    first = false;
    if (!opens) return answer(exports, scope, data);
    const [port] = ports;
    withPort();
    port.onmessage = (event) => answer(human, port, event.data);
  });
  scope.postMessage(["ready"]);
  return ended;
}
