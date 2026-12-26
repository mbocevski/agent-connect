// A member's worker (ADR-011 phase 4): answers the page's calls to the module,
// and says once when it has ended. The page (supervisor.js) then ends the
// worker, whatever it still does.
//
// To the page: ["ready"], [id, true, result] or [id, false, message, why] for
// a call (`why`: the error's word, if it has one), and ["ended", why, place]. From it: [id, name, args].

// Serves `exports`, the functions the page may call by name. Gives what the
// module is to call when it ends by itself (its `onEnd`).
export function serve(exports, scope = globalThis) {
  // Only the page that made a dedicated worker can post to it. To a page's
  // window, any site that has a reference to it can.
  if (scope === globalThis.window) throw new Error("serve() is for a worker of its own");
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
  scope.addEventListener("message", async ({ data: [id, name, args] }) => {
    if (over) return;
    let said;
    try {
      // Not what every object has, such as `constructor`.
      if (!Object.hasOwn(exports, name)) throw new Error("no such call");
      said = [id, true, await exports[name](...args)];
    } catch (e) {
      if (trapped(e)) return ended("panicked");
      said = [id, false, String(e?.message ?? e), e?.why];
    }
    // An answer made while the module ended counts for nothing.
    if (over) return;
    try {
      scope.postMessage(said);
    } catch {
      // It holds what no message can, such as a function.
      scope.postMessage([id, false, "the answer can't be sent"]);
    }
  });
  scope.postMessage(["ready"]);
  return ended;
}
