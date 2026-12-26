// A member's worker (ADR-011 phase 4): answers the page's calls to the module,
// and says once when it has ended. The page (supervisor.js) then ends the
// worker, whatever it still does.
//
// To the page: ["ready"], [id, true, result] or [id, false, message, why] for
// a call (`why`: the error's word, if it has one), and ["ended", why, place]. From it: [id, name, args].

// Serves `exports`, the functions the page may call by name. Gives what the
// module is to call when it ends by itself (its `onEnd`).
export function serve(exports, scope = globalThis) {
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
  // Kept from the page, which would take it for a script that didn't load.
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
      said = [id, true, await exports[name](...args)];
    } catch (e) {
      if (trapped(e)) return ended("panicked");
      said = [id, false, String(e?.message ?? e), e?.why];
    }
    // An answer made while the module ended counts for nothing.
    if (!over) scope.postMessage(said);
  });
  scope.postMessage(["ready"]);
  return ended;
}
