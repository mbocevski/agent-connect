// The member's worker: it loads the module and serves the member's calls.
import init, { deleteMember, onEnd, openMember } from "./wasm/agentconnect_runtime_wasm.js";
import { run } from "./runtime/calls.js";

// Without a wait at the top level, which bundlers can't put into a worker that
// is one plain script.
init().then(
  () => run({ openMember, deleteMember, onEnd }),
  // The module didn't load, and no page hears of a promise that fails.
  () => postMessage(["ended", "worker"]),
);
