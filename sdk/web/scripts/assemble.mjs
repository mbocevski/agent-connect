// Puts next to the compiled code in dist/ what it loads: the module with its
// bindings (scripts/web.sh made them) and the runtime's own scripts. The
// bindings' type definitions stay out: nothing of theirs is public.

import { cpSync, existsSync } from "node:fs";
import { fileURLToPath } from "node:url";

const here = (path) => fileURLToPath(new URL(path, import.meta.url));

const bindings = here("../src/wasm");
if (!existsSync(bindings)) {
  console.error("sdk/web: src/wasm is missing: run `just web`, which builds the module");
  process.exit(1);
}
cpSync(bindings, here("../dist/wasm"), {
  recursive: true,
  filter: (path) => !path.endsWith(".d.ts"),
});
for (const name of ["calls.js", "supervisor.js", "worker.js"]) {
  cpSync(here(`../../../runtime-wasm/js/${name}`), here(`../dist/runtime/${name}`));
}
