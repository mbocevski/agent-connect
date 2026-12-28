// The type definitions written by hand for the runtime's scripts name
// what those scripts have.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

for (const name of ["calls", "supervisor", "worker"]) {
  test(`${name}.d.ts names what ${name}.js exports`, async () => {
    const real = Object.keys(await import(`../../../runtime-wasm/js/${name}.js`)).sort();
    const types = readFileSync(new URL(`../src/runtime/${name}.d.ts`, import.meta.url), "utf8");
    const named = [...types.matchAll(/^export (?:const|function|class) (\w+)/gm)].map((m) => m[1]);
    assert.deepEqual(named.sort(), real);
  });
}

test("every reason that the supervisor gives has its type", async () => {
  const { HELP } = await import("../../../runtime-wasm/js/supervisor.js");
  const types = readFileSync(new URL("../src/runtime/supervisor.d.ts", import.meta.url), "utf8");
  const [, union] = /export type Why =([^;]+);/.exec(types);
  assert.deepEqual([...union.matchAll(/"(\w+)"/g)].map((m) => m[1]).sort(), Object.keys(HELP).sort());
});
