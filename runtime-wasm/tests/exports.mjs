// What the shipped module gives out, compared with runtime-wasm/exports.json:
// the names its bindings export, the members of each class, and the exports of
// the .wasm file. Another name fails the build until somebody decides on it.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

export const LIST = JSON.parse(readFileSync(new URL("../exports.json", import.meta.url), "utf8"));
// What wasm-bindgen gives every class: to let its memory go.
const EVERY_CLASS = ["constructor", "free"];
// wasm-bindgen's own, and SQLite's allocator, which its C code calls. None is
// a function of this crate, whose names in the file come without underscores.
const GLUE = /^(memory$|__abort_handler$|__instance_terminated$|__wbindgen_|__wasm_bindgen_func_elem_|__externref_|rust_sqlite_wasm_|sqlite3_)/;

/** Fails for a name of `bindings` that isn't in the list, or one that is
 * missing. `start`: what the bindings for a browser have to start the module. */
export function bindings(module, start = []) {
  const { functions, classes } = LIST;
  assert.deepEqual(Object.keys(module).sort(), [...functions, ...Object.keys(classes), ...start].sort());
  for (const [name, members] of Object.entries(classes)) {
    const has = (o) =>
      Reflect.ownKeys(o)
        .filter((k) => k !== Symbol.dispose && !String(k).startsWith("__"))
        .map(String);
    assert.deepEqual(has(module[name].prototype).sort(), [...EVERY_CLASS, ...members].sort(), name);
    const own = has(module[name]).filter((k) => !["length", "name", "prototype"].includes(k));
    assert.deepEqual(own, [], `${name} itself`);
  }
}

/** The same for the exports of the .wasm file. */
export function file(bytes) {
  const { functions, classes } = LIST;
  const wanted = [...functions];
  for (const [name, members] of Object.entries(classes)) {
    wanted.push(`__wbg_${name.toLowerCase()}_free`);
    for (const member of members) wanted.push(`${name.toLowerCase()}_${member}`);
  }
  const names = WebAssembly.Module.exports(new WebAssembly.Module(bytes)).map(({ name }) => name);
  assert.deepEqual(names.filter((name) => !GLUE.test(name)).sort(), wanted.sort());
}
