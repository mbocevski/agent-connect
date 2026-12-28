// The types of the runtime's answers follow its table of routes.

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import { typeOf } from "../scripts/routes.mjs";

const here = (path) => fileURLToPath(new URL(path, import.meta.url));
const script = here("../scripts/routes.mjs");
const table = here("../../../runtime/src/api_server/routes.json");
const mine = here("../../../testdata/runtime-browser-routes.json");

// What the build would write for a table that `change` altered.
function written(t, change) {
  const routes = JSON.parse(readFileSync(table, "utf8"));
  change((name) => routes.find((r) => `${r.method} ${r.path}` === name));
  const dir = mkdtempSync(join(tmpdir(), "ac-routes-"));
  t.after(() => rmSync(dir, { recursive: true }));
  const [altered, out] = [join(dir, "routes.json"), join(dir, "routes.gen.ts")];
  writeFileSync(altered, JSON.stringify(routes));
  const { status, stderr } = spawnSync(process.execPath, [script, altered, mine, out], { encoding: "utf8" });
  assert.equal(status, 0, stderr);
  return readFileSync(out, "utf8");
}

const built = readFileSync(here("../src/routes.gen.ts"), "utf8");

test("the package was built with the types of the runtime's table", (t) => {
  assert.equal(written(t, () => {}), built);
});

test("a field that changes in the runtime changes the types", (t) => {
  const changes = [
    (route) => delete route("GET /v0/groups").response.groups[0].epoch,
    (route) => (route("POST /v0/invites/accept").response.status = "int"),
    (route) => (route("POST /v0/groups/{gid}/messages").request["new?"] = "str"),
  ];
  for (const change of changes) assert.notEqual(written(t, change), built);
});

test("a change to a route that no browser member has doesn't", (t) => {
  assert.equal(written(t, (route) => (route("POST /v0/groups").response.more = "str")), built);
});

test("each kind of shape has its type, and an unknown one is refused", () => {
  assert.equal(typeOf("int"), "number");
  assert.equal(typeOf({ $opt: ["str"] }), "Array<string> | null");
  assert.equal(typeOf([{ $opt: "str" }]), "Array<string | null>");
  assert.equal(typeOf({ "a?": "bool" }), "{\n  a?: boolean;\n}");
  assert.throws(() => typeOf("date"), /no type for/);
  assert.throws(() => typeOf(["str", "int"]), /a list of 2 shapes/);
  assert.throws(() => typeOf({ "a b": "str" }), /no field name/);
});
