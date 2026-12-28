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
const mine = here("../browser-routes.json");

// `--check` against a table that `change` altered.
function checked(t, change) {
  const routes = JSON.parse(readFileSync(table, "utf8"));
  change((name) => routes.find((r) => `${r.method} ${r.path}` === name));
  const dir = mkdtempSync(join(tmpdir(), "ac-routes-"));
  t.after(() => rmSync(dir, { recursive: true }));
  const altered = join(dir, "routes.json");
  writeFileSync(altered, JSON.stringify(routes));
  return spawnSync(process.execPath, [script, "--check", altered, mine], { encoding: "utf8" });
}

test("the types are the ones of the runtime's table", (t) => {
  assert.equal(checked(t, () => {}).status, 0);
});

test("a field that changes in the runtime fails the build", (t) => {
  const changes = [
    (route) => delete route("GET /v0/groups").response.groups[0].epoch,
    (route) => (route("POST /v0/invites/accept").response.status = "int"),
    (route) => (route("POST /v0/groups/{gid}/messages").request["new?"] = "str"),
  ];
  for (const change of changes) {
    const { status, stderr } = checked(t, change);
    assert.equal(status, 1);
    assert.match(stderr, /routes\.gen\.ts isn't what the runtime's routes give/);
  }
});

test("a change to a route that no browser member has doesn't", (t) => {
  assert.equal(checked(t, (route) => (route("POST /v0/groups").response.more = "str")).status, 0);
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
