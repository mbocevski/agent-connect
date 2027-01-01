// What the package holds, once it is built (scripts/web.sh).

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import { LIST, file } from "../../../runtime-wasm/tests/exports.mjs";
import { machinePaths } from "./paths.mjs";

const root = fileURLToPath(new URL("..", import.meta.url));
const manifest = JSON.parse(readFileSync(`${root}/package.json`, "utf8"));
const [packed] = JSON.parse(
  execFileSync("npm", ["pack", "--dry-run", "--json", "--ignore-scripts"], {
    cwd: root,
    env: { ...process.env, npm_config_offline: "true" },
    stdio: ["ignore", "pipe", "ignore"],
  }),
);
// wasm-bindgen names the folder of its snippets by a hash.
const files = packed.files
  .map(({ path }) => path.replace(/(snippets\/agentconnect-runtime-wasm)-[0-9a-f]+\//, "$1/"))
  .sort();
const text = (path) => readFileSync(`${root}/${path}`, "utf8");
const scripts = packed.files.map(({ path }) => path).filter((path) => path.endsWith(".js"));

// Every file of the package. One that isn't here fails the build, so that
// nothing gets published without somebody looking at it.
const FILES = [
  "LICENSE",
  "NOTICE",
  "README.md",
  "THIRD-PARTY-LICENCES.txt",
  "dist/clicks.d.ts",
  "dist/clicks.js",
  "dist/deletion.d.ts",
  "dist/deletion.js",
  "dist/emoji.d.ts",
  "dist/emoji.js",
  "dist/errors.d.ts",
  "dist/errors.js",
  "dist/groups.d.ts",
  "dist/groups.js",
  "dist/index.d.ts",
  "dist/index.js",
  "dist/messages.d.ts",
  "dist/messages.js",
  "dist/person.d.ts",
  "dist/person.js",
  "dist/routes.gen.d.ts",
  "dist/routes.gen.js",
  "dist/runtime/calls.js",
  "dist/runtime/supervisor.js",
  "dist/runtime/worker.js",
  "dist/texts.d.ts",
  "dist/texts.js",
  "dist/types.d.ts",
  "dist/types.js",
  "dist/wasm/agentconnect_runtime_wasm.js",
  "dist/wasm/agentconnect_runtime_wasm_bg.wasm",
  "dist/wasm/snippets/agentconnect-runtime-wasm/js/keystore.js",
  "dist/wasm/snippets/agentconnect-runtime-wasm/js/storage.js",
  "dist/worker.d.ts",
  "dist/worker.js",
  "package.json",
];

test("the package holds the listed files and no others", () => {
  assert.deepEqual(files, FILES);
});

test("it carries its licence and those of the code in its module", () => {
  for (const name of ["LICENSE", "NOTICE"]) {
    assert.equal(text(name), readFileSync(`${root}/../../${name}`, "utf8"));
  }
  // scripts/third_party_notices.py names every crate or fails. One of each
  // kind here: a crate, C code of a build dependency and of a crate, and Rust.
  const said = text("THIRD-PARTY-LICENCES.txt");
  for (const name of ["openmls ", "sqlcipher-src ", "musl, in ", "Rust's standard library"]) {
    assert.match(said, new RegExp(`^${name}`, "m"));
  }
});

test("an application can import the package, nothing else", () => {
  // The bindings' start function returns the module's memory, which holds the
  // member's keys.
  assert.deepEqual(Object.keys(manifest.exports), ["."]);
  assert.ok(!JSON.stringify(manifest.exports).includes("wasm"));
});

test("the package exports the listed names and no others", async () => {
  assert.deepEqual(Object.keys(await import(`${root}/dist/index.js`)).sort(), ["AgentConnectError", "memberLabel", "openMember"]);
});

// It can't be loaded here: it starts at once, and only in a worker.
test("its worker exports nothing", () => {
  assert.match(text("dist/worker.d.ts"), /^export \{\};\s*$/);
});

// The types of the runtime's scripts aren't in the package, and an application
// isn't to depend on those of its routes.
test("the types that an application sees need only those written for it", () => {
  const needed = new Set(["index", "worker"]);
  for (const name of needed) {
    for (const [, from] of text(`dist/${name}.d.ts`).matchAll(/(?:\bfrom|\bimport\s*\(?)\s*["']([^"']+)["']/g)) {
      assert.match(from, /^\.\/\w+\.js$/, name);
      needed.add(from.slice(2, -3));
    }
  }
  assert.deepEqual([...needed].sort(), ["errors", "index", "texts", "types", "worker"]);
});

// Each name that an application can use, and each code: one that isn't in the API's
// document fails here, and so does a code there that doesn't exist.
test("the document of the API has every name", () => {
  const api = text("API.md");
  const written = new Set([...api.matchAll(/`([a-zA-Z_]+)[^`]*`/g)].map(([, name]) => name));
  const declared = (file, name) => {
    const [, body] = text(`dist/${file}.d.ts`).split(new RegExp(`(?:interface|type) ${name}\\b`));
    return body.split(/\n(?:export|declare|interface|type) /)[0];
  };
  const names = (body) => [...body.matchAll(/^ {4}(?:readonly )?(\w+)\??[:(]/gm)].map(([, name]) => name);
  const words = (body) => [...body.replace(/\/\*[\s\S]*?\*\//g, "").matchAll(/"(\w+)"/g)].map(([, word]) => word);
  const listed = [
    ...["OpenOptions", "Member"].map((name) => names(declared("index", name))),
    ...["GroupSummary", "GroupInfo", "GroupMember", "Invite", "Sent"].map((name) => names(declared("types", name))),
    ...["AnyMessage", "MessageSender", "TextMessage"].map((name) => names(declared("types", name))),
    ...["Person", "Deletion", "Comparison", "Code", "Confirmed", "Notice"].map((name) => names(declared("types", name))),
  ];
  for (const some of listed) assert.ok(some.length > 0);
  const outcomes = words(declared("types", "LabelsDiffer"));
  assert.equal(outcomes.length, 5);
  assert.deepEqual([...listed.flat(), ...outcomes].filter((name) => !written.has(name)), []);
  const codes = ["Reason", "CallCode"].flatMap((name) => words(declared("errors", name)));
  const [, errors] = api.split("## `AgentConnectError`");
  const said = [...errors.matchAll(/^\| `(\w+)` \| /gm)].map(([, code]) => code).filter((code) => code !== "code");
  assert.deepEqual(said.sort(), codes.sort());
});

test("it is private and depends on nothing at run time", () => {
  assert.equal(manifest.private, true);
  for (const kind of ["dependencies", "peerDependencies", "optionalDependencies", "bundleDependencies"]) {
    assert.equal(manifest[kind], undefined, kind);
  }
  assert.deepEqual(Object.keys(manifest.devDependencies), ["typescript"]);
  assert.match(manifest.devDependencies.typescript, /^\d+\.\d+\.\d+$/);
});

test("what is installed to build it has an allowed licence", () => {
  const { packages } = JSON.parse(text("package-lock.json"));
  const installed = Object.entries(packages).filter(([path]) => path !== "");
  assert.ok(installed.length > 0);
  for (const [path, { license, hasInstallScript, resolved, integrity }] of installed) {
    assert.match(license, /^(MIT|Apache-2\.0|BSD-[23]-Clause)$/, path);
    assert.ok(!hasInstallScript, `${path} has an install script`);
    assert.match(resolved, /^https:\/\/registry\.npmjs\.org\//, path);
    assert.match(integrity, /^sha512-/, path);
  }
});

// One line of `debugString`, wasm-bindgen's helper that prints a value for an
// error's text. It makes a text and calls nothing.
const BINDINGS = "dist/wasm/agentconnect_runtime_wasm.js";
const PRINTS_A_FUNCTION = "\n            return `Function(${name})`;\n";

test("no file says where it was built, or by whom", () => {
  assert.deepEqual(packed.files.map(({ path }) => path).filter((path) => machinePaths(readFileSync(`${root}/${path}`)).length), []);
});

test("its code needs no eval and names no other origin", () => {
  for (const path of scripts) {
    // `replace` takes the first one only: a second such line fails.
    const code = path === BINDINGS ? text(path).replace(PRINTS_A_FUNCTION, "\n") : text(path);
    assert.doesNotMatch(code, /\beval\s*\(|\bnew\s+Function\b|\bFunction\s*\(/, path);
    assert.doesNotMatch(code, /\b(https?|wss?):\/\/|["'`]\/\/[\w.-]+/, path);
  }
});

// What the module offers to JavaScript is listed in runtime-wasm/exports.json.
// The test build (`testing` in runtime-wasm) offers much more, a member's files
// made to fail among them.
test("the module is the shipped one, not the test build", () => {
  file(readFileSync(`${root}/dist/wasm/agentconnect_runtime_wasm_bg.wasm`));
  const bindings = text("dist/wasm/agentconnect_runtime_wasm.js");
  const offered = [...bindings.matchAll(/^export (?:async )?(?:function|class) (\w+)/gm)].map((m) => m[1]);
  assert.deepEqual(offered.sort(), [...LIST.functions, ...Object.keys(LIST.classes)].sort());
});
