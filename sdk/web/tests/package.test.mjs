// What the package holds, once it is built (scripts/web.sh).

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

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
  "README.md",
  "dist/index.d.ts",
  "dist/index.js",
  "dist/routes.gen.d.ts",
  "dist/routes.gen.js",
  "dist/runtime/supervisor.js",
  "dist/runtime/worker.js",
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

test("an application can import the package and its worker, nothing else", () => {
  // The bindings' start function returns the module's memory, which holds the
  // member's keys.
  assert.deepEqual(Object.keys(manifest.exports), [".", "./worker"]);
  assert.ok(!JSON.stringify(manifest.exports).includes("wasm"));
});

// The names that an application gets from each of the two.
const NAMES = { "dist/index.js": [], "dist/worker.js": [] };

for (const [file, names] of Object.entries(NAMES)) {
  test(`${file} exports the listed names and no others`, async () => {
    assert.deepEqual(Object.keys(await import(`${root}/${file}`)).sort(), names);
  });
}

test("the types that an application sees show nothing of the bindings", () => {
  for (const file of ["dist/index.d.ts", "dist/worker.d.ts"]) {
    assert.doesNotMatch(text(file), /["'][^"']*\/wasm\//, file);
  }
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

test("its code needs no eval and names no other origin", () => {
  for (const path of scripts) {
    const code = text(path);
    assert.doesNotMatch(code, /\beval\s*\(|\bnew\s+Function\b|\bFunction\s*\(/, path);
    assert.doesNotMatch(code, /\b(https?|wss?):\/\/|["'`]\/\/[\w.-]+/, path);
  }
});

// What the module offers to JavaScript. The test build (`testing` in
// runtime-wasm) offers much more, a member's files made to fail among them.
const EXPORTS = ["createGroup"];

test("the module is the shipped one, not the test build", async () => {
  const module = await WebAssembly.compile(readFileSync(`${root}/dist/wasm/agentconnect_runtime_wasm_bg.wasm`));
  const names = WebAssembly.Module.exports(module)
    .map(({ name }) => name)
    // Its memory, SQLite's own and the glue's.
    .filter((name) => !/^(memory$|__|sqlite3_|rust_sqlite_wasm_)/.test(name));
  assert.deepEqual(names.sort(), EXPORTS);
  const bindings = text("dist/wasm/agentconnect_runtime_wasm.js");
  const offered = [...bindings.matchAll(/^export (?:async )?(?:function|class) (\w+)/gm)].map((m) => m[1]);
  assert.deepEqual(offered.sort(), EXPORTS);
});
