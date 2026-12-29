// The folder that scripts/site.mjs makes from the example page and the built package.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, normalize } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("..", import.meta.url));

function made(t, relay, before = () => {}) {
  const out = join(mkdtempSync(join(tmpdir(), "site-")), "out");
  t.after(() => rmSync(dirname(out), { recursive: true }));
  before(out);
  execFileSync(process.execPath, [join(root, "scripts/site.mjs"), relay, out], { stdio: "pipe" });
  const files = readdirSync(join(out, "site"), { recursive: true, withFileTypes: true })
    .filter((entry) => entry.isFile())
    .map((entry) => join(entry.parentPath, entry.name).slice(join(out, "site/").length));
  return { files, text: (name) => readFileSync(join(out, name), "utf8") };
}

test("the folder has all that the page loads, and the licences", (t) => {
  const { files, text } = made(t, "wss://relay.test:8443");
  for (const name of ["index.html", "main.js", "style.css", "LICENSE", "NOTICE", "THIRD-PARTY-LICENCES.txt"]) {
    assert.ok(files.includes(name), name);
  }
  assert.deepEqual(files.filter((name) => name.endsWith(".ts") || name === "README.md"), []);
  for (const name of files.filter((one) => one.endsWith(".js"))) {
    for (const [, to] of text(`site/${name}`).matchAll(/^(?:import|export)\s(?:[^;"'=]*\sfrom\s)?["']([^"']+)["'];/gm)) {
      assert.ok(to.startsWith("."), `${name} imports ${to}`);
      assert.ok(files.includes(normalize(join(dirname(name), to))), `${name} imports ${to}`);
    }
  }
  assert.ok(files.some((name) => name.endsWith(".wasm")));
});

test("the page and the headers have the relay that was given, and no example's", (t) => {
  const { files, text } = made(t, "wss://relay.test:8443");
  assert.match(text("site/index.html"), /name="relay" readonly required value="wss:\/\/relay\.test:8443"/);
  const headers = text("headers.txt");
  assert.match(headers, /^Content-Security-Policy: .*connect-src 'self' https:\/\/relay\.test:8443 wss:\/\/relay\.test:8443;/m);
  for (const line of headers.trimEnd().split("\n")) assert.match(line, /^[A-Za-z-]+: \S.*$/);
  for (const name of ["index.html", "main.js"]) assert.doesNotMatch(text(`site/${name}`), /example\.org/);
  assert.doesNotMatch(headers, /example\.org/);
  assert.ok(!files.includes("headers.txt"));
});

test("a relay on this machine needs no TLS", (t) => {
  const { text } = made(t, "ws://127.0.0.1:8080");
  assert.match(text("headers.txt"), /connect-src 'self' http:\/\/127\.0\.0\.1:8080 ws:\/\/127\.0\.0\.1:8080;/);
});

test("what isn't a relay's address is refused, and nothing is made", () => {
  for (const relay of [
    "", "relay.test", "https://relay.test", "ws://relay.test", "wss://relay.test/v0", "wss://relay.test?a",
    "wss://relay.test#a", "wss://me@relay.test", "wss://relay.test; script-src *", 'wss://relay.test"',
    "wss://*.relay.test", "wss://relay.test\nX: y",
  ]) {
    const out = join(tmpdir(), `site-none-${process.pid}`);
    assert.throws(() => execFileSync(process.execPath, [join(root, "scripts/site.mjs"), relay, out], { stdio: "pipe" }), relay);
    assert.ok(!existsSync(out), relay);
  }
});

test("a folder with something in it is left alone", (t) => {
  let kept;
  const before = (out) => {
    mkdirSync(out);
    writeFileSync((kept = join(out, "mine")), "x");
  };
  assert.throws(() => made(t, "wss://relay.test", before));
  assert.equal(readFileSync(kept, "utf8"), "x");
});
