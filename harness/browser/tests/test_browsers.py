"""The browser member's headless-browser set (ADR-011 phase 4): runtime-wasm
in headless Chromium, Firefox and WebKit, against the harness relay. `just test-browser` builds
the module for the web (`AC_WASM_WEB` names the directory, and
`AC_WASM_SHIPPED` that of the module without the test exports) and installs the
browser; it needs the `browser` dependency group, so `just test` never
collects these (they are outside its test paths).

The relay link runs over the browser's WebSocket, and the relay's signed REST
calls over its `fetch`, from a page whose origin the relay lists and from one
it doesn't.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import random
import re
import shutil
from collections.abc import Awaitable, Callable, Iterator
from contextlib import suppress
from functools import partial
from pathlib import Path
from typing import Any, NamedTuple

import pytest
from playwright.async_api import Error, Page

from agentconnect_harness.browsers import NO_FILES, NO_KEYS, NO_WRAPPING, STORED, Browser, serving
from agentconnect_harness.directory import run_directory
from agentconnect_harness.limits import SCHEMA_VERSION
from agentconnect_harness.relay import RelayProcess, run_relay

REPO = Path(__file__).resolve().parents[3]

# A browser starts in seconds, not the harness's tens of milliseconds.
pytestmark = pytest.mark.timeout(120)

PAGE = """<!doctype html>
<meta charset="utf-8">
<script type="module">
import init, * as wasm from "./agentconnect_runtime_wasm.js";
import { HELP, SLOW_MS, END_MS, Supervisor, noCodes } from "./supervisor.js";
window.HELP = HELP;
await init();
window.call = async (name, ...args) => {
  const out = await wasm[name](...args);
  try { return JSON.parse(out); } catch { return out; }
};
// A dedicated worker running the module: OPFS's SAH pool needs one.
// Dedicated workers running the module, by name ("main" unless a test needs
// two): OPFS's SAH pool needs one. A worker that fails to load, or a call
// that shows no progress for a minute, fails the call with what is known
// instead of hanging until the test's own timeout. An export that goes through
// many steps logs each, so a slow machine isn't taken for a call that hangs.
window.workers = {};
const workerNamed = (key) => {
  window.workers[key] ??= new Promise((ready, fail) => {
    const w = new Worker("./tests.js", { type: "module" });
    w.addEventListener("message", (e) => e.data === "ready" && ready(w), { once: true });
    w.addEventListener("error", (e) => fail(new Error(`the worker failed: ${e.message ?? e}`)));
  });
  return window.workers[key];
};
window.callIn = (key, name, ...args) => workerNamed(key).then((w) => new Promise((done, fail) => {
  const id = Math.random();
  const stop = (why) => { clearTimeout(timer); fail(new Error(`${name}: ${why}`)); };
  const wait = () => setTimeout(() => stop("no answer and no step within 60 s"), 60000);
  let timer = wait();
  const reply = ({ data }) => {
    if (data === "step") { clearTimeout(timer); timer = wait(); }
    if (data[0] !== id) return;
    clearTimeout(timer);
    w.removeEventListener("message", reply);
    if (!data[1]) return fail(new Error(data[2]));
    try { done(JSON.parse(data[2])); } catch { done(data[2]); }
  };
  w.addEventListener("message", reply);
  w.addEventListener("error", (e) => stop(e.message ?? String(e)));
  w.addEventListener("messageerror", () => stop("a message didn't arrive"));
  w.postMessage([id, name, args]);
}));
window.inWorker = (name, ...args) => window.callIn("main", name, ...args);
// Starts a call that isn't waited for (one that holds the storage).
window.startIn = async (key, name, ...args) => {
  (await workerNamed(key)).postMessage([Math.random(), name, args]);
};
// Ends worker `key` at once, whatever it is doing.
window.endWorker = async (key) => {
  (await window.workers[key])?.terminate();
  delete window.workers[key];
};
// Ends every worker (their OPFS handles go with them), then reads every
// OPFS file raw: whether `marker` is in any, and how many bytes there were.
window.scanOpfs = async (marker) => {
  for (const key of Object.keys(window.workers)) await window.endWorker(key);
  const needle = new TextEncoder().encode(marker);
  let bytes = 0, found = false;
  const walk = async (dir) => {
    for await (const [, entry] of dir.entries()) {
      if (entry.kind === "directory") { await walk(entry); continue; }
      const data = new Uint8Array(await (await entry.getFile()).arrayBuffer());
      bytes += data.length;
      outer: for (let i = 0; i + needle.length <= data.length; i++) {
        for (let j = 0; j < needle.length; j++) if (data[i + j] !== needle[j]) continue outer;
        found = true;
        break;
      }
    }
  };
  await walk(await navigator.storage.getDirectory());
  return { bytes, found };
};
// The member `main`, kept running by the shipped supervisor. `told` is all it
// said, with its delays cut short so that a test needn't wait for them. The
// time after which a start is slow stays.
// With `human` it asks for the person's handles too, and keeps each it gets.
window.supervise = (settings, human = false) => {
  window.told = [];
  window.people = [];
  window.member = new Supervisor({
    start: () => new Worker("./member.js", { type: "module", name: window.pause ?? "" }),
    open: (call) => call("memberOpen", "main", settings, false, human),
    human: human ? (handle) => window.people.push(handle) : null,
    tell: (state) => window.told.push(state),
    time: { after: (ms, f) => setTimeout(f, [SLOW_MS, END_MS].includes(ms) ? ms : 20) },
  });
};
const answered = (call) => call.then(
  (said) => { try { return [true, JSON.parse(said)]; } catch { return [true, said]; } },
  (e) => [false, e.code ?? String(e)],
);
window.noCodes = noCodes;
window.supervised = (name, ...args) => answered(window.member.call(name, ...args));
// The same through the nth handle for the person.
window.asPerson = (n, name, ...args) => answered(window.people[n].call(name, ...args));
window.ready = true;
</script>
"""

FAULTS = r"""console.log("worker: loading the module");
// OPFS's own file calls, made to fail on request: the nth flush from `arm`
// on (`flush`), the nth call that changes a file (`any`), that one and
// every later call, reads too (`stuck`), or the nth and every later call that
// makes a file longer, as when the origin's quota is used up (`full`).
let nth = 0, mode = "", calls = 0;
// A disk that pauses: the next file call holds up the worker for `ms`, the next
// flush only (`flush`), any (`any`), or any once a connection was begun (`relay`).
// A worker whose name is such a pause has it from the start.
let [pauseAt, ms] = self.name.split(" ");
self.pauseFiles = (what, long) => { [pauseAt, ms] = [what, long]; };
const paused = (name) => {
  if (pauseAt !== "any" && pauseAt !== name) return;
  pauseAt = "";
  const until = performance.now() + Number(ms);
  while (performance.now() < until);
  // With the time: WebKit tells the same line only once.
  console.log(`pause: over, in a ${name}, at ${performance.now()}`);
};
const handle = FileSystemSyncAccessHandle.prototype;
for (const name of ["write", "truncate", "flush", "read"]) {
  const real = handle[name];
  handle[name] = function (...args) {
    paused(name);
    if (nth > 0) {
      const size = this.getSize();
      const counts = {
        flush: name === "flush",
        full: (name === "write" && (args[1]?.at ?? 0) + args[0].byteLength > size)
          || (name === "truncate" && args[0] > size),
      }[mode] ?? name !== "read";
      if (counts) calls++;
      const later = mode === "stuck" || (mode === "full" && counts);
      if (later ? calls >= nth : counts && calls === nth) {
        throw new DOMException(`${name} failed on request`, "InvalidStateError");
      }
    }
    return real.apply(this, args);
  };
}
self.fileFaults = {
  arm: (n, how) => { [nth, mode, calls] = [n, how, 0]; },
  disarm: () => { const failed = nth > 0 && calls >= nth; nth = 0; return failed; },
};
// Where a member's worker stops for good, until the page ends it: before the
// keystore writes a secret whose name starts so (`secret`), or before
// anything of an invite or a join goes to the relay (`relay`). Or that write
// fails (`fail`). Or before the keystore deletes one (`deletion`). What does go
// to the relay is said.
let at = "";
const stopped = (where) => {
  console.log(`crash: stopped at ${where}`);
  while (Date.now() >= 0);
};
const put = IDBObjectStore.prototype.put;
IDBObjectStore.prototype.put = function (value, name) {
  if (/^(invite|join)\//.test(name)) {
    if (at === "secret") stopped(at);
    if (at === "fail") throw new DOMException("put failed on request", "QuotaExceededError");
  }
  return put.call(this, value, name);
};
const remove = IDBObjectStore.prototype.delete;
IDBObjectStore.prototype.delete = function (name) {
  if (at === "deletion" && /^(invite|join)\//.test(name)) stopped(at);
  return remove.call(this, name);
};
const goesOut = (what) => {
  if (at === "relay") stopped(at);
  console.log(`relay: ${what}`);
};
const realFetch = self.fetch;
self.fetch = function (request, ...rest) {
  if (request.method === "POST" && request.url.endsWith("/v0/invites")) goesOut("an invite");
  return realFetch.call(self, request, ...rest);
};
const Socket = self.WebSocket;
self.WebSocket = class extends Socket {
  constructor(...args) {
    super(...args);
    if (pauseAt === "relay") pauseAt = "any";
  }
};
const send = WebSocket.prototype.send;
WebSocket.prototype.send = function (frame) {
  if (typeof frame === "string" && frame.includes('"join_request"')) goesOut("a join");
  return send.call(this, frame);
};
self.stopAt = (where) => { at = where; };
// The handle of `file`, once the worker that was just ended lets go of it.
const letGo = async (file) => {
  const until = performance.now() + 30000;
  for (;;) {
    try { return await file.createSyncAccessHandle(); } catch (e) {
      if (e.name !== "NoModificationAllowedError" || performance.now() > until) throw e;
    }
    await new Promise((go) => setTimeout(go, 50));
  }
};
// How many files there are, if nobody has one open.
self.opfsFree = async (dir) => {
  let free = 0;
  for await (const [, entry] of (dir ?? await navigator.storage.getDirectory()).entries()) {
    if (entry.kind === "directory") { free += await self.opfsFree(entry); continue; }
    (await entry.createSyncAccessHandle()).close();
    free += 1;
  }
  return free;
};
// Page `page` of the database `name` in OPFS's SAH pool, which no worker may
// hold: overwritten in part (`wrong` null; gives what was there and what is
// now), or put back as it was if it is still what the damage left. Behind each
// file's 4 KiB of the pool's own come the database's pages.
self.opfsPage = async (name, page, right, wrong) => {
  const text = (bytes) => btoa(String.fromCharCode(...bytes));
  const files = [];
  const walk = async (dir) => {
    for await (const [, entry] of dir.entries()) {
      if (entry.kind === "directory") await walk(entry); else files.push(entry);
    }
  };
  await walk(await navigator.storage.getDirectory());
  for (const file of files) {
    const handle = await letGo(file);
    try {
      const head = new Uint8Array(512);
      handle.read(head, { at: 0 });
      const path = new TextDecoder().decode(head.subarray(0, head.indexOf(0)));
      if (path.replace(/^\//, "") !== name) continue;
      const pages = handle.getSize() / 4096 - 1;
      const at = 4096 * (page + 1), now = new Uint8Array(4096);
      if (page >= pages) return JSON.stringify({ pages });
      handle.read(now, { at });
      if (wrong) {
        if (text(now) === wrong) {
          handle.write(Uint8Array.from(atob(right), (c) => c.charCodeAt(0)), { at });
          handle.flush();
        }
        return JSON.stringify({ pages });
      }
      const was = text(now);
      now.fill(0x5a, 100, 164);
      handle.write(now, { at });
      handle.flush();
      return JSON.stringify({ pages, right: was, wrong: text(now) });
    } finally {
      handle.close();
    }
  }
  throw new Error(`${name} isn't in the pool`);
};
"""

WORKER = (
    FAULTS
    + r"""
const wasm = await import("./agentconnect_runtime_wasm.js");
await wasm.default();
console.log(`worker: the module is ready after ${Math.round(performance.now())} ms`);
// What the module logs is a step, and the page hears of it (`callIn`).
const log = console.log;
console.log = (...said) => { log(...said); postMessage("step"); };
self.onmessage = async ({ data: [id, name, args] }) => {
  try {
    postMessage([id, true, await (wasm[name] ?? self[name])(...args)]);
  } catch (e) {
    postMessage([id, false, String(e?.message ?? e)]);
  }
};
postMessage("ready");
"""
)

# The supervised member's: the shipped worker script, over the test's exports.
MEMBER = (
    FAULTS
    + r"""
const { serve } = await import("./worker.js");
const wasm = await import("./agentconnect_runtime_wasm.js");
await wasm.default();
console.log(`worker: the module is ready after ${Math.round(performance.now())} ms`);
// A module that calls itself for ever, until the engine has no stack left.
const endless = new WebAssembly.Instance(new WebAssembly.Module(new Uint8Array([
  0, 97, 115, 109, 1, 0, 0, 0, 1, 4, 1, 96, 0, 0, 3, 2, 1, 0,
  7, 5, 1, 1, 102, 0, 0, 10, 6, 1, 4, 0, 16, 0, 11,
]))).exports.f;
const overflow = (inTask) => {
  if (!inTask) endless();
  queueMicrotask(endless);
  return new Promise(() => {});
};
// The person's function is served on the person's port, and nowhere else.
const { memberHuman, ...rest } = wasm;
wasm.onEnd(serve({ ...rest, overflow, pauseFiles: self.pauseFiles }, globalThis, { memberHuman }));
"""
)


# A worker as an application has it: the shipped module and scripts alone.
SHIPPED = """
import init, * as wasm from "./agentconnect_runtime_wasm.js";
import { run } from "./calls.js";
await init();
run(wasm);
"""

# The same in a worker whose name says where a deletion stops for good, as if the
# browser were closed there: before the files go, with the first of them gone, or
# before the keystore goes. With `damaged` the keystore can't be opened until it was
# deleted, and with `unopenable` never. With `briefly` it can't at first, and then it can.
STOPS = """
const at = self.name.split(" ");
const stopped = () => { postMessage(["stopped"]); return new Promise(() => {}); };
const dir = FileSystemDirectoryHandle.prototype, idb = IDBFactory.prototype;
const remove = dir.removeEntry;
const first = async (one) => {
  for await (const [name, entry] of one.entries()) {
    if (entry.kind === "file") return (await remove.call(one, name), true);
    if (await first(entry)) return true;
  }
  return false;
};
if (at.includes("files")) dir.removeEntry = stopped;
if (at.includes("half")) dir.removeEntry = async function (name) {
  await first(await this.getDirectoryHandle(name));
  return stopped();
};
if (at.includes("keys")) idb.deleteDatabase = () => { stopped(); return {}; };
const real = { open: idb.open, deleteDatabase: idb.deleteDatabase };
const no = () => { throw new DOMException("no", "UnknownError"); };
if (at.includes("unopenable") || at.includes("damaged")) idb.open = no;
let fails = 3;
if (at.includes("briefly")) idb.open = function (...given) {
  return fails-- > 0 ? no() : real.open.apply(this, given);
};
if (at.includes("damaged")) idb.deleteDatabase = function (name) {
  idb.open = real.open;
  return real.deleteDatabase.call(this, name);
};
"""

# The shipped module in another kind of worker: what it says to `openMember`.
ELSEWHERE = """
import init, { openMember } from "./agentconnect_runtime_wasm.js";
const said = async () => {
  await init();
  const opening = openMember("main", "{}", false);
  return opening.then(() => "opened", (e) => [e.message, e.why]);
};
self.onconnect = async ({ ports: [port] }) => port.postMessage(await said());
self.onmessage = async ({ ports: [port] }) => port.postMessage(await said());
"""


@pytest.fixture(scope="module")
def site(tmp_path_factory: pytest.TempPathFactory) -> Iterator[str]:
    """The page and the module, served from 127.0.0.1."""
    bindings, shipped = os.environ.get("AC_WASM_WEB"), os.environ.get("AC_WASM_SHIPPED")
    if not bindings or not shipped:
        pytest.fail("AC_WASM_WEB or AC_WASM_SHIPPED is unset: run `just test-browser`")
    root = tmp_path_factory.mktemp("site")
    shutil.copytree(bindings, root, dirs_exist_ok=True)
    (root / "index.html").write_text(PAGE)
    (root / "tests.js").write_text(WORKER)
    (root / "member.js").write_text(MEMBER)
    for script in ("supervisor.js", "worker.js"):
        shutil.copy(REPO / "runtime-wasm" / "js" / script, root)
    shutil.copytree(shipped, root / "shipped")
    (root / "shipped" / "member.js").write_text(SHIPPED)
    (root / "shipped" / "stops.js").write_text(SHIPPED + STOPS)
    (root / "shipped" / "elsewhere.js").write_text(ELSEWHERE)
    for script in ("calls.js", "worker.js"):
        shutil.copy(REPO / "runtime-wasm" / "js" / script, root / "shipped")
    with serving(root) as url:
        yield url


@pytest.fixture(scope="module")
def ready() -> str:
    return "window.ready === true"


async def reload(page: Page) -> None:
    await page.reload()
    await page.wait_for_function("window.ready === true")


async def call(page: Page, name: str, *args: object) -> Any:
    return await page.evaluate("([name, args]) => window.call(name, ...args)", [name, list(args)])


async def test_the_relay_link_runs_over_the_browsers_websocket(
    page: Page, relay: RelayProcess
) -> None:
    seen = await call(page, "relayRoundTrip", f"{relay.ws_url}/v0/ws", None, relay.host)
    assert seen == {"caught_up": "_caught_up", "accepted": "accepted", "refused": "unknown_group"}


async def test_a_page_calls_a_relay_that_lists_its_origin(
    page: Page, site: str, tmp_path: Path
) -> None:
    """A signed registration and a read, each after the browser's own
    preflight, and an error the page can read."""
    with run_relay(tmp_path, {"AC_RELAY_WEB_ORIGINS": site.rstrip("/")}) as relay:
        seen = await call(
            page, "relayRoundTrip", f"{relay.ws_url}/v0/ws", relay.http_url, relay.host
        )
    assert seen["rest"] == {
        "invite_status": "open",
        "uses_left": 2,
        "missing": "invite_not_open",
    }


@pytest.mark.parametrize("listed", [None, "https://app.example.org"])
async def test_a_page_cant_call_a_relay_that_doesnt_list_its_origin(
    page: Page, tmp_path: Path, listed: str | None
) -> None:
    extra = {} if listed is None else {"AC_RELAY_WEB_ORIGINS": listed}
    with (
        run_relay(tmp_path, extra) as relay,
        pytest.raises(Error, match="the relay can't be reached"),
    ):
        await call(page, "relayRoundTrip", f"{relay.ws_url}/v0/ws", relay.http_url, relay.host)


READ = """async (url) => {
  try {
    const answer = await fetch(url);
    return [answer.status, await answer.json()];
  } catch (e) {
    return String(e?.name);
  }
}"""


async def test_a_page_reads_a_directory_only_if_it_lists_its_origin(
    page: Page, site: str, relay: RelayProcess, session_seed: int
) -> None:
    listing = {"AC_DIRECTORY_WEB_ORIGINS": site.rstrip("/")}
    with run_directory(relay.host, session_seed, listing) as directory:
        status, found = await page.evaluate(READ, f"{directory.url}/search?q=x")
        assert (status, found["results"]) == (200, [])
        # A page, not one of the API's reads.
        assert await page.evaluate(READ, f"{directory.url}/llms.txt") == "TypeError"
    with run_directory(relay.host, session_seed) as directory:
        assert await page.evaluate(READ, f"{directory.url}/search?q=x") == "TypeError"


async def test_plain_ws_off_this_machine_is_refused_in_the_browser(page: Page) -> None:
    read = await call(page, "transportRead", "ws://relay.example.org/v0/ws")
    assert "bad_relay_url" in read["connect"]
    sent = await call(page, "transportRequest", "GET", "http://relay.example.org/v0/x", "{}")
    assert "bad_relay_url" in sent["error"]


async def test_the_keystore_keeps_its_keys_in_indexeddb_across_a_reload(page: Page) -> None:
    """ADR-011 phase 4b: made once, durable after a flush, the same after the
    page reloads; and the stored wrapping key gives up no bytes."""
    made = await call(page, "keystoreRoundTrip", "member", False)
    assert made["unflushed_before_flush"] is True
    assert (made["same_identity"], made["same_instance"], made["same_db_key"]) == (True, True, True)
    await reload(page)
    again = await call(page, "keystoreRoundTrip", "member", False)
    assert again["unflushed_before_flush"] is False, "nothing new was made: the keys were kept"
    refusals = await call(page, "keystoreRefusals", "member", False)
    assert refusals["exportable"] is False
    assert "keeps no" in refusals["human"]


async def test_the_browser_host_waits_for_the_keys_to_be_durable(page: Page) -> None:
    gate = await call(page, "keystoreGate", "gate", False)
    assert all("unflushed" in e for e in gate["before"])
    assert gate["after"] == [None, None]


async def test_a_lost_wrapping_key_is_reported_not_made_again(page: Page) -> None:
    said = await call(page, "keystoreDamaged", "lost", False, "forget_key")
    assert "lost state: the wrapping key is gone" in said


@pytest.mark.parametrize("kind", ["extractable_key", "wrong_algorithm", "wrong_usages"])
async def test_a_stored_key_the_keystore_never_makes_is_refused(page: Page, kind: str) -> None:
    said = await call(page, "keystoreDamaged", f"wrong-{kind}", False, kind)
    assert "the stored wrapping key isn't one this keystore makes" in said


async def test_two_opens_of_a_new_keystore_share_one_wrapping_key(page: Page) -> None:
    """Two tabs opening it at once: IndexedDB stores one key, both use it."""
    assert await call(page, "keystoreFirstKeyRace", "race", False) == {
        "opened": True,
        "kept_first": True,
        "kept_second": True,
    }


async def in_worker(page: Page, name: str, *args: object) -> Any:
    return await page.evaluate(
        "([name, args]) => window.inWorker(name, ...args)", [name, list(args)]
    )


async def scan_opfs(page: Page, marker: str) -> dict[str, Any]:
    return await page.evaluate("(marker) => window.scanOpfs(marker)", marker)


MARKER = "PLAINTEXT-MARKER-browser-storage"


async def test_both_databases_live_on_opfs_encrypted_and_reopen(page: Page) -> None:
    """A member's databases are made on OPFS with the native schema; after
    the worker ends, no OPFS byte holds the marker written into both, and a
    new worker opens them again."""
    made = await in_worker(page, "opfsMember", "member")
    assert made["daemon_version"] == SCHEMA_VERSION
    assert made["group"]
    scanned = await scan_opfs(page, MARKER)
    assert scanned["bytes"] > 8192, "both databases are on OPFS"
    assert not scanned["found"], "plaintext in an OPFS file"
    assert await in_worker(page, "opfsReopen", "member") == {"marker": MARKER}


async def test_a_wrong_key_is_refused_before_any_write(page: Page) -> None:
    await in_worker(page, "opfsMember", "member")
    await scan_opfs(page, MARKER)
    said = await in_worker(page, "opfsWrongKey", "someone-else")
    assert said == {"refused": "the database key doesn't open this file", "unchanged": True}


async def test_a_newer_daemon_database_is_refused_untouched(page: Page) -> None:
    await in_worker(page, "opfsMember", "member")
    await scan_opfs(page, MARKER)
    said = await in_worker(page, "opfsNewer", "member")
    assert said == {
        "refused": (
            "the database was written by a newer AgentConnect (database schema "
            f"{SCHEMA_VERSION + 1}; this version knows {SCHEMA_VERSION}): run the newer "
            "version. A copy of the data directory from before the upgrade can be restored only "
            "if the newer version has sent and received nothing and no group has changed since"
        ),
        "unchanged": True,
    }


async def test_the_python_made_data_directory_opens_on_opfs(page: Page) -> None:
    """testdata/data-dir, imported as it is: the daemon database migrated to
    the current version with its group, the MLS store migrated through its
    guarded copy, which is gone after."""
    fixture = REPO / "testdata" / "data-dir"
    meta = json.loads((REPO / "testdata" / "data-dir.json").read_text())
    # As the fixture's README says: SHA-256 of its label; no key is kept.
    db_key = list(hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest())
    opened = await page.evaluate(
        """async ([daemon, mls, key]) => window.inWorker("opfsFixture", "fixture",
             new Uint8Array(daemon), new Uint8Array(mls), new Uint8Array(key))""",
        [
            list((fixture / "daemon.sqlite3").read_bytes()),
            list((fixture / "mls.sqlite3").read_bytes()),
            db_key,
        ],
    )
    assert opened == {
        "daemon_version": SCHEMA_VERSION,
        "group": meta["group_id"],
        "copy_left": False,
    }


async def test_a_journal_left_beside_a_database_doesnt_wedge_the_storage(page: Page) -> None:
    """A worker that died mid-transaction leaves a journal with bytes in it,
    and the pool won't copy a database with one beside it: the storage
    still finds its database, and opens."""
    assert await in_worker(page, "opfsJournalLeft", "member") == {"reopened": "opened"}


async def test_lost_state_is_refused_before_anything_is_made(page: Page) -> None:
    """Part of a member's state gone: the daemon database removed, or the
    database key; each open is lost state, and nothing is made in its place."""
    said = await in_worker(page, "opfsLost", "member", "someone-else")
    assert said == {
        "file_gone": "lost state: daemon.sqlite3 is gone",
        "file_made_again": False,
        "key_gone": "lost state: the database key is gone, but encrypted files remain",
        "key_made": False,
    }


async def open_when_let_go(page: Page, name: str, *args: object) -> Any:
    """Calls `name` in a new worker, again while the browser still holds the
    files of a worker that was ended mid-transaction (Chromium lets them go
    about 2 s later)."""
    for _ in range(100):
        try:
            return await page.evaluate(
                "([name, args]) => window.callIn('next', name, ...args)", [name, list(args)]
            )
        except Exception as e:
            if "acquire sync access handle" not in str(e):
                raise
            await page.evaluate("() => window.endWorker('next')")
            await asyncio.sleep(0.05)
    raise AssertionError(f"{name}: the files were never let go")


async def test_an_interrupted_transaction_is_rolled_back_whatever_the_key(page: Page) -> None:
    """A worker ended mid-transaction leaves a hot journal. An open with the
    wrong key is refused, though SQLite may first finish the rollback, which
    copies the journal's pages back as they are, whatever the key. The right
    key then finds the committed row, none of the uncommitted ones, and an
    intact database."""
    async with page.expect_console_message(lambda m: "opfsTrap: trapped" in m.text):
        await page.evaluate("() => window.startIn('main', 'opfsTrap', 'member')")
    await page.evaluate("() => window.endWorker('main')")
    said = await open_when_let_go(page, "opfsOtherKey", "someone-else")
    assert said == "the database key doesn't open this file"
    await page.evaluate("() => window.endWorker('next')")
    assert await open_when_let_go(page, "opfsCheck", "member") == {
        "committed": 1,
        "uncommitted": 0,
        "integrity": "ok",
    }


@pytest.mark.parametrize("mode", ["flush", "any", "stuck", "full"])
async def test_a_step_whose_files_fail_says_what_became_of_it(page: Page, mode: str) -> None:
    """Each call of a commit on OPFS's files fails in turn, in both stores.
    What the step said always matches the database opened again (the export
    checks each). A commit whose last flush fails is saved and reports an
    error: it is done. If nothing works after the failure, the step says
    that it can't tell, and the store takes no more. Storage that is full
    never does that: a peer could fill it."""
    said = await in_worker(page, "opfsFailedCommits", "member", mode)
    print(f"failed commits, {mode}: {said}")
    for store in ("daemon", "core"):
        if mode == "flush":
            assert said[store]["done"] == 1, said
        if mode == "stuck":
            assert said[store]["unknown"] > 0, said
        else:
            assert said[store]["undone"] > 0, said
            assert said[store]["unknown"] == 0, said


async def hold(page: Page, key: str) -> None:
    """Worker `key` opens the member's storage and holds it."""
    async with page.expect_console_message(lambda m: "opfsHold: holding" in m.text):
        await page.evaluate("(key) => window.startIn(key, 'opfsHold', 'member')", key)


async def test_a_second_owner_of_the_storage_is_refused(page: Page) -> None:
    """One worker or tab owns a member's databases at a time."""
    await hold(page, "a")
    with pytest.raises(Exception, match="another worker or tab owns"):
        await page.evaluate("() => window.callIn('b', 'opfsReopen', 'member')")


async def test_an_owner_ended_while_busy_is_waited_for(page: Page) -> None:
    """A worker ended while it held the files: the next owner opens them as
    soon as the browser lets them go (Chromium takes about 2 s), and doesn't
    take them for lost."""
    await hold(page, "a")
    await page.evaluate("() => window.endWorker('a')")
    said = await page.evaluate("() => window.callIn('b', 'opfsReopen', 'member')")
    assert said == {"marker": None}


async def test_the_storage_checks_the_randomness_source_again(page: Page) -> None:
    said = await in_worker(page, "storageRandomness", "member", False)
    assert "randomness source is broken" in said


def receive_points(points: dict[str, list[str]]) -> list[tuple[int, str]]:
    """Every point a receive passes, with the frame it is passed in: the
    Welcome (0), a message (1) or a commit (2)."""
    core, handover = points["core"], points["handover"]
    after = [*handover, *(p for p in core if p.startswith("consume."))]
    process = [p for p in core if p.startswith("process.")]
    return [
        *((0, p) for p in [*(p for p in core if p.startswith("join.")), *after]),
        *((1, p) for p in [*process, *after] if p != "process.after_merge"),
        *((2, p) for p in [*process, *after]),
    ]


async def ended_at(page: Page, case: dict[str, Any], stop: dict[str, Any]) -> str:
    """The member's worker receives `case`'s frames, stops where `stop` says,
    and is ended there. Where it was."""
    async with page.expect_console_message(lambda m: "crash: " in m.text) as said:
        await page.evaluate(
            "([given, stop]) => window.startIn('main', 'crashReceive', 'member', given, stop)",
            [json.dumps(case), json.dumps(stop)],
        )
    await page.evaluate("() => window.endWorker('main')")
    return (await said.value).text.removeprefix("crash: ")


async def received(page: Page, case: dict[str, Any]) -> dict[str, Any]:
    """The member, in a new worker if its last one was ended, gets all of
    `case`'s frames, and is where the member that was never stopped is. All of
    them again change nothing."""
    out = await in_worker(page, "crashReceive", "member", json.dumps(case), "{}")
    assert out["state"] == case["expected"]
    again = await in_worker(page, "crashReceive", "member", json.dumps(case), "{}")
    assert again["found"] == {"new": 0, "replayed": 0, "done": len(case["frames"])}
    assert again["state"] == case["expected"]
    return out


@pytest.mark.timeout(400)
async def test_a_worker_ended_at_any_point_of_a_receive_loses_and_doubles_nothing(
    page: Page,
) -> None:
    """A member's worker is ended at each point of a receive: the core's
    failpoints, and around the inbox, between the two databases. A new worker
    gets the same frames, and the member ends where one that was never stopped
    is: the group's epoch and members, and each message in the inbox once."""
    stops = receive_points(await in_worker(page, "crashPoints"))
    cases = await in_worker(page, "crashPrepare", "member", len(stops))
    for case, (frame, point) in zip(cases, stops, strict=True):
        assert await ended_at(page, case, {"frame": frame, "point": point}) == f"stopped at {point}"
        out = await received(page, case)
        # Before the core's commit the frame is processed again; after it, the
        # journal has the result.
        replayed = int(not point.startswith(("join.", "process.")))
        assert out["found"] == {
            "done": frame,
            "replayed": replayed,
            "new": len(case["frames"]) - frame - replayed,
        }, (frame, point)


@pytest.mark.timeout(400)
async def test_a_worker_ended_between_two_file_calls_loses_and_doubles_nothing(
    page: Page, rng: random.Random
) -> None:
    """The same for a worker ended before a call that changes a file, or with
    half of a write done, at places drawn from the run's seed."""
    whole, *cases = await in_worker(page, "crashPrepare", "member", 17)
    calls = (await received(page, whole))["file_calls"]
    # One in each sixteenth of the receive, every fourth with half a write.
    step = calls / len(cases)
    for i, case in enumerate(cases):
        nth = 1 + int((i + rng.random()) * step)
        stop = {"file_call": nth, "half": i % 4 == 3}
        assert await ended_at(page, case, stop) == f"stopped at file call {nth}"
        found = (await received(page, case))["found"]
        assert sum(found.values()) == len(case["frames"]), stop
        assert found["replayed"] <= 1, stop


class Member:
    """A member in a worker of its own, on this relay: `main` on OPFS and
    IndexedDB, any other gone with its worker."""

    def __init__(self, page: Page, relay: RelayProcess, name: str) -> None:
        self.page, self.name = page, name
        # How many of its workers were ended in the middle of something.
        self.stopped = 0
        self.settings = json.dumps({"relay": {"url": relay.ws_url}})

    async def worker(self, call: str, *args: object) -> Any:
        return await self.page.evaluate(
            "([key, name, args]) => window.callIn(key, name, ...args)",
            [self.name, call, list(args)],
        )

    async def open(self) -> None:
        await self.worker("memberOpen", self.name, self.settings, self.name != "main", False)
        await self.until("GET", "/v0/status", lambda s: s["relay"]["connected"])

    async def call(self, method: str, path: str, body: object = None) -> tuple[int, Any]:
        text = "" if body is None else json.dumps(body)
        said = await self.worker("memberCall", method, path, text)
        return said["status"], said["body"]

    async def done(self, method: str, path: str, body: object = None) -> Any:
        status, said = await self.call(method, path, body)
        assert status < 300, said
        return said

    async def until(self, method: str, path: str, found: Callable[[Any], Any]) -> Any:
        async with asyncio.timeout(30):
            while not (it := found(await self.done(method, path))):  # noqa: ASYNC110
                await asyncio.sleep(0.05)
        return it

    async def ended_in(self, where: str, path: str, body: object) -> None:
        """A call during which the worker stops `where` and is ended."""
        await self.worker("stopAt", where)
        async with self.page.expect_console_message(lambda m: "crash: " in m.text) as said:
            await self.page.evaluate(
                "([key, ...args]) => window.startIn(key, 'memberCall', ...args)",
                [self.name, "POST", path, json.dumps(body)],
            )
        await self.page.evaluate("(key) => window.endWorker(key)", self.name)
        assert (await said.value).text == f"crash: stopped at {where}"

    async def secrets(self, kind: str) -> set[str]:
        """The names of the wrapped secrets of `kind` in IndexedDB."""
        names = await self.page.evaluate(
            """(name) => new Promise((ok, no) => {
              const open = indexedDB.open(name);
              open.onerror = () => no(open.error);
              open.onsuccess = () => {
                const all = open.result.transaction("secrets").objectStore("secrets").getAllKeys();
                all.onerror = () => no(all.error);
                all.onsuccess = () => { open.result.close(); ok(all.result); };
              };
            })""",
            self.name,
        )
        return {n for n in names if n.startswith(kind)}


async def join_request(owner: Member) -> str:
    """The id of the one join that waits for `owner`'s approval."""
    request = await owner.until(
        "GET",
        "/v0/approvals",
        lambda waiting: next((v[0] for v in waiting.values() if isinstance(v, list) and v), None),
    )
    return str(request["request_id"])


async def joined(owner: Member, group: str, joiner: Member) -> None:
    """`owner` approves the one join that waits, and `joiner` is in `group`."""
    await owner.done("POST", f"/v0/approvals/{await join_request(owner)}/approve", {})
    await joiner.until(
        "GET",
        "/v0/groups",
        lambda got: any(g["group_id"] == group and g["status"] == "active" for g in got["groups"]),
    )


@pytest.mark.timeout(240)
@pytest.mark.parametrize("kind", ["invite/", "join/"])
async def test_a_worker_ended_around_a_secrets_write_leaves_nobody_waiting(
    page: Page, listed_relay: RelayProcess, kind: str
) -> None:
    """The relay hears of an invite or a join only once its secret is in
    IndexedDB: a worker ended before that write, or a write that fails, has
    told nobody, and the same call works after it. One ended behind the write
    has the secret when it starts again, and a join goes on by itself."""
    main, other = Member(page, listed_relay, "main"), Member(page, listed_relay, "other")
    owner, joiner = (main, other) if kind == "invite/" else (other, main)
    out: list[str] = []
    page.on("console", lambda m: out.append(m.text) if m.text.startswith("relay: ") else None)
    await main.open()
    await other.open()

    for where in ("secret", "fail", "relay"):
        group = (await owner.done("POST", "/v0/groups", {"name": where}))["group_id"]
        invites = f"/v0/groups/{group}/invites"
        if kind == "invite/":
            path, body = invites, {}
        else:
            url = (await owner.done("POST", invites, {}))["url"]
            path, body = "/v0/invites/accept", {"url": url}
        # A used invite's secret goes, so there may be fewer later.
        before = await main.secrets(kind)
        out.clear()

        if where == "fail":
            await main.worker("stopAt", where)
            status, said = await main.call("POST", path, body)
            assert (status, said["code"]) == (500, "internal")
            assert out == []
            assert await main.secrets(kind) <= before
            await main.worker("stopAt", "")
        else:
            await main.ended_in(where, path, body)
            assert out == [], where
            new = await main.secrets(kind) - before
            assert len(new) == (where == "relay"), where
            await main.open()

        if not (kind == "join/" and where == "relay"):
            said = await main.done("POST", path, body)
            if kind == "invite/":
                await joiner.done("POST", "/v0/invites/accept", {"url": said["url"]})
        await joined(owner, group, joiner)


@pytest.mark.timeout(240)
async def test_a_worker_ended_before_a_secrets_deletion_leaves_none_behind(
    page: Page, listed_relay: RelayProcess
) -> None:
    """An invite is used up, and the worker ends before its secret's record is
    deleted: started again, the member deletes it, though the invite is over."""
    main, other = Member(page, listed_relay, "main"), Member(page, listed_relay, "other")
    await main.open()
    await other.open()
    group = (await main.done("POST", "/v0/groups", {"name": "Once"}))["group_id"]
    url = (await main.done("POST", f"/v0/groups/{group}/invites", {}))["url"]
    await other.done("POST", "/v0/invites/accept", {"url": url})
    request = await join_request(main)
    await main.ended_in("deletion", f"/v0/approvals/{request}/approve", {})
    assert len(await main.secrets("invite/")) == 1, "its record is still there"
    await main.open()
    async with asyncio.timeout(30):
        while await main.secrets("invite/"):  # noqa: ASYNC110
            await asyncio.sleep(0.05)


# -- a module that ended is replaced -----------------------------------------


class Supervised(Member):
    """The member `main`, whose worker the shipped supervisor replaces."""

    def __init__(self, page: Page, relay: RelayProcess) -> None:
        super().__init__(page, relay, "main")
        self.starts = 0
        self.human = False

    async def said(self, call: str, *args: object) -> tuple[bool, Any]:
        """The call's answer, or why there is none."""
        done, said = await self.page.evaluate(
            "([name, args]) => window.supervised(name, ...args)", [call, list(args)]
        )
        return done, said

    async def worker(self, call: str, *args: object) -> Any:
        done, said = await self.said(call, *args)
        assert done, said
        return said

    async def open(self) -> None:
        await self.page.evaluate(
            "([settings, human]) => window.supervise(settings, human)", [self.settings, self.human]
        )
        await self.running()

    async def running(self) -> None:
        """The node is open, once more than the last time."""
        self.starts += 1
        began = asyncio.get_running_loop().time()
        await self.page.wait_for_function(
            "(n) => window.told.filter((t) => t.state === 'running').length === n", arg=self.starts
        )
        print(f"start {self.starts}: open after {asyncio.get_running_loop().time() - began:.1f} s")
        await self.until("GET", "/v0/status", lambda s: s["relay"]["connected"])

    async def person(
        self, method: str, path: str, body: object = None, *, handle: int = -1
    ) -> tuple[int | str, Any]:
        """A call through the person's handle, the newest unless `handle` says
        which: its status and body, or why there is no answer."""
        text = "" if body is None else json.dumps(body)
        n = handle if handle >= 0 else self.starts - 1
        done, said = await self.page.evaluate(
            "([n, ...args]) => window.asPerson(n, 'memberHuman', ...args)", [n, method, path, text]
        )
        return (said["status"], said["body"]) if done else (said, None)

    async def call(self, method: str, path: str, body: object = None) -> tuple[int, Any]:
        """With the person's handle there is no test's human: through the
        agent's handle then."""
        if not self.human:
            return await super().call(method, path, body)
        text = "" if body is None else json.dumps(body)
        said = await self.worker("memberAgent", method, path, text)
        return said["status"], said["body"]

    async def ends(self) -> list[str]:
        """Why each worker that ended did."""
        return await self.page.evaluate(
            "() => window.told.filter((t) => t.state === 'restarting').map((t) => t.why)"
        )


async def test_a_page_has_no_origin_for_its_own_worker(page: Page) -> None:
    """What `serve` relies on when it drops a message that has one: in every
    engine a page's message to the worker it made has none, also the first,
    which brings a port."""
    origins = await page.evaluate(
        """async () => {
          const script = `onmessage = ({ origin, ports }) => postMessage([origin, ports.length])`;
          const url = URL.createObjectURL(new Blob([script], { type: "text/javascript" }));
          const said = [];
          for (const type of ["module", "classic"]) {
            const worker = new Worker(url, { type });
            const both = new Promise((done, fail) => {
              worker.onerror = (e) => fail(new Error(e.message));
              worker.onmessage = ({ data }) => { if (said.push(data) % 2 === 0) done(); };
            });
            worker.postMessage(["human"], [new MessageChannel().port2]);
            worker.postMessage([1, "add", [1, 2]]);
            await both;
            worker.terminate();
          }
          return said;
        }"""
    )
    assert origins == [["", 1], ["", 0]] * 2


async def test_a_worker_script_serves_only_what_it_was_given(page: Page, site: str) -> None:
    """A name that every object has isn't a call, an answer that can't be sent
    is an error and not silence, and a page can't serve at all: there, other
    sites could call."""
    script = f"""
        import {{ serve }} from "{site}worker.js";
        serve({{
          add: (a, b) => a + b,
          unsendable: () => () => {{}},
          badWhy: () => {{ throw Object.assign(new Error("no"), {{ why: () => {{}} }}); }},
        }});
    """
    said = await page.evaluate(
        """async (script) => {
          const url = URL.createObjectURL(new Blob([script], { type: "text/javascript" }));
          const worker = new Worker(url, { type: "module" });
          const calls = ["constructor", "valueOf", "toString", "missing", "unsendable", "badWhy"];
          const said = [];
          const all = new Promise((done, fail) => {
            worker.onerror = (e) => fail(new Error(e.message));
            worker.onmessage = ({ data }) => {
              // An error's third part, its `why`, is undefined here.
              said.push(data.slice(0, 3));
              if (data[0] === "ready") {
                calls.forEach((name, i) => worker.postMessage([i, name, []]));
                worker.postMessage([calls.length, "add", [1, 2]]);
              }
              if (said.length === calls.length + 2) done();
            };
          });
          const late = new Promise((done) => setTimeout(done, 10000));
          await Promise.race([all, late]);
          worker.terminate();
          return said.sort((a, b) => a[0] - b[0]);
        }""",
        script,
    )
    refused, unsent = "no such call", "the answer can't be sent"
    assert [s for s in said if s != ["ready"]] == [
        *([n, False, refused] for n in range(4)),
        [4, False, unsent],
        [5, False, unsent],
        [6, True, 3],
    ]
    in_page = await page.evaluate(
        """async () => {
          const { serve } = await import("./worker.js");
          let called = false, refused = null;
          try { serve({ go: () => { called = true; } }); } catch (e) { refused = e.message; }
          // Behind a call, in the order they were posted.
          const seen = new Promise((done) =>
            addEventListener("message", (e) => e.data === "last" && done()));
          postMessage([1, "go", []]);
          postMessage("last");
          await seen;
          return [refused, called];
        }"""
    )
    assert in_page == ["serve() is for a worker of its own", False]


async def in_a_group(page: Page, relay: RelayProcess) -> tuple[Supervised, Member, str]:
    """The supervised member and another, in one group."""
    main, other = Supervised(page, relay), Member(page, relay, "other")
    await main.open()
    await other.open()
    group = (await main.done("POST", "/v0/groups", {"name": "Kept"}))["group_id"]
    url = (await main.done("POST", f"/v0/groups/{group}/invites", {}))["url"]
    await other.done("POST", "/v0/invites/accept", {"url": url})
    await joined(main, group, other)
    return main, other, group


async def texts(member: Member, count: int) -> list[str]:
    """The texts of the next `count` messages for `member`'s agent, in order."""
    got: list[str] = []
    while len(got) < count:
        batch = await member.until("GET", "/v0/deliveries", lambda b: b["deliveries"] and b)
        got += [t for d in batch["deliveries"] for t in re.findall(r"text \d+", json.dumps(d))]
        ids = [d["delivery_id"] for d in batch["deliveries"]]
        await member.done("POST", "/v0/deliveries/ack", {"lease": batch["lease"], "ids": ids})
    return got


# -- the shipped module ---------------------------------------------------------


class Shipped:
    """A member of the shipped module, in the shipped supervisor's worker, as an
    application runs it: by the names of its calls, with the person's handle."""

    def __init__(self, page: Page, relay: RelayProcess, name: str) -> None:
        self.page, self.name, self.starts = page, name, 0
        self.settings = {"relay": {"url": relay.ws_url}, "daemon": {"display_name": name}}

    async def open(self) -> None:
        await self.begin()
        await self.running()

    async def begin(self) -> None:
        await self.page.evaluate(
            """async ([name, settings]) => {
              const { Supervisor } = await import("./supervisor.js");
              const it = { told: [], people: [], identities: [] };
              (window.shipped ??= {})[name] = it;
              it.member = new Supervisor({
                start: () => new Worker("./shipped/member.js", { type: "module" }),
                open: async (call) => it.identities.push(await call("open", name, settings, true)),
                human: (handle) => it.people.push(handle),
                tell: (state) => it.told.push(state),
              });
            }""",
            [self.name, self.settings],
        )

    async def waits(self, line: int = 1) -> None:
        """Until ``line`` workers wait for the lock that another one or the page has."""
        async with asyncio.timeout(30):
            while line != await self.page.evaluate(  # noqa: ASYNC110 - the browser tells nobody
                """async (name) => (await navigator.locks.query()).pending
                  .filter((l) => l.name === `agentconnect-storage-${name}`).length""",
                self.name,
            ):
                await asyncio.sleep(0.01)

    async def running(self) -> None:
        self.starts += 1
        await self.page.wait_for_function(
            """([name, n]) =>
              window.shipped[name].told.filter((t) => t.state === "running").length === n""",
            arg=[self.name, self.starts],
        )
        await self.until("status", (), lambda s: s["relay"]["connected"])

    async def ask(self, call: str, *args: object, person: bool = False) -> tuple[int, Any]:
        said = await self.page.evaluate(
            """([name, person, call, args]) => {
              const it = window.shipped[name];
              return (person ? it.people.at(-1) : it.member).call(call, ...args);
            }""",
            [self.name, person, call, list(args)],
        )
        return said["status"], said["body"]

    async def until(self, call: str, args: tuple[object, ...], found: Callable[[Any], Any]) -> Any:
        async with asyncio.timeout(30):
            while True:
                status, said = await self.ask(call, *args)
                assert status == 200, said
                if it := found(said):
                    return it
                await asyncio.sleep(0.05)

    async def text(self) -> str:
        """The text of the next message, acknowledged."""
        batch = await self.until("deliveries", (1,), lambda b: b["deliveries"] and b)
        ids = [d["delivery_id"] for d in batch["deliveries"]]
        assert (await self.ask("acknowledge", batch["lease"], ids))[0] == 200
        return " ".join(re.findall(r"text \d+", json.dumps(batch["deliveries"])))


@pytest.mark.timeout(240)
async def test_the_shipped_module_runs_a_member(page: Page, listed_relay: RelayProcess) -> None:
    """It joins, sends, receives, goes on in a new worker and stops, asked by the
    shipped scripts. The person's calls go through the person's port only."""
    other, main = Member(page, listed_relay, "other"), Shipped(page, listed_relay, "main")
    await other.open()
    group = (await other.done("POST", "/v0/groups", {"name": "Kept"}))["group_id"]
    messages = f"/v0/groups/{group}/messages"
    url = (await other.done("POST", f"/v0/groups/{group}/invites", {}))["url"]
    await main.open()
    assert (await main.ask("accept", url))[0] < 300
    await other.done("POST", f"/v0/approvals/{await join_request(other)}/approve", {})
    await main.until(
        "groups", (), lambda got: [g for g in got["groups"] if g["status"] == "active"]
    )

    await other.done("POST", messages, {"text": "text 1"})
    assert await main.text() == "text 1"
    assert (await main.ask("send", group, "text 2"))[0] < 300
    assert await texts(other, 1) == ["text 2"]

    # What the person is told, and nothing of the person's for the agent.
    assert (await main.ask("events", 0, person=True))[0] == 200
    said = await page.evaluate(
        "(group) => window.shipped.main.member.call('stay', group).catch((e) => e.message)", group
    )
    assert said == "no such call"

    # Another worker opens the same member, with what it had.
    await other.done("POST", messages, {"text": "text 3"})
    await main.until("deliveries", (1,), lambda b: b["deliveries"])
    await page.evaluate("() => window.shipped.main.member.restart()")
    await main.running()
    first, second = await page.evaluate("() => window.shipped.main.identities")
    assert first == second
    assert await main.text() == "text 3"

    # Another member of the same origin, at the same time.
    more = Shipped(page, listed_relay, "more")
    await more.open()
    assert await page.evaluate("() => window.shipped.more.identities[0]") != first
    assert (await more.ask("groups"))[1]["groups"] == []

    # Stopped tidily, its files are free at once: nobody has its lock.
    held = "async () => (await navigator.locks.query()).held.map((l) => l.name).sort()"
    names = ["agentconnect-storage-main", "agentconnect-storage-more"]
    assert await page.evaluate(held) == names
    await page.evaluate("() => window.shipped.main.member.call('stop')")
    assert await page.evaluate(held) == names[1:]
    assert await main.ask("groups") == (
        503,
        {"code": "not_running", "message": "the member isn't open"},
    )


@pytest.mark.timeout(180)
async def test_a_member_leaves_its_connection_when_the_browser_is_offline(
    page: Page, listed_relay: RelayProcess
) -> None:
    """The simulated loss leaves an open connection as it is, like a network that
    went away without a word: by itself the member would go on for a minute."""
    other, main = Member(page, listed_relay, "other"), Shipped(page, listed_relay, "main")
    await other.open()
    group = (await other.done("POST", "/v0/groups", {"name": "Away"}))["group_id"]
    messages = f"/v0/groups/{group}/messages"
    url = (await other.done("POST", f"/v0/groups/{group}/invites", {}))["url"]
    await main.open()
    assert (await main.ask("accept", url))[0] < 300
    await other.done("POST", f"/v0/approvals/{await join_request(other)}/approve", {})
    await main.until(
        "groups", (), lambda got: [g for g in got["groups"] if g["status"] == "active"]
    )

    await page.context.set_offline(True)
    began = asyncio.get_running_loop().time()
    await main.until("status", (), lambda s: not s["relay"]["connected"])
    took = asyncio.get_running_loop().time() - began
    print(f"left its connection after {took:.1f} s")
    assert took < 5
    await other.done("POST", messages, {"text": "text 1"})
    await page.context.set_offline(False)

    await main.until("status", (), lambda s: s["relay"]["connected"])
    assert await main.text() == "text 1"
    # Once: the next one is the next that comes, and the worker is the same.
    await other.done("POST", messages, {"text": "text 2"})
    assert await main.text() == "text 2"
    assert len(await page.evaluate("() => window.shipped.main.identities")) == 1


async def another_tab(page: Page) -> Page:
    tab = await page.context.new_page()
    await tab.goto(page.url)
    await tab.wait_for_function("() => window.ready")
    return tab


@pytest.mark.timeout(120)
async def test_a_tab_in_line_at_the_first_start_keeps_the_members_identity(
    page: Page, listed_relay: RelayProcess
) -> None:
    """Two tabs start a new member at once. The one that waits reads the keys
    once the storage is its own: it finds the identity that the first made, and
    doesn't tell the person that the member's data is lost."""
    first = Shipped(page, listed_relay, "main")
    second = Shipped(await another_tab(page), listed_relay, "main")
    await page.evaluate(
        """() => new Promise((held) => navigator.locks.request("agentconnect-storage-main",
          () => new Promise((free) => { window.free = free; held(); })))"""
    )
    await first.begin()
    await first.waits()
    await second.begin()
    await second.waits(2)
    await page.evaluate("() => window.free()")
    await page.wait_for_function("() => window.shipped.main.told.at(-1)?.state === 'running'")
    await page.evaluate("() => window.shipped.main.member.call('stop')")
    ended = "() => ['running', 'gave_up'].includes(window.shipped.main.told.at(-1)?.state)"
    await second.page.wait_for_function(ended)
    assert await second.page.evaluate("() => window.shipped.main.told.at(-1)") == {
        "state": "running"
    }
    made = "() => window.shipped.main.identities"
    assert await second.page.evaluate(made) == await page.evaluate(made)


@pytest.mark.timeout(120)
async def test_a_tab_in_line_gets_into_the_group_that_the_first_asked_to_join(
    page: Page, listed_relay: RelayProcess
) -> None:
    """What the first tab stores while the second waits isn't missing there."""
    other, first = Member(page, listed_relay, "other"), Shipped(page, listed_relay, "main")
    await other.open()
    group = (await other.done("POST", "/v0/groups", {"name": "Kept"}))["group_id"]
    url = (await other.done("POST", f"/v0/groups/{group}/invites", {}))["url"]
    await first.open()
    second = Shipped(await another_tab(page), listed_relay, "main")
    await second.begin()
    await second.waits()
    assert (await first.ask("accept", url))[0] < 300
    await page.evaluate("() => window.shipped.main.member.call('stop')")
    await second.running()
    await other.done("POST", f"/v0/approvals/{await join_request(other)}/approve", {})
    await second.until(
        "groups", (), lambda got: [g for g in got["groups"] if g["status"] == "active"]
    )


async def test_the_shipped_module_opens_only_in_a_dedicated_worker(page: Page) -> None:
    """In a page, a shared worker or a service worker it refuses, and so it does
    for a name or settings that no member has. Nothing is stored then, no key
    either."""
    assert await page.evaluate(
        """async () => Object.keys(await import("./shipped/agentconnect_runtime_wasm.js")).sort()"""
    ) == [
        *("AgentHandle", "HumanHandle", "Opened", "default"),
        *("deleteMember", "initSync", "onEnd", "openMember"),
    ]
    refused = ["a member opens only in a dedicated worker", "settings"]
    asked = {
        "page": """async () => {
          const wasm = await import("./shipped/agentconnect_runtime_wasm.js");
          await wasm.default();
          const opening = wasm.openMember("main", "{}", false);
          return opening.then(() => "opened", (e) => [e.message, e.why]);
        }""",
        "shared worker": """() => new Promise((done, fail) => {
          const worker = new SharedWorker("./shipped/elsewhere.js", { type: "module" });
          worker.onerror = (e) => fail(new Error(e.message ?? "it didn't load"));
          worker.port.onmessage = ({ data }) => done(data);
        })""",
        "service worker": """async () => {
          const script = "./shipped/elsewhere.js";
          const it = await navigator.serviceWorker.register(script, { type: "module" });
          const worker = it.installing ?? it.waiting ?? it.active;
          while (worker.state !== "activated") {
            await new Promise((go) => worker.addEventListener("statechange", go, { once: true }));
          }
          const { port1, port2 } = new MessageChannel();
          const said = new Promise((done) => (port1.onmessage = ({ data }) => done(data)));
          worker.postMessage("open", [port2]);
          try { return await said; } finally { await it.unregister(); }
        }""",
    }
    for where, script in asked.items():
        assert await page.evaluate(script) == refused, where
    assert await page.evaluate(STORED) == [[], []]

    relay = {"relay": {"url": "ws://127.0.0.1:9"}}
    for name, settings in [
        ("", relay),
        ("Main", relay),
        ("../main", relay),
        ("m" * 65, relay),
        ("main", {"relay": {"url": "ws://127.0.0.1:9", "host": "relay.example.org"}}),
        ("main", {**relay, "groups": {}}),
        ("main", {**relay, "daemon": {"event_retention_days": 1}}),
        ("main", {**relay, "policy": {"auto_approve": True}}),
        ("main", {}),
        ("main", []),
    ]:
        why = await page.evaluate(
            """([name, settings]) => new Promise((done) => {
              const worker = new Worker("./shipped/member.js", { type: "module" });
              worker.onmessage = ({ data }) => {
                const open = [1, "open", [name, settings, false]];
                if (data[0] === "ready") return worker.postMessage(open);
                worker.terminate();
                done(data);
              };
            })""",
            [name, settings],
        )
        assert (why[1], why[3]) == (False, "settings"), (name, settings, why)
    assert await page.evaluate(STORED) == [[], []]


# One start of the shipped module, in a worker that is ended afterwards: the
# identity it opened, or the word it refused with.
START = """([name, settings, ...identity]) => new Promise((done) => {
  const worker = new Worker("./shipped/member.js", { type: "module" });
  worker.onmessage = ({ data: [what, right, said, why] }) => {
    if (what === "ready") worker.postMessage([1, "open", [name, settings, false, ...identity]]);
    else if (what === 1) { window.said = right ? said : why; worker.postMessage([2, "stop", []]); }
    else if (what === 2) { worker.terminate(); done(window.said); }
  };
})"""

# All that is stored, to the byte: the files on OPFS and the key stores' records.
PICTURE = """async () => {
  const hex = async (data) =>
    new Uint8Array(await crypto.subtle.digest("SHA-256", data)).join(".");
  const seen = [];
  const walk = async (dir, at) => {
    for await (const [name, entry] of dir.entries()) {
      const path = `${at}${name}`;
      if (entry.kind === "directory") {
        seen.push(`${path}/`);
        await walk(entry, `${path}/`);
      } else seen.push(`${path} ${await hex(await (await entry.getFile()).arrayBuffer())}`);
    }
  };
  await walk(await navigator.storage.getDirectory(), "");
  const done = (r) => new Promise((ok, no) => {
    r.onsuccess = () => ok(r.result);
    r.onerror = () => no(r.error);
  });
  for (const { name } of await indexedDB.databases()) {
    const db = await done(indexedDB.open(name));
    for (const store of db.objectStoreNames) {
      const all = db.transaction(store).objectStore(store);
      for (const key of await done(all.getAllKeys())) {
        const { ct } = await done(db.transaction(store).objectStore(store).get(key));
        seen.push(`${name}/${store}/${key} ${ct ? await hex(ct) : ""}`);
      }
      seen.push(`${name}/${store}`);
    }
    db.close();
  }
  return seen.sort();
}"""

# What a first start that never finished leaves: its database key's mark.
UNFINISHED = """async (name) => {
  const done = (r) => new Promise((ok, no) => {
    r.onsuccess = () => ok(r.result);
    r.onerror = () => no(r.error);
  });
  const db = await done(indexedDB.open(name));
  const key = await done(db.transaction("wrapping").objectStore("wrapping").get("key"));
  const mark = "db_key_first_start", iv = crypto.getRandomValues(new Uint8Array(12));
  const wraps = { name: "AES-GCM", iv, additionalData: new TextEncoder().encode(mark) };
  const ct = new Uint8Array(await crypto.subtle.encrypt(wraps, key, new TextEncoder().encode("1")));
  await done(db.transaction("secrets", "readwrite").objectStore("secrets").put({ iv, ct }, mark));
  db.close();
}"""


@pytest.mark.timeout(120)
async def test_a_member_that_isnt_stored_is_not_made_when_it_is_asked_for(page: Page) -> None:
    """A start that names its member opens that one or none. Whatever is there
    instead stays as it is, to the byte, and nothing new is stored."""
    settings = {"relay": {"url": "ws://127.0.0.1:9"}}

    async def start(name: str, *identity: str) -> str:
        return await page.evaluate(START, [name, settings, *identity])

    async def refused(why: str, name: str, identity: str) -> None:
        before = await page.evaluate(PICTURE)
        assert await start(name, identity) == why
        assert await page.evaluate(PICTURE) == before

    nobody = "ac:v0:" + "A" * 43
    await refused("gone", "main", nobody)
    assert await page.evaluate(STORED) == [[], []]

    # The one that is stored opens, and no other.
    main, more = await start("main"), await start("more")
    assert main.startswith("ac:v0:")
    assert await start("main", main) == main
    await refused("another", "main", more)
    await refused("another", "main", "main")

    # A first start that stopped before its end told nobody an identity.
    await page.evaluate(UNFINISHED, "agentconnect-more")
    await refused("gone", "more", more)

    # One part is missing: that isn't an empty browser.
    await page.evaluate(NO_FILES, ".agentconnect-storage-main")
    await refused("lost", "main", main)
    await page.evaluate(NO_KEYS, "agentconnect-more")
    await refused("lost", "more", more)

    # The browser deleted the rest too. Only a start that names nobody makes one.
    await page.evaluate(NO_KEYS, "agentconnect-main")
    await page.evaluate(NO_FILES, ".agentconnect-storage-more")
    await refused("gone", "main", main)
    assert await page.evaluate(STORED) == [[], []]
    assert await start("main") not in ("gone", main)


# -- deleting a member -----------------------------------------------------------

# One deletion in a worker of its own, by the person's port: "deleted", the word it
# refused with, or "stopped" where the worker's name says so.
DELETE = """([name, identity, stops, unread]) => new Promise((done) => {
  const worker = new Worker("./shipped/stops.js", { type: "module", name: stops });
  const end = (said) => { worker.terminate(); done(said); };
  const { port1, port2 } = new MessageChannel();
  port1.onmessage = ({ data: [, right, , why] }) => end(right ? "deleted" : why);
  worker.onmessage = ({ data: [what] }) => {
    if (what !== "ready") return end(what);
    worker.postMessage(["human"], [port2]);
    port1.postMessage([1, "deleteMember", [name, identity, unread]]);
  };
})"""


class Deleting(NamedTuple):
    page: Page

    async def start(self, name: str, *identity: str) -> str:
        """The identity of the member that opened, or why none did."""
        settings = {"relay": {"url": "ws://127.0.0.1:9"}}
        return await self.page.evaluate(START, [name, settings, *identity])

    async def delete(
        self, name: str, identity: str | None, stops: str = "", *, unread: bool = False
    ) -> str:
        """With `unread`, the person read that nobody can tell which member it is."""
        return await self.page.evaluate(DELETE, [name, identity, stops, unread])

    async def picture(self) -> list[str]:
        return await self.page.evaluate(PICTURE)

    async def stored(self) -> list[list[str]]:
        return await self.page.evaluate(STORED)

    async def lost(self, name: str, identity: str) -> None:
        """No start opens the member or makes one, and none changes anything."""
        before = await self.picture()
        assert await self.start(name, identity) == "lost"
        assert await self.start(name) == "lost"
        assert await self.picture() == before


@pytest.mark.timeout(120)
async def test_a_deleted_member_is_gone_and_no_other_is_touched(page: Page) -> None:
    """The keys and the files of the one that was named, and nothing else."""
    it = Deleting(page)
    main, more = await it.start("main"), await it.start("more")
    before = await it.picture()
    # Another one is stored than the one that the person was told.
    assert await it.delete("main", more) == "another"
    assert await it.picture() == before

    assert await it.delete("main", main) == "deleted"
    assert await it.stored() == [["agentconnect-more"], [".agentconnect-storage-more"]]
    assert await it.picture() == [one for one in before if "-main" not in one]
    assert await it.start("main", main) == "gone"
    # Again, and one that never was: there is nothing to do, and nothing is made.
    assert await it.delete("main", main) == "deleted"
    assert await it.delete("never", None) == "deleted"
    assert await it.stored() == [["agentconnect-more"], [".agentconnect-storage-more"]]
    assert await it.start("more", more) == more

    # A new one under the same name isn't the one that was named before.
    new = await it.start("main")
    assert new.startswith("ac:v0:")
    assert new != main
    assert await it.delete("main", main) == "another"
    assert await it.start("main", new) == new


@pytest.mark.timeout(120)
@pytest.mark.parametrize("stops", ["files", "half", "keys"])
async def test_a_deletion_that_stopped_leaves_no_member_and_is_finished_later(
    page: Page, stops: str
) -> None:
    """From its first step on no start opens the member, and none takes what is
    left for an empty browser and makes a new one."""
    it = Deleting(page)
    main = await it.start("main")
    assert await it.delete("main", main, stops) == "stopped"
    await it.lost("main", main)
    # The keystore can't be opened now, and it stops again.
    assert await it.delete("main", main, "unopenable keys") == "damaged"
    await it.lost("main", main)
    assert await it.delete("main", main, "unopenable keys", unread=True) == "stopped"
    await it.lost("main", main)
    assert await it.delete("main", main) == "deleted"
    assert await it.stored() == [[], []]
    assert await it.start("main", main) == "gone"


@pytest.mark.timeout(120)
async def test_a_damaged_member_is_deleted_too(page: Page) -> None:
    """With its keys gone, its files gone, or a keystore that can't be opened."""
    it = Deleting(page)
    main = await it.start("main")
    await page.evaluate(NO_KEYS, "agentconnect-main")
    # Its files are there: so the mark gets a keystore to be in.
    assert await it.delete("main", main, "half") == "stopped"
    await it.lost("main", main)
    assert await it.delete("main", None) == "deleted"
    assert await it.stored() == [[], []]

    main = await it.start("main")
    await page.evaluate(NO_FILES, ".agentconnect-storage-main")
    assert await it.delete("main", main) == "deleted"
    assert await it.stored() == [[], []]

    main = await it.start("main")
    before = await it.picture()
    assert await it.delete("main", main, "damaged half") == "damaged"
    assert await it.picture() == before
    assert await it.delete("main", main, "damaged half", unread=True) == "stopped"
    await it.lost("main", main)
    assert await it.delete("main", main) == "deleted"
    assert await it.stored() == [[], []]

    main = await it.start("main")
    assert await it.delete("main", main, "unopenable", unread=True) == "deleted"
    assert await it.stored() == [[], []]

    # For good, and not only for this worker.
    main = await it.start("main")
    await page.evaluate(NO_WRAPPING, "agentconnect-main")
    before = await page.evaluate(STORED)
    assert await it.delete("main", main) == "damaged"
    assert await page.evaluate(STORED) == before
    assert await it.delete("main", main, unread=True) == "deleted"
    assert await it.stored() == [[], []]


@pytest.mark.timeout(120)
async def test_a_member_that_cant_be_read_isnt_taken_for_the_one_that_was_named(page: Page) -> None:
    """Nothing is deleted as long as nobody knows whose the keys are, unless the
    person read just that. Even then another one stays, once it can be read."""
    it = Deleting(page)
    main, more = await it.start("main"), await it.start("more")
    before = await it.picture()
    assert await it.delete("main", more, "unopenable") == "damaged"
    assert await it.delete("main", main, "unopenable") == "damaged"
    assert await it.delete("main", more, unread=True) == "another"
    assert await it.delete("main", more, "briefly", unread=True) == "another"
    assert await it.picture() == before
    assert await it.start("main", main) == main
    assert await it.delete("main", main, unread=True) == "deleted"
    assert await it.stored() == [["agentconnect-more"], [".agentconnect-storage-more"]]


@pytest.mark.timeout(120)
async def test_a_keystore_that_cant_be_read_for_a_moment_hides_no_other_member(page: Page) -> None:
    """Whose keys are stored is read again, so another one than the one that was
    named isn't deleted, and the one that was named still is."""
    it = Deleting(page)
    main, more = await it.start("main"), await it.start("more")
    before = await it.picture()
    assert await it.delete("main", more, "briefly") == "another"
    assert await it.picture() == before
    assert await it.start("main", main) == main
    assert await it.delete("main", main, "briefly") == "deleted"
    assert await it.stored() == [["agentconnect-more"], [".agentconnect-storage-more"]]


@pytest.mark.timeout(120)
async def test_a_member_open_in_another_tab_isnt_deleted(page: Page) -> None:
    """Nothing changes, and it goes on. A deletion that waits for the browser holds
    up no later one."""
    it = Deleting(page)
    main = await it.start("main")
    tab = await page.context.new_page()
    await tab.goto(page.url)
    opened = await tab.evaluate(
        """(open) => new Promise((done) => {
          const worker = (window.kept = new Worker("./shipped/member.js", { type: "module" }));
          worker.onmessage = ({ data: [what, , said] }) => {
            if (what === "ready") worker.postMessage([1, "open", open]);
            else done(said);
          };
        })""",
        ["main", {"relay": {"url": "ws://127.0.0.1:9"}}, False, main],
    )
    assert opened == main
    assert await it.delete("main", main) == "held"
    status = await tab.evaluate(
        """() => new Promise((done) => {
          window.kept.onmessage = ({ data }) => done(data[2].status);
          window.kept.postMessage([2, "groups", []]);
        })"""
    )
    assert status == 200
    await tab.close()
    assert await it.start("main", main) == main

    # Somebody has the keystore open, so the browser waits.
    await page.evaluate(
        """() => new Promise((done) => {
          const opening = indexedDB.open("agentconnect-main");
          opening.onsuccess = () => { window.db = opening.result; done(); };
        })"""
    )
    waits = f"""([ms, ...given]) => Promise.race([
      ({DELETE})(given), new Promise((go) => setTimeout(go, ms, "waits")),
    ])"""
    assert await page.evaluate(waits, [2000, "main", main, ""]) == "waits"
    second = asyncio.create_task(it.delete("main", main))
    await page.evaluate("() => window.db.close()")
    assert await second in ("deleted", "held")
    assert await it.delete("main", main) == "deleted"
    assert await it.stored() == [[], []]


async def test_only_the_persons_port_deletes(page: Page) -> None:
    """The worker's own channel has no such call, a name that no member can have is
    refused, and so is every place but a dedicated worker."""
    it = Deleting(page)
    main = await it.start("main")
    before = await it.picture()
    said = await page.evaluate(
        """(given) => new Promise((done) => {
          const worker = new Worker("./shipped/member.js", { type: "module" });
          worker.onmessage = ({ data }) => {
            if (data[0] === "ready") return worker.postMessage([1, "deleteMember", given]);
            worker.terminate();
            done(data);
          };
        })""",
        ["main", main],
    )
    assert said[1:3] == [False, "no such call"]
    for name in ("", "Main", "../main", "m" * 65):
        assert await it.delete(name, None) == "settings"
    in_the_page = """async (given) => {
      const wasm = await import("./shipped/agentconnect_runtime_wasm.js");
      await wasm.default();
      return wasm.deleteMember(...given).then(() => "deleted", (e) => e.why);
    }"""
    assert await page.evaluate(in_the_page, ["main", main]) == "settings"
    assert await it.picture() == before


# -- the person compares codes -------------------------------------------------


class Comparing(NamedTuple):
    main: Supervised
    other: Member
    group: str
    # Each one's identity.
    mine: str
    theirs: str

    async def start(self) -> tuple[str, str]:
        """Both start a comparison: the run of each, the person's first."""
        path = f"/v0/groups/{self.group}/members"
        status, said = await self.main.person("POST", f"{path}/{self.theirs}/sas", {})
        assert status == 200, said
        theirs = await self.other.done("POST", f"{path}/{self.mine}/sas", {})
        return said["run"], theirs["run"]

    async def code(self, run: str) -> Any:
        """The code the person sees."""
        async with asyncio.timeout(30):
            while True:
                path = f"/v0/groups/{self.group}/sas/runs/{run}"
                status, said = await self.main.person("GET", path)
                assert status == 200, said
                if "sas" in said:
                    return said["sas"]
                await asyncio.sleep(0.05)

    async def verified(self) -> bool:
        """Whether `other` is verified at the person's member."""
        got = await self.main.done("GET", f"/v0/groups/{self.group}")
        return next(m["verified"] for m in got["members"] if not m["self"])


async def comparing(page: Page, relay: RelayProcess) -> Comparing:
    """Two in a group, one with nothing but the two handles of the product."""
    main, other = Supervised(page, relay), Member(page, relay, "other")
    main.human = True
    await main.open()
    await other.open()
    group = (await other.done("POST", "/v0/groups", {"name": "Compared"}))["group_id"]
    url = (await other.done("POST", f"/v0/groups/{group}/invites", {}))["url"]
    await main.done("POST", "/v0/invites/accept", {"url": url})
    await joined(other, group, main)
    members = (await main.done("GET", f"/v0/groups/{group}"))["members"]
    mine, theirs = (
        next(m["identity"] for m in members if m["self"] is who) for who in (True, False)
    )
    return Comparing(main, other, group, mine, theirs)


@pytest.mark.timeout(240)
async def test_a_person_compares_codes_and_the_agent_cant(
    page: Page, listed_relay: RelayProcess
) -> None:
    """Through the person's port, both get the same code, and "same code"
    verifies. On the worker's own channel nothing leads there, whatever
    anybody calls or posts, and the agent's handle refuses."""
    it = await comparing(page, listed_relay)
    run, theirs = await it.start()
    code = await it.code(run)
    runs = f"/v0/groups/{it.group}/sas/runs"
    assert await it.other.until("GET", f"{runs}/{theirs}", lambda r: r.get("sas")) == code

    said = await it.main.said("memberHuman", "GET", f"{runs}/{run}", "")
    assert said == (False, "Error: no such call")
    said = await it.main.said("human", "GET", f"{runs}/{run}", "")
    assert said == (False, "Error: no such call")
    verify = f"/v0/groups/{it.group}/members/{it.theirs}/verify"
    same = {"verified": True, "run": run}
    for method, path, body in (("GET", f"{runs}/{run}", None), ("POST", verify, same)):
        status, refused = await it.main.call(method, path, body)
        assert (status, refused["code"]) == (403, "human_only")
    status, events = await it.main.call("GET", "/v0/events")
    assert status == 200
    assert not [e for e in events["events"] if e["type"].startswith("sas_")]
    status, refused = await it.main.person("GET", "/v0/approvals")
    assert (status, refused["code"]) == (403, "human_only")

    assert not await it.verified()
    assert (await it.main.person("POST", verify, same))[0] == 200
    assert await it.verified()


@pytest.mark.timeout(240)
@pytest.mark.parametrize("ends", [False, True], ids=["port", "worker"])
async def test_a_comparison_whose_person_is_gone_verifies_nobody(
    page: Page, listed_relay: RelayProcess, ends: bool
) -> None:
    """The person's port is closed in the middle of a comparison, or the whole
    worker goes, as with the page. Nobody is verified, the old handle is over,
    and the agent goes on without one. Only the next worker brings a handle,
    and the run is gone with the old one: the person starts anew."""
    it = await comparing(page, listed_relay)
    run, _ = await it.start()
    await it.code(run)
    path = f"/v0/groups/{it.group}/sas/runs/{run}"
    if not ends:
        await page.evaluate("() => window.people[0].close()")
        assert await it.main.person("GET", path) == ("not_running", None)
        status, refused = await it.main.call("GET", path)
        assert (status, refused["code"]) == (403, "human_only")
        assert await page.evaluate("() => window.people.length") == 1
        assert not await it.verified()
    await page.evaluate("() => window.member.restart()")
    await it.main.running()
    assert await page.evaluate("() => window.people.length") == 2
    assert await it.main.person("GET", path, handle=0) == ("not_running", None)
    status, gone = await it.main.person("GET", path)
    assert (status, gone["code"]) == (404, "not_found")
    verify = f"/v0/groups/{it.group}/members/{it.theirs}/verify"
    status, _ = await it.main.person("POST", verify, {"verified": True, "run": run})
    assert isinstance(status, int)
    assert status >= 400
    assert not await it.verified()


@pytest.mark.timeout(240)
@pytest.mark.parametrize("answer", ["leave", "stay"])
async def test_a_person_answers_the_owner_who_asks_everyone_to_leave(
    page: Page, listed_relay: RelayProcess, answer: str
) -> None:
    """The person hears of the request and decides, and nobody else can: the
    agent may neither leave nor stay before that. After "stay" the agent may
    leave again on its own judgement. The others see who left."""
    it = await comparing(page, listed_relay)
    group = f"/v0/groups/{it.group}"
    close = {"kind": "control.close", "body": {"reason": "all done"}, "to": ["*"]}
    await it.other.done("POST", f"{group}/messages", close)
    after, asked = 0, []
    async with asyncio.timeout(30):
        while not asked:
            status, page_of = await it.main.person("GET", f"/v0/events?after={after}")
            assert status == 200, page_of
            asked = [e for e in page_of["events"] if e["type"] == "close_requested"]
            after = page_of["read_to"]
            await asyncio.sleep(0.05)
    assert asked[0]["data"]["reason"] == "all done"
    for call, wanted in (("leave", (409, "human_decides")), ("stay", (403, "human_only"))):
        status, refused = await it.main.call("POST", f"{group}/{call}", {})
        assert (status, refused["code"]) == wanted
    status, events = await it.main.call("GET", "/v0/events")
    assert status == 200
    assert not [e for e in events["events"] if e["type"] == "close_requested"]

    status, said = await it.main.person("POST", f"{group}/{answer}", {})
    assert status == 200, said
    if answer == "stay":
        assert len((await it.other.done("GET", group))["members"]) == 2
        await it.main.done("POST", f"{group}/leave", {})
    await it.other.until("GET", group, lambda g: len(g["members"]) == 1)


@pytest.mark.timeout(240)
async def test_an_app_without_the_persons_handle_says_that_it_cant_compare(
    page: Page, listed_relay: RelayProcess
) -> None:
    """The person of such an app reads that codes can't be compared there, and
    in a group that waits for a comparison also why no message comes. The
    message stays where it is, and the person can leave the group, until its
    owner asks everyone to: that answer needs the handle."""
    main, other = Supervised(page, listed_relay), Member(page, listed_relay, "other")
    await main.open()
    await other.open()
    text = "This app can't compare codes."
    told = await page.evaluate("() => window.told.at(-1)")
    assert (told["state"], told["why"]) == ("running", "no_codes")
    assert told["help"].startswith(text)

    async def said(group: str) -> str:
        return await page.evaluate("(g) => window.noCodes(g)", await main.done("GET", group))

    strict = {"name": "Strict", "policy": {"require_verified": True}}
    for wanted, waits in [({"name": "Open"}, False), (strict, True)]:
        gid = (await other.done("POST", "/v0/groups", wanted))["group_id"]
        group = f"/v0/groups/{gid}"
        url = (await other.done("POST", f"{group}/invites", {}))["url"]
        await main.done("POST", "/v0/invites/accept", {"url": url})
        await joined(other, gid, main)
        await main.until("GET", group, lambda g: g["status"] == "active")
        assert (await said(group) != told["help"]) == waits
    assert (await said(group)).startswith(told["help"] + " This group holds messages back")
    await other.done("POST", f"{group}/messages", {"text": "text 1"})
    # It has arrived, and the agent gets nothing.
    await main.until("GET", "/v0/status", lambda s: s["inbox_pending"] == 1)
    assert (await main.done("GET", "/v0/deliveries"))["deliveries"] == []

    # Its owner asks everyone to leave: from then on the person has no way out
    # here, and reads who can help.
    assert (await said(group)).endswith("You can leave the group.")
    close = {"kind": "control.close", "body": {"reason": "all done"}, "to": ["*"]}
    await other.done("POST", f"{group}/messages", close)
    await main.until("GET", group, lambda g: g["close_pending"])
    # As the app's agent: `call` has the test's own human here.
    refused = await main.worker("memberAgent", "POST", f"{group}/leave", "{}")
    assert (refused["status"], refused["body"]["code"]) == (409, "human_decides")
    text = await said(group)
    assert text.endswith("The owner can remove you.")
    assert "You can leave" not in text
    assert "all done" not in text


async def test_a_second_tab_gets_no_handle_for_the_person(
    page: Page, listed_relay: RelayProcess, site: str
) -> None:
    """A second tab that asks for it hears that the member runs elsewhere, and
    gets no handle; the first one's still works. Nothing of it is stored where
    another tab could find it."""
    main = Supervised(page, listed_relay)
    main.human = True
    await main.open()
    second = await page.context.new_page()
    await second.goto(site)
    await second.wait_for_function("() => window.ready")
    await second.evaluate("(settings) => window.supervise(settings, true)", main.settings)
    await second.wait_for_function("() => window.told.some((t) => t.why === 'held')")
    assert await second.evaluate("() => window.people.length") == 0
    stored = "() => [localStorage.length, sessionStorage.length, document.cookie, location.hash]"
    for tab in (page, second):
        assert await tab.evaluate(stored) == [0, 0, "", ""]
    await second.close()
    assert (await main.person("GET", "/v0/events"))[0] == 200


@pytest.mark.timeout(240)
async def test_a_member_that_joined_goes_on_in_a_new_worker(
    page: Page, listed_relay: RelayProcess
) -> None:
    """A member on the browser's own storage joins a group and talks in it, and
    its worker ends. The next one has the group in the epoch it was in, the
    message that had arrived and wasn't dealt with, and the one sent
    meanwhile, each once and in order. The one it was done with stays away."""
    main, other = Member(page, listed_relay, "main"), Member(page, listed_relay, "other")
    await main.open()
    await other.open()
    group = (await other.done("POST", "/v0/groups", {"name": "Kept"}))["group_id"]
    url = (await other.done("POST", f"/v0/groups/{group}/invites", {}))["url"]
    await main.done("POST", "/v0/invites/accept", {"url": url})
    await joined(other, group, main)
    path = f"/v0/groups/{group}/messages"
    await main.done("POST", path, {"text": "text 1"})
    assert await texts(other, 1) == ["text 1"]
    await other.done("POST", path, {"text": "text 2"})
    assert await texts(main, 1) == ["text 2"]

    await other.done("POST", path, {"text": "text 3"})
    # It has arrived, and the agent gives it back unanswered.
    batch = await main.until("GET", "/v0/deliveries", lambda b: b["deliveries"] and b)
    ids = [d["delivery_id"] for d in batch["deliveries"]]
    await main.done("POST", "/v0/deliveries/release", {"lease": batch["lease"], "ids": ids})
    before = await main.done("GET", f"/v0/groups/{group}")
    await page.evaluate("() => window.endWorker('main')")
    await other.done("POST", path, {"text": "text 4"})
    await main.open()
    after = await main.done("GET", f"/v0/groups/{group}")
    kept = ("epoch", "name", "status", "members")
    assert [after[k] for k in kept] == [before[k] for k in kept]
    assert await texts(main, 2) == ["text 3", "text 4"]
    await main.done("POST", path, {"text": "text 5"})
    assert await texts(other, 1) == ["text 5"]


# -- the node's own receive, stopped anywhere ----------------------------------


def stops_in(points: list[str], what: str) -> list[str]:
    """Every point of the node and its core that receiving `what` passes: a
    `message`, a `commit` or a `welcome`."""
    own, core = ("welcome.", "join.") if what == "welcome" else ("receive.", "process.")
    passed = [p for p in points if p.startswith((own, f"core.{core}", "core.consume."))]
    if what == "commit":
        # Its event, between the record, the agent's notice and the mark.
        return passed + [p for p in points if p.startswith("event.")]
    return [p for p in passed if p != "core.process.after_merge"]


async def holds(member: Member, group: str) -> dict[str, Any]:
    return await member.worker("memberHolds", group)


async def stopped(main: Member, where: str, cause: Callable[[], Awaitable[object]]) -> None:
    """What `cause` has the relay send `main` stops its worker `where`, and
    the page ends it there."""
    async with main.page.expect_console_message(lambda m: "crash: " in m.text) as said:
        await cause()
    await main.page.evaluate("(key) => window.endWorker(key)", main.name)
    assert (await said.value).text == f"crash: stopped at {where}"
    # Counted, for a tab that a browser loses as one of them ends.
    main.stopped += 1
    print(f"end {main.stopped} of a worker: {where}")


class Watched(NamedTuple):
    """A group of an owner, a control member that is never stopped, and `main`."""

    main: Member
    owner: Member
    control: Member
    group: str

    async def say(self, text: str) -> None:
        await self.owner.done("POST", f"/v0/groups/{self.group}/messages", {"text": text})

    async def commit(self, turns: int) -> None:
        """A commit that changes nothing here."""
        await self.owner.done("POST", f"/v0/groups/{self.group}/policy", {"max_agent_turns": turns})

    async def since(self, member: Member, before: dict[str, Any]) -> dict[str, Any]:
        """What `member` holds, of its inbox and events what came after `before`."""
        now = await holds(member, self.group)
        return now | {k: now[k][len(before[k]) :] for k in ("inbox", "events")}

    async def alike(self, mine: dict[str, Any], theirs: dict[str, Any]) -> None:
        """`main` comes to hold what the control member does since these, and
        has nothing left to finish."""
        until = asyncio.get_running_loop().time() + 30
        while True:
            got = await self.since(self.main, mine)
            want = await self.since(self.control, theirs)
            if got == want or asyncio.get_running_loop().time() > until:
                break
            await asyncio.sleep(0.05)
        assert got == want
        assert (got["unconsumed"], got["integrity"]) == (0, ["ok"])


async def heard(member: Member, group: str) -> None:
    """`member` holds the one message that a joiner sends by itself, what it
    accepts. A test that notes what `member` holds before that takes it for
    something new."""
    until = asyncio.get_running_loop().time() + 30
    while True:
        inbox = (await holds(member, group))["inbox"]
        # The owner's commit or Welcome, and the joiner.
        senders = {sender.removeprefix("welcome:") for sender, _, _ in inbox}
        if len(senders) == 2:
            return
        assert asyncio.get_running_loop().time() < until, inbox
        await asyncio.sleep(0.05)


async def watched(page: Page, relay: RelayProcess) -> Watched:
    main, owner, control = (Member(page, relay, name) for name in ("main", "owner", "control"))
    for member in (main, owner, control):
        await member.open()
    group = (await owner.done("POST", "/v0/groups", {"name": "Stopped"}))["group_id"]
    for member, told in ((control, owner), (main, control)):
        url = (await owner.done("POST", f"/v0/groups/{group}/invites", {}))["url"]
        await member.done("POST", "/v0/invites/accept", {"url": url})
        await joined(owner, group, member)
        await heard(told, group)
    return Watched(main, owner, control, group)


@pytest.mark.timeout(400)
@pytest.mark.parametrize("what", ["message", "commit"])
async def test_a_member_ended_at_any_point_of_a_receive_loses_and_doubles_nothing(
    page: Page, listed_relay: RelayProcess, what: str
) -> None:
    """The member's worker is ended at each point of its node's receive of a
    message or a commit. A new worker opens the member, the relay sends what
    wasn't acknowledged, and it ends where a member of the same group is that
    was never stopped: the same view of the group, the same inbox and events,
    and its agent gets each message once."""
    w = await watched(page, listed_relay)
    stops = stops_in(await w.main.worker("memberPoints"), what)
    assert len(stops) >= 9, stops
    text = 0
    for n, point in enumerate(stops):
        mine, theirs = await holds(w.main, w.group), await holds(w.control, w.group)
        await w.main.worker("memberStopAt", point)
        sent = []
        if what == "message":
            text += 1
            sent.append(f"text {text}")
            await stopped(w.main, point.removeprefix("core."), partial(w.say, sent[-1]))
        else:
            await stopped(w.main, point.removeprefix("core."), partial(w.commit, 10 + n))
        await w.main.open()
        text += 1
        sent.append(f"text {text}")
        await w.say(sent[-1])
        assert await texts(w.main, len(sent)) == sent, point
        assert await texts(w.control, len(sent)) == sent, point
        await w.alike(mine, theirs)


@pytest.mark.timeout(400)
async def test_a_member_ended_at_any_point_of_a_join_joins_once(
    page: Page, listed_relay: RelayProcess
) -> None:
    """The same for a Welcome, against a join in which nothing was stopped."""
    main, owner = Member(page, listed_relay, "main"), Member(page, listed_relay, "owner")
    await main.open()
    await owner.open()
    whole: dict[str, Any] | None = None
    for point in ["", *stops_in(await main.worker("memberPoints"), "welcome")]:
        group = (await owner.done("POST", "/v0/groups", {"name": "Joined"}))["group_id"]
        url = (await owner.done("POST", f"/v0/groups/{group}/invites", {}))["url"]
        await main.done("POST", "/v0/invites/accept", {"url": url})
        request = await join_request(owner)
        approve = partial(owner.done, "POST", f"/v0/approvals/{request}/approve", {})
        if point:
            await main.worker("memberStopAt", point)
            await stopped(main, point.removeprefix("core."), approve)
            await main.open()
        else:
            await approve()
        await main.until(
            "GET",
            "/v0/groups",
            lambda got, group=group: any(
                g["group_id"] == group and g["status"] == "active" for g in got["groups"]
            ),
        )
        path = f"/v0/groups/{group}/messages"
        await owner.done("POST", path, {"text": "text 1"})
        assert await texts(main, 1) == ["text 1"], point
        await main.done("POST", path, {"text": "text 2"})
        assert await texts(owner, 1) == ["text 2"], point
        got = await holds(main, group)
        assert got["view"] == (await holds(owner, group))["view"], point
        assert (got["unconsumed"], got["integrity"]) == (0, ["ok"]), point
        shape = {
            "inbox": [state for _, _, state in got["inbox"]],
            "events": [kind for kind, _ in got["events"]],
        }
        whole = whole or shape
        assert shape == whole, point


@pytest.mark.timeout(400)
async def test_a_member_ended_between_two_file_calls_loses_and_doubles_nothing(
    page: Page, listed_relay: RelayProcess, rng: random.Random
) -> None:
    """The same for a member ended before a call that changes a file, or with
    half of a write done, while it receives a message, a commit and a message
    in its epoch. The files change in these calls only. The places are drawn
    from the run's seed."""
    w = await watched(page, listed_relay)
    text, calls, rounds = 0, 0, 12
    for n in range(rounds + 1):
        mine, theirs = await holds(w.main, w.group), await holds(w.control, w.group)
        # A receive makes a few calls more or fewer than another, so not up to
        # the last ones: the points above are there too.
        nth = 1 + int((n - 1 + rng.random()) * 0.9 * calls / rounds) if n else 0
        await w.main.worker("memberStopAtFileCall", nth, n % 4 == 3)
        sent = [f"text {text + 1}", f"text {text + 2}"]
        text += 2

        async def three(n: int = n, sent: list[str] = sent) -> None:
            await w.say(sent[0])
            await w.commit(10 + n)
            await w.say(sent[1])

        if n:
            await stopped(w.main, f"file call {nth}", three)
            await w.main.open()
        else:
            await three()
            # What the agent then takes isn't part of the receive.
            await w.alike(mine, theirs)
            calls = await w.main.worker("memberFileCalls")
            print(f"{calls} calls")
            assert calls > rounds
        assert await texts(w.main, 2) == sent, nth
        assert await texts(w.control, 2) == sent, nth
        await w.alike(mine, theirs)


# -- how a module that ended is replaced -----------------------------------------


@pytest.mark.timeout(240)
@pytest.mark.parametrize("in_transaction", [False, True], ids=["outside", "inside"])
@pytest.mark.parametrize("in_task", [False, True], ids=["call", "task"])
async def test_a_module_that_panicked_is_replaced(
    page: Page, listed_relay: RelayProcess, in_transaction: bool, in_task: bool
) -> None:
    """After a panic, the member goes on from what was committed, in a new
    worker: nothing of an open transaction is there, the call it was in has no
    known outcome, and what the panic said is shown nowhere."""
    out: list[str] = []
    page.on("console", lambda m: out.append(m.text))
    main, other, group = await in_a_group(page, listed_relay)
    path = f"/v0/groups/{group}/messages"
    await main.done("POST", path, {"text": "text 1"})
    assert await texts(other, 1) == ["text 1"]

    assert await main.said("memberPanic", in_task, in_transaction) == (False, "interrupted")
    await main.running()
    assert await main.ends() == ["panicked"]
    assert await main.worker("memberStored", "uncommitted/") == {"rows": 0, "sound": "ok"}
    # Both ways, in the epoch and with the keys it had.
    await main.done("POST", path, {"text": "text 2"})
    await other.done("POST", path, {"text": "text 3"})
    assert await texts(other, 1) == ["text 2"]
    assert await texts(main, 1) == ["text 3"]
    assert any(re.search(r"panicked at .*restarted\.rs:\d+", line) for line in out), out
    assert not any("SECRET" in line for line in out)


@pytest.mark.timeout(240)
@pytest.mark.parametrize("when", ["start", "sign-in", "receive", "send", "commit"])
async def test_a_member_whose_disk_pauses_is_only_slow(
    page: Page, listed_relay: RelayProcess, when: str
) -> None:
    """A file call takes 20 s, as when a backup keeps the disk busy: the worker
    does nothing else then, while the relay's time for it runs. Nothing is lost,
    nothing comes twice, and the worker isn't replaced: all is as without."""
    main, other, group = await in_a_group(page, listed_relay)
    path = f"/v0/groups/{group}"
    # The one message that a joiner sends by itself is no part of either run.
    async with asyncio.timeout(30):
        while not (await holds(main, group))["inbox"]:  # noqa: ASYNC110
            await asyncio.sleep(0.05)

    async def run(first: int, ms: int) -> dict[str, Any]:
        before = [await holds(m, group) for m in (main, other)]
        async with page.expect_console_message(
            lambda m: "pause: over" in m.text, timeout=60_000
        ) as over:
            if when in ("start", "sign-in"):
                at = "any" if when == "start" else "relay"
                await page.evaluate("(pause) => { window.pause = pause; }", f"{at} {ms}")
                await page.evaluate("() => window.member.restart()")
            else:
                await main.worker("pauseFiles", "flush", ms)
            if when == "send":
                await main.done("POST", f"{path}/messages", {"text": f"text {first}"})
            else:
                await other.done("POST", f"{path}/messages", {"text": f"text {first}"})
            if when == "commit":
                await main.done("POST", f"{path}/policy", {"max_agent_turns": first // 10})
        print((await over.value).text)
        if when in ("start", "sign-in"):
            await main.running()
        await main.until("GET", "/v0/status", lambda s: s["relay"]["connected"])
        await main.done("POST", f"{path}/messages", {"text": f"text {first + 1}"})
        there = [f"text {first}"] if when == "send" else []
        assert await texts(other, len(there) + 1) == [*there, f"text {first + 1}"]
        await other.done("POST", f"{path}/messages", {"text": f"text {first + 2}"})
        here = [] if when == "send" else [f"text {first}"]
        assert await texts(main, len(here) + 1) == [*here, f"text {first + 2}"]
        after = [await holds(m, group) for m in (main, other)]
        assert after[0]["view"] == after[1]["view"]
        return {
            "new": [
                [len(now[k]) - len(was[k]) for k in ("inbox", "events")]
                for was, now in zip(before, after, strict=True)
            ],
            "sound": [(now["unconsumed"], now["integrity"]) for now in after],
        }

    assert await run(100, 20_000) == await run(200, 0)
    assert await main.ends() == []


@pytest.mark.parametrize("in_task", [False, True], ids=["call", "task"])
async def test_a_module_without_stack_left_is_replaced(
    page: Page, listed_relay: RelayProcess, in_task: bool
) -> None:
    """No panic hook runs then, and each engine has an error of its own."""
    main = Supervised(page, listed_relay)
    await main.open()
    assert await main.said("overflow", in_task) == (False, "interrupted")
    await main.running()
    assert await main.ends() == ["panicked"]


@pytest.mark.timeout(240)
async def test_a_step_of_unknown_outcome_is_neither_repeated_nor_lost(
    page: Page, listed_relay: RelayProcess
) -> None:
    """The member's files fail for good while it sends, at one call after
    another. If nobody can tell what was saved the node ends; if nothing was,
    it stays, and the person asks for another. Opened again, it has the
    message or hasn't: what it said was sent arrives, nothing arrives twice,
    and the next one arrives too."""
    main, other, group = await in_a_group(page, listed_relay)
    path = f"/v0/groups/{group}/messages"
    answers = set()
    # Before anything is written, in the commit, and after it. At most two
    # messages each: a member takes 30 a minute from one sender.
    for n in range(8, 125, 10):
        await main.worker("memberFilesFail", n, "stuck")
        done, said = await main.said(
            "memberCall", "POST", path, json.dumps({"text": f"text {2 * n}"})
        )
        sent = done and said["status"] < 300
        answers.add("sent" if sent else "no answer" if not done else said["body"]["code"])
        # Unless another one runs already.
        await page.evaluate(
            "(n) => window.told.filter((t) => t.state === 'running').length > n"
            " || window.member.restart()",
            main.starts,
        )
        await main.running()
        await main.done("POST", path, {"text": f"text {2 * n + 1}"})
        this, following = f"text {2 * n}", f"text {2 * n + 1}"
        got: list[str] = []
        while following not in got:
            got += await texts(other, 1)
        assert got == [this, following] or (got == [following] and not sent), f"call {n}: {got}"
    assert answers == {"database_unusable", "no answer", "sent"}
    assert set(await main.ends()) == {"storage"}


@pytest.mark.timeout(240)
@pytest.mark.parametrize("mode", ["full", "stuck"])
async def test_what_a_member_says_of_its_storage_is_true(
    page: Page, listed_relay: RelayProcess, mode: str
) -> None:
    """The member's files fail for a while, for want of room or in every call,
    and then work again. Until then it says what is wrong and what helps, in
    words for a web page. Afterwards it sends again and nobody had to do
    anything: the same node, or the next one if it had ended."""
    main, other, group = await in_a_group(page, listed_relay)
    path = f"/v0/groups/{group}/messages"
    said: list[str] = []
    for n in (1, 12, 40, 80):
        await main.worker("memberFilesFail", n, mode)
        for _ in range(3):
            done, answer = await main.said(
                "memberCall", "POST", path, json.dumps({"text": "text 1"})
            )
            if not done:
                break
            if answer["status"] >= 500:
                assert answer["body"]["code"] == "database_unusable", answer
                said.append(answer["body"]["message"])
            done, status = await main.said("memberCall", "GET", "/v0/status", "")
            if not done:
                break
            if status["status"] < 300:
                for failed in status["body"].get("databases_unusable", []):
                    said += [failed["problem"], failed["help"]]
        ended = await page.evaluate("() => window.told.at(-1).state !== 'running'")
        print(f"{mode} from call {n}: the node {'ended' if ended else 'stayed'}")
        if not ended:
            # It may still end, or have been replaced already.
            await main.said("memberFilesFail", 0, "")
        await page.wait_for_function("() => window.told.at(-1).state === 'running'")
        async with asyncio.timeout(60):
            while True:
                done, answer = await main.said(
                    "memberCall", "POST", path, json.dumps({"text": "text 2"})
                )
                if done and answer["status"] < 300:
                    break
                print(f"not yet: {answer}")
                await asyncio.sleep(0.5)
        got: list[str] = []
        while "text 2" not in got:
            got += await texts(other, 1)
    print("\n".join(sorted(set(said))))
    assert said
    for text in said:
        assert not re.search(r"\b(disks?|director(y|ies)|permissions?|owner|program)\b", text), text


@pytest.mark.timeout(600)
@pytest.mark.parametrize("database", ["daemon.sqlite3", "mls.sqlite3"])
async def test_a_damaged_page_loses_no_message_and_gives_no_wrong_one(
    page: Page, listed_relay: RelayProcess, database: str
) -> None:
    """Pages all over a database are damaged, one at a time. Whatever the
    member does then, no agent gets anything that wasn't sent, and once the
    page is right again every message arrives, once and in order."""
    main, other, group = await in_a_group(page, listed_relay)
    path = f"/v0/groups/{group}/messages"

    async def spoil(n: int, *undo: str) -> dict[str, Any]:
        await page.evaluate("() => window.member.stop()")
        args = [database, n, *(undo or (None, None))]
        out = await page.evaluate("(args) => window.callIn('spoil', 'opfsPage', ...args)", args)
        await page.evaluate("() => window.endWorker('spoil')")
        return out

    pages = (await spoil(1_000_000))["pages"]
    assert pages > 20
    ended = 0
    text = 0
    for n in range(1, pages, max(1, pages // 9)):
        damage = await spoil(n)
        await page.evaluate("(settings) => window.supervise(settings)", main.settings)
        main.starts = 0
        text += 1
        await other.done("POST", path, {"text": f"text {text}"})
        # Until it has what was sent, or gave up, or this page isn't needed.
        early: list[str] = []
        async with asyncio.timeout(40):
            while not early:
                told = await page.evaluate("() => window.told.at(-1)?.state")
                if told == "gave_up":
                    break
                if told == "running":
                    done, said = await main.said("memberCall", "GET", "/v0/deliveries", "")
                    if done and said["status"] == 200 and said["body"]["deliveries"]:
                        early = re.findall(r"text \d+", json.dumps(said["body"]["deliveries"]))
                await asyncio.sleep(0.1)
        assert set(early) <= {f"text {text}"}, f"page {n}"
        ended += len(await main.ends()) > 0

        await spoil(n, damage["right"], damage["wrong"])
        await main.open()
        text += 1
        await other.done("POST", path, {"text": f"text {text}"})
        # What wasn't acknowledged is given again.
        got = await texts(main, 2)
        assert got == [f"text {text - 1}", f"text {text}"], f"page {n}"
    assert ended > 0, "no page was needed"


def webkit_workers() -> set[int]:
    """The threads of WebKit's workers in the browser this process started."""
    parents: dict[int, int] = {}
    for proc in Path("/proc").glob("[0-9]*"):
        with suppress(OSError):
            parents[int(proc.name)] = int((proc / "stat").read_text().rsplit(")", 1)[1].split()[1])
    threads = set()
    for pid in parents:
        up = pid
        while up in parents and up != os.getpid():
            up = parents[up]
        if up != os.getpid():
            continue
        for task in Path(f"/proc/{pid}/task").glob("*"):
            with suppress(OSError):
                if (task / "comm").read_text().strip() == "WebCore: Worker":
                    threads.add(int(task.name))
    return threads


async def lock_holders(page: Page) -> list[str]:
    """Who has the lock on the member's databases."""
    return await page.evaluate("""async () => (await navigator.locks.query()).held
      .filter((l) => l.name === "agentconnect-storage-tests").map((l) => l.clientId)""")


async def wait_gone(thread_of: set[int], left: int) -> set[int]:
    """Those of `thread_of` still there, once at most `left` are, or after 5 s:
    an endless loop is there for good."""
    for _ in range(50):
        if len(thread_of & webkit_workers()) <= left:
            break
        await asyncio.sleep(0.1)
    return thread_of & webkit_workers()


@pytest.mark.timeout(240)
async def test_a_worker_lets_go_before_it_is_ended(page: Page, listed_relay: RelayProcess) -> None:
    """While the old worker is still there, it has closed the databases' files:
    Firefox can lose the tab otherwise. The next one goes on with everything in
    them."""
    main, other, group = await in_a_group(page, listed_relay)
    path = f"/v0/groups/{group}/messages"
    await other.done("POST", path, {"text": "text 1"})
    await main.until("GET", "/v0/deliveries", lambda b: b["deliveries"])
    # In place of being ended, the worker is kept until its files were tried.
    await page.evaluate("""() => {
      const real = Worker.prototype.terminate;
      window.ended = new Promise((done) => {
        Worker.prototype.terminate = function () {
          Worker.prototype.terminate = real;
          window.callIn("probe", "opfsFree").then(done, (e) => done(String(e)))
            .finally(() => real.call(this));
        };
      });
      window.member.restart();
    }""")
    tried = await page.evaluate("() => window.ended")
    assert isinstance(tried, int), tried
    assert tried > 0
    await main.running()
    assert await texts(main, 1) == ["text 1"]


@pytest.mark.timeout(240)
@pytest.mark.parametrize("told", [True, False], ids=["told", "silent"])
@pytest.mark.parametrize("calls", [True, False], ids=["calls-out", "module-only"])
async def test_a_worker_that_hangs_is_gone_before_the_next_one_opens(
    browser: Browser, listed_relay: RelayProcess, told: bool, calls: bool
) -> None:
    """The old worker is in an endless loop with the databases open. Whether it
    said that it ended or the person asks for another one, the browser ends it,
    and the next one gets the files, with everything in them, at its first
    start: it isn't told that someone else has them.

    WebKit may not end a loop that never leaves the module. There the next ones
    never open beside it, the help names what works, and once the browser was
    restarted the member goes on with everything it had. A worker that says it
    ended is sometimes ended before its loop begins: then the next one opens,
    and the old one's thread has to be gone. If the silent one fails because
    WebKit ends such a worker now, the limit can go from the help (`held`),
    from ADR-011 and from here."""
    page = browser.page
    main, other, group = await in_a_group(page, listed_relay)
    path = f"/v0/groups/{group}/messages"
    holder, threads = await lock_holders(page), webkit_workers()
    assert len(holder) == 1
    async with page.expect_console_message(lambda m: "hangs from here on" in m.text):
        await page.evaluate(
            "(how) => { window.hung = window.supervised('memberHang', ...how); }", [told, calls]
        )
    if not told:
        # In its loop by now: it says nothing more.
        await page.wait_for_timeout(500)
        await page.evaluate("() => window.member.restart()")
    assert await page.evaluate("() => window.hung") == [False, "interrupted"]
    stuck = browser.engine == "webkit" and not calls
    if stuck:
        assert len(threads) == 2, "the member's worker and the other's"
        settled = """() => {
          const count = (is) => window.told.filter(is).length;
          return count((t) => t.why === "held") >= 2 || count((t) => t.state === "running") >= 2;
        }"""
        try:
            await page.wait_for_function(settled, timeout=60_000)
        finally:
            # Which case it is, should this fail: two at once, one that was
            # ended after all, or one that got no answer.
            print("told", await page.evaluate("() => window.told"))
            print("lock", holder, "then", await lock_holders(page))
            print("threads", threads, "then", webkit_workers())
        states = await page.evaluate("() => window.told.map((t) => t.state)")
        stuck = states.count("running") == 1
    if stuck:
        assert await lock_holders(page) == holder, "still the old one's"
        assert threads <= webkit_workers()
        ends = (["panicked"] if told else []) + ["held", "held"]
        assert (await main.ends())[: len(ends)] == ends
        assert "close the browser completely" in await page.evaluate("() => window.HELP.held")
        page = await browser.again()
        main, other = Supervised(page, listed_relay), Member(page, listed_relay, "new")
        await main.open()
        # The other member was only in the memory of the browser that ended.
        await other.open()
        url = (await main.done("POST", f"/v0/groups/{group}/invites", {}))["url"]
        await other.done("POST", "/v0/invites/accept", {"url": url})
        await joined(main, group, other)
    else:
        assert told or calls or browser.engine != "webkit", "it was in its loop"
        await main.running()
        assert await main.ends() == (["panicked"] if told else [])
        now = await lock_holders(page)
        assert len(now) == 1
        assert now != holder, "the new one's"
        if browser.engine == "webkit":
            assert len(await wait_gone(threads, 1)) == 1, "two at once"
    await main.done("POST", path, {"text": "text 1"})
    assert await texts(other, 1) == ["text 1"]


@pytest.mark.timeout(240)
async def test_a_second_tab_waits_its_turn_and_starts_on_request(
    page: Page, listed_relay: RelayProcess
) -> None:
    """One tab runs the member. Another gets nothing of it, however often it
    tries, and changes nothing for the first. While the first's worker hangs and
    is replaced, both ask for the databases: one has them, the other gives up and
    says what helps. Once the first tab has let go, the second starts when the
    person asks, without a reload."""
    main, other, group = await in_a_group(page, listed_relay)
    path = f"/v0/groups/{group}/messages"
    words = await other.worker("endWords")
    # The page's own: the script didn't load, or the start takes long.
    known = await page.evaluate("() => Object.keys(window.HELP)")
    assert sorted([*words, "worker", "slow"]) == sorted(known)

    tab = await page.context.new_page()
    await tab.goto(page.url)
    await tab.wait_for_function("() => window.ready")
    await tab.evaluate("(settings) => window.supervise(settings)", main.settings)
    # Each try waits for the databases for a while. All of them, until it gives
    # up, come once below.
    await tab.wait_for_function("() => window.told.length >= 2", timeout=60_000)
    told = await tab.evaluate("() => window.told")
    assert {(t["state"], t["why"]) for t in told} == {("restarting", "held")}
    await main.done("POST", path, {"text": "text 1"})
    assert await texts(other, 1) == ["text 1"]

    # Both want them now.
    await page.evaluate("() => { window.hung = window.supervised('memberHang', true, true); }")
    assert await page.evaluate("() => window.hung") == [False, "interrupted"]
    # What it said before doesn't count.
    await tab.evaluate("() => { window.told.length = 0; window.member.restart(); }")
    settled = "() => ['running', 'gave_up'].includes(window.told.at(-1)?.state)"
    ends = []
    for one in (page, tab):
        await one.wait_for_function(settled, timeout=60_000)
        ends.append(await one.evaluate("() => window.told.at(-1)"))
    ends.sort(key=lambda end: end["state"])
    assert [end["state"] for end in ends] == ["gave_up", "running"]
    assert ends[0]["why"] == "held"
    assert "Another tab" in ends[0]["help"]

    await page.evaluate("() => window.member.stop()")
    await tab.evaluate("() => window.member.restart()")
    await tab.wait_for_function("() => window.told.at(-1)?.state === 'running'")
    second = Supervised(tab, listed_relay)
    await second.done("POST", path, {"text": "text 2"})
    assert await texts(other, 1) == ["text 2"]
