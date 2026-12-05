"""The browser member's headless-browser set (ADR-011 phase 4): runtime-wasm
in headless Chromium, Firefox and WebKit, against the harness relay. `just test-browser` builds
the module for the web (`AC_WASM_WEB` names the directory) and installs the
browser; it needs the `browser` dependency group, so `just test` never
collects these (they are outside its test paths).

The relay answers no CORS preflight yet (phase 4g), so a page can't make the
relay's signed REST calls: here the link runs over the browser's WebSocket,
and REST over `fetch` is checked in Node (runtime-wasm/tests/transport.mjs).
"""

from __future__ import annotations

import os
import shutil
import threading
from collections.abc import AsyncIterator, Iterator
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, ClassVar

import pytest
from playwright.async_api import Page, async_playwright

from agentconnect_harness.relay import RelayProcess

# A browser starts in seconds, not the harness's tens of milliseconds.
pytestmark = pytest.mark.timeout(120)

PAGE = """<!doctype html>
<meta charset="utf-8">
<script type="module">
import init, * as wasm from "./agentconnect_runtime_wasm.js";
await init();
window.call = async (name, ...args) => {
  const out = await wasm[name](...args);
  try { return JSON.parse(out); } catch { return out; }
};
window.ready = true;
</script>
"""


class _Quiet(SimpleHTTPRequestHandler):
    extensions_map: ClassVar[dict[str, str]] = {
        **SimpleHTTPRequestHandler.extensions_map,
        ".wasm": "application/wasm",
    }

    def log_message(self, format: str, *args: Any) -> None:
        pass


@pytest.fixture(scope="module")
def site(tmp_path_factory: pytest.TempPathFactory) -> Iterator[str]:
    """The page and the module, served from 127.0.0.1."""
    bindings = os.environ.get("AC_WASM_WEB")
    if not bindings:
        pytest.fail("AC_WASM_WEB is unset: run these through `just test-browser`")
    root = tmp_path_factory.mktemp("site")
    shutil.copytree(bindings, root, dirs_exist_ok=True)
    (root / "index.html").write_text(PAGE)
    server = ThreadingHTTPServer(("127.0.0.1", 0), partial(_Quiet, directory=str(root)))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}/"
    finally:
        server.shutdown()


ENGINES = ("chromium", "firefox", "webkit")


@pytest.fixture(params=ENGINES)
async def page(request: pytest.FixtureRequest, site: str) -> AsyncIterator[Page]:
    """The page in each engine. `AC_BROWSERS` (comma-separated) narrows the
    set, for a machine with only some of them installed."""
    engine = str(request.param)
    wanted = os.environ.get("AC_BROWSERS", ",".join(ENGINES)).split(",")
    if engine not in wanted:
        pytest.skip(f"{engine} is not in AC_BROWSERS")
    async with async_playwright() as p:
        browser = await getattr(p, engine).launch()
        try:
            page = await browser.new_page()
            await page.goto(site)
            await page.wait_for_function("window.ready === true")
            yield page
        finally:
            await browser.close()


async def reload(page: Page) -> None:
    await page.reload()
    await page.wait_for_function("window.ready === true")


async def call(page: Page, name: str, *args: object) -> Any:
    return await page.evaluate("([name, args]) => window.call(name, ...args)", [name, list(args)])


async def test_a_member_creates_a_group_in_the_browser(page: Page) -> None:
    group = await call(page, "createGroup", "Smoke", "the browser build")
    assert (group["epoch"], group["members"]) == (0, 1)
    assert group["owner"].startswith("ac:v0:")


async def test_the_relay_link_runs_over_the_browsers_websocket(
    page: Page, relay: RelayProcess
) -> None:
    seen = await call(page, "relayRoundTrip", f"{relay.ws_url}/v0/ws", None, relay.host)
    assert seen == {"caught_up": "_caught_up", "accepted": "accepted", "refused": "unknown_group"}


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
