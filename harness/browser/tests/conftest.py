"""The fixtures of the browser tests: a page in each engine, and a relay that
lists the page's origin. ``site`` gives the page's address: the example with
the packed package, unless a file has a ``site`` (and ``ready``) of its own."""

from __future__ import annotations

import os
from collections.abc import AsyncIterator, Iterator
from pathlib import Path

import pytest
from playwright.async_api import BrowserContext, Page, async_playwright

from agentconnect_harness.browsers import (
    ENGINES,
    LOST,
    Browser,
    headers,
    machine_now,
    serving,
)
from agentconnect_harness.relay import RelayProcess, run_relay

# What the example's guide tells a server to send, for a relay on this machine.
HEADERS = Path(__file__).parents[3] / "sdk" / "web" / "example" / "headers.txt"
THEIRS = "https://relay.example.org wss://relay.example.org;"
OURS = "http://127.0.0.1:* ws://127.0.0.1:*;"


@pytest.fixture(scope="module")
def site() -> Iterator[str]:
    """The example page that `scripts/packaged-page.sh` built, served with
    the headers of its guide."""
    built = os.environ.get("AC_PACKAGED_PAGE")
    if not built:
        pytest.fail("AC_PACKAGED_PAGE is unset: run `just test-browser`")
    listed = HEADERS.read_text()
    assert THEIRS in listed
    with serving(Path(built), headers(listed.replace(THEIRS, OURS))) as url:
        yield url


@pytest.fixture(scope="module")
def ready() -> str:
    """What is true in the page once a test can use it. A module script has run
    when the page is loaded, so nothing more unless it waits for something."""
    return "true"


@pytest.fixture(params=[pytest.param(e, marks=pytest.mark.xdist_group(e)) for e in ENGINES])
async def browser(
    request: pytest.FixtureRequest, site: str, ready: str, tmp_path: Path
) -> AsyncIterator[Browser]:
    """The page in each engine, in a fresh profile on disk: WebKit gives OPFS
    to a persistent context only. `AC_BROWSERS` (comma-separated) narrows the
    set, for a machine with only some of them installed. What the page and
    its workers log is printed, so a failing test shows it."""
    engine = str(request.param)
    wanted = os.environ.get("AC_BROWSERS", ",".join(ENGINES)).split(",")
    if engine not in wanted:
        pytest.skip(f"{engine} is not in AC_BROWSERS")
    # A browser connects to the session's D-Bus as it starts, where its own
    # password store would look for the desktop's keyring. It gets an address
    # with nothing behind it, neither that keyring nor the guard that fails a
    # test which looks for one (conftest.py).
    env: dict[str, str | float | bool] = {
        **os.environ,
        "DBUS_SESSION_BUS_ADDRESS": f"unix:path={tmp_path / 'no-bus'}",
    }
    async with async_playwright() as p:

        async def start() -> Page:
            context = await getattr(p, engine).launch_persistent_context(
                str(tmp_path / "profile"), env=env
            )
            contexts.append(context)
            page = context.pages[0] if context.pages else await context.new_page()
            page.on("console", lambda m: print(f"[{engine} console] {m.text}"))
            page.on("pageerror", lambda e: print(f"[{engine} page error] {e}"))
            page.on("crash", lambda _: print(f"[{engine} page crashed] {LOST}\n{machine_now()}"))
            page.on(
                "worker",
                lambda w: w.on("console", lambda m: print(f"[{engine} worker] {m.text}")),
            )
            await page.goto(site)
            await page.wait_for_function(ready)
            return page

        async def again() -> Page:
            await contexts.pop().close()
            return await start()

        contexts: list[BrowserContext] = []
        try:
            yield Browser(engine, await start(), again)
        finally:
            for context in contexts:
                await context.close()


@pytest.fixture
def page(browser: Browser) -> Page:
    return browser.page


@pytest.fixture
def listed_relay(site: str, tmp_path: Path) -> Iterator[RelayProcess]:
    """A relay that lists the page's origin."""
    with run_relay(tmp_path, {"AC_RELAY_WEB_ORIGINS": site.rstrip("/")}) as relay:
        yield relay
