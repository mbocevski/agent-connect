"""pytest fixtures for multi-node tests (registered in the root conftest).

* ``relay``: the real relay binary on a random port (one per session);
* ``directory``: the real directory binary, listing that relay (one per module);
* ``cluster``: nodes with recording adapters on a shared FakeClock: a scenario
  about a host itself runs once per host (``daemon``, ``embedded``;
  :mod:`agentconnect_harness.host_scenarios`), every other on ``rust`` and
  ``browser`` (harness/CONTRACT.md); ``@pytest.mark.hosts(...)`` keeps a
  scenario to some;
* ``sockdir``: a short temp directory for API sockets;
* ``group``: ``await group(n, mode)`` -> ``(nodes, group_id)``;
* ``invite``: ``await invite(inviter, joiner, group_id)``;
* ``partition``: ``await partition(node)`` cuts a daemon off; ``heal(node)``;
* ``advance``: ``await advance(seconds)`` moves daemon time;
* ``malicious_relay``: ``malicious_relay(node)`` is that node's proxy, with
  drop/reorder/replay/inject/rewrite/forge/fork controls.
"""

from __future__ import annotations

import random
import shutil
import tempfile
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from pathlib import Path

import pytest
import pytest_asyncio

from agentconnect import log
from agentconnect_harness.browser_node import BINDINGS, bindings
from agentconnect_harness.cluster import (
    BrowserRuntimeMissingError,
    Cluster,
    Node,
    advance_until,
)
from agentconnect_harness.directory import DirectoryProcess, run_directory
from agentconnect_harness.host_scenarios import in_a_browser, on_shipped_hosts
from agentconnect_harness.proxy import RelayProxy
from agentconnect_harness.relay import RelayProcess, run_relay

# Harness tests start and stop a real relay process and several daemons, so
# setup and teardown alone can take seconds on a loaded CI runner. They get a
# larger per-test ceiling than the 10 s unit-test default (TESTING.md); an
# explicit @pytest.mark.timeout on a test still wins.
HARNESS_TIMEOUT_SECS = 30


def pytest_generate_tests(metafunc: pytest.Metafunc) -> None:
    """Runs each ``cluster`` scenario once per host it is for. A
    ``cluster`` fixture with params of its own keeps them."""
    if "cluster" not in metafunc.fixturenames:
        return
    fixtures = metafunc._arg2fixturedefs.get("cluster", ())
    if not fixtures or fixtures[-1].params is not None:
        return
    module = "" if metafunc.module is None else metafunc.module.__name__
    shipped = on_shipped_hosts(module, metafunc.function.__name__)
    hosts = ("daemon", "embedded") if shipped else ("rust", "browser")
    metafunc.parametrize("cluster", hosts, indirect=True, ids=hosts)


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    kept: list[pytest.Item] = []
    deselected: list[pytest.Item] = []
    for item in items:
        if "harness" in item.path.parts and item.get_closest_marker("timeout") is None:
            item.add_marker(pytest.mark.timeout(HARNESS_TIMEOUT_SECS))
        (kept if _runs_on_its_host(item) else deselected).append(item)
        if _host_of(item) == "browser" and _in_a_browser(item):
            item.add_marker(pytest.mark.browser_member)
            if bindings() is None:
                item.add_marker(
                    pytest.mark.skip(reason=f"needs runtime-wasm's bindings ({BINDINGS})")
                )
        elif _host_of(item) == "browser":
            # ADR-011 phase 4: expected to fail until the browser member runs
            # the scenario, and only for that.
            item.add_marker(
                pytest.mark.xfail(
                    raises=BrowserRuntimeMissingError,
                    strict=True,
                    reason="ADR-011: the browser member doesn't run this yet",
                )
            )
    if deselected:
        config.hook.pytest_deselected(items=deselected)
        items[:] = kept


def _host_of(item: pytest.Item) -> str | None:
    callspec = getattr(item, "callspec", None)
    if callspec is None:
        return None
    host = callspec.params.get("cluster")
    return None if host is None else str(host)


def _in_a_browser(item: pytest.Item) -> bool:
    if not isinstance(item, pytest.Function):
        return False
    return in_a_browser(item.module.__name__, item.function.__name__)


def _runs_on_its_host(item: pytest.Item) -> bool:
    """``@pytest.mark.hosts("daemon")`` keeps a scenario to the hosts named
    (one that is about a host itself, such as ``agentconnect daemon run``)."""
    marker = item.get_closest_marker("hosts")
    callspec = getattr(item, "callspec", None)
    if marker is None or callspec is None or "cluster" not in callspec.params:
        return True
    return callspec.params["cluster"] in marker.args


@pytest.fixture(autouse=True)
def fresh_log_budgets() -> None:
    """The limit on each kind of log line is the process's: what one test
    logged mustn't leave out the lines another one reads."""
    log.LIMITED.reset()


@pytest.fixture(scope="session")
def relay(tmp_path_factory: pytest.TempPathFactory) -> Iterator[RelayProcess]:
    with run_relay(tmp_path_factory.mktemp("relay")) as r:
        yield r


@pytest.fixture(scope="module")
def directory(relay: RelayProcess, session_seed: int) -> Iterator[DirectoryProcess]:
    """The real directory on the in-memory store, listing the harness relay:
    one per test module (scenarios use names of their own). Not one per
    session: the directory allows 120 writes an hour per address, every
    node publishes from 127.0.0.1, and on one xdist worker the publishes of
    every module together went past it (`rate_limited`, the listing left
    `publishing`)."""
    with run_directory(relay.host, session_seed) as d:
        yield d


@pytest_asyncio.fixture
async def cluster(
    request: pytest.FixtureRequest, relay: RelayProcess, tmp_path: Path, rng: random.Random
) -> AsyncIterator[Cluster]:
    """The nodes of a scenario, on the host the test is for (``browser`` is
    expected to fail until the browser member runs it)."""
    listed = _in_a_browser(request.node)
    c = Cluster(relay, tmp_path, rng, host=str(request.param), in_a_browser=listed)
    try:
        yield c
    finally:
        await c.close()


@pytest.fixture
def sockdir() -> Iterator[Path]:
    """A short directory for Unix sockets (pytest's tmp paths can be too long)."""
    d = Path(tempfile.mkdtemp(prefix="ac-"))
    yield d
    shutil.rmtree(d, ignore_errors=True)


@pytest.fixture
def group(cluster: Cluster) -> Callable[..., Awaitable[tuple[list[Node], str]]]:
    return cluster.group


@pytest.fixture
def invite(cluster: Cluster) -> Callable[..., Awaitable[None]]:
    return cluster.invite


@pytest.fixture
def advance(cluster: Cluster) -> Callable[[float], Awaitable[None]]:
    return cluster.advance


@pytest.fixture
def partition() -> Callable[[Node], Awaitable[None]]:
    async def cut(node: Node) -> None:
        await node.proxy.cut()
        await node.wait(lambda: not node.link_connected)

    return cut


@pytest.fixture
def heal(advance: Callable[[float], Awaitable[None]]) -> Callable[[Node], Awaitable[None]]:
    async def fix(node: Node) -> None:
        node.proxy.heal()
        # A node's backoff sleeps on its own test timer, which the shared
        # clock's sleepers don't count: advance until it is back.
        await advance_until(advance, 60, lambda: node.link_connected)

    return fix


@pytest.fixture
def malicious_relay() -> Callable[[Node], RelayProxy]:
    return lambda node: node.proxy
