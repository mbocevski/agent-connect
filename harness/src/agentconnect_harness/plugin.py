"""pytest fixtures for multi-node tests (registered in the root conftest).

* ``relay``: the real relay binary on a random port (one per session);
* ``directory``: the real directory binary, listing that relay (one per module);
* ``cluster``: runtimes with recording adapters on a shared FakeClock,
  once per host (``daemon``, ``embedded``, ``rust``, ``browser``:
  harness/CONTRACT.md); the scenario's name says ``python-daemon`` or
  ``python-embedded`` where the harness builds the node on the Python runtime
  itself (:mod:`agentconnect_harness.python_nodes`);
  ``@pytest.mark.hosts(...)`` keeps a scenario to some; a file marked
  ``rust_wired`` runs its ``rust`` items on the Rust node, and
  ``@pytest.mark.rust_pending(reason)`` expects one to fail there;
* ``runtime_api``: the public surface of the runtime under test, once per
  runtime (``python``, ``rust``), for daemon/tests' contract tests;
* ``twin``: :class:`~agentconnect_harness.twin.Twin`, which runs a scenario
  on two hosts with the same seed and compares their traces; a test that
  compares with ``rust`` carries ``@pytest.mark.differential``;
* ``sockdir``: a short temp directory for API sockets;
* ``group``: ``await group(n, mode)`` -> ``(nodes, group_id)``;
* ``invite``: ``await invite(inviter, joiner, group_id)``;
* ``partition``: ``await partition(node)`` cuts a daemon off; ``heal(node)``;
* ``advance``: ``await advance(seconds)`` moves daemon time;
* ``malicious_relay``: ``malicious_relay(node)`` is that node's proxy, with
  drop/reorder/replay/inject/rewrite/forge/fork controls.
"""

from __future__ import annotations

import importlib
import random
import shutil
import tempfile
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from datetime import UTC, datetime
from pathlib import Path
from types import ModuleType

import pytest
import pytest_asyncio

from agentconnect import log
from agentconnect_harness.cluster import (
    HOSTS,
    BrowserRuntimeMissingError,
    Cluster,
    Node,
    RustRuntimeMissingError,
    advance_until,
)
from agentconnect_harness.directory import DirectoryProcess, run_directory
from agentconnect_harness.proxy import RelayProxy
from agentconnect_harness.python_nodes import host_label, on_shipped_hosts
from agentconnect_harness.relay import RelayProcess, run_relay
from agentconnect_harness.rust_node import RustNode
from agentconnect_harness.twin import Twin

# Harness tests start and stop a real relay process and several daemons, so
# setup and teardown alone can take seconds on a loaded CI runner. They get a
# larger per-test ceiling than the 10 s unit-test default (TESTING.md); an
# explicit @pytest.mark.timeout on a test still wins.
HARNESS_TIMEOUT_SECS = 30


def pytest_generate_tests(metafunc: pytest.Metafunc) -> None:
    """Runs each ``cluster`` scenario once per host, named after the runtime
    its nodes run. A ``cluster`` fixture with params of its own keeps them."""
    if "cluster" not in metafunc.fixturenames:
        return
    fixtures = metafunc._arg2fixturedefs.get("cluster", ())
    if not fixtures or fixtures[-1].params is not None:
        return
    module = "" if metafunc.module is None else metafunc.module.__name__
    shipped = on_shipped_hosts(module, metafunc.function.__name__)
    metafunc.parametrize(
        "cluster", HOSTS, indirect=True, ids=[host_label(h, shipped=shipped) for h in HOSTS]
    )


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    kept: list[pytest.Item] = []
    deselected: list[pytest.Item] = []
    for item in items:
        if "harness" in item.path.parts and item.get_closest_marker("timeout") is None:
            item.add_marker(pytest.mark.timeout(HARNESS_TIMEOUT_SECS))
        (kept if _runs_on_its_host(item) else deselected).append(item)
        if _host_of(item) == "browser":
            # ADR-011 phase 4: expected to fail until the browser member runs
            # the scenario, and only for the missing runtime.
            item.add_marker(
                pytest.mark.xfail(
                    raises=BrowserRuntimeMissingError,
                    strict=True,
                    reason="ADR-011: the browser member isn't built yet",
                )
            )
        elif _host_of(item) == "rust" and (pending := item.get_closest_marker("rust_pending")):
            # Wired, and expected to fail until the path its mark names is
            # ported: a pass shows.
            item.add_marker(
                pytest.mark.xfail(strict=True, reason=f"rust: {_pending_reason(item, pending)}")
            )
        elif (
            _host_of(item) == "rust"
            and not _is_contract_test(item)  # its Rust runtime is there
            and item.get_closest_marker("rust_wired") is None
        ) or item.get_closest_marker("differential") is not None:
            # A file not wired to the rust node yet: expected to fail, and
            # only for the missing runtime: another failure, or a pass, shows.
            item.add_marker(
                pytest.mark.xfail(
                    raises=RustRuntimeMissingError,
                    strict=True,
                    reason="ADR-011: not run on the Rust node yet",
                )
            )
    if deselected:
        config.hook.pytest_deselected(items=deselected)
        items[:] = kept


def _pending_reason(item: pytest.Item, marker: pytest.Mark) -> str:
    """What a ``rust_pending`` mark waits on: its one argument, required.
    It goes only on a scenario in a wired file and not on a differential
    one: there its expected failure, which takes any error, would hide one
    that isn't the missing runtime."""
    if (
        item.get_closest_marker("rust_wired") is None
        or item.get_closest_marker("differential") is not None
    ):
        msg = "rust_pending goes only on a scenario in a rust_wired file, never a differential one"
        raise pytest.UsageError(msg)
    if len(marker.args) != 1 or not str(marker.args[0]).strip():
        msg = "rust_pending needs one reason: the difference or port it waits on"
        raise pytest.UsageError(msg)
    return str(marker.args[0])


def _is_contract_test(item: pytest.Item) -> bool:
    callspec = getattr(item, "callspec", None)
    return callspec is not None and "runtime_api" in callspec.params


def _host_of(item: pytest.Item) -> str | None:
    callspec = getattr(item, "callspec", None)
    if callspec is None:
        return None
    host = callspec.params.get("cluster", callspec.params.get("runtime_api"))
    return None if host is None else str(host)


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
    """Runs each scenario once per host: ``daemon``, ``embedded``, ``rust``
    (expected to fail until ADR-011 ports the runtime) and ``browser``
    (expected to fail until the browser member runs it)."""
    wired = request.node.get_closest_marker("rust_wired") is not None
    shipped = on_shipped_hosts(request.module.__name__, request.function.__name__)
    c = Cluster(
        relay,
        tmp_path,
        rng,
        host=str(request.param),
        rust_wired=wired,
        python_nodes=not shipped,
    )
    try:
        yield c
    finally:
        await c.close()


#: The runtimes a contract test in daemon/tests runs on (harness/CONTRACT.md).
RUNTIMES = ("python", "rust")


@pytest.fixture(params=RUNTIMES)
def runtime_api(request: pytest.FixtureRequest) -> ModuleType:
    """The public surface of the runtime under test (``agentconnect.runtime``
    for the Python runtime, ``agentconnect.runtime.node`` for the Rust one),
    for a contract test in daemon/tests: it reads ``Runtime``, ``AgentApi``
    and the rest from here, never from the Python runtime's modules."""
    module = "agentconnect.runtime.node" if request.param == "rust" else "agentconnect.runtime"
    return importlib.import_module(module)


@pytest.fixture
def twin(tmp_path: Path, rng: random.Random) -> Twin:
    """Runs a scenario on two hosts (``daemon`` and ``rust`` by default) with
    the same seed, seeded keys and fake clock start, and fails with the diff
    of their traces (harness/CONTRACT.md). On ``rust`` it is expected to fail
    until ADR-011 ports the runtime: mark the test ``differential``."""
    return Twin(tmp_path, rng.getrandbits(63), datetime.now(UTC).replace(microsecond=0))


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
        if isinstance(node, RustNode):
            # A rust node's backoff sleeps on its own test timer, which the
            # shared clock's sleepers don't count: advance until it is back.
            await advance_until(advance, 60, lambda: node.link_connected)
            return
        # The daemon waits out its reconnect backoff on the fake clock.
        for _ in range(20):
            if node.link_connected:
                return
            await node.wait(lambda: node.link_connected or node.clock.sleepers > 0)
            await advance(60)
        await node.connected()

    return fix


@pytest.fixture
def malicious_relay() -> Callable[[Node], RelayProxy]:
    return lambda node: node.proxy
