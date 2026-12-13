"""Shared pytest configuration for every Python test directory.

Provides the deterministic-testing toolkit described in TESTING.md:

* ``AC_TEST_SEED``: one seed per run (random unless set), shown in the report
  header and repeated after any failure so the run can be reproduced.
  Hypothesis draws from it too.
* ``fake_clock``, ``test_seed`` and ``rng`` fixtures.
* Hypothesis profiles: ``dev`` (default), ``ci`` (derandomized) and ``nightly``.
* ``@pytest.mark.quarantine``: such tests are skipped unless
  ``AC_RUN_QUARANTINE=1`` (the nightly run sets it).
"""

from __future__ import annotations

import os
import random
import secrets
from collections.abc import Mapping
from typing import Any

import pytest
from hypothesis import HealthCheck, settings
from hypothesis import core as hypothesis_core

from agentconnect.clock import FakeClock

SEED_ENV = "AC_TEST_SEED"
QUARANTINE_ENV = "AC_RUN_QUARANTINE"
_SEED_KEY = pytest.StashKey[int]()


def resolve_seed(environ: Mapping[str, str]) -> int:
    """The run seed: ``AC_TEST_SEED`` if set, otherwise a fresh random one."""
    raw = environ.get(SEED_ENV, "").strip()
    if not raw:
        return secrets.randbits(32)
    try:
        return int(raw, 0)
    except ValueError:
        msg = f"{SEED_ENV} must be an integer, got {raw!r}"
        raise pytest.UsageError(msg) from None


def _register_hypothesis_profiles() -> None:
    # Explicit derandomize=False: under CI=true Hypothesis's built-in defaults
    # are deterministic, and profiles would otherwise inherit that.
    # No profile keeps an example database: a saved failure would replay in
    # later runs of that checkout whatever their seed.
    settings.register_profile("dev", derandomize=False, database=None, print_blob=True)
    # Deterministic: same examples every run, no example database.
    settings.register_profile(
        "ci",
        derandomize=True,
        database=None,
        max_examples=100,
        print_blob=True,
        suppress_health_check=[HealthCheck.too_slow],
    )
    settings.register_profile(
        "nightly",
        derandomize=False,
        database=None,
        max_examples=2000,
        deadline=None,
        print_blob=True,
        suppress_health_check=[HealthCheck.too_slow],
    )
    default = "ci" if os.environ.get("CI", "") != "" else "dev"
    settings.load_profile(os.environ.get("HYPOTHESIS_PROFILE", default))


_register_hypothesis_profiles()


def pytest_configure(config: pytest.Config) -> None:
    # Under pytest-xdist every worker takes the controller's seed, so one
    # run has one seed whichever worker ran a test.
    workerinput = getattr(config, "workerinput", None)
    if isinstance(workerinput, dict) and SEED_ENV in workerinput:
        seed = int(workerinput[SEED_ENV])
    else:
        seed = resolve_seed(os.environ)
    config.stash[_SEED_KEY] = seed
    _seed_hypothesis(config, seed)


def _seed_hypothesis(config: pytest.Config, seed: int) -> None:
    """Hypothesis draws from the run seed, so the printed seed reproduces a
    property failure; ``--hypothesis-seed``, if given, wins. There is no
    public setting for it: ``scripts/tests/test_conftest.py`` fails if an
    upgrade stops honouring this."""
    if config.getoption("hypothesis_seed", None) is None:
        hypothesis_core.global_force_seed = seed  # ty: ignore[invalid-assignment]


@pytest.hookimpl(optionalhook=True)
def pytest_configure_node(node: Any) -> None:
    """pytest-xdist: hand the run seed to a worker before it starts."""
    node.workerinput[SEED_ENV] = node.config.stash[_SEED_KEY]


def pytest_report_header(config: pytest.Config) -> str:
    return f"{SEED_ENV}={config.stash[_SEED_KEY]}"


def pytest_terminal_summary(
    terminalreporter: pytest.TerminalReporter, config: pytest.Config
) -> None:
    stats = terminalreporter.stats
    if len(stats.get("failed", [])) + len(stats.get("error", [])) > 0:
        seed = config.stash[_SEED_KEY]
        terminalreporter.write_sep("=", "reproduce with")
        terminalreporter.write_line(f"{SEED_ENV}={seed} pytest ...")


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    if os.environ.get(QUARANTINE_ENV) == "1":
        return
    kept: list[pytest.Item] = []
    deselected: list[pytest.Item] = []
    for item in items:
        (deselected if item.get_closest_marker("quarantine") else kept).append(item)
    if deselected:
        config.hook.pytest_deselected(items=deselected)
        items[:] = kept


@pytest.fixture
def fake_clock() -> FakeClock:
    """A fresh manually driven clock starting at 2025-01-01T00:00:00Z."""
    return FakeClock()


@pytest.fixture
def test_seed(request: pytest.FixtureRequest) -> int:
    """The run seed (``AC_TEST_SEED``), shared by every test in the run."""
    return request.config.stash[_SEED_KEY]


@pytest.fixture(scope="session")
def session_seed(pytestconfig: pytest.Config) -> int:
    """The run seed, for session-scoped fixtures (the harness directory's key)."""
    return pytestconfig.stash[_SEED_KEY]


@pytest.fixture
def rng(test_seed: int, request: pytest.FixtureRequest) -> random.Random:
    """A ``random.Random`` seeded from the run seed and the test id.

    Stable for a given seed and test, independent of test ordering.
    """
    return random.Random(f"{test_seed}:{request.node.nodeid}")  # noqa: S311


# The demo tests (integration/) drive docker and run without the workspace's
# packages (`just test-int-demos`): the harness plugin needs them, the native
# core among them. Every other run loads it.
pytest_plugins = [
    "pytester",
    *([] if os.environ.get("AC_TESTS_WITHOUT_HARNESS") == "1" else ["agentconnect_harness.plugin"]),
]


@pytest.fixture(autouse=True)
def no_fsync(monkeypatch: pytest.MonkeyPatch) -> None:
    """Writing a private file (a token, a key, a certificate) syncs it to
    disk, and on a disk that other processes are writing to one sync took
    over 30 s, past a test's limit: a test of a webhook delivery timed out in
    the sync of its secret file. No test here can see whether a sync
    happened, so none runs it; a test of the sync patches ``os.fsync``
    itself. Processes the tests start are not affected."""
    monkeypatch.setattr(os, "fsync", lambda _fd: None)
