"""Shared pytest configuration for every Python test directory.

Provides the deterministic-testing toolkit described in TESTING.md:

* ``AC_TEST_SEED``: one seed per run (random unless set), shown in the report
  header and repeated after any failure so the run can be reproduced.
  Hypothesis draws from it too.
* ``fake_clock``, ``test_seed`` and ``rng`` fixtures.
* ``short_tmp``: a directory short enough to hold a Unix socket.
* Hypothesis profiles: ``dev`` (default), ``ci`` (derandomized) and ``nightly``.
* A failing test is named the moment it fails (``FAILED <nodeid>``), so a run that
  is cut off before the summary still says which tests failed.
* On Linux a test that reaches the OS keyring fails, and never gets there
  (``KeyringGuard``).
* ``@pytest.mark.quarantine``: such tests are skipped unless
  ``AC_RUN_QUARANTINE=1`` (the nightly run sets it).
"""

from __future__ import annotations

import logging
import os
import random
import secrets
import shutil
import socket
import sys
import tempfile
import threading
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any

import pytest
from hypothesis import HealthCheck, settings
from hypothesis import core as hypothesis_core

from agentconnect import coredump
from agentconnect.clock import FakeClock

SEED_ENV = "AC_TEST_SEED"
QUARANTINE_ENV = "AC_RUN_QUARANTINE"
_SEED_KEY = pytest.StashKey[int]()
_KEYRING_KEY = pytest.StashKey["KeyringGuard"]()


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

# What git puts in the environment of a hook to name the repository it runs in
# (`git rev-parse --local-env-vars`). A test's own `git`, in its temporary
# directory, would act on that repository, so no test inherits them.
for _name in (
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_COMMON_DIR",
    "GIT_CONFIG",
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG_PARAMETERS",
    "GIT_DIR",
    "GIT_GRAFT_FILE",
    "GIT_IMPLICIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_NO_REPLACE_OBJECTS",
    "GIT_OBJECT_DIRECTORY",
    "GIT_PREFIX",
    "GIT_REPLACE_REF_BASE",
    "GIT_SHALLOW_FILE",
    "GIT_WORK_TREE",
):
    os.environ.pop(_name, None)


def core_py_build_problem(native_file: str, built_from: str | None) -> str | None:
    """Why the core-py binding at ``native_file`` was not built from this
    checkout, or None when it was, or when nothing says.

    A test build of the binding (``test-hooks``) records the directory of its
    crate. When the binding sits in a checkout's ``core-py/python/`` (the
    editable install ``uv sync`` makes) that is the directory it must name:
    another one means a shared build directory or a copy handed this checkout
    a binding made from other code, and its tests would pass or fail for that
    code. A release build records nothing, and an install elsewhere is not
    checked."""
    if built_from is None:
        return None
    here = Path(native_file).resolve()
    if here.parents[1].name != "python" or here.parents[2].name != "core-py":
        return None
    if Path(built_from).resolve() == here.parents[2]:
        return None
    return (
        f"the core-py binding in {here.parents[2]} was built from {built_from}, "
        "not from that checkout: run scripts/clean-workspace-artifacts.sh there "
        "with its own CARGO_TARGET_DIR, then `uv sync --all-packages --reinstall-package "
        "agentconnect-core`"
    )


def _check_core_py_build() -> None:
    try:
        from agentconnect_core import _native  # noqa: PLC0415
    except ImportError:
        return
    native_file = getattr(_native, "__file__", None)
    if native_file is None:
        return
    problem = core_py_build_problem(native_file, getattr(_native, "_BUILT_FROM_FOR_TESTING", None))
    if problem is not None:
        raise pytest.UsageError(problem)


class KeyringGuard:
    """Stands where the session's D-Bus is, so that no test reaches the
    keyring of whoever runs it: a node or daemon whose test names no keystore
    is on ``auto``, and with a keyring there it would leave its keys in it.

    The Secret Service is found through ``DBUS_SESSION_BUS_ADDRESS``, by the
    Rust node, by Python's ``keyring`` and by the processes a test starts.
    This is a socket there which counts each connection and closes it at
    once: no keyring is usable, and the test that asked for one fails.
    The Rust node asks once in a process and keeps the answer, so only the
    first test of a process that asks is named: a test that has to ask does
    it in a process of its own, or it would hide the others.
    Linux only: the macOS Keychain has no address to stand at. The tests are
    the same ones there, so the Linux run finds one that would reach it."""

    def __init__(self) -> None:
        self.reached = 0
        self._socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        # An empty address: the kernel picks a free abstract one (no file).
        self._socket.bind("")
        self._socket.listen()
        name = self._socket.getsockname()[1:].decode("ascii")
        os.environ["DBUS_SESSION_BUS_ADDRESS"] = f"unix:abstract={name}"
        threading.Thread(target=self._refuse, name="keyring-guard", daemon=True).start()

    def _refuse(self) -> None:
        while True:
            connection, _ = self._socket.accept()
            # Counted before the close, which is what the caller waits for.
            self.reached += 1
            connection.close()


@pytest.fixture(autouse=True, scope="session")
def _core_dumps_stay_as_they_are() -> Iterator[None]:
    """A test that calls a command in this process doesn't turn core dumps off
    for it: that can't be undone for the limit, and on Linux it gives this
    process's ``/proc`` files to root for every test after it."""
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(coredump, "disable", list)
        yield


@pytest.fixture(autouse=True)
def _no_os_keyring(request: pytest.FixtureRequest) -> Iterator[None]:
    """Fail a test that reached the OS keyring (``KeyringGuard``)."""
    guard = request.config.stash.get(_KEYRING_KEY, None)
    before = 0 if guard is None else guard.reached
    yield
    if guard is not None and guard.reached != before:
        pytest.fail(
            "the test looked for the OS keyring, which on a desktop is the real one: "
            'name the keystore it opens (keystore = "file"), or hand it a stand-in',
            pytrace=False,
        )


def pytest_configure(config: pytest.Config) -> None:
    _check_core_py_build()
    if sys.platform == "linux":
        config.stash[_KEYRING_KEY] = KeyringGuard()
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


ON_DISK_NOTE = (
    "test data is on disk: daemon tests may run into their time limits under load; "
    "use scripts/ram-tmp.sh"
)


def disk_note(
    base: Path, environ: Mapping[str, str], mounts: Path = Path("/proc/self/mounts")
) -> str | None:
    """``ON_DISK_NOTE`` if ``base``, where the tests put their data, isn't in
    memory. Nothing in CI, or where there is no table of mounts (macOS)."""
    if environ.get("CI", "") != "" or not mounts.is_file():
        return None
    base = base.resolve()
    lines = mounts.read_text(encoding="utf-8", errors="replace").splitlines()
    holding = [
        (len(point), n, kind)
        for n, (_, point, kind, *_) in enumerate(line.split() for line in lines)
        if base.is_relative_to(point)
    ]
    # The longest mount point holds it; of two at one point, the later one.
    if not holding or max(holding)[2] in ("tmpfs", "ramfs"):
        return None
    return ON_DISK_NOTE


def pytest_report_header(config: pytest.Config) -> list[str]:
    base = Path(config.getoption("basetemp") or tempfile.gettempdir())
    note = disk_note(base, os.environ)
    return [f"{SEED_ENV}={config.stash[_SEED_KEY]}", *([] if note is None else [note])]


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


def pytest_report_teststatus(report: pytest.TestReport, config: pytest.Config) -> None:
    """Name a failure when its report arrives, not only in the closing summary.

    A run that a time limit cuts off (a CI job's) never prints the summary,
    and the progress dots carry no names, so a failure at 96% was lost. This
    hook sees every report where the terminal is: under xdist the controller,
    which gets the workers' reports (a worker has no reporter and says
    nothing). It returns nothing, so the status pytest reports is unchanged.
    """
    if not report.failed:
        return
    reporter = config.pluginmanager.get_plugin("terminalreporter")
    if reporter is not None:
        word = "FAILED" if report.when == "call" else "ERROR"
        reporter.write_line(f"{word} {report.nodeid}", flush=True)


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


@pytest.fixture(autouse=True)
def log_level() -> Iterator[None]:
    """The log level is the process's, and a test may leave it raised (the
    vector generators do). The info lines then went missing in every later
    test of the same xdist worker, so each test puts the default back."""
    yield
    log = sys.modules.get("agentconnect.log")  # most tests never load it
    if log is not None:
        log._state["level"] = logging.INFO


# A Unix socket's path is limited to about 100 bytes (bytes, not characters), and the tests nest a
# socket a few levels below their directory.
_SOCKET_ROOT_MAX = 40


def short_tmp_base() -> str:
    """The directory short socket directories are made in: the temporary
    directory of the run (``TMPDIR``, so a run that keeps it on a memory
    file system keeps its sockets and the files beside them off the disk),
    unless that path is too long to hold a socket (macOS's is), then ``/tmp``."""
    base = tempfile.gettempdir()
    return base if len(os.fsencode(base)) <= _SOCKET_ROOT_MAX else "/tmp"  # noqa: S108


@pytest.fixture
def short_tmp() -> Iterator[Path]:
    """A fresh directory with a path short enough for a Unix socket."""
    d = Path(tempfile.mkdtemp(prefix="ac-", dir=short_tmp_base()))
    yield d
    shutil.rmtree(d, ignore_errors=True)
