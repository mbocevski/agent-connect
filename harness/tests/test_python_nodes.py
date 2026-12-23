"""Which runtime a scenario's ``daemon`` and ``embedded`` nodes run
(``agentconnect_harness.python_nodes``): a scenario about a host itself takes
what ships, every other one the Python runtime, and its name says which."""

from __future__ import annotations

import ast
import os
import random
import subprocess
import sys
from pathlib import Path

import pytest

from agentconnect.runtime import NodeRuntime
from agentconnect_harness.cluster import Cluster
from agentconnect_harness.python_nodes import (
    HOST_SCENARIOS,
    PythonEmbeddedRuntime,
    PythonRuntime,
    on_shipped_hosts,
)
from agentconnect_harness.relay import RelayProcess

pytest_plugins = ["pytester"]

HERE = Path(__file__).parent


@pytest.mark.parametrize("host", ["daemon", "embedded"])
@pytest.mark.parametrize("python_nodes", [True, False])
async def test_a_switched_host_reaches_only_the_scenarios_about_it(
    *,
    relay: RelayProcess,
    tmp_path: Path,
    rng: random.Random,
    host: str,
    python_nodes: bool,
) -> None:
    cluster = Cluster(relay, tmp_path, rng, host=host, python_nodes=python_nodes)
    try:
        node = await cluster.node("a")
        python = PythonEmbeddedRuntime if host == "embedded" else PythonRuntime
        assert type(node.runtime) is (python if python_nodes else NodeRuntime)
        await node.restart()
        assert type(node.runtime) is (python if python_nodes else NodeRuntime)
    finally:
        await cluster.close()


@pytest.mark.parametrize("host", ["daemon", "embedded"])
async def test_a_cluster_a_test_makes_itself_is_of_the_shipped_hosts(
    relay: RelayProcess, tmp_path: Path, rng: random.Random, host: str
) -> None:
    """As the README's scenarios make theirs."""
    cluster = Cluster(relay, tmp_path, rng, host=host)
    try:
        assert type((await cluster.node("a")).runtime) is NodeRuntime
    finally:
        await cluster.close()


def test_a_scenarios_name_says_which_runtime_its_nodes_run(pytester: pytest.Pytester) -> None:
    pytester.makeconftest(
        'pytest_plugins = ["agentconnect_harness.plugin"]\n'
        "def pytest_configure(config):\n"
        "    config.addinivalue_line('markers', 'rust_wired: wired')\n"
    )
    scenario = "def test_it(cluster): pass"
    pytester.makepyfile(test_headless=scenario, test_scenarios=scenario)
    out = pytester.runpytest("--collect-only", "-q", "-p", "no:randomly").stdout
    names = [line for line in out.lines if "::" in line]
    assert names == [
        "test_headless.py::test_it[daemon]",
        "test_headless.py::test_it[embedded]",
        "test_headless.py::test_it[rust]",
        "test_headless.py::test_it[browser]",
        "test_scenarios.py::test_it[python-daemon]",
        "test_scenarios.py::test_it[python-embedded]",
        "test_scenarios.py::test_it[rust]",
        "test_scenarios.py::test_it[browser]",
    ]


def _tests(module: str) -> set[str]:
    tree = ast.parse((HERE / f"test_{module}.py").read_text(encoding="utf-8"))
    functions = (n for n in tree.body if isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef))
    return {n.name for n in functions if n.name.startswith("test_")}


def test_every_scenario_about_a_host_is_there() -> None:
    """A renamed scenario would quietly run on the harness's own nodes."""
    for module, tests in HOST_SCENARIOS.items():
        assert _tests(module) >= set(tests or ()), module
        assert _tests(module), module


@pytest.mark.timeout(60)
def test_no_scenario_about_a_host_runs_on_the_harness_own_nodes() -> None:
    """As pytest collects them, in a process of its own."""
    files = [str(HERE / f"test_{module}.py") for module in HOST_SCENARIOS]
    env = {k: v for k, v in os.environ.items() if not k.startswith("PYTEST_")}
    out = subprocess.run(
        [sys.executable, "-m", "pytest", "--collect-only", "-q", "-p", "no:cacheprovider", *files],
        cwd=HERE.parent.parent,
        env=env,
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    names = [line.rpartition("/")[2] for line in out.splitlines() if "::" in line]
    about = [n for n in names if on_shipped_hosts(*_split(n))]
    assert {_split(n)[0].removeprefix("test_") for n in about} == set(HOST_SCENARIOS)
    assert [n for n in about if "[python-" in n] == []


def _split(name: str) -> tuple[str, str]:
    file, _, test = name.partition("::")
    return file.removesuffix(".py"), test.partition("[")[0]
