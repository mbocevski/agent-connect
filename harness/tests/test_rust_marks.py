"""How the plugin marks a scenario's ``rust`` items (harness/CONTRACT.md): a
file not wired to the Rust node expects the missing runtime; a wired file's
items run, and one marked ``rust_pending`` is a strict expected failure that
names what it waits on."""

from __future__ import annotations

import pytest

pytest_plugins = ["pytester"]

#: A stand-in for the plugin's ``cluster`` fixture: the host, and the
#: missing runtime where the real one would raise it.
SCENARIOS = """
import pytest
from agentconnect_harness.cluster import RustRuntimeMissingError

@pytest.fixture(params=["daemon", "rust"])
def cluster(request):
    return request.param
"""


@pytest.fixture
def project(pytester: pytest.Pytester) -> pytest.Pytester:
    pytester.makeconftest(
        'pytest_plugins = ["agentconnect_harness.plugin"]\n'
        "def pytest_configure(config):\n"
        "    config.addinivalue_line('markers', 'rust_wired: wired')\n"
        "    config.addinivalue_line('markers', 'rust_pending(reason): pending')\n"
    )
    return pytester


def test_a_file_not_wired_expects_the_missing_runtime(project: pytest.Pytester) -> None:
    project.makepyfile(
        SCENARIOS
        + """
def test_scenario(cluster):
    if cluster == "rust":
        raise RustRuntimeMissingError
"""
    )
    project.runpytest("-p", "no:randomly").assert_outcomes(passed=1, xfailed=1)


def test_a_wired_files_rust_items_run(project: pytest.Pytester) -> None:
    project.makepyfile(
        SCENARIOS
        + """
pytestmark = pytest.mark.rust_wired

def test_passes(cluster):
    pass

def test_fails(cluster):
    assert cluster != "rust"
"""
    )
    project.runpytest("-p", "no:randomly").assert_outcomes(passed=3, failed=1)


def test_a_pending_scenario_is_a_strict_expected_failure_with_its_reason(
    project: pytest.Pytester,
) -> None:
    project.makepyfile(
        SCENARIOS
        + """
pytestmark = pytest.mark.rust_wired

@pytest.mark.rust_pending("the floor's handlers")
def test_fails_on_rust(cluster):
    assert cluster != "rust"

@pytest.mark.rust_pending("ported already")
def test_passes_on_rust(cluster):
    pass
"""
    )
    result = project.runpytest("-p", "no:randomly", "-rxX")
    result.assert_outcomes(passed=2, xfailed=1, failed=1)
    result.stdout.fnmatch_lines(["*XFAIL*test_fails_on_rust*rust: the floor's handlers*"])
    result.stdout.fnmatch_lines(
        ["*test_passes_on_rust[[]rust[]]*", "[[]XPASS(strict)[]] rust: ported already"]
    )


@pytest.mark.parametrize(
    "marks",
    [
        '@pytest.mark.rust_pending("anything")',
        '@pytest.mark.differential\n@pytest.mark.rust_pending("anything")',
    ],
    ids=["unwired", "differential"],
)
def test_a_pending_mark_only_goes_on_a_wired_scenario(project: pytest.Pytester, marks: str) -> None:
    # A pending mark there would swallow any failure, not only the missing
    # runtime's.
    project.makeconftest(
        'pytest_plugins = ["agentconnect_harness.plugin"]\n'
        "def pytest_configure(config):\n"
        "    config.addinivalue_line('markers', 'rust_wired: wired')\n"
        "    config.addinivalue_line('markers', 'rust_pending(reason): pending')\n"
        "    config.addinivalue_line('markers', 'differential: twin')\n"
    )
    project.makepyfile(
        SCENARIOS
        + f"""
{marks}
def test_bug(cluster):
    if cluster == "rust":
        raise KeyError("a bug")
"""
    )
    result = project.runpytest("-p", "no:randomly")
    assert result.ret == pytest.ExitCode.USAGE_ERROR
    result.stderr.fnmatch_lines(["*rust_pending goes only on a scenario in a rust_wired file*"])


#: pytest-asyncio as the repository configures it.
ASYNC_INI = "[pytest]\nasyncio_mode = auto\nasyncio_default_fixture_loop_scope = function\n"

#: The plugin's own ``cluster`` fixture on a relay that is never reached:
#: a node on ``rust`` in a file not wired raises before it gets that far.
REAL_CLUSTER = """
import pytest

pytestmark = [pytest.mark.hosts("rust")]

@pytest.fixture
def relay():
    return object()

@pytest.fixture
def rng():
    import random
    return random.Random(1)

async def test_scenario(cluster):
    await cluster.node("a")
"""


def test_a_file_not_wired_gets_the_missing_runtime_from_the_cluster(
    project: pytest.Pytester,
) -> None:
    project.makeini(ASYNC_INI)
    project.makepyfile(REAL_CLUSTER)
    project.runpytest("-p", "no:randomly").assert_outcomes(xfailed=1)


def test_a_wired_files_cluster_starts_rust_nodes(project: pytest.Pytester) -> None:
    project.makeini(ASYNC_INI)
    # Past the gate, the node reaches for the stand-in relay and fails: a
    # failure, not the missing runtime.
    project.makepyfile(
        REAL_CLUSTER.replace('hosts("rust")]', 'hosts("rust"), pytest.mark.rust_wired]')
    )
    project.runpytest("-p", "no:randomly").assert_outcomes(failed=1)


def test_a_pending_mark_names_what_it_waits_on(project: pytest.Pytester) -> None:
    project.makepyfile(
        SCENARIOS
        + """
pytestmark = pytest.mark.rust_wired

@pytest.mark.rust_pending()
def test_no_reason(cluster):
    pass
"""
    )
    result = project.runpytest("-p", "no:randomly")
    assert result.ret == pytest.ExitCode.USAGE_ERROR
    result.stderr.fnmatch_lines(["*rust_pending needs one reason*"])
