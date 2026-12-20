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
