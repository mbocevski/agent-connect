"""Tests for the shared root ``conftest.py`` (seed, fixtures, quarantine, profiles)."""

from __future__ import annotations

from pathlib import Path

import pytest
from hypothesis import settings

# Every test starts a pytest subprocess (the xdist one, three processes): about
# 1.5 s on a quiet Linux host, several times that on a busy or macOS runner.
pytestmark = pytest.mark.timeout(60)

ROOT = Path(__file__).resolve().parents[2]
CONFTEST = (ROOT / "conftest.py").read_text()


@pytest.fixture
def project(pytester: pytest.Pytester) -> pytest.Pytester:
    pytester.makeconftest(CONFTEST.replace('pytest_plugins = ["pytester"]', ""))
    return pytester


def test_header_shows_seed_from_env(
    project: pytest.Pytester, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AC_TEST_SEED", "1234")
    project.makepyfile("def test_ok(): pass")
    result = project.runpytest_subprocess()
    result.stdout.fnmatch_lines(["AC_TEST_SEED=1234"])


def test_random_seed_when_unset(project: pytest.Pytester, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AC_TEST_SEED", raising=False)
    project.makepyfile("def test_ok(): pass")
    result = project.runpytest_subprocess()
    result.stdout.re_match_lines([r"AC_TEST_SEED=\d+"])


# It starts a pytest run with two xdist workers: on a loaded macOS runner that
# takes more than the 10 s every test gets (it timed out there, with nothing
# wrong, in three CI runs).
@pytest.mark.timeout(120)
def test_xdist_workers_share_the_run_seed(
    project: pytest.Pytester, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("AC_TEST_SEED", raising=False)
    out = project.path / "seeds"
    out.mkdir()
    project.makepyfile(
        "import os\n"
        "import pytest\n"
        "@pytest.mark.parametrize('n', range(8))\n"
        "def test_seed(n, test_seed):\n"
        f"    path = {str(out)!r} + '/' + os.environ.get('PYTEST_XDIST_WORKER', 'main')\n"
        "    with open(path, 'a') as f:\n"
        "        f.write(f'{test_seed}\\n')\n"
    )
    result = project.runpytest_subprocess("-n", "2")
    result.assert_outcomes(passed=8)
    workers = list(out.iterdir())
    seeds = {line for path in workers for line in path.read_text().split()}
    assert len(workers) == 2
    assert len(seeds) == 1
    result.stdout.fnmatch_lines([f"AC_TEST_SEED={seeds.pop()}"])


def test_invalid_seed_is_a_usage_error(
    project: pytest.Pytester, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AC_TEST_SEED", "nope")
    project.makepyfile("def test_ok(): pass")
    result = project.runpytest_subprocess()
    assert result.ret != 0
    assert "AC_TEST_SEED must be an integer" in result.stderr.str() + result.stdout.str()


def test_seed_is_repeated_after_failure(
    project: pytest.Pytester, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AC_TEST_SEED", "99")
    project.makepyfile("def test_bad(): assert False")
    result = project.runpytest_subprocess()
    result.stdout.fnmatch_lines(["*reproduce with*", "AC_TEST_SEED=99 pytest ..."])


def test_no_reproduce_hint_when_green(
    project: pytest.Pytester, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AC_TEST_SEED", "99")
    project.makepyfile("def test_ok(): pass")
    result = project.runpytest_subprocess()
    assert "reproduce with" not in result.stdout.str()


def test_rng_is_reproducible_and_per_test(
    project: pytest.Pytester, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AC_TEST_SEED", "7")
    project.makepyfile(
        """
        import random

        draws = {}

        def test_a(rng, test_seed):
            assert test_seed == 7
            expected = random.Random("7:test_rng_is_reproducible_and_per_test.py::test_a")
            first = rng.random()
            assert first == expected.random()
            draws["a"] = first

        def test_b(rng):
            assert rng.random() != draws["a"]
        """
    )
    project.runpytest_subprocess().assert_outcomes(passed=2)


def test_fake_clock_fixture_is_fresh_per_test(project: pytest.Pytester) -> None:
    project.makepyfile(
        """
        import datetime

        def test_a(fake_clock):
            fake_clock.advance(10)

        def test_b(fake_clock):
            assert fake_clock.now() == datetime.datetime(2025, 1, 1, tzinfo=datetime.UTC)
        """
    )
    project.runpytest_subprocess().assert_outcomes(passed=2)


QUARANTINE_SRC = """
import pytest

@pytest.mark.quarantine
def test_flaky(): assert False

def test_stable(): pass
"""


def test_quarantined_tests_are_excluded_by_default(
    project: pytest.Pytester, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("AC_RUN_QUARANTINE", raising=False)
    project.makefile(".ini", pytest="[pytest]\nmarkers = quarantine\n")
    project.makepyfile(QUARANTINE_SRC)
    project.runpytest_subprocess().assert_outcomes(passed=1, deselected=1)


def test_quarantined_tests_run_when_enabled(
    project: pytest.Pytester, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AC_RUN_QUARANTINE", "1")
    project.makefile(".ini", pytest="[pytest]\nmarkers = quarantine\n")
    project.makepyfile(QUARANTINE_SRC)
    project.runpytest_subprocess().assert_outcomes(passed=1, failed=1)


def test_hypothesis_profiles_are_registered() -> None:
    ci = settings.get_profile("ci")
    assert ci.derandomize is True
    assert ci.database is None
    # dev and nightly must explore randomly even under CI=true, where
    # Hypothesis's own defaults are deterministic.
    assert settings.get_profile("dev").derandomize is False
    nightly = settings.get_profile("nightly")
    assert nightly.derandomize is False
    assert nightly.max_examples > ci.max_examples
