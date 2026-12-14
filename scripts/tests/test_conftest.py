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


# A property that records every value Hypothesis drew for it.
DRAWS = """
from hypothesis import given, settings
from hypothesis import strategies as st

@settings(max_examples=30)
@given(st.lists(st.integers(), max_size=8))
def test_draws(xs):
    with open("draws", "a") as f:
        f.write(repr(xs) + "\\n")
"""

# One that fails for some of what it draws.
FAILS = """
from hypothesis import given
from hypothesis import strategies as st

@given(st.lists(st.integers(0, 1000), max_size=30))
def test_fails(xs):
    assert sum(x % 7 == 3 for x in xs) < 2
"""


def _draws(project: pytest.Pytester, monkeypatch: pytest.MonkeyPatch, seed: str, *args: str) -> str:
    monkeypatch.setenv("AC_TEST_SEED", seed)
    out = project.path / "draws"
    out.unlink(missing_ok=True)
    project.runpytest_subprocess(*args).assert_outcomes(passed=1)
    return out.read_text()


@pytest.mark.timeout(120)
@pytest.mark.parametrize("profile", ["dev", "nightly"])
def test_hypothesis_draws_from_the_run_seed(
    project: pytest.Pytester, monkeypatch: pytest.MonkeyPatch, profile: str
) -> None:
    """The same seed draws the same, another one doesn't, and nothing is
    saved to replay later."""
    monkeypatch.setenv("HYPOTHESIS_PROFILE", profile)
    project.makepyfile(DRAWS)
    first = _draws(project, monkeypatch, "7")
    assert _draws(project, monkeypatch, "7") == first
    assert _draws(project, monkeypatch, "8") != first
    assert not list(project.path.glob(".hypothesis/examples/*"))


@pytest.mark.timeout(120)
def test_hypothesis_workers_and_an_explicit_hypothesis_seed(
    project: pytest.Pytester, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An xdist worker draws as a single process does with the run's seed, and
    ``--hypothesis-seed`` wins over it."""
    monkeypatch.setenv("HYPOTHESIS_PROFILE", "dev")
    project.makepyfile(DRAWS)
    alone = _draws(project, monkeypatch, "7")
    assert _draws(project, monkeypatch, "7", "-n", "1") == alone
    given = _draws(project, monkeypatch, "7", "--hypothesis-seed=99")
    assert given != alone
    assert _draws(project, monkeypatch, "8", "--hypothesis-seed=99") == given


@pytest.mark.timeout(120)
def test_a_property_failure_is_reproduced_by_the_printed_seed(
    project: pytest.Pytester, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HYPOTHESIS_PROFILE", "dev")
    monkeypatch.delenv("AC_TEST_SEED", raising=False)
    project.makepyfile(FAILS)

    def failure() -> list[str]:
        result = project.runpytest_subprocess()
        result.assert_outcomes(failed=1)
        found = [str(line) for line in result.stdout.lines if "@reproduce_failure(" in line]
        assert found, "the output names no reproduction decorator"
        return found

    monkeypatch.setenv("AC_TEST_SEED", "31")
    first = failure()
    assert failure() == first


def test_hypothesis_profiles_are_registered() -> None:
    ci = settings.get_profile("ci")
    assert ci.derandomize is True
    for name in ("dev", "ci", "nightly"):
        assert settings.get_profile(name).database is None, name
    assert settings.get_profile("dev").print_blob
    # dev and nightly must explore randomly even under CI=true, where
    # Hypothesis's own defaults are deterministic.
    assert settings.get_profile("dev").derandomize is False
    nightly = settings.get_profile("nightly")
    assert nightly.derandomize is False
    assert nightly.max_examples > ci.max_examples


def test_a_failure_is_named_as_it_happens(project: pytest.Pytester) -> None:
    project.makepyfile(
        "def test_good(): pass\n"
        "def test_bad(): assert False\n"
        "import pytest\n"
        "@pytest.fixture\n"
        "def broken(): raise RuntimeError('x')\n"
        "def test_errors(broken): pass\n"
    )
    result = project.runpytest_subprocess("-p", "no:cacheprovider", "-q")
    out = result.stdout.str()
    # Before the summary (which starts at the "FAILURES" banner), where a cut-off run ends.
    early = out.split("= FAILURES =")[0]
    assert "FAILED test_a_failure_is_named_as_it_happens.py::test_bad" in early
    assert "ERROR test_a_failure_is_named_as_it_happens.py::test_errors" in early
    assert "test_good" not in early


@pytest.mark.timeout(120)
def test_a_failure_is_named_as_it_happens_under_xdist(project: pytest.Pytester) -> None:
    project.makepyfile(
        "import pytest\n@pytest.mark.parametrize('n', range(6))\ndef test_case(n): assert n != 3\n"
    )
    result = project.runpytest_subprocess("-n", "2", "-p", "no:cacheprovider", "-q")
    early = result.stdout.str().split("= FAILURES =")[0]
    assert (
        early.count("FAILED test_a_failure_is_named_as_it_happens_under_xdist.py::test_case[3]")
        == 1
    )
