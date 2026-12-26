"""Tests for the shared root ``conftest.py`` (seed, fixtures, quarantine, profiles)."""

from __future__ import annotations

import importlib.util
import subprocess
import sys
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
    # A run that was killed prints no summary to count: say how it ended.
    # A negative exit code is the signal that ended it.
    assert result.ret == 0, f"exit {result.ret}\n{result.stdout.str()}\n{result.stderr.str()}"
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
    result = project.runpytest_subprocess(*args)
    # A run that dies prints no summary, and only its status says how.
    assert result.ret == 0, f"the run ended with {result.ret!r}"
    result.assert_outcomes(passed=1)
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


def test_a_log_level_one_test_leaves_raised_doesnt_reach_the_next(
    project: pytest.Pytester,
) -> None:
    project.makepyfile(
        """
        import logging
        from agentconnect import log

        def test_raises_it():
            log.configure(logging.WARNING)

        def test_after_it(capsys):
            log.get("x").info("said")
            assert "said" in capsys.readouterr().err
        """
    )
    project.runpytest_subprocess("-p", "no:randomly").assert_outcomes(passed=2)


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


# -- no test reaches the OS keyring -----------------------------------------------------


_LOOKS_FOR_THE_KEYRING = r"""
import os, socket, subprocess, sys
LOOK = '\n'.join([
    "import os, socket",
    "name = os.environ['DBUS_SESSION_BUS_ADDRESS'].removeprefix('unix:abstract=')",
    "with socket.socket(socket.AF_UNIX) as bus:",
    "    bus.connect(chr(0) + name)",
    "    assert bus.recv(1) == b''",
])
def test_itself(): exec(LOOK)
def test_between(): pass
def test_a_child(): subprocess.run([sys.executable, "-c", LOOK], check=True)
def test_after(): pass
"""


@pytest.mark.skipif(sys.platform != "linux", reason="the guard stands at the D-Bus address")
def test_a_test_that_looks_for_the_os_keyring_fails_and_finds_none(
    project: pytest.Pytester,
) -> None:
    """Itself or in a process it starts, by the address a keyring client
    takes: the connection is closed with nothing said, and the test that
    made it fails, not the one after it."""
    project.makepyfile(_LOOKS_FOR_THE_KEYRING)
    result = project.runpytest_subprocess()
    result.assert_outcomes(passed=4, errors=2)
    result.stdout.fnmatch_lines_random(["ERROR *::test_itself*", "ERROR *::test_a_child*"])
    result.stdout.fnmatch_lines(["*the test looked for the OS keyring*"])


# -- the core-py binding is the checkout's own ---------------------------------------------


def _root_conftest():
    spec = importlib.util.spec_from_file_location("ac_root_conftest", ROOT / "conftest.py")
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _native(root: Path) -> str:
    return str(root / "core-py" / "python" / "agentconnect_core" / "_native.abi3.so")


def test_a_binding_built_from_this_checkout_is_accepted(tmp_path: Path) -> None:
    problem = _root_conftest().core_py_build_problem
    assert problem(_native(tmp_path), str(tmp_path / "core-py")) is None


def test_a_binding_built_from_another_checkout_is_refused(tmp_path: Path) -> None:
    problem = _root_conftest().core_py_build_problem
    other = tmp_path / "other" / "core-py"
    message = problem(_native(tmp_path / "mine"), str(other))
    assert message is not None
    assert str(other) in message
    assert str(tmp_path / "mine" / "core-py") in message


def test_a_binding_that_records_no_directory_is_not_checked(tmp_path: Path) -> None:
    """A release build leaves the path out, so there is nothing to compare."""
    assert _root_conftest().core_py_build_problem(_native(tmp_path), None) is None


def test_a_binding_installed_outside_a_checkout_is_not_checked(tmp_path: Path) -> None:
    site = tmp_path / "site-packages" / "agentconnect_core" / "_native.abi3.so"
    assert _root_conftest().core_py_build_problem(str(site), "/elsewhere/core-py") is None


def test_the_binding_these_tests_import_was_built_from_this_checkout() -> None:
    from agentconnect_core import _native  # noqa: PLC0415

    problem = _root_conftest().core_py_build_problem
    assert problem(_native.__file__, _native._BUILT_FROM_FOR_TESTING) is None
    assert Path(_native._BUILT_FROM_FOR_TESTING).resolve() == ROOT / "core-py"


def test_git_variables_of_a_hook_do_not_reach_the_tests(
    project: pytest.Pytester, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A test's own `git init`, `config` and `commit` stay in its directory:
    the repository GIT_DIR names is left as it was."""
    decoy = tmp_path / "decoy"
    subprocess.run(["git", "init", "-q", str(decoy)], check=True)
    config = (decoy / ".git" / "config").read_text()
    for name, value in (("DIR", ""), ("INDEX_FILE", "index")):
        monkeypatch.setenv(f"GIT_{name}", str(decoy / ".git" / value))
    project.makepyfile(
        """
        import subprocess

        def test_git(tmp_path):
            def git(*args):
                subprocess.run(["git", "-C", str(tmp_path), *args], check=True)

            git("init", "-q")
            git("config", "user.name", "t")
            git("config", "user.email", "t@example.test")
            git("config", "commit.gpgsign", "false")
            git("config", "core.hooksPath", "/dev/null")
            (tmp_path / "f").write_text("f")
            git("add", "-A")
            git("commit", "-qm", "base")
        """
    )
    project.runpytest_subprocess().assert_outcomes(passed=1)
    assert (decoy / ".git" / "config").read_text() == config
    assert not (decoy / ".git" / "index").exists()
    refs = subprocess.run(
        ["git", f"--git-dir={decoy / '.git'}", "for-each-ref"],
        check=True,
        capture_output=True,
    )
    assert refs.stdout == b""


# -- test data on disk --------------------------------------------------------------------

MOUNTS = """\
/dev/root / btrfs rw 0 0
shm /memory tmpfs rw 0 0
tmpfs /scratch tmpfs rw 0 0
/dev/sdb /scratch ext4 rw 0 0
"""


@pytest.mark.parametrize(
    ("base", "environ", "said"),
    [
        ("/memory/run", {}, False),
        ("/home/someone/tmp", {}, True),
        ("/memoryless", {}, True),
        # Mounted over: the later mount is the one that holds it.
        ("/scratch/run", {}, True),
        ("/home/someone/tmp", {"CI": "true"}, False),
    ],
)
def test_data_on_disk_is_said(
    tmp_path: Path, base: str, environ: dict[str, str], said: bool
) -> None:
    conftest = _root_conftest()
    mounts = tmp_path / "mounts"
    mounts.write_text(MOUNTS)
    note = conftest.disk_note(Path(base), environ, mounts)
    assert note == (conftest.ON_DISK_NOTE if said else None)


def test_nothing_is_said_without_a_table_of_mounts(tmp_path: Path) -> None:
    conftest = _root_conftest()
    assert conftest.disk_note(Path("/home"), {}, tmp_path / "absent") is None


def test_the_header_says_what_disk_note_says(
    project: pytest.Pytester, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("CI", raising=False)
    project.makepyfile("def test_ok(): pass")
    # The run's data goes here, whatever the machine's temporary directory is.
    base = project.path / "base"
    result = project.runpytest_subprocess(f"--basetemp={base}")
    conftest = _root_conftest()
    note = conftest.disk_note(base, {})
    assert (conftest.ON_DISK_NOTE in result.stdout.lines) == (note is not None)
