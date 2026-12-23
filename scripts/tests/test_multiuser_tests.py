"""`just test-multiuser` runs the tests that need a second OS user, never
skips them quietly, and runs in a required CI job."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts" / "multiuser-tests.sh"


def _program(path: Path, body: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
    path.chmod(0o755)


def _run(
    tmp_path: Path, pytest_does: str, *, uid: int = 0, namespace: bool = False, sudo: bool = False
) -> subprocess.CompletedProcess[str]:
    """The script in a checkout whose pytest does ``pytest_does``, for a user
    with ``uid`` that may or may not have a namespace and sudo."""
    (tmp_path / "scripts").mkdir()
    for name in ("daemon", "harness", "sdk"):
        (tmp_path / name).mkdir()
    marked = tmp_path / "daemon" / "test_marked.py"
    marked.write_text("pytestmark = pytest.mark.multiuser\n", encoding="utf-8")
    (tmp_path / "daemon" / "test_other.py").write_text("import other\n", encoding="utf-8")
    script = tmp_path / "scripts" / SCRIPT.name
    shutil.copy(SCRIPT, script)
    _program(tmp_path / ".venv" / "bin" / "python", pytest_does)
    stubs = tmp_path / "stubs"
    _program(stubs / "id", f"echo {uid}")
    # A mount namespace is for root only: here the command runs without one.
    may = "exit 0" if namespace else "exit 1"
    own_root = '[ "$3" = --own-root ] && [ -d "$4" ] && shift 4 && exec "$@"'
    _program(stubs / "unshare", f'[ "$1" = --mount ] || {may}\n{own_root}')
    _program(stubs / "sudo", 'shift; exec "$@"' if sudo else "exit 1")
    return subprocess.run(
        [str(script)],
        env={**os.environ, "PATH": f"{stubs}:{os.environ['PATH']}"},
        capture_output=True,
        text=True,
        check=False,
    )


def test_it_passes_when_every_test_ran(tmp_path: Path) -> None:
    done = _run(tmp_path, 'echo "11 passed"; test "$AC_RUN_MULTIUSER" = 1')
    assert done.returncode == 0, done.stderr


def test_it_loads_only_the_files_that_hold_such_tests(tmp_path: Path) -> None:
    done = _run(tmp_path, 'echo "$@"')
    assert "daemon/test_marked.py" in done.stdout
    assert "test_other.py" not in done.stdout


def test_it_fails_when_there_are_no_such_tests(tmp_path: Path) -> None:
    done = _run(tmp_path, "rm daemon/test_marked.py")
    assert done.returncode == 0, done.stderr
    again = subprocess.run(
        [str(tmp_path / "scripts" / SCRIPT.name)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert again.returncode == 1
    assert "found none" in again.stderr


def test_a_failing_test_fails_it(tmp_path: Path) -> None:
    assert _run(tmp_path, 'echo "1 failed"; exit 1').returncode == 1


def test_a_skipped_test_fails_it(tmp_path: Path) -> None:
    done = _run(tmp_path, 'echo "SKIPPED [1] daemon/tests/test_x.py:1: needs root"')
    assert done.returncode == 1
    assert "a test was skipped" in done.stderr


@pytest.mark.parametrize("colour", ["0", "1"])
def test_a_test_the_real_pytest_skips_fails_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, colour: str
) -> None:
    """As pytest itself reports the skip, also where colours are forced."""
    monkeypatch.setenv("PY_COLORS", colour)
    (tmp_path / "pytest.ini").write_text(
        "[pytest]\nmarkers = multiuser: needs a second user\n", encoding="utf-8"
    )
    test = (
        "import pytest\n\n\n@pytest.mark.multiuser\n"
        "@pytest.mark.skipif(True, reason='no')\ndef test_x(): ...\n"
    )
    done = _run(
        tmp_path,
        f'cat > daemon/test_marked.py <<\'END\'\n{test}END\nexec "{sys.executable}" "$@"',
    )
    assert "1 skipped" in done.stdout, done.stdout + done.stderr
    assert done.returncode == 1
    assert "a test was skipped" in done.stderr


def test_it_uses_sudo_where_there_is_no_namespace(tmp_path: Path) -> None:
    done = _run(tmp_path, 'echo "11 passed"', uid=1000, sudo=True)
    assert done.returncode == 0, done.stderr
    assert "with sudo" in done.stdout


def test_it_fails_with_neither_a_namespace_nor_sudo(tmp_path: Path) -> None:
    done = _run(tmp_path, 'echo "11 passed"', uid=1000)
    assert done.returncode == 1
    assert "passed" not in done.stdout


@pytest.mark.skipif(sys.platform != "linux", reason="the root of its own is for Linux")
def test_a_checkout_under_tmp_gets_a_root_of_its_own(tmp_path: Path) -> None:
    """Binding the checkout has made the new root's /tmp already; it is still
    one that every user can write to."""
    new = tmp_path / "root"
    new.mkdir()
    stubs = tmp_path / "stubs"
    _program(stubs / "mount", "exit 0")
    _program(stubs / "chroot", 'shift; exec "$@"')
    with tempfile.TemporaryDirectory(dir="/tmp") as checkout:
        _program(Path(checkout, ".venv", "bin", "python"), "echo /usr")
        done = subprocess.run(
            [str(SCRIPT), "--own-root", str(new), "pwd"],
            cwd=checkout,
            env={**os.environ, "PATH": f"{stubs}:{os.environ['PATH']}"},
            capture_output=True,
            text=True,
            check=False,
        )
        assert done.returncode == 0, done.stderr
        assert done.stdout.strip() == checkout
        assert Path(f"{new}{checkout}").is_dir()
    assert (new / "tmp").stat().st_mode & 0o7777 == 0o1777


@pytest.mark.parametrize(
    "line",
    ["run: just test-multiuser", "if: ${{ !cancelled() && matrix.python == '3.14' }}"],
)
def test_the_required_python_job_runs_it(line: str) -> None:
    ci = (REPO / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    job = ci.split("\n  python:\n", 1)[1].split("\n  quick-checks:\n", 1)[0]
    assert line in job
    needs = re.search(r"\n  ci-ok:\n(?:.*\n)*?    needs: \[([^\]]*)\]", ci)
    assert needs
    assert "python" in needs[1].split(", ")
