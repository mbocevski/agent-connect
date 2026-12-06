"""Tests for scripts/suite-lock.sh: one full test run at a time on a machine.

The pre-push hook runs the fast tier through it, so a push holds the lock for
the test run and for nothing else. The tests here never wait for time to pass:
a holder is kept in the lock by a FIFO nobody has written to yet, and what a
second caller does is read from its own output.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts" / "suite-lock.sh"
CONFIG = (REPO / ".pre-commit-config.yaml").read_text(encoding="utf-8")

pytestmark = pytest.mark.skipif(
    not all(shutil.which(tool) for tool in ("bash", "flock")) or not Path("/proc/self/fd").is_dir(),
    reason="needs bash, flock and /proc",
)


def _env(tmp_path: Path, **extra: str) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "AC_"))}
    return env | {"AC_SUITE_LOCK": str(tmp_path / "suite.lock")} | extra


def _run(tmp_path: Path, *command: str, **extra: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", str(SCRIPT), *command],
        env=_env(tmp_path, **extra),
        capture_output=True,
        text=True,
        check=False,
    )


def _free(tmp_path: Path) -> bool:
    """Whether the lock can be taken right now."""
    lock = tmp_path / "suite.lock"
    return subprocess.run(["flock", "-n", str(lock), "true"], check=False).returncode == 0


class Holder:
    """A command inside the lock that stays there until it is told to go."""

    def __init__(self, tmp_path: Path, name: str = "first") -> None:
        self.gate = tmp_path / f"{name}.gate"
        self.inside = tmp_path / f"{name}.inside"
        os.mkfifo(self.gate)
        os.mkfifo(self.inside)
        # It says it is inside, then waits to be let out.
        body = f'echo in >"{self.inside}"; read -r _ <"{self.gate}"; echo "{name} done"'
        self.process = subprocess.Popen(
            ["bash", str(SCRIPT), "bash", "-c", body],
            env=_env(tmp_path),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        with self.inside.open(encoding="utf-8") as said:
            assert said.readline() == "in\n"

    def release(self) -> tuple[str, str]:
        with self.gate.open("w", encoding="utf-8") as gate:
            gate.write("go\n")
        out, err = self.process.communicate(timeout=8)
        assert self.process.returncode == 0, err
        return out, err


def test_it_runs_the_command_and_gives_back_its_status_and_output(tmp_path: Path) -> None:
    result = _run(tmp_path, "bash", "-c", 'echo "$1|$2"; echo warn >&2; exit 7', "x", "a b", "c")
    assert result.returncode == 7
    assert result.stdout == "a b|c\n"
    assert "warn\n" in result.stderr
    assert _run(tmp_path, "true").returncode == 0
    assert _free(tmp_path)


def test_the_lock_is_held_while_the_command_runs_and_free_afterwards(tmp_path: Path) -> None:
    holder = Holder(tmp_path)
    assert not _free(tmp_path)
    out, _ = holder.release()
    assert out == "first done\n"
    assert _free(tmp_path)


def test_a_second_run_says_it_is_waiting_and_starts_when_the_first_has_ended(
    tmp_path: Path,
) -> None:
    order = tmp_path / "order"
    holder = Holder(tmp_path)
    second = subprocess.Popen(
        ["bash", str(SCRIPT), "bash", "-c", f'echo second >>"{order}"'],
        env=_env(tmp_path),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert second.stderr is not None
    waiting = second.stderr.readline()
    assert waiting.startswith("suite-lock: another test run has the lock")
    assert str(tmp_path / "suite.lock") in waiting
    # It is in line, and has not run.
    assert not order.exists()
    order.write_text("first ends\n", encoding="utf-8")
    holder.release()
    _, err = second.communicate(timeout=8)
    assert second.returncode == 0, err
    assert order.read_text(encoding="utf-8") == "first ends\nsecond\n"
    assert "suite-lock: waited " in err


def test_a_run_inside_a_run_doesnt_wait_for_itself(tmp_path: Path) -> None:
    """`just ci` under the lock runs `just test`, which a hook may wrap again."""
    result = _run(tmp_path, "bash", str(SCRIPT), "bash", str(SCRIPT), "echo", "innermost")
    assert result.returncode == 0, result.stderr
    assert result.stdout == "innermost\n"
    assert "another test run has the lock" not in result.stderr
    assert _free(tmp_path)


def test_a_push_wrapped_in_flock_the_old_way_doesnt_wait_for_itself(tmp_path: Path) -> None:
    """Until the habit is gone: `flock <lock> just pr` reaches the hook holding it."""
    lock = tmp_path / "suite.lock"
    result = subprocess.run(
        ["flock", str(lock), "bash", str(SCRIPT), "echo", "ran"],
        env=_env(tmp_path),
        capture_output=True,
        text=True,
        check=False,
        timeout=8,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout == "ran\n"
    assert "another test run has the lock" not in result.stderr


def test_someone_elses_hold_is_waited_for_even_with_the_file_open_here(tmp_path: Path) -> None:
    """Having the lock file open is not having the lock: only the holder's own
    descriptor, inherited, lets a run through."""
    lock = tmp_path / "suite.lock"
    holder = Holder(tmp_path)
    with lock.open("a", encoding="utf-8") as opened:
        second = subprocess.Popen(
            ["bash", str(SCRIPT), "echo", "ran"],
            env=_env(tmp_path),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            pass_fds=[opened.fileno()],
        )
        assert second.stderr is not None
        assert second.stderr.readline().startswith("suite-lock: another test run has the lock")
        holder.release()
        out, _ = second.communicate(timeout=8)
    assert out == "ran\n"
    assert _free(tmp_path)


def test_the_lock_is_one_file_for_the_machine_unless_another_is_named(tmp_path: Path) -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    assert 'lock="${AC_SUITE_LOCK:-/tmp/ac-suite.lock}"' in text
    other = tmp_path / "other.lock"
    result = _run(tmp_path, "true", AC_SUITE_LOCK=str(other))
    assert result.returncode == 0, result.stderr
    assert other.exists()
    assert not (tmp_path / "suite.lock").exists()


def test_a_lock_that_cant_be_opened_stops_the_run(tmp_path: Path) -> None:
    """Not run without it: two full runs at once is what the lock is for."""
    result = _run(tmp_path, "echo", "ran", AC_SUITE_LOCK=str(tmp_path / "no-such-dir" / "x.lock"))
    assert result.returncode == 1
    assert "suite-lock: cannot open" in result.stderr
    assert "ran" not in result.stdout


def test_without_flock_the_command_runs_and_says_it_is_not_locked(tmp_path: Path) -> None:
    """macOS has no flock: a contributor there pushes as before."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for tool in ("bash", "echo", "env", "readlink", "date"):
        found = shutil.which(tool)
        assert found is not None
        (bin_dir / tool).symlink_to(found)
    result = subprocess.run(
        [str(bin_dir / "bash"), str(SCRIPT), "echo", "ran"],
        env={"PATH": str(bin_dir), "AC_SUITE_LOCK": str(tmp_path / "suite.lock")},
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout == "ran\n"
    assert "suite-lock: no flock on this machine; running without the lock" in result.stderr


def test_no_command_is_a_usage_error(tmp_path: Path) -> None:
    result = _run(tmp_path)
    assert result.returncode == 2
    assert "usage: scripts/suite-lock.sh <command>" in result.stderr


def test_each_run_is_noted_with_how_long_it_waited_and_ran(tmp_path: Path) -> None:
    assert _run(tmp_path, "true").returncode == 0
    assert _run(tmp_path, "bash", "-c", "exit 3").returncode == 3
    lines = (tmp_path / "suite.lock.log").read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    for line, status in zip(lines, ("0", "3"), strict=True):
        fields = dict(part.split("=", 1) for part in line.split("\t")[1:])
        assert fields["waited"].isdigit()
        assert fields["ran"].isdigit()
        assert fields["exit"] == status
    assert "command=true" in lines[0]


def test_a_note_that_cant_be_written_doesnt_fail_the_run(tmp_path: Path) -> None:
    (tmp_path / "suite.lock.log").mkdir()
    result = _run(tmp_path, "echo", "ran")
    assert result.returncode == 0, result.stderr
    assert result.stdout == "ran\n"


def test_the_pre_push_hook_runs_the_fast_tier_through_it() -> None:
    hook = CONFIG.split("      - id: fast-tests\n", 1)[1].split("      - id: ", 1)[0]
    assert "        entry: scripts/suite-lock.sh just test\n" in hook
    assert "        stages: [pre-push]\n" in hook
    # Only the test run: the other pre-push hooks, the push and the PR are outside it.
    assert CONFIG.count("suite-lock.sh") == 1


def test_no_recipe_or_script_wraps_a_push_in_the_lock() -> None:
    """The push itself, its other hooks and the calls to GitHub don't hold it."""
    for path in [REPO / "justfile", *(REPO / "scripts").glob("*.sh")]:
        if path.name == "suite-lock.sh":
            continue
        text = path.read_text(encoding="utf-8")
        assert "flock" not in text, path.name
        assert "suite-lock" not in text, path.name
