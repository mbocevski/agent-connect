"""Tests for scripts/suite-lock.sh: one full test run at a time on a machine.

The pre-push hook runs the fast tier through it, so a push holds the lock for
the test run and for nothing else. The tests here never wait for time to pass:
a holder is kept in the lock by a FIFO nobody has written to yet, and what a
second caller does is read from its own output.
"""

from __future__ import annotations

import contextlib
import os
import re
import shutil
import signal
import subprocess
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts" / "suite-lock.sh"
CONFIG = (REPO / ".pre-commit-config.yaml").read_text(encoding="utf-8")

pytestmark = [
    pytest.mark.skipif(
        not all(shutil.which(tool) for tool in ("bash", "flock")), reason="needs bash and flock"
    ),
    # A lock that is never released must fail a test, not hang the run.
    pytest.mark.timeout(10),
]

#: Every process a test started, so that none outlives it holding the lock or a pipe.
LIVE: list[subprocess.Popen[str]] = []


@pytest.fixture(autouse=True)
def _nothing_is_left_running() -> Iterator[None]:
    yield
    for process in LIVE:
        # Each was started in a session of its own: the script's command is a
        # child of it, and would otherwise be left waiting on its FIFO for good.
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(process.pid, signal.SIGKILL)
        process.wait()
        for stream in (process.stdout, process.stderr):
            if stream is not None:
                stream.close()
    LIVE.clear()


def _start(tmp_path: Path, *command: str, **popen: Any) -> subprocess.Popen[str]:
    process = subprocess.Popen(
        ["bash", str(SCRIPT), *command],
        env=_env(tmp_path),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
        **popen,
    )
    LIVE.append(process)
    return process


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
        timeout=8,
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
        #: Made by the command as the last thing it does, still inside the lock.
        self.over = tmp_path / f"{name}.over"
        os.mkfifo(self.gate)
        os.mkfifo(self.inside)
        # It says it is inside, then waits to be let out.
        body = (
            f'echo in >"{self.inside}"; read -r _ <"{self.gate}"; '
            f'echo "{name} done"; : >"{self.over}"'
        )
        self.process = _start(tmp_path, "bash", "-c", body)
        with self.inside.open(encoding="utf-8") as said:
            assert said.readline() == "in\n"

    def release(self) -> tuple[str, str]:
        with self.gate.open("w", encoding="utf-8") as gate:
            gate.write("go\n")
        out, err = self.process.communicate(timeout=8)
        assert self.process.returncode == 0, err
        return out, err


# -- the queue: runs take the lock in the order they asked for it -----------------------


def _queued(tmp_path: Path, name: str, log: Path, **extra: str) -> subprocess.Popen[str]:
    """A run of a command that notes its name in `log`, started once the first line it says
    on stderr (that it waits, which it says when its ticket is made) is read."""
    process = subprocess.Popen(
        ["bash", str(SCRIPT), "bash", "-c", f'echo {name} >>"{log}"'],
        env=_env(tmp_path, AC_SUITE_LOCK_POLL="0.05", **extra),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    LIVE.append(process)
    assert process.stderr is not None
    assert process.stderr.readline().startswith("suite-lock: another test run has the lock")
    return process


def _ticket(tmp_path: Path, name: str) -> subprocess.Popen[str]:
    """A ticket of a run that is waiting, as a test can fake one: the file is locked by a
    process that lives until it is killed."""
    queue = tmp_path / "suite.lock.q"
    queue.mkdir(exist_ok=True)
    path = queue / name
    path.write_text("", encoding="utf-8")
    holder = subprocess.Popen(
        ["flock", str(path), "sleep", "30"],
        start_new_session=True,
        stderr=subprocess.DEVNULL,
        text=True,
    )
    LIVE.append(holder)
    # It holds the ticket's lock once a second try of the lock fails.
    while subprocess.run(["flock", "-n", str(path), "true"], check=False).returncode == 0:
        pass
    return holder


def test_runs_that_wait_take_the_lock_in_the_order_they_asked_for_it(tmp_path: Path) -> None:
    holder = Holder(tmp_path)
    log = tmp_path / "order.log"
    waiting = [_queued(tmp_path, name, log) for name in ("a", "b", "c", "d")]
    holder.release()
    for process in waiting:
        _, err = process.communicate(timeout=8)
        assert process.returncode == 0, err
    assert log.read_text(encoding="utf-8").split() == ["a", "b", "c", "d"]
    assert _free(tmp_path)
    assert not list((tmp_path / "suite.lock.q").iterdir())


def test_a_run_arriving_while_the_lock_is_free_waits_behind_those_in_line(
    tmp_path: Path,
) -> None:
    """The lock is free for a moment between two runs: it isn't there for the taking."""
    ahead = _ticket(tmp_path, "00000000000000000001-1")
    log = tmp_path / "order.log"
    late = _queued(tmp_path, "late", log)
    assert not log.exists()
    # The run ahead goes: its ticket is free, and the run behind goes on.
    os.killpg(ahead.pid, signal.SIGKILL)
    ahead.wait()
    _, err = late.communicate(timeout=8)
    assert late.returncode == 0, err
    assert log.read_text(encoding="utf-8") == "late\n"


def test_a_run_that_died_in_line_doesnt_hold_up_the_ones_behind_it(tmp_path: Path) -> None:
    dead = _ticket(tmp_path, "00000000000000000001-1")
    os.killpg(dead.pid, signal.SIGKILL)
    dead.wait()
    result = _run(tmp_path, "echo", "ran", AC_SUITE_LOCK_POLL="0.05")
    assert result.returncode == 0, result.stderr
    assert result.stdout == "ran\n"
    assert not list((tmp_path / "suite.lock.q").iterdir())


def test_a_run_killed_while_it_waits_leaves_nothing_in_the_way(tmp_path: Path) -> None:
    holder = Holder(tmp_path)
    log = tmp_path / "order.log"
    killed = _queued(tmp_path, "killed", log)
    behind = _queued(tmp_path, "behind", log)
    os.killpg(killed.pid, signal.SIGKILL)
    killed.wait()
    holder.release()
    _, err = behind.communicate(timeout=8)
    assert behind.returncode == 0, err
    assert log.read_text(encoding="utf-8") == "behind\n"


def test_a_run_inside_a_run_doesnt_wait_for_those_in_line(tmp_path: Path) -> None:
    inner = f'bash "{SCRIPT}" echo nested'
    gate = tmp_path / "gate"
    os.mkfifo(gate)
    inside = tmp_path / "inside"
    os.mkfifo(inside)
    outer = _start(tmp_path, "bash", "-c", f'echo in >"{inside}"; read -r _ <"{gate}"; {inner}')
    with inside.open(encoding="utf-8") as said:
        assert said.readline() == "in\n"
    waiting = _ticket(tmp_path, "00000000000000000001-1")  # someone is in line
    with gate.open("w", encoding="utf-8") as opened:
        opened.write("go\n")
    out, err = outer.communicate(timeout=8)
    assert outer.returncode == 0, err
    assert out == "nested\n"
    os.killpg(waiting.pid, signal.SIGKILL)


def test_with_only_one_descriptor_free_it_waits_as_before(tmp_path: Path) -> None:
    holder = Holder(tmp_path)
    opened = " ".join(f"{n}</dev/null" for n in range(3, 9))
    second = subprocess.Popen(
        ["bash", "-c", f'exec {opened}; exec bash "$0" echo ran', str(SCRIPT)],
        env=_env(tmp_path),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    LIVE.append(second)
    assert second.stderr is not None
    assert second.stderr.readline().startswith("suite-lock: another test run has the lock")
    holder.release()
    out, _ = second.communicate(timeout=8)
    assert out == "ran\n"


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
    holder = Holder(tmp_path)
    # What the second run finds when its command starts: has the first one's
    # command ended? (Not whether its process is there: one that has exited and
    # is not yet collected still answers a signal.)
    seen = tmp_path / "seen"
    probe = (
        f'if [ -e "{holder.over}" ]; then echo "first gone"; '
        f'else echo "first still running"; fi >"{seen}"; echo second ran'
    )
    second = _start(tmp_path, "bash", "-c", probe)
    assert second.stderr is not None
    waiting = second.stderr.readline()
    assert waiting.startswith("suite-lock: another test run has the lock")
    assert str(tmp_path / "suite.lock") in waiting
    # It is in line: it has not exited, and its command has not run.
    with pytest.raises(subprocess.TimeoutExpired):
        second.wait(timeout=0.5)
    assert second.poll() is None
    assert not seen.exists()
    holder.release()
    out, err = second.communicate(timeout=8)
    assert second.returncode == 0, err
    assert out == "second ran\n"
    # Its command started only once the first run was over.
    assert seen.read_text(encoding="utf-8") == "first gone\n"
    assert "suite-lock: waited " in err


def test_a_run_that_is_waiting_has_not_taken_the_lock_from_the_first(tmp_path: Path) -> None:
    """Three in a row: each starts when the one before it has ended, never two at once."""
    log = tmp_path / "log"
    holder = Holder(tmp_path)
    body = f'echo "$0 in" >>"{log}"; echo "$0 out" >>"{log}"'
    waiting = [_start(tmp_path, "bash", "-c", body, name) for name in ("second", "third")]
    for process in waiting:
        assert process.stderr is not None
        assert process.stderr.readline().startswith("suite-lock: another test run has the lock")
    assert not log.exists()
    holder.release()
    for process in waiting:
        process.communicate(timeout=8)
        assert process.returncode == 0
    lines = log.read_text(encoding="utf-8").splitlines()
    # In and out are never interleaved, whichever of the two went first.
    assert lines in (
        ["second in", "second out", "third in", "third out"],
        ["third in", "third out", "second in", "second out"],
    )


def test_a_first_run_goes_ahead_of_all_but_the_run_next_in_line(tmp_path: Path) -> None:
    log = tmp_path / "log"
    holder = Holder(tmp_path)
    head = _queued(tmp_path, "head", log)
    behind = _queued(tmp_path, "behind", log)
    first = _queued(tmp_path, "first", log, AC_SUITE_LOCK_FIRST="1")
    later = _queued(tmp_path, "later", log, AC_SUITE_LOCK_FIRST="1")
    holder.release()
    for process in (head, behind, first, later):
        process.communicate(timeout=8)
        assert process.returncode == 0
    order = log.read_text(encoding="utf-8").split()
    # The head waits in the lock itself, so the kernel chooses between it and the
    # first ones; those go by time, and the one behind the head goes after them.
    assert order[-1] == "behind"
    assert order.index("first") < order.index("later")
    assert sorted(order[:3]) == ["first", "head", "later"]


def test_the_merge_train_asks_for_the_front_of_the_line() -> None:
    train = (REPO / "scripts" / "merge-train.sh").read_text(encoding="utf-8")
    assert "\nexport AC_SUITE_LOCK_FIRST=1\n" in train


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
        second = _start(tmp_path, "echo", "ran", pass_fds=[opened.fileno()])
        assert second.stderr is not None
        assert second.stderr.readline().startswith("suite-lock: another test run has the lock")
        holder.release()
        out, _ = second.communicate(timeout=8)
    assert out == "ran\n"
    assert _free(tmp_path)


def test_an_unrelated_file_open_here_is_not_the_lock(tmp_path: Path) -> None:
    """An inherited descriptor of some other file could be locked at once, being
    free: that says nothing about the suite lock, which someone else holds."""
    other = tmp_path / "unrelated"
    other.write_text("", encoding="utf-8")
    holder = Holder(tmp_path)
    with other.open("a", encoding="utf-8") as opened:
        second = _start(tmp_path, "echo", "ran", pass_fds=[opened.fileno()])
        assert second.stderr is not None
        assert second.stderr.readline().startswith("suite-lock: another test run has the lock")
        with pytest.raises(subprocess.TimeoutExpired):
            second.wait(timeout=0.5)
        holder.release()
        out, _ = second.communicate(timeout=8)
    assert out == "ran\n"


def _with_descriptors(
    tmp_path: Path, opened: str, *command: str
) -> subprocess.CompletedProcess[str]:
    """The script started by a shell that has these descriptors open already."""
    return subprocess.run(
        ["bash", "-c", f'exec {opened}; exec bash "$0" "$@"', str(SCRIPT), *command],
        env=_env(tmp_path),
        capture_output=True,
        text=True,
        check=False,
        timeout=8,
    )


@pytest.mark.parametrize(
    "opened",
    ["9</dev/null", "9</dev/null 8</dev/null", "3</dev/null 4</dev/null 9</dev/null"],
)
def test_it_takes_a_free_descriptor_below_ten_when_nine_is_in_use(
    tmp_path: Path, opened: str
) -> None:
    """bash opens a descriptor numbered 10 or more close-on-exec: `flock` would
    be handed a number that isn't open, and every push would be refused."""
    result = _with_descriptors(tmp_path, opened, "echo", "ran")
    assert result.returncode == 0, result.stderr
    assert result.stdout == "ran\n"
    assert "another test run" not in result.stderr
    assert _free(tmp_path)


def test_with_nine_in_use_the_lock_is_still_held_and_waited_for(tmp_path: Path) -> None:
    holder = Holder(tmp_path)
    second = subprocess.Popen(
        ["bash", "-c", 'exec 9</dev/null; exec bash "$0" echo ran', str(SCRIPT)],
        env=_env(tmp_path),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    LIVE.append(second)
    assert second.stderr is not None
    assert second.stderr.readline().startswith("suite-lock: another test run has the lock")
    holder.release()
    out, _ = second.communicate(timeout=8)
    assert out == "ran\n"


def test_with_no_descriptor_free_below_ten_it_refuses_and_says_so(tmp_path: Path) -> None:
    every = " ".join(f"{n}</dev/null" for n in range(3, 10))
    result = _with_descriptors(tmp_path, every, "echo", "ran")
    assert result.returncode == 1
    assert "suite-lock: no descriptor from 3 to 9 is free" in result.stderr
    assert "not running 'echo' without the lock" in result.stderr
    assert "ran" not in result.stdout
    assert "another test run" not in result.stderr


def test_its_own_descriptor_is_never_ten_or_more() -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    assert 'elif [[ "$n" -le 9 ]]; then\n        second="$own"\n        own="$n"' in text


def _fake_flock(tmp_path: Path, body: str) -> dict[str, str]:
    """An environment whose `flock` is this script: $1 is -n for a try, a
    descriptor's number for a wait."""
    bin_dir = tmp_path / "fake-bin"
    bin_dir.mkdir()
    fake = bin_dir / "flock"
    fake.write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
    fake.chmod(0o755)
    return {"PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}"}


def test_a_wait_for_the_lock_that_fails_refuses_the_run(tmp_path: Path) -> None:
    """Held, by this account, and then the wait itself fails: not a reason to run."""
    env = _fake_flock(tmp_path, 'if [ "$1" = -n ]; then exit 1; fi; exit 5')
    result = _run(tmp_path, "echo", "ran", **env)
    assert result.returncode == 1
    assert "suite-lock: another test run has the lock" in result.stderr
    assert "suite-lock: waiting for" in result.stderr
    assert "failed; not running 'echo' without the lock" in result.stderr
    assert "ran" not in result.stdout
    assert not (tmp_path / "suite.lock.log").exists()


@pytest.mark.parametrize("status", ["2", "5", "66", "127"])
def test_a_flock_that_fails_for_another_reason_than_a_held_lock_refuses_the_run(
    tmp_path: Path, status: str
) -> None:
    """Only `flock -n` answering 1 means someone has the lock. A descriptor it
    can't use, or a flock that can't lock at all, is neither held nor free."""
    env = _fake_flock(tmp_path, f"exit {status}")
    result = _run(tmp_path, "echo", "ran", **env)
    assert result.returncode == 1
    assert f"suite-lock: flock failed on {tmp_path / 'suite.lock'} (exit {status})" in result.stderr
    assert "another test run" not in result.stderr
    assert "ran" not in result.stdout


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


def test_the_script_is_written_for_bash_3_2_too() -> None:
    """macOS ships bash 3.2, and a `flock` can be installed there. `exec {fd}>file`
    needs bash 4.1: under 3.2 it runs a command called `{fd}`, and the push fails
    with nothing said. Descriptors are plain numbers here."""
    code = "\n".join(
        line
        for line in SCRIPT.read_text(encoding="utf-8").splitlines()
        if not line.lstrip().startswith("#")
    )
    assert not re.search(r"\{[A-Za-z_][A-Za-z0-9_]*\}\s*[<>]", code)
    for newer in ("declare -A", "mapfile", "readarray", "${!", "|&", "&>>", "coproc", "wait -n"):
        assert newer not in code, newer
    assert "/proc/" not in code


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
    assert "        entry: scripts/hooks/fast-tests.sh\n" in hook
    assert "        stages: [pre-push]\n" in hook
    script = (REPO / "scripts" / "hooks" / "fast-tests.sh").read_text(encoding="utf-8")
    assert '"$root/scripts/suite-lock.sh" just test' in script
    # Only the test run: the other pre-push hooks, the push and the PR are outside it.
    # The hook's own use of `flock` asks which build slot is free, and holds nothing.
    assert [line.strip() for line in script.splitlines() if "flock" in line] == [
        "if command -v flock >/dev/null 2>&1; then",
        'if flock -n "$base-$slot" true 2>/dev/null; then',
    ]
    assert "entry: scripts/suite-lock.sh" not in CONFIG


def test_no_recipe_or_script_wraps_a_push_in_the_lock() -> None:
    """The push itself, its other hooks and the calls to GitHub don't hold it."""
    for path in [REPO / "justfile", *(REPO / "scripts").glob("*.sh")]:
        if path.name == "suite-lock.sh":
            continue
        text = path.read_text(encoding="utf-8")
        if path.name == "train-tests-bash32.sh":
            # It runs these tests under bash 3.2 and insists the tool is there
            # for them. It names the tool once in its code, and pushes nothing.
            code = [line for line in text.splitlines() if not line.lstrip().startswith("#")]
            assert [line.strip() for line in code if "flock" in line] == [
                "for tool in git jq bash python3 uv flock; do"
            ]
            assert not any("suite-lock" in line or "push" in line for line in code)
            continue
        if path.name == "cov.sh":
            # Coverage by hand: its build in a build slot, its tests in the
            # lock, and nothing else in either. It pushes nothing.
            code = [line.strip() for line in text.splitlines() if not line.lstrip().startswith("#")]
            assert [line for line in code if "flock" in line or "suite-lock" in line] == [
                "if command -v flock >/dev/null 2>&1; then",
                'if flock -n "$base-$n" true 2>/dev/null; then',
                "nice scripts/suite-lock.sh just cov-build",
                'AC_COV_PREBUILT=1 exec scripts/suite-lock.sh just "$recipe"',
            ]
            assert not any("push" in line for line in code)
            continue
        if path.name == "seed-target.sh":
            # Locks of its own, held while a build folder is copied or swapped:
            # never the suite lock, and nothing is pushed under them.
            code = [line.strip() for line in text.splitlines() if not line.lstrip().startswith("#")]
            assert [line for line in code if "flock" in line or "suite-lock" in line] == [
                "for tool in flock sha256sum cargo rustc jq; do",
                "flock -s -w 120 9 || exit 1",
                '[[ ! -f "$locked" ]] || copy=(flock -n "$locked" "${copy[@]}")',
                "flock -x -w 120 9 || exit 1",
            ]
            continue
        assert "flock" not in text, path.name
        assert "suite-lock" not in text, path.name
