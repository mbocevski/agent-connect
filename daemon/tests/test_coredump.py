"""A crash of an ``agentconnect`` command leaves no memory image on disk."""

from __future__ import annotations

import ctypes
import json
import os
import resource
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from agentconnect import coredump
from agentconnect.coredump import disable, report

# The real command, up to where it starts the runtime or reads the identity.
SAYS_ITS_LIMITS = """
import ctypes, json, resource, sys
from agentconnect import cli, daemon, mcp, provision
def say(*_args, **_kw):
    said = {"limit": resource.getrlimit(resource.RLIMIT_CORE)}
    if sys.platform == "linux":
        said["dumpable"] = ctypes.CDLL(None).prctl(3, 0, 0, 0, 0)  # PR_GET_DUMPABLE
    print(json.dumps(said), file=sys.stderr)
    sys.exit(0)
async def serve(*_args, **_kw):
    say()
daemon.serve = mcp.serve = serve
provision.export_identity = say
resource.setrlimit(resource.RLIMIT_CORE, (resource.getrlimit(resource.RLIMIT_CORE)[1],) * 2)
cli.app()
"""


@pytest.mark.parametrize(
    "command", [["daemon", "run"], ["mcp"], ["identity", "export", "--out", "/nowhere/key"]]
)
def test_a_command_turns_core_dumps_off_before_it_reads_a_key(
    tmp_path: Path, command: list[str]
) -> None:
    config = tmp_path / "config.toml"
    config.write_text(
        '[relay]\nurl = "ws://127.0.0.1:9/"\n'
        f'[daemon]\nkeystore = "file"\ndata_dir = "{tmp_path / "data"}"\n',
        encoding="utf-8",
    )
    done = subprocess.run(
        [sys.executable, "-c", SAYS_ITS_LIMITS, *command, "--config", str(config)],
        env={k: v for k, v in os.environ.items() if not k.startswith("AC_")},
        input="",
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    said = {"limit": [0, 0]} | ({"dumpable": 0} if sys.platform == "linux" else {})
    assert [json.loads(line) for line in done.stderr.splitlines()] == [said]


def test_the_module_needs_the_standard_library_only() -> None:
    """The shared ``conftest.py`` imports it, in runs whose environment has
    pytest and none of the daemon's dependencies too."""
    done = subprocess.run(
        [
            sys.executable,
            "-c",
            "import sys; before = set(sys.modules); import agentconnect.coredump; "
            "new = {m.partition('.')[0] for m in set(sys.modules) - before}; "
            "print(sorted(new - sys.stdlib_module_names))",
        ],
        capture_output=True,
        text=True,
        timeout=60,
        check=True,
    )
    assert done.stdout.strip() == "['agentconnect']"


class _Libc:
    def __init__(self, answer: int) -> None:
        self.answer = answer
        self.calls: list[list[int]] = []

    def prctl(self, option: int, *args: Any) -> int:
        self.calls.append([option, *(a.value for a in args)])
        return self.answer


def test_what_cant_be_set_is_named_and_the_rest_is_still_set(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The process goes on, and its log says that a crash may be dumped."""

    def refused(*_: object) -> None:
        raise ValueError

    libc = _Libc(0)
    monkeypatch.setattr(resource, "setrlimit", refused)
    monkeypatch.setattr(ctypes, "CDLL", lambda *_, **__: libc)
    monkeypatch.setattr(coredump.sys, "platform", "linux")
    disable()
    report()
    assert libc.calls == [[4, 0, 0, 0, 0]]
    libc.answer = -1
    disable()
    report()
    said = [json.loads(line) for line in capsys.readouterr().err.splitlines()]
    assert [(s["event"], s["level"]) for s in said] == [("core_dumps_not_off", "warning")] * 2
    assert [s["failed"] for s in said] == [["core_limit"], ["core_limit", "dumpable"]]


def test_only_the_limit_is_set_where_there_is_no_flag(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    limits: list[tuple[int, tuple[int, int]]] = []
    monkeypatch.setattr(resource, "setrlimit", lambda *a: limits.append(a))
    monkeypatch.setattr(ctypes, "CDLL", lambda *_, **__: pytest.fail("no prctl on macOS"))
    monkeypatch.setattr(coredump.sys, "platform", "darwin")
    disable()
    assert limits == [(resource.RLIMIT_CORE, (0, 0))]
    report()
    assert capsys.readouterr().err == ""
