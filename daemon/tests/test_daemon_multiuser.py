"""The separate daemon in the separate-OS-user mode, as three real users
(docs/isolation.md): its own, a listed agent's and one in the group only.

Integration tier: needs root, and ``AC_RUN_MULTIUSER=1``::

    sudo AC_RUN_MULTIUSER=1 uv run --all-packages pytest -m multiuser

A user namespace alone isn't enough: a rule counts only when root owns ``/`` and
every directory above the config file.
"""

from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

DAEMON_USER = 1235
AGENT_USER = 65534  # nobody
STRANGER = 1234
GROUP = 1236
OTHER_PYTHON = os.environ.get("AC_MULTIUSER_PYTHON") or (
    "/usr/bin/python3" if Path("/usr/bin/python3").exists() else sys.executable
)
# The daemon's: it needs the package. The checkout's venv may be under a home
# that the daemon's user can't enter.
DAEMON_PYTHON = os.environ.get("AC_MULTIUSER_PYTHON") or sys.executable

pytestmark = [
    pytest.mark.multiuser,
    pytest.mark.skipif(
        os.environ.get("AC_RUN_MULTIUSER") != "1" or os.geteuid() != 0,
        reason="needs root and AC_RUN_MULTIUSER=1",
    ),
]

RUN = "from agentconnect.cli import app; app()"

RULE = {
    "action": "create",
    "name": "ours",
    "kind": "owner_domain",
    "fields": {"domains": ["example.org"], "on_revoke": "remove"},
}

# Sends one request with the token on stdin; prints the status and the body,
# or "closed" if the daemon hangs up without an answer.
CLIENT = r"""
import http.client, json, socket, sys
path, method, target, body = sys.argv[1:]
token = sys.stdin.read()
c = http.client.HTTPConnection("localhost", timeout=20)
c.sock = socket.socket(socket.AF_UNIX)
c.sock.settimeout(20)
c.sock.connect(path)
try:
    c.request(method, target, body or None,
              {"authorization": "Bearer " + token, "content-type": "application/json"})
    r = c.getresponse()
    print(json.dumps([r.status, json.loads(r.read())]))
except (ConnectionError, http.client.RemoteDisconnected):
    print(json.dumps(["closed", None]))
"""


class Host:
    def __init__(self, base: Path) -> None:
        self.data, self.agent_dir = base / "data", base / "agent"
        self.config = base / "config.toml"
        self.proc: subprocess.Popen[str] | None = None

    def start(self) -> None:
        self.proc = subprocess.Popen(
            [DAEMON_PYTHON, "-c", RUN, "daemon", "run", "--config", str(self.config)],
            user=DAEMON_USER,
            group=GROUP,
            extra_groups=[],
            env={"PATH": os.environ["PATH"], "HOME": str(self.data)},
            cwd="/",
            text=True,
            stderr=subprocess.PIPE,
        )
        assert self.proc.stderr is not None
        lines = []
        for line in self.proc.stderr:
            lines.append(line)
            if '"api_listening"' in line:
                return
        pytest.fail(f"the daemon didn't start: {lines}")

    def stop(self) -> None:
        assert self.proc is not None
        self.proc.send_signal(signal.SIGTERM)
        _, err = self.proc.communicate(timeout=30)
        assert self.proc.returncode == 0, err

    def ask(self, uid: int, token: str, method: str, target: str, body: Any = None) -> Any:
        (socket,) = self.agent_dir.glob("*.sock")
        sent = "" if body is None else json.dumps(body)
        done = subprocess.run(
            [OTHER_PYTHON, "-I", "-c", CLIENT, str(socket), method, target, sent],
            input=(self.data / token).read_text(encoding="ascii").strip(),
            user=uid,
            group=GROUP,
            extra_groups=[],
            cwd="/",
            text=True,
            capture_output=True,
            timeout=60,
            check=False,
        )
        assert done.returncode == 0, done.stderr
        return json.loads(done.stdout)

    def human(self, method: str, target: str, body: Any = None) -> Any:
        """As ``sudo -u agentconnect`` has it: the daemon's own user."""
        status, answer = self.ask(DAEMON_USER, "human-token", method, target, body)
        assert status == 200, answer
        return answer

    def inert(self) -> list[int]:
        """The rules the human was told don't count, per start."""
        events = self.human("GET", "/v0/events?after=0")["events"]
        return [e["data"]["rules"] for e in events if e["type"] == "rules_inert"]


@pytest.fixture
def host() -> Iterator[Host]:
    # Not under /tmp, where a config file never counts as root's.
    base = Path(tempfile.mkdtemp(prefix="ac-mu-", dir="/var/lib"))
    base.chmod(0o755)
    h = Host(base)
    h.data.mkdir(mode=0o700)
    os.chown(h.data, DAEMON_USER, GROUP)
    h.agent_dir.mkdir()
    h.agent_dir.chmod(0o750)
    os.chown(h.agent_dir, DAEMON_USER, GROUP)
    h.config.write_text(
        '[relay]\nurl = "ws://127.0.0.1:9/"\n'
        f'[daemon]\ndata_dir = "{h.data}"\nkeystore = "file"\ndefault_adapter = "none"\n'
        f'[isolation]\nenabled = true\nagent_dir = "{h.agent_dir}"\ngroup = {GROUP}\n'
        f"agent_users = [{AGENT_USER}]\n",
        encoding="utf-8",
    )
    h.config.chmod(0o644)
    yield h
    if h.proc is not None:
        h.proc.kill()
        h.proc.communicate()
    shutil.rmtree(base)


def test_each_user_gets_what_is_theirs(host: Host) -> None:
    host.start()
    assert host.ask(AGENT_USER, "api-token", "GET", "/v0/groups") == [200, {"groups": []}]
    assert host.ask(STRANGER, "api-token", "GET", "/v0/groups")[0] != 200
    # The human's token doesn't help the agent's user.
    status, answer = host.ask(AGENT_USER, "human-token", "GET", "/v0/trust/rules")
    assert (status, answer["code"]) == (403, "peer_refused")
    assert not (host.agent_dir / "human-token").exists()
    host.stop()


def _writable_by_the_daemon(host: Host) -> None:
    os.chown(host.config, DAEMON_USER, GROUP)


def _mode_off(host: Host) -> None:
    text = host.config.read_text(encoding="utf-8").replace("enabled = true", "enabled = false")
    # The mode's socket is in the agent directory: keep it there.
    host.config.write_text(f'{text}[api]\nsocket = "{host.agent_dir}/d.sock"\n', encoding="utf-8")


@pytest.mark.parametrize("change", [_writable_by_the_daemon, _mode_off])
def test_a_rule_counts_in_this_mode_only_and_the_human_is_told(
    host: Host, change: Callable[[Host], None]
) -> None:
    host.start()
    preview = host.human("POST", "/v0/trust/rules/preview", RULE)
    host.human("POST", "/v0/trust/rules", {**RULE, "hash": preview["hash"]})
    host.stop()
    host.start()
    assert host.inert() == []
    host.stop()
    change(host)
    host.start()
    assert host.inert() == [1]
    host.stop()
