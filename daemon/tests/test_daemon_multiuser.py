"""The separate daemon in the separate-OS-user mode, as three real users
(docs/isolation.md): its own, a listed agent's and one in the group only. With a
restricted tier, a fourth: the restricted agent's.

Integration tier: needs root, and ``AC_RUN_MULTIUSER=1``::

    just test-multiuser

A user namespace alone isn't enough: a rule counts only when root owns ``/`` and
every directory above the config file. That command gives the tests such a ``/``.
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
TIER_USER = 1237
TIER_GROUP = 1238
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
# or "closed" if the daemon hangs up without an answer, or "denied" if the
# system doesn't let this user connect.
CLIENT = r"""
import http.client, json, socket, sys
path, method, target, body = sys.argv[1:]
token = sys.stdin.read()
c = http.client.HTTPConnection("localhost", timeout=20)
c.sock = socket.socket(socket.AF_UNIX)
c.sock.settimeout(20)
try:
    c.sock.connect(path)
except PermissionError:
    print(json.dumps(["denied", None]))
    sys.exit()
try:
    c.request(method, target, body or None,
              {"authorization": "Bearer " + token, "content-type": "application/json"})
    r = c.getresponse()
    print(json.dumps([r.status, json.loads(r.read())]))
except (ConnectionError, http.client.RemoteDisconnected):
    print(json.dumps(["closed", None]))
"""

# Prints which of the files this user can read.
READER = r"""
import json, sys
def readable(path):
    try:
        with open(path, "rb"):
            return True
    except PermissionError:
        return False
print(json.dumps([p for p in sys.argv[1:] if readable(p)]))
"""


def run_as(uid: int, group: int, script: str, *args: str, stdin: str = "") -> Any:
    done = subprocess.run(
        [OTHER_PYTHON, "-I", "-c", script, *args],
        input=stdin,
        user=uid,
        group=group,
        extra_groups=[],
        cwd="/",
        text=True,
        capture_output=True,
        timeout=60,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


class Host:
    def __init__(self, base: Path) -> None:
        self.data, self.agent_dir = base / "data", base / "agent"
        self.tier_dir = base / "tier"
        self.config = base / "config.toml"
        self.proc: subprocess.Popen[str] | None = None

    def start(self) -> None:
        self.proc = subprocess.Popen(
            [DAEMON_PYTHON, "-c", RUN, "daemon", "run", "--config", str(self.config)],
            user=DAEMON_USER,
            group=GROUP,
            extra_groups=[TIER_GROUP] if self.tier_dir.exists() else [],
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

    def stop(self) -> str:
        """Its log since it listened."""
        assert self.proc is not None
        self.proc.send_signal(signal.SIGTERM)
        _, err = self.proc.communicate(timeout=30)
        assert self.proc.returncode == 0, err
        return err

    def ask(self, uid: int, token: str, method: str, target: str, body: Any = None) -> Any:
        """On the agents' socket, as a user in the agents' group."""
        sent = "" if body is None else json.dumps(body)
        return self._send((uid, GROUP), token, self.agent_dir, method, target, sent)

    def get(self, who: tuple[int, int], token: str, at: Path, target: str = "/v0/groups") -> Any:
        """On the socket in ``at``, as this user and group."""
        return self._send(who, token, at, "GET", target, "")

    def _send(self, who: tuple[int, int], token: str, at: Path, *request: str) -> Any:
        (socket,) = at.glob("*.sock")
        given = (self.data / token).read_text(encoding="ascii").strip()
        return run_as(*who, CLIENT, str(socket), *request, stdin=given)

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


@pytest.fixture
def tier(host: Host) -> Host:
    """The same host with a restricted tier (docs/isolation.md)."""
    host.tier_dir.mkdir()
    host.tier_dir.chmod(0o750)
    os.chown(host.tier_dir, DAEMON_USER, TIER_GROUP)
    # The mode's table is the file's last.
    with host.config.open("a", encoding="utf-8") as config:
        config.write(
            f'restricted_users = [{TIER_USER}]\nrestricted_dir = "{host.tier_dir}"\n'
            f"restricted_group = {TIER_GROUP}\n"
        )
    return host


def test_the_restricted_agent_reaches_its_socket_and_nothing_else(tier: Host) -> None:
    tier.start()
    restricted, agent = (TIER_USER, TIER_GROUP), (AGENT_USER, GROUP)
    assert tier.get(restricted, "restricted-token", tier.tier_dir) == [200, {"groups": []}]
    status, answer = tier.get(restricted, "restricted-token", tier.tier_dir, "/v0/trust/rules")
    assert (status, answer["code"]) == (403, "human_only")
    # Another token doesn't help it there.
    for token in ("api-token", "human-token"):
        status, answer = tier.get(restricted, token, tier.tier_dir)
        assert (status, answer["code"]) == (403, "peer_refused"), token

    # The system keeps the two agents out of each other's directories.
    assert tier.get(restricted, "api-token", tier.agent_dir) == ["denied", None]
    assert tier.get(agent, "restricted-token", tier.tier_dir) == ["denied", None]
    # Every file there is: this process is root and sees them all.
    dirs = (tier.data, tier.agent_dir, tier.tier_dir)
    files = [str(p) for d in dirs for p in d.iterdir() if p.is_file()]
    for who, own in ((restricted, tier.tier_dir), (agent, tier.agent_dir)):
        assert run_as(*who, READER, *files) == [f for f in files if Path(f).parent == own]
    assert (tier.tier_dir / "restricted-token").exists()
    assert (tier.agent_dir / "api-token").exists()
    tier.stop()


def test_the_wrong_group_gets_nobody_onto_the_other_socket(tier: Host) -> None:
    """A user added to the other group by mistake gets as far as the socket:
    there the daemon refuses them by who they are, whatever the token."""
    tier.start()
    wrong = [
        # The restricted agent and a stranger on the agents' socket.
        ((TIER_USER, GROUP), tier.agent_dir),
        ((STRANGER, GROUP), tier.agent_dir),
        # The agent, a stranger and the daemon's own user on the tier's.
        ((AGENT_USER, TIER_GROUP), tier.tier_dir),
        ((STRANGER, TIER_GROUP), tier.tier_dir),
        ((DAEMON_USER, TIER_GROUP), tier.tier_dir),
    ]
    tokens = ("api-token", "restricted-token", "human-token")
    for who, at in wrong:
        for token in tokens:
            assert tier.get(who, token, at)[0] in (403, "closed"), (who, token)
    # The agents' socket doesn't take the tier's token from the agent either.
    status, answer = tier.ask(AGENT_USER, "restricted-token", "GET", "/v0/groups")
    assert (status, answer["code"]) == (403, "peer_refused")

    # By who they are: before any token was looked at.
    events = [json.loads(line) for line in tier.stop().splitlines() if line.startswith("{")]
    refused = [(e["uid"], e["restricted"]) for e in events if e["event"] == "api_peer_refused"]
    assert refused == [(uid, at == tier.tier_dir) for (uid, _), at in wrong for _ in tokens]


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
