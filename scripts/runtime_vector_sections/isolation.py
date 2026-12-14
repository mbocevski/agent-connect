"""Vectors of the runtime-isolation.json file: what the separate-OS-user
mode's gate (``agentconnect.isolation``) answers, for the Rust gate
(``runtime/src/isolation.rs``, ``runtime/tests/isolation_vectors.rs``).

``admit``: ``PeerGate.admit`` over a matrix of the mode on or off, the main
or the restricted socket, sets of users (some overlapping, which the
constructor doesn't refuse) and peers (each user, an unknown one, one whose
credentials can't be read): whether it is admitted, then ``peer_uid``,
``human_allowed`` and ``restricted_allowed`` on that connection, and the
events ``admit`` logged.

``checks``: the file-system checks (``check_private``, ``check_data_dir``,
``check_agent_dir``, ``check_parents``, ``_inside``) on directory layouts
built in a fresh temporary directory, the root: whether each passes, its
message, and the modes it leaves. ``configs``: ``PeerGate.from_config`` on
config tables over such layouts: its refusal, or the restricted tier's
socket. Paths are written relative to ``{root}``; in messages the root is
``<root>``, the daemon's user's UID ``<euid>``, another user's ``<other>``,
the root's group ``<gid>`` and a group nobody here has ``<nogid>``, so the
file is the same on every machine. Every directory above the root must
pass ``check_parents`` for the daemon's own user (as ``/tmp`` and
``/dev/shm`` do).
"""

import contextvars
import os
import tempfile
from pathlib import Path
from typing import Any

from agentconnect import isolation
from agentconnect.config import ConfigError, config_from_tables
from agentconnect.isolation import (
    IsolationError,
    PeerCred,
    PeerGate,
    check_agent_dir,
    check_data_dir,
    check_parents,
    check_private,
)
from agentconnect.runtime.api import RESTRICTED_SOCKET

FILE = "runtime-isolation.json"

# A user nobody configures, and the pid each peer reports.
_UNKNOWN = 4242
_PID = 7000
# An unreadable peer.
_NONE = "unreadable"

_SETS: list[dict[str, Any]] = [
    {"runtime": 1000, "agents": [1001, 1002], "humans": [1003], "restricted": [1004]},
    {"runtime": 1000, "agents": [], "humans": [], "restricted": []},
    # Overlaps the config refuses, but the gate's set logic still decides.
    {"runtime": 1000, "agents": [1001], "humans": [1000, 1001], "restricted": [1001, 1003]},
]
_PEERS: list[Any] = [_NONE, 1000, 1001, 1002, 1003, 1004, _UNKNOWN]


class _Log:
    def __init__(self) -> None:
        self.events: list[dict[str, Any]] = []

    def _record(self, level: str, event: str, **fields: Any) -> None:
        self.events.append({"level": level, "event": event, "fields": fields})

    def warning(self, event: str, **fields: Any) -> None:
        self._record("warning", event, **fields)

    def info(self, event: str, **fields: Any) -> None:
        self._record("info", event, **fields)


class _Transport:
    def __init__(self, sock: Any) -> None:
        self._sock = sock

    def get_extra_info(self, name: str, default: Any = None) -> Any:
        return self._sock if name == "socket" else default


def _admit_case(enabled: bool, sets: int, restricted: bool, peer: Any) -> dict[str, Any]:
    s = _SETS[sets]

    def credentials(sock: Any) -> PeerCred:
        return PeerCred(uid=sock, gid=sock, pid=_PID + sock)

    gate = (
        PeerGate(
            enabled=True,
            runtime_uid=s["runtime"],
            agent_uids=s["agents"],
            human_uids=s["humans"],
            restricted_uids=s["restricted"],
            credentials=credentials,
        )
        if enabled
        else PeerGate()
    )
    log = _Log()

    def run() -> dict[str, Any]:
        saved = isolation.LOG
        isolation.LOG = log
        try:
            admitted = gate.admit(
                _Transport(None if peer == _NONE else peer), restricted=restricted
            )
            events = list(log.events)
            if not admitted:
                return {"admitted": False, "log": events}
            return {
                "admitted": True,
                "peer_uid": gate.peer_uid(),
                "human_allowed": gate.human_allowed(),
                "restricted_allowed": gate.restricted_allowed(),
                "log": events,
            }
        finally:
            isolation.LOG = saved

    out = contextvars.copy_context().run(run)
    return {"enabled": enabled, "sets": sets, "restricted": restricted, "peer": peer, **out}


def _admit() -> list[dict[str, Any]]:
    return [
        _admit_case(enabled, sets, restricted, peer)
        for enabled in (False, True)
        for sets in range(len(_SETS) if enabled else 1)
        for restricted in (False, True)
        for peer in _PEERS
    ]


# -- the file-system checks ---------------------------------------------------------

# A layout: [path, kind, mode] or [path, "link", target]. Modes are set
# after everything is made, the deepest first.
_D, _F, _L = "dir", "file", "link"

_CHECKS: list[dict[str, Any]] = [
    # check_private
    {"name": "private_missing", "layout": [], "call": ["private_dir", "{root}/x", "self"]},
    {
        "name": "private_dir",
        "layout": [["x", _D, 0o700]],
        "call": ["private_dir", "{root}/x", "self"],
    },
    {
        "name": "private_dir_group",
        "layout": [["x", _D, 0o750]],
        "call": ["private_dir", "{root}/x", "self"],
    },
    {
        "name": "private_dir_other",
        "layout": [["x", _D, 0o701]],
        "call": ["private_dir", "{root}/x", "self"],
    },
    {
        "name": "private_dir_owner",
        "layout": [["x", _D, 0o700]],
        "call": ["private_dir", "{root}/x", "other"],
    },
    {
        "name": "private_dir_is_file",
        "layout": [["x", _F, 0o600]],
        "call": ["private_dir", "{root}/x", "self"],
    },
    {
        "name": "private_dir_is_link",
        "layout": [["d", _D, 0o700], ["x", _L, "d"]],
        "call": ["private_dir", "{root}/x", "self"],
    },
    {
        "name": "private_file",
        "layout": [["f", _F, 0o600]],
        "call": ["private_file", "{root}/f", "self"],
    },
    {
        "name": "private_file_group",
        "layout": [["f", _F, 0o640]],
        "call": ["private_file", "{root}/f", "self"],
    },
    {
        "name": "private_file_setuid",
        "layout": [["f", _F, 0o4600]],
        "call": ["private_file", "{root}/f", "self"],
    },
    {
        "name": "private_file_owner",
        "layout": [["f", _F, 0o600]],
        "call": ["private_file", "{root}/f", "other"],
    },
    {
        "name": "private_file_is_dir",
        "layout": [["f", _D, 0o700]],
        "call": ["private_file", "{root}/f", "self"],
    },
    {
        "name": "private_file_is_link",
        "layout": [["g", _F, 0o600], ["f", _L, "g"]],
        "call": ["private_file", "{root}/f", "self"],
    },
    {
        "name": "private_not_a_dir_above",
        "layout": [["f", _F, 0o600]],
        "call": ["private_file", "{root}/f/x", "self"],
    },
    # check_data_dir
    {"name": "data_missing", "layout": [], "call": ["data_dir", "{root}/data", "self"]},
    {"name": "data_missing_deeper", "layout": [], "call": ["data_dir", "{root}/a/b/data", "self"]},
    {
        "name": "data_ok",
        "layout": [
            ["data", _D, 0o700],
            ["data/api-token", _F, 0o600],
            ["data/human-token", _F, 0o600],
            ["data/other", _F, 0o644],
        ],
        "call": ["data_dir", "{root}/data", "self"],
    },
    {
        "name": "data_dir_loose",
        "layout": [["data", _D, 0o750]],
        "call": ["data_dir", "{root}/data", "self"],
    },
    {
        "name": "data_token_loose",
        "layout": [
            ["data", _D, 0o700],
            ["data/api-token", _F, 0o600],
            ["data/webhook-secret", _F, 0o644],
        ],
        "call": ["data_dir", "{root}/data", "self"],
    },
    {
        "name": "data_restricted_token_link",
        "layout": [["data", _D, 0o700], ["t", _F, 0o600], ["data/restricted-token", _L, "../t"]],
        "call": ["data_dir", "{root}/data", "self"],
    },
    {
        "name": "data_last_private_file",
        "layout": [["data", _D, 0o700], ["data/restricted-webhook-secret", _F, 0o660]],
        "call": ["data_dir", "{root}/data", "self"],
    },
    {
        "name": "data_owner",
        "layout": [["data", _D, 0o700]],
        "call": ["data_dir", "{root}/data", "other"],
    },
    {
        "name": "data_under_group_writable",
        "layout": [["p", _D, 0o770], ["p/data", _D, 0o700]],
        "call": ["data_dir", "{root}/p/data", "self"],
    },
    {
        "name": "data_missing_under_group_writable",
        "layout": [["p", _D, 0o775]],
        "call": ["data_dir", "{root}/p/q/data", "self"],
    },
    # check_agent_dir
    {
        "name": "agent_created",
        "layout": [],
        "call": ["agent_dir", "{root}/agent", "self", "gid"],
        "after": ["agent"],
    },
    {
        "name": "agent_parent_missing",
        "layout": [],
        "call": ["agent_dir", "{root}/no/agent", "self", "gid"],
    },
    {
        "name": "agent_0750",
        "layout": [["agent", _D, 0o750]],
        "call": ["agent_dir", "{root}/agent", "self", "gid"],
    },
    {
        "name": "agent_0710",
        "layout": [["agent", _D, 0o710]],
        "call": ["agent_dir", "{root}/agent", "self", "gid"],
    },
    {
        "name": "agent_0700",
        "layout": [["agent", _D, 0o700]],
        "call": ["agent_dir", "{root}/agent", "self", "gid"],
    },
    {
        "name": "agent_0770",
        "layout": [["agent", _D, 0o770]],
        "call": ["agent_dir", "{root}/agent", "self", "gid"],
    },
    {
        "name": "agent_0751",
        "layout": [["agent", _D, 0o751]],
        "call": ["agent_dir", "{root}/agent", "self", "gid"],
    },
    {
        "name": "agent_0754",
        "layout": [["agent", _D, 0o754]],
        "call": ["agent_dir", "{root}/agent", "self", "gid"],
    },
    {
        "name": "agent_sticky_0750",
        "layout": [["agent", _D, 0o1750]],
        "call": ["agent_dir", "{root}/agent", "self", "gid"],
    },
    {
        "name": "agent_file",
        "layout": [["agent", _F, 0o640]],
        "call": ["agent_dir", "{root}/agent", "self", "gid"],
    },
    {
        "name": "agent_link",
        "layout": [["d", _D, 0o750], ["agent", _L, "d"]],
        "call": ["agent_dir", "{root}/agent", "self", "gid"],
    },
    {
        "name": "agent_owner",
        "layout": [["agent", _D, 0o750]],
        "call": ["agent_dir", "{root}/agent", "other", "gid"],
    },
    {
        "name": "agent_group",
        "layout": [["agent", _D, 0o750]],
        "call": ["agent_dir", "{root}/agent", "self", "nogid"],
    },
    {
        "name": "agent_under_group_writable",
        "layout": [["p", _D, 0o770], ["p/agent", _D, 0o750]],
        "call": ["agent_dir", "{root}/p/agent", "self", "gid"],
    },
    # check_parents
    {
        "name": "parents_ok",
        "layout": [["a", _D, 0o755], ["a/b", _D, 0o700]],
        "call": ["parents", "{root}/a/b/x", "self", False],
    },
    {"name": "parents_of_root_itself", "layout": [], "call": ["parents", "{root}", "self", False]},
    {
        "name": "parents_group_writable",
        "layout": [["a", _D, 0o775], ["a/b", _D, 0o700]],
        "call": ["parents", "{root}/a/b/x", "self", False],
    },
    {
        "name": "parents_other_writable",
        "layout": [["a", _D, 0o757]],
        "call": ["parents", "{root}/a/x", "self", False],
    },
    {
        "name": "parents_sticky",
        "layout": [["a", _D, 0o1777], ["a/b", _D, 0o700]],
        "call": ["parents", "{root}/a/b/x", "self", False],
    },
    {
        "name": "parents_last_writable",
        "layout": [["a", _D, 0o700], ["a/b", _D, 0o770]],
        "call": ["parents", "{root}/a/b/x", "self", False],
    },
    {
        "name": "parents_missing",
        "layout": [["a", _D, 0o700]],
        "call": ["parents", "{root}/a/b/c/x", "self", False],
    },
    {
        "name": "parents_missing_ok",
        "layout": [["a", _D, 0o700]],
        "call": ["parents", "{root}/a/b/c/x", "self", True],
    },
    {
        "name": "parents_file_on_the_way",
        "layout": [["f", _F, 0o600]],
        "call": ["parents", "{root}/f/b/x", "self", False],
    },
    {
        "name": "parents_file_last",
        "layout": [["f", _F, 0o600]],
        "call": ["parents", "{root}/f/x", "self", False],
    },
    {
        "name": "parents_file_last_writable",
        "layout": [["f", _F, 0o666]],
        "call": ["parents", "{root}/f/x", "self", False],
    },
    {
        "name": "parents_link_ok",
        "layout": [["d", _D, 0o700], ["l", _L, "d"]],
        "call": ["parents", "{root}/l/x", "self", False],
    },
    {
        "name": "parents_link_to_writable",
        "layout": [["w", _D, 0o770], ["w/d", _D, 0o700], ["l", _L, "w/d"]],
        "call": ["parents", "{root}/l/x", "self", False],
    },
    {
        "name": "parents_link_in_writable_dir",
        "layout": [["w", _D, 0o777], ["d", _D, 0o700], ["w/l", _L, "../d"]],
        "call": ["parents", "{root}/w/l/x", "self", False],
    },
    {
        "name": "parents_link_absolute",
        "layout": [["d", _D, 0o700], ["l", _L, "{root}/d"]],
        "call": ["parents", "{root}/l/x", "self", False],
    },
    {
        "name": "parents_link_absolute_writable",
        "layout": [["w", _D, 0o2770], ["l", _L, "{root}/w"]],
        "call": ["parents", "{root}/l/x", "self", False],
    },
    {
        "name": "parents_link_chain",
        "layout": [["d", _D, 0o700], ["l1", _L, "l2"], ["l2", _L, "l3"], ["l3", _L, "d"]],
        "call": ["parents", "{root}/l1/x", "self", False],
    },
    {
        "name": "parents_link_loop",
        "layout": [["a", _L, "b"], ["b", _L, "a"]],
        "call": ["parents", "{root}/a/x", "self", False],
    },
    {
        "name": "parents_link_self",
        "layout": [["a", _L, "a"]],
        "call": ["parents", "{root}/a/x", "self", True],
    },
    {
        "name": "parents_dangling",
        "layout": [["l", _L, "nowhere"]],
        "call": ["parents", "{root}/l/x", "self", False],
    },
    {
        "name": "parents_dangling_ok",
        "layout": [["l", _L, "nowhere/deeper"]],
        "call": ["parents", "{root}/l/x", "self", True],
    },
    {
        "name": "parents_dangling_then_more",
        "layout": [["l", _L, "nowhere"]],
        "call": ["parents", "{root}/l/y/x", "self", True],
    },
    {
        "name": "parents_dotdot",
        "layout": [["a", _D, 0o700], ["b", _D, 0o770], ["c", _D, 0o700]],
        "call": ["parents", "{root}/a/../c/x", "self", False],
    },
    {
        "name": "parents_dotdot_through_writable",
        "layout": [["b", _D, 0o770], ["b/in", _D, 0o700], ["c", _D, 0o700]],
        "call": ["parents", "{root}/b/in/../../c/x", "self", False],
    },
    {
        "name": "parents_dot",
        "layout": [["a", _D, 0o700]],
        "call": ["parents", "{root}/./a/./x", "self", False],
    },
    {
        "name": "parents_link_dotdot_out_of_link",
        "layout": [["w", _D, 0o770], ["w/d", _D, 0o700], ["w/d/e", _D, 0o700], ["l", _L, "w/d/e"]],
        "call": ["parents", "{root}/l/../x", "self", False],
    },
    {
        "name": "parents_link_relative_dotdot",
        "layout": [["d", _D, 0o700], ["d/e", _D, 0o700], ["s", _D, 0o700], ["s/l", _L, "../d/e"]],
        "call": ["parents", "{root}/s/l/x", "self", False],
    },
    {
        "name": "parents_unsearchable",
        "layout": [["a", _D, 0o600], ["a/b", _D, 0o700]],
        "call": ["parents", "{root}/a/b/x", "self", False],
    },
    # _inside
    {
        "name": "inside_same",
        "layout": [["a", _D, 0o700]],
        "call": ["inside", "{root}/a", "{root}/a"],
    },
    {
        "name": "inside_child",
        "layout": [["a", _D, 0o700], ["a/b", _D, 0o700]],
        "call": ["inside", "{root}/a/b", "{root}/a"],
    },
    {
        "name": "inside_parent",
        "layout": [["a", _D, 0o700], ["a/b", _D, 0o700]],
        "call": ["inside", "{root}/a", "{root}/a/b"],
    },
    {
        "name": "inside_apart",
        "layout": [["a", _D, 0o700], ["b", _D, 0o700]],
        "call": ["inside", "{root}/a", "{root}/b"],
    },
    {
        "name": "inside_prefix_only",
        "layout": [["a", _D, 0o700], ["ab", _D, 0o700]],
        "call": ["inside", "{root}/ab", "{root}/a"],
    },
    {"name": "inside_missing", "layout": [], "call": ["inside", "{root}/x/y", "{root}/x"]},
    {
        "name": "inside_dotdot",
        "layout": [["a", _D, 0o700]],
        "call": ["inside", "{root}/a/../b", "{root}/b/c"],
    },
    {
        "name": "inside_dotdot_missing",
        "layout": [],
        "call": ["inside", "{root}/n/../../b", "{root}/b"],
    },
    {
        "name": "inside_through_link",
        "layout": [["d", _D, 0o700], ["l", _L, "d"]],
        "call": ["inside", "{root}/l/x", "{root}/d"],
    },
    {
        "name": "inside_link_absolute",
        "layout": [["d", _D, 0o700], ["l", _L, "{root}/d/e"]],
        "call": ["inside", "{root}/l", "{root}/d"],
    },
    {
        "name": "inside_link_dotdot",
        "layout": [["d", _D, 0o700], ["d/e", _D, 0o700], ["l", _L, "d/e"]],
        "call": ["inside", "{root}/l/..", "{root}/d/x"],
    },
    {
        "name": "inside_file_on_the_way",
        "layout": [["f", _F, 0o600]],
        "call": ["inside", "{root}/f/x", "{root}/f"],
    },
    {"name": "inside_double_slash", "layout": [], "call": ["inside", "{root}//a//", "{root}/a/b"]},
]


def _ids(root: Path) -> dict[str, int]:
    st = root.stat()
    euid = os.geteuid()
    gids = {os.getegid(), st.st_gid, *os.getgroups()}
    nogid = max(gids) + 1000
    return {"self": euid, "other": euid + 1, "gid": st.st_gid, "nogid": nogid}


def _sub(value: Any, root: Path, ids: dict[str, int]) -> Any:
    if isinstance(value, str):
        out = value.replace("{root}", str(root))
        for name, n in ids.items():
            out = out.replace("{" + name + "}", str(n))
        return out
    if isinstance(value, list):
        return [_sub(v, root, ids) for v in value]
    if isinstance(value, dict):
        return {k: _sub(v, root, ids) for k, v in value.items()}
    return value


def _norm(text: str, root: Path, ids: dict[str, int]) -> str:
    """A message as the file holds it: the root, and the ids, by name."""
    for spelled in sorted({str(root), os.path.realpath(root)}, key=len, reverse=True):
        text = text.replace(spelled, "<root>")
    for label, word in (("self", "UID"), ("other", "UID"), ("gid", "GID"), ("nogid", "GID")):
        name = "euid" if label == "self" else label
        text = text.replace(f"{word} {ids[label]}", f"{word} <{name}>")
    return text


def _build(root: Path, layout: list[list[Any]], ids: dict[str, int]) -> None:
    for path, kind, arg in layout:
        at = root / path
        if kind == _D:
            at.mkdir(mode=0o700)
        elif kind == _F:
            at.write_bytes(b"")
        else:
            at.symlink_to(_sub(arg, root, ids))
    for path, kind, arg in sorted(layout, key=lambda e: e[0].count("/"), reverse=True):
        if kind != _L:
            (root / path).chmod(arg)


def _unbuild(root: Path) -> None:
    """Let the temporary directory's cleanup into every directory."""
    for dirpath, dirnames, _ in os.walk(root):
        for d in dirnames:
            p = Path(dirpath) / d
            if not p.is_symlink():
                p.chmod(0o700)


def _call(call: list[Any], root: Path, ids: dict[str, int]) -> Any:
    kind, *args = _sub(call, root, ids)
    if kind == "inside":
        return isolation._inside(Path(args[0]), Path(args[1]))
    path, who = Path(args[0]), ids[args[1]]
    if kind == "private_dir":
        return check_private(path, who, directory=True)
    if kind == "private_file":
        return check_private(path, who, directory=False)
    if kind == "data_dir":
        return check_data_dir(path, who)
    if kind == "agent_dir":
        return check_agent_dir(path, who, ids[args[2]])
    if kind == "parents":
        return check_parents(path, who, missing_ok=args[2])
    raise AssertionError(kind)


def _check_case(case: dict[str, Any]) -> dict[str, Any]:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        ids = _ids(root)
        _build(root, case["layout"], ids)
        try:
            try:
                answer = _call(case["call"], root, ids)
                result: dict[str, Any] = {"ok": answer if case["call"][0] == "inside" else True}
            except IsolationError as e:
                result = {"error": _norm(str(e), root, ids)}
            after = {}
            for path in case.get("after", []):
                st = (root / path).lstat()
                after[path] = {
                    "mode": st.st_mode & 0o7777,
                    "gid": "<gid>" if st.st_gid == ids["gid"] else st.st_gid,
                }
            if after:
                result["after"] = after
        finally:
            _unbuild(root)
    return {**case, **result}


# -- PeerGate.from_config -----------------------------------------------------------


def _iso(**more: Any) -> dict[str, Any]:
    return {
        "enabled": True,
        "agent_dir": "{root}/agent",
        "group": "{gid}",
        "agent_users": ["{other}"],
        **more,
    }


_GOOD = [["agent", _D, 0o750]]
_BOTH = [["agent", _D, 0o750], ["restricted", _D, 0o750]]

_CONFIGS: list[dict[str, Any]] = [
    {"name": "off", "tables": {"isolation": {"enabled": False}}, "euid": "self", "layout": []},
    {"name": "on", "tables": {"isolation": _iso()}, "euid": "self", "layout": _GOOD},
    {"name": "on_agent_dir_made", "tables": {"isolation": _iso()}, "euid": "self", "layout": []},
    {
        "name": "on_no_agents",
        "tables": {"isolation": _iso(agent_users=[])},
        "euid": "self",
        "layout": _GOOD,
    },
    {"name": "as_root", "tables": {"isolation": _iso()}, "euid": "root", "layout": _GOOD},
    {
        "name": "tcp",
        "tables": {"isolation": _iso(), "api": {"tcp_port": 7777}},
        "euid": "self",
        "layout": _GOOD,
    },
    {
        "name": "webhook_url",
        "tables": {"isolation": _iso(), "webhook": {"callback_url": "http://127.0.0.1:9/x"}},
        "euid": "self",
        "layout": _GOOD,
    },
    {
        "name": "webhook_socket",
        "tables": {
            "isolation": _iso(),
            "webhook": {"callback_url": "http://127.0.0.1/x", "callback_socket": "{root}/w.sock"},
        },
        "euid": "self",
        "layout": _GOOD,
    },
    {
        "name": "webhook_socket_no_agents",
        "tables": {
            "isolation": _iso(agent_users=[]),
            "webhook": {"callback_socket": "{root}/w.sock"},
        },
        "euid": "self",
        "layout": _GOOD,
    },
    {
        "name": "a2a_socket",
        "tables": {
            "isolation": _iso(),
            "a2a": {"local_agent_url": "http://127.0.0.1/", "local_agent_socket": "{root}/a.sock"},
        },
        "euid": "self",
        "layout": _GOOD,
    },
    {
        "name": "a2a_url",
        "tables": {"isolation": _iso(), "a2a": {"local_agent_url": "http://127.0.0.1:9/"}},
        "euid": "self",
        "layout": _GOOD,
    },
    {
        "name": "a2a_socket_no_agents",
        "tables": {
            "isolation": _iso(agent_users=[]),
            "a2a": {"local_agent_url": "http://127.0.0.1/", "local_agent_socket": "{root}/a.sock"},
        },
        "euid": "self",
        "layout": _GOOD,
    },
    {
        "name": "facade_port",
        "tables": {"isolation": _iso(), "a2a": {"facade_port": 8080}},
        "euid": "self",
        "layout": _GOOD,
    },
    {
        "name": "facade_socket_outside",
        "tables": {"isolation": _iso(), "a2a": {"facade_socket": "{root}/f.sock"}},
        "euid": "self",
        "layout": _GOOD,
    },
    {
        "name": "facade_socket_inside",
        "tables": {"isolation": _iso(), "a2a": {"facade_socket": "{root}/agent/f.sock"}},
        "euid": "self",
        "layout": _GOOD,
    },
    {
        "name": "agent_and_human",
        "tables": {"isolation": _iso(human_users=["{other}"])},
        "euid": "self",
        "layout": _GOOD,
    },
    {
        "name": "self_agent",
        "tables": {"isolation": _iso(agent_users=["{self}"])},
        "euid": "self",
        "layout": _GOOD,
    },
    {
        "name": "self_human",
        "tables": {"isolation": _iso(human_users=["{self}"])},
        "euid": "self",
        "layout": _GOOD,
    },
    {
        "name": "socket_too_long",
        "tables": {"isolation": _iso(), "api": {"socket": "/" + "d" * 110 + "/s.sock"}},
        "euid": "self",
        "layout": _GOOD,
    },
    {
        "name": "socket_outside",
        "tables": {"isolation": _iso(), "api": {"socket": "{root}/s.sock"}},
        "euid": "self",
        "layout": _GOOD,
    },
    {
        "name": "socket_inside",
        "tables": {"isolation": _iso(), "api": {"socket": "{root}/agent/s.sock"}},
        "euid": "self",
        "layout": _GOOD,
    },
    {
        "name": "agent_in_data",
        "tables": {"daemon": {"data_dir": "{root}/agent/data"}, "isolation": _iso()},
        "euid": "self",
        "layout": _GOOD,
    },
    {
        "name": "data_in_agent_via_link",
        "tables": {"daemon": {"data_dir": "{root}/l"}, "isolation": _iso()},
        "euid": "self",
        "layout": [["agent", _D, 0o750], ["l", _L, "agent"]],
    },
    {
        "name": "no_such_user",
        "tables": {"isolation": _iso(agent_users=["agentconnect-no-such-user"])},
        "euid": "self",
        "layout": _GOOD,
    },
    {
        "name": "no_such_human",
        "tables": {"isolation": _iso(human_users=["agentconnect-no-such-user"])},
        "euid": "self",
        "layout": _GOOD,
    },
    {
        "name": "no_such_group",
        "tables": {"isolation": _iso(group="agentconnect-no-such-group")},
        "euid": "self",
        "layout": _GOOD,
    },
    {
        "name": "restricted_agent",
        "tables": {
            "isolation": _iso(restricted_users=["{other}"], restricted_dir="{root}/restricted")
        },
        "euid": "self",
        "layout": _BOTH,
    },
    {
        "name": "restricted_human",
        "tables": {
            "isolation": _iso(
                agent_users=[],
                human_users=["9"],
                restricted_users=["9"],
                restricted_dir="{root}/restricted",
            )
        },
        "euid": "self",
        "layout": _BOTH,
    },
    {
        "name": "restricted_self",
        "tables": {
            "isolation": _iso(
                agent_users=[], restricted_users=["{self}"], restricted_dir="{root}/restricted"
            )
        },
        "euid": "self",
        "layout": _BOTH,
    },
    {
        "name": "restricted_link",
        "tables": {"isolation": _iso(restricted_users=["9"], restricted_dir="{root}/rl")},
        "euid": "self",
        "layout": [*_BOTH, ["rl", _L, "restricted"]],
    },
    {
        "name": "restricted_in_agent",
        "tables": {"isolation": _iso(restricted_users=["9"], restricted_dir="{root}/agent/r")},
        "euid": "self",
        "layout": _GOOD,
    },
    {
        "name": "restricted_is_agent_spelled_apart",
        "tables": {"isolation": _iso(restricted_users=["9"], restricted_dir="{root}/x/../agent")},
        "euid": "self",
        "layout": _GOOD,
    },
    {
        "name": "restricted_holds_agent",
        "tables": {
            "isolation": _iso(
                agent_dir="{root}/r/agent", restricted_users=["9"], restricted_dir="{root}/r"
            )
        },
        "euid": "self",
        "layout": [["r", _D, 0o750], ["r/agent", _D, 0o750]],
    },
    {
        "name": "restricted_same_group",
        "tables": {
            "isolation": _iso(
                restricted_users=["9"], restricted_dir="{root}/restricted", restricted_group="{gid}"
            )
        },
        "euid": "self",
        "layout": _BOTH,
    },
    {
        "name": "restricted_foreign_group",
        "tables": {
            "isolation": _iso(
                restricted_users=["9"],
                restricted_dir="{root}/restricted",
                restricted_group="{nogid}",
            )
        },
        "euid": "self",
        "layout": _BOTH,
    },
    {
        "name": "restricted_no_such_group",
        "tables": {
            "isolation": _iso(
                restricted_users=["9"],
                restricted_dir="{root}/restricted",
                restricted_group="agentconnect-no-such-group",
            )
        },
        "euid": "self",
        "layout": _BOTH,
    },
    {
        "name": "data_dir_loose",
        "tables": {"daemon": {"data_dir": "{root}/data"}, "isolation": _iso()},
        "euid": "self",
        "layout": [*_GOOD, ["data", _D, 0o755]],
    },
    {
        "name": "data_token_loose",
        "tables": {"daemon": {"data_dir": "{root}/data"}, "isolation": _iso()},
        "euid": "self",
        "layout": [*_GOOD, ["data", _D, 0o700], ["data/human-token", _F, 0o644]],
    },
    {
        "name": "agent_dir_loose",
        "tables": {"isolation": _iso()},
        "euid": "self",
        "layout": [["agent", _D, 0o755]],
    },
    {
        "name": "data_dir_owner",
        "tables": {"daemon": {"data_dir": "{root}/data"}, "isolation": _iso(agent_users=["9"])},
        "euid": "other",
        "layout": [*_GOOD, ["data", _D, 0o700]],
    },
]


def _config_case(case: dict[str, Any]) -> dict[str, Any]:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        ids = _ids(root)
        ids_root = {**ids, "root": 0}
        _build(root, case["layout"], ids)
        try:
            tables = _sub(case["tables"], root, ids)
            tables.setdefault("daemon", {}).setdefault("data_dir", str(root / "data"))
            try:
                cfg = config_from_tables(tables, False, root / "config.toml", {"HOME": str(root)})
                gate = PeerGate.from_config(cfg, euid=ids_root[case["euid"]])
                tier = None
                if gate.serves_restricted and gate.restricted_dir is not None:
                    tier = _norm(str(gate.restricted_dir / RESTRICTED_SOCKET), root, ids)
                result: dict[str, Any] = {"enabled": gate.enabled, "restricted_socket": tier}
            except (IsolationError, ConfigError) as e:
                result = {"error": _norm(str(e), root, ids)}
        finally:
            _unbuild(root)
    return {**case, **result}


def _root_ok() -> None:
    """Every directory above the root passes for the daemon's own user."""
    with tempfile.TemporaryDirectory() as tmp:
        check_parents(Path(tmp) / "x", os.geteuid())


def vectors(gen: Any) -> dict[str, Any]:
    del gen  # nothing random: every case is listed
    _root_ok()
    return {
        "about": (
            "The separate-OS-user mode's gate as agentconnect.isolation decides it: admit over "
            "the mode on or off, either socket, sets of users and every kind of peer, with "
            "peer_uid, human_allowed, restricted_allowed and the events logged; the "
            "file-system checks on layouts built under a temporary root; and "
            "PeerGate.from_config on config tables over such layouts. Paths are relative to "
            "{root}; messages name the root <root> and the ids <euid>, <other>, <gid>, <nogid>."
        ),
        "uid_sets": _SETS,
        "pid_base": _PID,
        "admit": _admit(),
        "checks": [_check_case(c) for c in _CHECKS],
        "configs": [_config_case(c) for c in _CONFIGS],
    }
