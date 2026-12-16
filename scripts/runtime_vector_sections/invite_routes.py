"""Vectors of the runtime-invite-routes.json file: what the local API's invite
routes take from a request and what they refuse, as the Python server's
handlers answer them (``_create_invite``, ``_revoke``, ``_inspect`` and ``_accept`` in
``agentconnect.runtime.api``), for the node's invite routes
(``runtime/src/node/api/invites.rs``).

``cases``: each a route, the token scope it was called with (``human`` or
``agent``), its path parameter and its JSON body, with either the call the
handler made (the engine's for the human's replica or ``--pinned-only``
invite, the agent's API otherwise, even for the human: its name and every
argument) or the refusal it answered (status, code and message). The calls
only record: what creating, revoking and inspecting then do is the invite
vectors' (``runtime-group-invite-api.json``).
"""

import asyncio
import types
from typing import Any

from agentconnect.runtime.api import SCOPE, ApiError, ApiServer

FILE = "runtime-invite-routes.json"

GROUP = "g0"
INVITE = "inv0"
URL = "https://relay.example.org/i/abc#v=0&s=xyz"


def _recorder(calls: list[Any]) -> Any:
    """The engine and the agent's API, each call recorded."""

    def record(name: str) -> Any:
        async def call(*args: Any, **kw: Any) -> Any:
            calls.append({"call": name, "args": list(args), "kw": dict(sorted(kw.items()))})
            return {"called": name}

        return call

    daemon = types.SimpleNamespace(
        create_invite=record("create_invite"), accept_invite=record("rejoin")
    )
    agent = types.SimpleNamespace(
        create_invite=record("agent_create_invite"),
        revoke_invite=record("revoke_invite"),
        inspect_invite=record("inspect_invite"),
        accept_invite=record("accept_invite"),
    )
    return types.SimpleNamespace(daemon=daemon, agent=agent)


HANDLERS = {
    "create": "_create_invite",
    "revoke": "_revoke",
    "inspect": "_inspect",
    "accept": "_accept",
}
PARAMS = {
    "create": {"gid": GROUP},
    "revoke": {"invite_id": INVITE},
    "inspect": {},
    "accept": {},
}

ACCEPT_BODIES: list[dict[str, Any]] = [
    {"url": URL},
    {"url": URL, "display_name": "Jo"},
    {"url": URL, "display_name": ""},
    {"url": URL, "display_name": None},
    {"url": URL, "display_name": 3},
    {"url": URL, "rejoin": GROUP},
    {"url": URL, "rejoin": GROUP, "display_name": "Jo"},
    {"url": URL, "rejoin": None},
    {"url": URL, "rejoin": 7},
    {"url": URL, "rejoin": ""},
    {"url": URL, "rejoin": 7, "display_name": 3},
    {"url": 3, "rejoin": GROUP},
    {"url": None},
    {},
    {"display_name": "Jo"},
]


def _run(route: str, scope: str, body: dict[str, Any]) -> dict[str, Any]:
    calls: list[Any] = []
    parts = _recorder(calls)
    server = object.__new__(ApiServer)
    server.daemon = parts.daemon
    server.agent = parts.agent
    handler = getattr(server, HANDLERS[route])
    out: dict[str, Any] = {"route": route, "scope": scope, "params": PARAMS[route], "body": body}
    try:
        asyncio.run(handler({SCOPE: scope, **PARAMS[route]}, body))
    except ApiError as e:
        out["error"] = {"status": e.status, "code": e.code, "message": str(e)}
    out["calls"] = calls
    return out


def _create_bodies() -> list[dict[str, Any]]:
    flags = ("pinned_only", "no_fallback", "or_introduced")
    bodies: list[dict[str, Any]] = [
        {},
        {"ttl_secs": 600, "max_uses": 5, "inviter_name": "Ann"},
        {"inviter_name": None},
        {"inviter_name": 7},
        {"inviter_name": ""},
        {"ttl_secs": "600"},
        {"ttl_secs": 1.5},
        {"ttl_secs": True},
        {"ttl_secs": None},
        {"ttl_secs": -1},
        {"ttl_secs": 0},
        {"ttl_secs": 2**63 - 1},
        {"ttl_secs": 2**63},
        {"ttl_secs": 1},
        {"ttl_secs": 604_800},
        {"ttl_secs": 604_801},
        {"max_uses": False},
        {"max_uses": []},
        {"max_uses": -3},
        {"replica": True},
        {"replica": False},
        {"replica": 1},
        {"replica": None},
        {"replica": True, "instance": "00112233445566aa"},
        {"replica": True, "instance": None},
        {"replica": True, "instance": 5},
        {"instance": "00112233445566aa"},
        {"replica": False, "instance": "00112233445566aa"},
        {"replica": True, "ttl_secs": 60, "max_uses": 2, "inviter_name": "R"},
        {"replica": True, "ttl_secs": "x"},
        {"replica": True, "pinned_only": True},
        {"pinned_only": True, "no_fallback": "yes"},
        {"pinned_only": True, "max_uses": "1"},
        {"replica": "yes", "pinned_only": True},
        {"extra": 1, "ttl_secs": 30},
    ]
    for flag in flags:
        bodies.append({flag: True})
        bodies.append({flag: False})
        bodies.append({flag: 1})
        bodies.append({flag: None})
    bodies.append(dict.fromkeys(flags, True) | {"ttl_secs": 120, "max_uses": 3})
    return bodies


def _cases() -> list[tuple[str, str, dict[str, Any]]]:
    cases: list[tuple[str, str, dict[str, Any]]] = []
    for scope in ("human", "agent"):
        cases += [("create", scope, b) for b in _create_bodies()]
        cases += [
            ("revoke", scope, {}),
            ("revoke", scope, {"ignored": True}),
            ("inspect", scope, {"url": URL}),
            ("inspect", scope, {"url": ""}),
            ("inspect", scope, {}),
            ("inspect", scope, {"url": None}),
            ("inspect", scope, {"url": 3}),
            ("inspect", scope, {"url": [URL]}),
        ]
        cases += [("accept", scope, b) for b in ACCEPT_BODIES]
    return cases


def vectors(_gen: Any) -> dict[str, Any]:
    return {
        "about": (
            "What the local API's invite routes take from a request and what they refuse, "
            "for each token scope, as the Python server's handlers answer them."
        ),
        "cases": [_run(route, scope, body) for route, scope, body in _cases()],
    }
