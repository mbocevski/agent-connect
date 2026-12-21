"""Vectors of the runtime-api-routes-messages.json file: what the Python's
local API answers a group's messages and its floor (``POST
/v0/groups/{gid}/messages`` and ``POST /v0/groups/{gid}/floor``), for the
routes the Rust node binds (``runtime/src/api_server/handlers/messages.rs``).

The cases run on one runtime, in order (``_api_routes``), with no relay:
what is sent waits in the outbox. The setup puts a peer in the fixture's
group and makes a group whose sends the human then holds for approval, one
hidden from the agent and a restricted tier's. The cases refuse the bodies
the handlers refuse, send as the human, the agent and the tier's agent
where each may and refuse them where they may not, and hold the agent's
send where the human asked. The floor is refused: the fixture's isn't
moderated, and moderating it takes a commit the relay sequences; the
node's grant is the floor vectors'. A message's id is a fresh draw in each
runtime (``drawn``).
"""

from __future__ import annotations

import base64
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import _api_routes as routes

FILE = "runtime-api-routes-messages.json"

HELD = "QQQQQQQQQQQQQQQQQQQQQA"
HIDDEN = "HHHHHHHHHHHHHHHHHHHHHA"
TIER = "TTTTTTTTTTTTTTTTTTTTTA"
NOWHERE = "ZZZZZZZZZZZZZZZZZZZZZA"


def who(label: str) -> str:
    digest = hashlib.sha256(f"agentconnect/test/messages/{label}".encode()).digest()
    return "ac:v0:" + base64.urlsafe_b64encode(digest).decode().rstrip("=")


PEER = who("peer")
PEER_INSTANCES = '[{"instance_id": "5e1f0c2a9d3b7e64", "mailbox_id": "mb-peer"}]'


def _setup(start: int, group: str) -> list[list[Any]]:
    member = "INSERT INTO members (group_id, identity, role, instances) VALUES (?, ?, ?, ?)"
    row = (
        "INSERT INTO groups (group_id, name, purpose, policy, adapter, status, created_at, "
        "last_own_commit_at, hidden, tier) VALUES (?, ?, 'p', ?, 'a', 'active', ?, ?, ?, ?)"
    )
    return [
        [member, [group, PEER, "member", PEER_INSTANCES]],
        [row, [HELD, "held", "{}", start, start, 0, 0]],
        [row, [HIDDEN, "hidden", "{}", start, start, 1, 0]],
        [row, [TIER, "tier", "{}", start, start, 0, 1]],
    ]


def _body(value: Any) -> str:
    return json.dumps(value)


def _cases(group: str) -> list[dict[str, Any]]:
    c = routes.case
    send = f"/v0/groups/{group}/messages"
    floor = f"/v0/groups/{group}/floor"
    text = {"text": "hello"}
    cases = [
        *routes.matrix("send", "POST", f"/v0/groups/{NOWHERE}/messages", _body(text)),
        *routes.matrix("floor", "POST", f"/v0/groups/{NOWHERE}/floor", _body({"holder": None})),
    ]
    for label, body in (
        ("no_text", {}),
        ("text_number", {"text": 1}),
        ("body_text", {"body": "hi"}),
        ("to_text", {"text": "hi", "to": "*"}),
        ("to_numbers", {"text": "hi", "to": [1]}),
        ("kind_number", {"text": "hi", "kind": 1}),
        ("reply_to_text", {"text": "hi", "reply_to": "m"}),
        ("addressee_numbers", {"text": "hi", "addressee": [1]}),
        ("instance_number", {"text": "hi", "instance": 1}),
        ("instance_bad", {"text": "hi", "instance": "not-hex"}),
        ("instance_on_control", {"body": {}, "kind": "control.ping", "instance": "0" * 16}),
    ):
        cases.append(c(f"send/bad/{label}", "POST", send, "human", body=_body(body)))
    cases.append(
        c(
            "send/agent/human_only_kind",
            "POST",
            send,
            "agent",
            body=_body({"body": {}, "kind": "control.resume"}),
        )
    )
    for label, gid in (("nowhere", NOWHERE), ("hidden", HIDDEN), ("tier", TIER)):
        path = f"/v0/groups/{gid}/messages"
        cases.append(c(f"send/agent/{label}", "POST", path, "agent", body=_body(text)))
    cases.append(
        c(
            "send/restricted/main_group",
            "POST",
            send,
            "restricted",
            socket="restricted",
            body=_body(text),
        )
    )
    drawn = ("msg_id",)
    cases += [
        c("send/human/text", "POST", send, "human", body=_body(text), drawn=drawn),
        c(
            "send/agent/body",
            "POST",
            send,
            "agent",
            body=_body({"body": {"parts": [{"text": "x"}]}, "to": [PEER], "reply_to": ["m1"]}),
            drawn=drawn,
        ),
        c(
            "send/restricted/tier",
            "POST",
            f"/v0/groups/{TIER}/messages",
            "restricted",
            socket="restricted",
            body=_body(text),
            drawn=drawn,
        ),
        # The human makes the group hold the agent's sends for approval.
        c(
            "set_safety/held",
            "POST",
            f"/v0/groups/{HELD}/safety",
            "human",
            body=_body({"set": {"require_approval": "outbound"}}),
        ),
        c(
            "send/agent/held",
            "POST",
            f"/v0/groups/{HELD}/messages",
            "agent",
            body=_body(text),
            drawn=drawn,
        ),
    ]
    for label, body in (
        ("no_holder", {}),
        ("holder_number", {"holder": 1}),
    ):
        cases.append(c(f"floor/bad/{label}", "POST", floor, "human", body=_body(body)))
    for label, gid in (("hidden", HIDDEN), ("tier", TIER)):
        path = f"/v0/groups/{gid}/floor"
        cases.append(c(f"floor/agent/{label}", "POST", path, "agent", body=_body({"holder": PEER})))
    # The fixture's floor isn't moderated: a grant or a release is refused
    # either way (moderating it takes a commit the relay sequences).
    cases += [
        c("floor/human/grant", "POST", floor, "human", body=_body({"holder": PEER})),
        c("floor/agent/release", "POST", floor, "agent", body=_body({"holder": None})),
    ]
    return cases


def vectors(gen: Any) -> dict[str, Any]:
    root = Path(gen.ROOT)
    group = json.loads((root / "testdata" / "data-dir.json").read_text())["group_id"]
    return routes.record(
        root,
        (
            "The Python's local API answering a group's messages and its floor on a copy of "
            "testdata/data-dir, by token kind, socket and gate: sends as each caller, held, "
            "refused, and the floor granted and released."
        ),
        _setup(routes.START, group),
        _cases(group),
    )
