"""Vectors of the runtime-send-route.json file: what the send route
(``POST /v0/groups/{gid}/messages``) asks of the queue, the Python's own
``ApiServer._send`` and ``AgentApi.send`` over a stand-in engine that
records each ``queue_message`` call, for the node's route
(``runtime/src/node/api/send.rs``).

The queue's own checks and answers are pinned by the send vectors; these pin
the route layer: how the body's fields are read, the ``text`` shorthand,
which origin a caller sends as, the kinds reserved to the human and which
groups the agent and the restricted tier's agent may send to.

``cases``: the caller (``human``, ``agent`` or ``restricted``), the group's
flags (``shown``, ``hidden`` or ``tier``) and the request's body, and either
the ``queue_message`` call the engine got (``call``) or the refusal before
any (``error``: status and code). A shorthand's ``messageId`` is ``MSGID``.
"""

import asyncio
import random
import types
from typing import Any
from unittest import mock

FILE = "runtime-send-route.json"

GROUP = "g1"
MSG_ID = "MSGID"

_ABSENT = object()

# Each field's values: absent, a good one, and ones the route must refuse.
_FIELDS: dict[str, list[Any]] = {
    "text": [_ABSENT, "hello", "", 5, None, ["hi"]],
    "body": [
        _ABSENT,
        None,
        {"parts": [{"text": "hi"}]},
        {},
        "text",
        [1],
        5,
    ],
    "to": [_ABSENT, ["*"], ["ac:v0:a", "ac:v0:b"], [], "*", [1], None, ["*", 2]],
    "kind": [
        _ABSENT,
        "a2a.message",
        "control.resume",
        "control.pause",
        "a2a.task_status",
        5,
        None,
    ],
    "reply_to": [_ABSENT, None, ["m1"], [], "m1", [1]],
    "addressee": [_ABSENT, None, ["ac:v0:a"], [], "ac:v0:a", [None]],
    "instance": [_ABSENT, None, "0123456789abcdef", 7, ["x"]],
}


class _Engine:
    """A stand-in engine: the group's flags, and each queue_message
    recorded and answered ``queued``."""

    def __init__(self, flags: str, calls: list[dict[str, Any]]) -> None:
        self._flags = flags
        self._calls = calls

    def hidden_from_agent(self, group_id: str) -> bool:
        return group_id != GROUP or self._flags != "shown"

    def visible_to_restricted(self, group_id: str) -> bool:
        return group_id == GROUP and self._flags == "tier"

    def queue_message(self, group_id: str, body: dict[str, Any], **kw: Any) -> tuple[str, str]:
        self._calls.append({"group_id": group_id, "body": body, **kw})
        return "m-sent", "queued"

    def send_result(
        self, group_id: str, msg_id: str, status: str, kind: str, origin: str
    ) -> dict[str, Any]:
        del group_id, kind, origin
        return {"msg_id": msg_id, "status": status}


def _fixed_msg_id() -> str:
    """The text shorthand's ``messageId``: fixed, so a case says what was sent."""
    return MSG_ID


def _outcome(scope: str, flags: str, body: dict[str, Any]) -> dict[str, Any]:
    from agentconnect.runtime import agent as agent_module  # noqa: PLC0415
    from agentconnect.runtime.agent import AgentApi  # noqa: PLC0415
    from agentconnect.runtime.api import SCOPE, ApiServer  # noqa: PLC0415
    from agentconnect.runtime.engine import DaemonError  # noqa: PLC0415
    from agentconnect.runtime.errors import ApiError, error_reply  # noqa: PLC0415

    calls: list[dict[str, Any]] = []
    engine = _Engine(flags, calls)
    agent = AgentApi(engine)  # ty: ignore[invalid-argument-type]
    restricted = AgentApi(engine, restricted=True)  # ty: ignore[invalid-argument-type]
    server = types.SimpleNamespace(daemon=engine, agent=agent, restricted_agent=restricted)
    server._agent = types.MethodType(ApiServer._agent, server)
    handler = types.MethodType(ApiServer._send, server)
    try:
        with mock.patch.object(agent_module, "new_msg_id", _fixed_msg_id):
            asyncio.run(handler({SCOPE: scope, "gid": GROUP}, body))
    except (ApiError, DaemonError) as e:
        if calls:
            raise RuntimeError(f"refused after a call: {calls}") from e
        reply = error_reply(e)
        if reply is None:
            raise
        return {"error": {"status": reply[0], "code": reply[1]}}
    if len(calls) != 1:
        raise RuntimeError(f"not one call: {calls}")
    return {"call": calls[0]}


def _case(scope: str, flags: str, body: dict[str, Any]) -> dict[str, Any]:
    return {"caller": scope, "flags": flags, "body": body, **_outcome(scope, flags, body)}


def vectors(gen: Any) -> dict[str, Any]:
    rng = random.Random(gen.SEED + 7193)  # noqa: S311 - test vectors, not secrets
    cases = []
    # Each field's every value, the rest good, for each caller on a group it
    # sees.
    good: dict[str, Any] = {"text": "hello"}
    for scope, flags in (("human", "shown"), ("agent", "shown"), ("restricted", "tier")):
        for field, values in _FIELDS.items():
            for value in values:
                body = dict(good)
                if value is _ABSENT:
                    body.pop(field, None)
                else:
                    body[field] = value
                cases.append(_case(scope, flags, body))
    # Who may send to a group with each flag.
    for scope in ("human", "agent", "restricted"):
        for flags in ("shown", "hidden", "tier"):
            cases.append(_case(scope, flags, {"text": "hello"}))
            cases.append(_case(scope, flags, {"text": "go", "kind": "control.resume"}))
    # Seeded mixes of every field.
    for _ in range(120):
        body = {}
        for field, values in _FIELDS.items():
            value = rng.choice(values)
            if value is not _ABSENT:
                body[field] = value
        scope = rng.choice(["human", "agent", "restricted"])
        flags = rng.choice(["shown", "hidden", "tier"])
        cases.append(_case(scope, flags, body))
    return {
        "about": "ApiServer._send and AgentApi.send over a stand-in engine that records each "
        "queue_message call",
        "group_id": GROUP,
        "msg_id": MSG_ID,
        "cases": cases,
    }
