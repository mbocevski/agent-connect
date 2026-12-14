"""Vectors of the runtime-group-leave-routes.json file: what the local API's
leave route decides, as the Python runtime decides it (``ApiServer._leave``,
``AgentApi.leave``, ``Engine.leave`` and ``GroupService.leave``), for
``runtime/src/group_routes.rs`` (``runtime/tests/group_leave_routes_vectors.rs``).

``cases``: the caller (the human, the agent, the restricted tier's agent),
whether it sees the group, whether the owner's close waits for the human
(``close_pending``), whether the group is active, whether this instance is
its sole member, whether this owner must hand ownership over first, and
whether a leave is already under way. The answer is the refusal (status,
code, message) or what the leave does: the group gone at once (``left``),
nothing new (``leaving``, already under way), or the leave started
(``leaving``: its flags, the ``control.leave`` notice and the proposal).
"""

import asyncio
import random
import types
from typing import Any, cast

from agentconnect.runtime.agent import AgentApi
from agentconnect.runtime.api import SCOPE, ApiServer
from agentconnect.runtime.engine import DaemonError, Engine
from agentconnect.runtime.errors import error_reply
from agentconnect.runtime.groups import GroupService

FILE = "runtime-group-leave-routes.json"

# How often each of the world's conditions holds.
LIKELY, SOMETIMES, RARELY = 0.85, 0.3, 0.25

GROUP = "AQEBAQEBAQEBAQEBAQEBAQ"


def _case(rng: random.Random) -> dict[str, Any]:
    world = {
        "scope": rng.choice(["human", "agent", "restricted"]),
        "shown": rng.random() < LIKELY,
        "close_pending": rng.random() < SOMETIMES,
        "active": rng.random() < LIKELY,
        "sole": rng.random() < SOMETIMES,
        "must_transfer": rng.random() < RARELY,
        "leaving": rng.random() < RARELY,
    }
    did: list[str] = []
    kv: dict[str, str] = {"close_pending/" + GROUP: "1" if world["close_pending"] else ""}

    def group_or_raise(group_id: str) -> Any:
        if not world["active"]:
            raise DaemonError("not_found", "no such active group")
        return types.SimpleNamespace(group_id=group_id, status="active")

    class _Tx:
        def __enter__(self) -> None:
            return None

        def __exit__(self, *exc: object) -> None:
            return None

    def kv_set(key: str, value: str) -> None:
        kv[key] = value
        did.append(
            f"kv:{key.split('/', 1)[0]}={value!r}"
            if key.startswith("close_pending/")
            else f"kv:{key.split('/', 1)[0]}"
        )

    engine = types.SimpleNamespace(
        store=types.SimpleNamespace(kv_get=kv.get, kv_set=kv_set, tx=_Tx),
        _group_or_raise=group_or_raise,
        send_message=lambda group_id, body, **kw: did.append(
            f"send:{kw.get('kind')}:internal={kw.get('internal')}"
        ),
        _enqueue=lambda kind, group_id, payload: did.append(f"enqueue:{kind}"),
    )
    service = cast("Any", GroupService.__new__(GroupService))
    service._engine = engine
    engine.client = types.SimpleNamespace(members=lambda gid: [1] if world["sole"] else [1, 2])
    service._now = lambda: 0
    service.owner_must_transfer = lambda gid: world["must_transfer"]
    service.leaving = lambda group_id: world["leaving"]
    service.wake = lambda: did.append("wake")

    async def gone_atomically(path: str, group_id: str, kind: str, **kw: Any) -> None:
        del path, group_id
        did.append(f"gone:{kind}:release={kw.get('release')}:confirmed={kw.get('confirmed')}")

    service._gone_atomically = gone_atomically
    engine.groups = service
    engine.leave = types.MethodType(Engine.leave, engine)
    engine.close_pending = types.MethodType(Engine.close_pending, engine)
    agent = cast("Any", AgentApi.__new__(AgentApi))
    agent._engine = engine
    agent._shown = lambda group_id: world["shown"]
    server = types.SimpleNamespace(daemon=engine, agent=agent, restricted_agent=agent)
    for name in ("_leave", "_agent"):
        setattr(server, name, types.MethodType(getattr(ApiServer, name), server))
    try:
        answer = asyncio.run(cast("Any", server)._leave({"gid": GROUP, SCOPE: world["scope"]}, {}))
        out: dict[str, Any] = {"answer": answer, "did": did}
    except Exception as e:
        reply = error_reply(e)
        if reply is None:
            raise
        out = {"refused": {"status": reply[0], "code": reply[1], "message": reply[2]}, "did": did}
    return {**world, **out}


def vectors(gen: Any) -> dict[str, Any]:
    rng = random.Random(gen.SEED + 8611)  # noqa: S311 - test vectors, not secrets
    return {
        "about": (
            "What the local API's leave route decides, as the Python runtime decides it "
            "(ApiServer._leave, AgentApi.leave, Engine.leave and GroupService.leave): for "
            "the caller, whether it sees the group, whether the owner's close waits for the "
            "human, whether the group is active, whether this instance is its sole member, "
            "whether this owner must hand ownership over, and whether a leave is under way, "
            "the refusal or the answer and what the leave did."
        ),
        "cases": [_case(rng) for _ in range(160)],
    }
