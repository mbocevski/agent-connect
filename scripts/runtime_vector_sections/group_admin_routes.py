"""Vectors of the runtime-group-admin-routes.json file: what the local API's
policy, role and owner routes ask of the daemon for a request, as the Python
handlers decide it (``ApiServer._policy``, ``_role`` and ``_owner``, with
``AgentApi.set_policy``), for ``runtime/src/node/api/group_admin.rs``
(``runtime/tests/group_admin_routes_vectors.rs``).

``cases``: for each route, a caller (the human or the agent) and a body of
any JSON shape. The answer is either the refusal (status, code, message) or
the call the handler makes (the policy fields, the agent's
``require_verified``, the role, the new owner and ``keep_admin``). What the
call then does is the group service's, pinned by its own vectors.
"""

import asyncio
import random
import types
from typing import Any, cast

from agentconnect.runtime.agent import AgentApi
from agentconnect.runtime.api import SCOPE, ApiServer
from agentconnect.runtime.errors import ApiError

FILE = "runtime-group-admin-routes.json"

GROUP = "g-1"
MEMBER = "ac:v0:member"

VALUES: list[Any] = [True, False, None, 0, 1, "yes", "", [], {}, {"a": 1}, 3.5]


class _CalledError(Exception):
    """What a handler asked of the daemon, stopping it there."""

    def __init__(self, call: dict[str, Any]) -> None:
        super().__init__(call["call"])
        self.call = call


class _Daemon:
    """The daemon's side, recording the call the handler makes."""

    def __init__(self) -> None:
        self.freshness = types.SimpleNamespace(anchor_warning=self._anchor_warning)

    @staticmethod
    def _anchor_warning(group_id: str, fields: dict[str, Any]) -> None:
        del group_id, fields

    def change_policy(self, group_id: str, fields: dict[str, Any]) -> str:
        raise _CalledError({"call": "change_policy", "group_id": group_id, "fields": fields})

    def set_role(self, group_id: str, identity: str, role: str) -> str:
        raise _CalledError(
            {"call": "set_role", "group_id": group_id, "identity": identity, "role": role}
        )

    def transfer_ownership(self, group_id: str, identity: str, *, keep_admin: bool) -> str:
        raise _CalledError(
            {
                "call": "transfer_ownership",
                "group_id": group_id,
                "identity": identity,
                "keep_admin": keep_admin,
            }
        )


class _Engine:
    """The engine behind the agent's API: every group is shown."""

    def set_policy(self, group_id: str, **changes: Any) -> str:
        raise _CalledError({"call": "agent_set_policy", "group_id": group_id, "changes": changes})


def _bodies(rng: random.Random, keys: list[str]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = [{}]
    for key in keys:
        out.extend({key: v} for v in VALUES)
    for _ in range(12):
        body = {k: rng.choice(VALUES) for k in rng.sample(keys, rng.randint(1, len(keys)))}
        out.append(body)
    return out


def _answer(handler: Any, scope: str, path: dict[str, str], body: Any) -> dict[str, Any]:
    p = {**path, SCOPE: scope}
    try:
        result = asyncio.run(handler(p, body))
    except _CalledError as called:
        return {"call": called.call}
    except ApiError as e:
        return {"refused": {"status": e.status, "code": e.code, "message": str(e)}}
    return {"answer": result}


def vectors(gen: Any) -> dict[str, Any]:
    rng = random.Random(gen.SEED + 8609)  # noqa: S311 - test vectors, not secrets
    daemon = _Daemon()
    agent = AgentApi.__new__(AgentApi)
    engine = _Engine()
    agent._engine = cast("Any", engine)
    agent._shown = lambda group_id: True  # type: ignore[method-assign]
    server = types.SimpleNamespace(daemon=daemon, agent=agent, restricted_agent=agent)
    for name in ("_policy", "_role", "_owner", "_agent"):
        setattr(server, name, types.MethodType(getattr(ApiServer, name), server))
    s = cast("Any", server)
    cases: list[dict[str, Any]] = []
    policy_keys = ["require_verified", "floor", "max_turns", "freshness", "succession"]
    # An allowed change with another field beside it, in either order: the
    # agent's is refused whole, as Python's key check does.
    extra: list[dict[str, Any]] = [
        {"require_verified": True, "floor": "free"},
        {"floor": "free", "require_verified": True},
        {"require_verified": True, "max_turns": 3},
        # A field sorting after require_verified, whatever the reader's order.
        {"require_verified": True, "succession": {"quorum": 1}},
    ]
    for body in [*extra, *_bodies(rng, policy_keys)]:
        for scope in ("human", "agent"):
            cases.append(
                {
                    "route": "policy",
                    "scope": scope,
                    "body": body,
                    **_answer(s._policy, scope, {"gid": GROUP}, body),
                }
            )
    for body in _bodies(rng, ["role"]):
        cases.append(
            {
                "route": "role",
                "scope": "human",
                "body": body,
                **_answer(s._role, "human", {"gid": GROUP, "identity": MEMBER}, body),
            }
        )
    for body in _bodies(rng, ["identity", "keep_admin"]):
        cases.append(
            {
                "route": "owner",
                "scope": "human",
                "body": body,
                **_answer(s._owner, "human", {"gid": GROUP}, body),
            }
        )
    return {
        "about": (
            "What the local API's policy, role and owner routes ask of the daemon for a "
            "request, as the Python handlers decide it (ApiServer._policy, _role, _owner and "
            "AgentApi.set_policy): for each route, caller and body, the refusal (status, "
            "code, message) or the call the handler makes."
        ),
        "cases": cases,
    }
