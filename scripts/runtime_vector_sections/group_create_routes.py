"""Vectors of the runtime-group-create-routes.json file: what the local API's
create route asks of the daemon for a request, as the Python handlers decide
it (``ApiServer._create_group`` and ``AgentApi.create_group``), for
``runtime/src/group_routes.rs`` (``runtime/tests/group_create_routes_vectors.rs``).

``cases``: the caller (the human or the agent) and a body: a name and a
purpose of any JSON kind (null too), present or not, and a policy of any
shape (absent, null, empty, ``require_verified`` of any value, other fields, not an object). The
answer is the refusal (status, code, message) or the call made of the
engine's ``create_group``: the name, the purpose and the policy fields (or
none). What the engine then does with them is the group service's and the
core's.
"""

import asyncio
import itertools
import random
import types
from typing import Any, cast

from agentconnect.runtime.agent import AgentApi
from agentconnect.runtime.api import SCOPE, ApiServer
from agentconnect.runtime.errors import ApiError

FILE = "runtime-group-create-routes.json"

ABSENT = object()
"""A field the body leaves out (`None` is JSON's null)."""

NAMES: list[Any] = ["Ops", "", 3, None, ["x"], ABSENT]
PURPOSES: list[Any] = ["deploys", "", 0, None, ABSENT]
POLICIES: list[Any] = [
    {},
    {"require_verified": True},
    {"require_verified": False},
    {"require_verified": "yes"},
    {"require_verified": 1},
    {"require_verified": None},
    {"floor": "moderated"},
    {"require_verified": True, "floor": "moderated"},
    {"require_verified": True, "succession": {"quorum": 1}},
    {"max_turns": 3},
    [],
    "x",
    None,
    ABSENT,
]


class _CalledError(Exception):
    """What a handler asked of the engine, stopping it there."""

    def __init__(self, call: dict[str, Any]) -> None:
        super().__init__("called")
        self.call = call


class _Engine:
    """The engine behind both callers: records ``create_group``."""

    def create_group(self, name: str, purpose: str, policy: Any = None) -> str:
        raise _CalledError({"name": name, "purpose": purpose, "policy": policy})


def _answer(server: Any, scope: str, body: dict[str, Any]) -> dict[str, Any]:
    try:
        asyncio.run(server._create_group({SCOPE: scope}, body))
    except _CalledError as called:
        return {"call": called.call}
    except ApiError as e:
        return {"refused": {"status": e.status, "code": e.code, "message": str(e)}}
    msg = "the handler neither created nor refused"
    raise AssertionError(msg)


def vectors(gen: Any) -> dict[str, Any]:
    del gen
    engine = _Engine()
    agent = cast("Any", AgentApi.__new__(AgentApi))
    agent._engine = engine
    server = types.SimpleNamespace(daemon=engine, agent=agent)
    server._create_group = types.MethodType(ApiServer._create_group, server)
    cases: list[dict[str, Any]] = []
    for name, purpose, policy in itertools.product(NAMES, PURPOSES, POLICIES):
        fields = {"name": name, "purpose": purpose, "policy": policy}
        body: dict[str, Any] = {k: v for k, v in fields.items() if v is not ABSENT}
        for scope in ("human", "agent"):
            cases.append({"scope": scope, "body": body, **_answer(server, scope, body)})
    random.Random(0).shuffle(cases)  # noqa: S311 - an order, not a secret
    return {
        "about": (
            "What the local API's create route asks of the daemon for a request, as the "
            "Python handlers decide it (ApiServer._create_group and AgentApi.create_group): "
            "for each caller and body, the refusal or the name, purpose and policy fields "
            "the engine's create_group is called with."
        ),
        "cases": cases,
    }
