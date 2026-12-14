"""Vectors of the runtime-group-remove-routes.json file: what the local
API's member removal route does for a request, as the Python runtime decides
it (``ApiServer._remove``, ``GroupService.remove_member`` and
``remove_instances``), for ``runtime/src/node/api/group_admin.rs``
(``runtime/tests/group_remove_routes_vectors.rs``).

``cases``: a group's members as the store holds them (this identity, this
instance among its instances, other members and their instances), the group
active or not, and a request: the member named in the path (one there, one
not, this identity) and a body (no ``instances``, a list of instance ids,
valid or not, known or not, this instance's, too many, or not a list). The
answer is the refusal (status, code, message) or the commit queued.
"""

import asyncio
import random
import types
from typing import Any, cast

from agentconnect.runtime.api import SCOPE, ApiServer
from agentconnect.runtime.errors import error_reply
from agentconnect.runtime.groups import MAX_INSTANCES, GroupService

FILE = "runtime-group-remove-routes.json"

ACTIVE = 0.85  # how often the group is active

GROUP = "g-1"
ME = "ac:v0:me"


def _hex(rng: random.Random) -> str:
    return "".join(rng.choice("0123456789abcdef") for _ in range(16))


def _instances(rng: random.Random, known: list[str], mine: str) -> Any:
    pool = [*known, mine, _hex(rng), _hex(rng).upper(), _hex(rng) + "\n", _hex(rng)[:15], "", 7]
    kind = rng.choice(
        ["absent", "absent", "valid", "valid", "valid", "list", "dup", "many", "empty", "notlist"]
    )
    if kind == "absent":
        return None
    if kind == "empty":
        return []
    if kind == "notlist":
        return rng.choice(["0123456789abcdef", {"a": 1}, 3])
    if kind == "valid" and known:
        return rng.sample(known, rng.randint(1, len(known)))
    if kind == "many":
        return [_hex(rng) for _ in range(MAX_INSTANCES + 1)]
    picked = [rng.choice(pool) for _ in range(rng.randint(1, 4))]
    if kind == "dup" and picked:
        picked.append(picked[0])
    return picked


def _case(rng: random.Random) -> dict[str, Any]:
    mine = _hex(rng)
    members: list[dict[str, Any]] = [
        {
            "identity": ME,
            "instances": [{"instance_id": mine}]
            + [{"instance_id": _hex(rng)} for _ in range(rng.randint(0, 2))],
        }
    ]
    for k in range(rng.randint(0, 3)):
        members.append(
            {
                "identity": f"ac:v0:member-{k}",
                "instances": [{"instance_id": _hex(rng)} for _ in range(rng.randint(1, 3))],
            }
        )
    active = rng.random() < ACTIVE
    others = [m["identity"] for m in members[1:]]
    identity = rng.choice([*others, *others, *others, ME, "ac:v0:nobody"])
    known = [i["instance_id"] for m in members if m["identity"] == identity for i in m["instances"]]
    body: dict[str, Any] = {}
    instances = _instances(rng, known, mine)
    if instances is not None:
        body["instances"] = instances
    queued: list[dict[str, Any]] = []

    def group(group_id: str) -> Any:
        if group_id != GROUP or not active:
            return None
        return types.SimpleNamespace(group_id=GROUP, status="active")

    def group_or_raise(group_id: str) -> Any:
        from agentconnect.runtime.engine import DaemonError  # noqa: PLC0415 - the engine's

        g = group(group_id)
        if g is None:
            raise DaemonError("not_found", "no such active group")
        return g

    engine = types.SimpleNamespace(
        me=ME,
        instance=types.SimpleNamespace(instance_id_hex=mine),
        store=types.SimpleNamespace(
            members=lambda group_id: [
                types.SimpleNamespace(identity=m["identity"], instances=m["instances"])
                for m in (members if group_id == GROUP else [])
            ]
        ),
        _group_or_raise=group_or_raise,
        _enqueue=lambda kind, group_id, payload: queued.append(
            {"kind": kind, "group_id": group_id, "payload": payload}
        ),
    )
    service = GroupService.__new__(GroupService)
    service._engine = cast("Any", engine)
    engine.remove_member = service.remove_member
    engine.remove_instances = service.remove_instances
    server = types.SimpleNamespace(daemon=engine)
    remove = types.MethodType(ApiServer._remove, server)
    try:
        answer = asyncio.run(remove({"gid": GROUP, "identity": identity, SCOPE: "human"}, body))
        out: dict[str, Any] = {"answer": answer, "queued": queued}
    except Exception as e:
        reply = error_reply(e)
        if reply is None:
            raise
        out = {"refused": {"status": reply[0], "code": reply[1], "message": reply[2]}}
    return {
        "members": members,
        "me": ME,
        "instance": mine,
        "active": active,
        "identity": identity,
        "body": body,
        **out,
    }


def vectors(gen: Any) -> dict[str, Any]:
    rng = random.Random(gen.SEED + 8610)  # noqa: S311 - test vectors, not secrets
    return {
        "about": (
            "What the local API's member removal route does for a request, as the Python "
            "runtime decides it (ApiServer._remove, GroupService.remove_member and "
            "remove_instances): the group's members, this identity and instance, whether the "
            "group is active, the member named and the body, and the refusal or the commit "
            "queued."
        ),
        "cases": [_case(rng) for _ in range(200)],
    }
