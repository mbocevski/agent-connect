"""Vectors of the runtime-group-leave-timeout.json file: a leave that no
commit completes, as the Python runtime ends it (``GroupService._leave_timeout``,
with the real ``_blocked``, ``owner_must_transfer``, ``gone`` and the member
methods), for ``crate::groups::leave_timeout``
(``runtime/tests/group_members_vectors.rs``).

The recording stand-ins are those of ``scripts/gen_group_vectors.py``
(``_member_service``, and the stand-ins its follow-up vectors add), so each
case's calls are text the Rust replay's host writes the same way. Each case is
a world: whether this instance is leaving, when its leave began
(``leaving_since``, missing or a text that may not be a number), the clock,
the configured timeout, whether the runtime is caught up, the group's policy
as the core holds it (this instance its owner or not), the group's leaves
(this instance's among them or not, another instance of its identity or
not) and which of them are pending, and what the human was told before
(``leave_blocked``). The answer is when to check again, nothing, or the
error the method raised.
"""

import asyncio
import importlib.util
import json
import random
import types
from pathlib import Path
from typing import Any

FILE = "runtime-group-leave-timeout.json"

CASES = 160
LIKELY, SOMETIMES, HALF = 0.8, 0.3, 0.5


def _groups_gen() -> Any:
    """``scripts/gen_group_vectors.py``, for its recording stand-ins."""
    path = Path(__file__).resolve().parents[1] / "gen_group_vectors.py"
    spec = importlib.util.spec_from_file_location("gen_group_vectors_for_leave_timeout", path)
    if spec is None or spec.loader is None:
        raise ImportError(path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _leaves(rng: random.Random, g: Any) -> list[dict[str, Any]]:
    """The group's leaves: this instance's unless it is gone, another
    instance of its identity sometimes, and other members'."""
    out = [
        {
            "identity": "ac:v0:alice",
            "instance_id_hex": "01" * 8,
            "mailbox_id": "m2",
            "leaf_index": 0,
        }
    ]
    if rng.random() < LIKELY:
        out.append(
            {
                "identity": g.ME,
                "instance_id_hex": "00" * 8,
                "mailbox_id": g.MAILBOX,
                "leaf_index": 1,
            }
        )
    if rng.random() < SOMETIMES:
        out.append(
            {"identity": g.ME, "instance_id_hex": "03" * 8, "mailbox_id": "m4", "leaf_index": 2}
        )
    return out


def _world(g: Any, **over: Any) -> dict[str, Any]:
    """A case: the store, core and services ``_member_service`` reads."""
    since = over.pop("leaving_since")
    case = {
        "op": "leave_timeout",
        "group_id": g.GROUP,
        "epoch": 3,
        "stored_epoch": 3,
        "out_of_sync": False,
        "cleanup": True,
        "stored": [{"identity": "ac:v0:alice", "verified": True, "instances": []}],
        "auto": {},
        "outbox": [],
        "invites": [{"invite_id": "i0", "group_id": g.GROUP, "replica": False, "status": "open"}],
        "pending_leaves": [],
        "now": g.START,
        "timeout": 3600,
        "caught_up": True,
        "policy": json.dumps({"owner": "ac:v0:alice", "admins": []}),
        "leaves": [
            {
                "identity": "ac:v0:alice",
                "instance_id_hex": "01" * 8,
                "mailbox_id": "m2",
                "leaf_index": 0,
            },
            {
                "identity": g.ME,
                "instance_id_hex": "00" * 8,
                "mailbox_id": g.MAILBOX,
                "leaf_index": 1,
            },
        ],
        "leaving": True,
        "leave_blocked": "",
    }
    case.update(over)
    kv = {f"leaving/{g.GROUP}": "1" if case.pop("leaving") else ""}
    kv[f"leave_blocked/{g.GROUP}"] = case.pop("leave_blocked")
    if since is not None:
        kv[f"leaving_since/{g.GROUP}"] = since
    case["kv"] = kv
    return case


def _case(rng: random.Random, g: Any) -> dict[str, Any]:
    timeout = rng.choice([60, 3600, 86_400])
    since = g.START - rng.choice([0, timeout - 1, timeout, timeout + 1, 2 * timeout])
    owner = rng.choice([g.ME, g.ME, "ac:v0:alice", None])
    policy: dict[str, Any] = {"admins": []}
    if owner is not None:
        policy["owner"] = owner
    leaves = _leaves(rng, g)
    pending = sorted(rng.sample([m["leaf_index"] for m in leaves], rng.randint(0, 1)))
    return _world(
        g,
        leaving=rng.random() < LIKELY,
        leaving_since=rng.choice([str(since)] * 6 + [None, "", "x", f"{since}.5", f" {since}"]),
        timeout=timeout,
        caught_up=rng.random() < LIKELY,
        policy=json.dumps(policy),
        leaves=leaves,
        pending_leaves=pending,
        leave_blocked=rng.choice(["", "", "blocked", "timeout"]),
    )


def _scripted(g: Any) -> list[dict[str, Any]]:
    """Paths the random cases rarely reach: each outcome at the deadline, and
    an owner's instance told once and then not again."""
    at = str(g.START - 3600)
    owner = json.dumps({"owner": g.ME, "admins": []})
    sibling = {"identity": g.ME, "instance_id_hex": "03" * 8, "mailbox_id": "m4", "leaf_index": 2}
    two = [*_world(g, leaving_since=at)["leaves"], sibling]
    return [
        _world(g, leaving_since=at),
        _world(g, leaving_since=at, leaving=False),
        _world(g, leaving_since=str(g.START - 3599)),
        _world(g, leaving_since=None),
        _world(g, leaving_since=at, caught_up=False),
        _world(g, leaving_since=at, leaves=[_world(g, leaving_since=at)["leaves"][0]]),
        _world(g, leaving_since=at, policy=owner),
        _world(g, leaving_since=at, policy=owner, leaves=two),
        _world(g, leaving_since=at, policy=owner, leaves=two, pending_leaves=[2]),
        _world(g, leaving_since=at, policy=owner, leave_blocked="blocked"),
        _world(g, leaving_since=at, policy=owner, leave_blocked="timeout"),
        _world(g, leaving_since=at, policy=owner, leaves=two, leave_blocked="blocked"),
    ]


def _run(case: dict[str, Any], g: Any) -> dict[str, Any]:
    from agentconnect.runtime.groups import GroupService  # noqa: PLC0415
    from agentconnect.store import GroupRow  # noqa: PLC0415

    rec = g._Calls()
    service = g._member_service(case, rec)
    e = service._engine

    async def emit(group_id: str, kind: str, *, cause: str | None = None, **data: Any) -> None:
        rec.call(f"emit:{group_id}:{kind}:{cause}:{json.dumps(data)}")

    async def drop_holds(group_id: str) -> None:
        rec.call(f"drop_group_holds:{group_id}")

    async def apply(_path: str, body: Any) -> Any:
        return await body()

    e.emit = emit
    e._drop_group_holds = drop_holds
    e._apply = apply
    e.store.delete_group_data = lambda gid: rec.call(f"delete_group_data:{gid}")
    e.store.invite = lambda _i: None
    e._registering = []
    e.safety = types.SimpleNamespace(forget_group=lambda _g: None)
    e.config.groups_leave_timeout_secs = case["timeout"]
    e.caught_up = lambda: case["caught_up"]
    e.client.pending_leaves = lambda gid: (
        rec.call(f"pending_leaves:{g._b64(gid)}"),
        [{"leaf_index": n} for n in case["pending_leaves"]],
    )[1]
    service._now = lambda: case["now"]
    for name in (
        "_leave_timeout",
        "_blocked",
        "owner_must_transfer",
        "gone",
        "_gone_atomically",
        "_end_leave",
    ):
        setattr(service, name, types.MethodType(getattr(GroupService, name), service))
    group = GroupRow(g.GROUP, "n", "", {}, "", "active", False, None, 3, 0, 0, 0)
    try:
        due = asyncio.run(service._leave_timeout(group))
        answer: Any = {"due": due}
    except (KeyError, TypeError, ValueError) as err:
        answer = {"raises": type(err).__name__}
    return {"case": case, "calls": rec.calls, "answer": answer}


def vectors(gen: Any) -> dict[str, Any]:
    g = _groups_gen()
    rng = random.Random(gen.SEED + 7411)  # noqa: S311 - test vectors, not secrets
    cases = [_case(rng, g) for _ in range(CASES)] + _scripted(g)
    return {
        "about": "GroupService._leave_timeout over the groups' recording stand-ins: "
        "the calls and the answer",
        "cases": [_run(case, g) for case in cases],
    }
