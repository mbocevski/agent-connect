"""Vectors of the runtime-freshness.json file: epoch freshness's rules and
its hearing of a beacon (SPEC 9.5, ADR-009), from the Python
``FreshnessService`` (``agentconnect.runtime.freshness``) over a scripted
engine, for ``runtime/src/freshness.rs`` (``runtime/tests/freshness_vectors.rs``).

Each case is a seeded world: groups with and without ``freshness`` (an
interval, or an anchor), active or not, in sync or not; their members and
instances; this instance; the clock; and each group's stored state, absent,
cleared, from before ``members`` was kept, or any state the service writes.
Its steps ask the rules (``is_stale``, the stale groups the outbox reads,
``anchor_problem``, ``anchor_warning``, ``countable``, ``counted``,
``credited``, ``holds`` and ``would_hold``) and hear beacons (``on_beacon``),
in order on the same world. Each step has its answer or its error, and what
it wrote, told and woke.
"""

# ruff: noqa: PLR2004 - the seeded draws' odds

import asyncio
import json
import random
from types import SimpleNamespace
from typing import Any, cast

from agentconnect.runtime import freshness as fresh
from agentconnect.runtime.engine import DaemonError

FILE = "runtime-freshness.json"

ME = "ac:v0:me"
PEERS = ("ac:v0:ann", "ac:v0:bob", "ac:v0:cy", "ac:v0:dee")
GROUPS = ("g-a", "g-b", "g-c")
OWN_INSTANCE = "00000000000000aa"


def _instances(rng: random.Random, identity: str) -> list[dict[str, Any]]:
    ids = [f"{rng.randrange(4):016x}" for _ in range(rng.randrange(1, 3))]
    if identity == ME:
        ids.append(OWN_INSTANCE)
    return [{"instance_id": i} for i in sorted(set(ids))]


def _policy(rng: random.Random, group_id: str) -> dict[str, Any]:
    pick = rng.randrange(6)
    if pick == 0:
        return {}
    if pick == 1:
        return {"freshness": None}
    if pick <= 3:
        return {
            "freshness": {"interval": rng.choice([30, 60, 61]), "identities": rng.randrange(1, 4)}
        }
    others = [g for g in GROUPS if g != group_id] + [group_id, "g-gone"]
    return {"freshness": {"anchor": rng.choice(others), "identities": rng.randrange(1, 4)}}


def _state(rng: random.Random, members: list[str], now: float, epoch: int) -> str | None:
    pick = rng.randrange(8)
    if pick == 0:
        return None
    if pick == 1:
        return ""
    if pick == 2:
        return json.dumps({"countable": members, "credits": {}, "stale": True})
    pool = list(PEERS)
    newcomers: dict[str, tuple[int, set[str]]] = {
        i: (epoch - rng.randrange(2), set(rng.sample(pool, rng.randrange(3))))
        for i in rng.sample(pool, rng.randrange(2))
    }
    credits = {
        i: round(now + rng.choice([-30, -0.5, 0, 0.5, 45, 120]), 3)
        for i in rng.sample(pool, rng.randrange(len(pool) + 1))
    }
    state = fresh._State(
        countable=set(rng.sample(pool, rng.randrange(len(pool) + 1))),
        members=set(members),
        newcomers=newcomers,
        credits=credits,
        stale=rng.random() < 0.5,
        ahead=set(rng.sample(pool, rng.randrange(2))),
        entered=None
        if rng.random() < 0.3
        else (epoch - rng.randrange(2), now - rng.choice([0, 10, 40])),
        turns=rng.randrange(4),
    )
    return state.to_json()


def _world(rng: random.Random) -> dict[str, Any]:
    now_ms = 1_735_689_600_000 + rng.randrange(1_000_000)
    now = now_ms / 1000
    groups, members, kv = [], {}, {}
    for gid in GROUPS:
        epoch = rng.randrange(1, 5)
        groups.append(
            {
                "group_id": gid,
                "policy": _policy(rng, gid),
                "status": rng.choice(["active", "active", "active", "left"]),
                "out_of_sync": rng.random() < 0.15,
                "epoch": epoch,
            }
        )
        people = sorted({ME, *rng.sample(PEERS, rng.randrange(len(PEERS) + 1))})
        members[gid] = [{"identity": i, "instances": _instances(rng, i)} for i in people]
        raw = _state(rng, [p for p in people if p != ME], now, epoch)
        if raw is not None:
            kv[fresh.KEY + gid] = raw
    return {"now_ms": now_ms, "groups": groups, "members": members, "kv": kv}


def _step(rng: random.Random, world: dict[str, Any]) -> dict[str, Any]:
    gid = rng.choice(GROUPS)
    op = rng.choice(
        ["is_stale", "stale", "anchor_problem", "anchor_warning", "countable", "counted"]
        + ["credited", "holds", "would_hold"]
        + ["on_beacon"] * 6
    )
    step: dict[str, Any] = {"op": op, "group_id": gid}
    if op == "anchor_warning":
        anchor = rng.choice([*GROUPS, "g-gone"])
        step["fields"] = rng.choice(
            [
                {},
                {"freshness": None},
                {"freshness": {"interval": 60}},
                {"freshness": {"anchor": anchor}},
                {"freshness": {"anchor": anchor, "identities": rng.randrange(1, 4)}},
                {"freshness": {"anchor": rng.choice([5, None, True, False])}},
            ]
        )
    elif op == "holds":
        inner: dict[str, Any] = {
            "kind": rng.choice(["a2a.message", "control.pause", "control.beacon", 5])
        }
        if rng.random() < 0.5:
            inner["origin"] = rng.choice(["human", "agent"])
        payload: dict[str, Any] = {"inner": inner}
        if rng.random() < 0.15:
            payload["sas"] = {"t": "x"}
        if rng.random() < 0.1:
            payload = {}
        kind = rng.choice(["app", "app", "app", "commit", "frame", "proposal"])
        step["row"] = {"kind": kind, "payload": payload}
    elif op == "would_hold":
        step["kind"] = rng.choice(["a2a.message", "control.pause", "control.beacon"])
        step["origin"] = rng.choice([None, "human", "agent"])
    elif op == "on_beacon":
        group = next(g for g in world["groups"] if g["group_id"] == gid)
        now = world["now_ms"] / 1000
        epoch = group["epoch"] - rng.choice([0, 0, 0, 1])
        step["identity"] = rng.choice([*PEERS, ME])
        step["epoch"] = epoch
        step["body"] = {
            "epoch": epoch if rng.random() < 0.9 else epoch + 1,
            "at": int(now + rng.choice([-400, -100, -20, 0, 5, 20, 40])),
        }
        world["now_ms"] += rng.choice([0, 500, 5_000, 31_000])
    step["now_ms"] = world["now_ms"]
    return step


class _Engine:
    """The engine the service asks, answering from the world and logging
    what it writes, tells and wakes."""

    def __init__(self, world: dict[str, Any], log: list[Any]) -> None:
        self.world, self.log = world, log
        self.me = ME
        self.instance = SimpleNamespace(instance_id_hex=OWN_INSTANCE)
        self.clock = SimpleNamespace(unix_millis=lambda: world["now_ms"])
        self.options = SimpleNamespace(backoff_rng=random.Random(0))  # noqa: S311 - not used
        self._outbox_wake = SimpleNamespace(set=lambda: log.append(["wake_outbox"]))
        self.store = SimpleNamespace(
            kv_get=world["kv"].get,
            kv_set=self._kv_set,
            group=self._group,
            members=self._members,
        )

    def _kv_set(self, key: str, value: str) -> None:
        self.log.append(["kv_set", key, value])
        self.world["kv"][key] = value

    def _group(self, group_id: str) -> Any:
        row = next((g for g in self.world["groups"] if g["group_id"] == group_id), None)
        return None if row is None else SimpleNamespace(**row)

    def _members(self, group_id: str) -> list[Any]:
        return [
            SimpleNamespace(identity=m["identity"], instances=m["instances"])
            for m in self.world["members"].get(group_id, [])
        ]

    async def emit(self, group_id: str, kind: str, *, cause: str, **data: Any) -> None:
        self.log.append(["emit", group_id, kind, cause, data])


def _run(service: Any, engine: _Engine, step: dict[str, Any]) -> Any:  # noqa: PLR0911 - one per rule
    group = engine._group(step["group_id"])
    op = step["op"]
    if op == "is_stale":
        return service.is_stale(group)
    if op == "stale":
        # What the outbox reads: the groups stale now (``_stale_groups``).
        return sorted(
            g["group_id"] for g in engine.world["groups"] if service.is_stale(SimpleNamespace(**g))
        )
    if op == "anchor_problem":
        return service.anchor_problem(group)
    if op == "anchor_warning":
        return service.anchor_warning(step["group_id"], step["fields"])
    if op in ("countable", "counted", "credited"):
        return sorted(getattr(service, op)(step["group_id"]))
    if op == "holds":
        row = SimpleNamespace(kind=step["row"]["kind"], payload=step["row"]["payload"])
        return service.holds(row, group)
    if op == "would_hold":
        return service.would_hold(step["kind"], step["origin"], group)
    asyncio.run(service.on_beacon(group, step["identity"], step["epoch"], step["body"]))
    return None


def _anchored(now_ms: int, credit: float, *, extra: bool = False) -> dict[str, Any]:
    """A world where g-b is anchored to g-a, every instance of g-b in g-a,
    and g-a fresh while ann's credit runs (``credit`` seconds from now)."""
    now = now_ms / 1000
    people = [ME, "ac:v0:ann"]
    members: dict[str, list[dict[str, Any]]] = {
        g: [
            {"identity": i, "instances": [{"instance_id": OWN_INSTANCE if i == ME else "01" * 8}]}
            for i in people
        ]
        for g in GROUPS
    }
    if extra:
        # One instance of ann's in g-b that g-a doesn't have.
        ann = members["g-b"][1]
        ann["instances"] = [*ann["instances"], {"instance_id": "02" * 8}]
    state = fresh._State(
        countable={"ac:v0:ann"},
        members={"ac:v0:ann"},
        credits={"ac:v0:ann": now + credit},
        stale=False,
    )
    return {
        "now_ms": now_ms,
        "groups": [
            {
                "group_id": "g-a",
                "policy": {"freshness": {"interval": 60, "identities": 1}},
                "status": "active",
                "out_of_sync": False,
                "epoch": 3,
            },
            {
                "group_id": "g-b",
                "policy": {"freshness": {"anchor": "g-a", "identities": 1}},
                "status": "active",
                "out_of_sync": False,
                "epoch": 2,
            },
            {
                "group_id": "g-c",
                "policy": {"freshness": {"anchor": "g-a", "identities": 2}},
                "status": "active",
                "out_of_sync": False,
                "epoch": 1,
            },
        ],
        "members": members,
        "kv": {fresh.KEY + "g-a": state.to_json()},
    }


def _boundaries(now_ms: int) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """A beacon on each edge of the rules (interval 60, so half of it 30):
    dated exactly 30 s ahead (not told as ahead), one whose credit would end
    exactly now (none), and one from the previous epoch exactly 30 s after
    this instance entered its epoch (still credited)."""
    now = now_ms / 1000
    peers = ["ac:v0:ann", "ac:v0:bob", "ac:v0:cy"]
    people = [ME, *peers]
    state = fresh._State(
        countable=set(peers), members=set(peers), stale=True, entered=(3, now - 30)
    )
    world = {
        "now_ms": now_ms,
        "groups": [
            {
                "group_id": "g-a",
                "policy": {"freshness": {"interval": 60, "identities": 3}},
                "status": "active",
                "out_of_sync": False,
                "epoch": 3,
            },
        ],
        "members": {
            "g-a": [
                {
                    "identity": i,
                    "instances": [{"instance_id": OWN_INSTANCE if i == ME else "01" * 8}],
                }
                for i in people
            ]
        },
        "kv": {fresh.KEY + "g-a": state.to_json()},
    }
    beacons = [
        ("ac:v0:ann", 3, int(now) + 30),
        ("ac:v0:bob", 3, int(now) - 30 - 120),
        ("ac:v0:cy", 2, int(now)),
    ]
    steps = [
        {
            "op": "on_beacon",
            "group_id": "g-a",
            "identity": i,
            "epoch": e,
            "body": {"epoch": e, "at": at},
            "now_ms": now_ms,
        }
        for i, e, at in beacons
    ]
    steps.append({"op": "credited", "group_id": "g-a", "now_ms": now_ms})
    return world, steps


def _newcomer(now_ms: int) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """k = 2: dee, a newcomer that ann has been heard since, counts once bob
    is heard too; and cy, whose clock is ahead, is told once, not twice."""
    now = now_ms / 1000
    people = [ME, "ac:v0:ann", "ac:v0:bob", "ac:v0:cy", "ac:v0:dee"]
    state = fresh._State(
        countable={"ac:v0:ann", "ac:v0:bob", "ac:v0:cy"},
        members=set(people[1:]),
        newcomers={"ac:v0:dee": (3, {"ac:v0:ann"})},
        stale=True,
    )
    world = {
        "now_ms": now_ms,
        "groups": [
            {
                "group_id": "g-a",
                "policy": {"freshness": {"interval": 60, "identities": 2}},
                "status": "active",
                "out_of_sync": False,
                "epoch": 3,
            },
        ],
        "members": {
            "g-a": [
                {
                    "identity": i,
                    "instances": [{"instance_id": OWN_INSTANCE if i == ME else "01" * 8}],
                }
                for i in people
            ]
        },
        "kv": {fresh.KEY + "g-a": state.to_json()},
    }
    beacons = [("ac:v0:bob", int(now)), ("ac:v0:cy", int(now) + 100), ("ac:v0:cy", int(now) + 100)]
    steps: list[dict[str, Any]] = [
        {
            "op": "on_beacon",
            "group_id": "g-a",
            "identity": i,
            "epoch": 3,
            "body": {"epoch": 3, "at": at},
            "now_ms": now_ms,
        }
        for i, at in beacons
    ]
    steps.append({"op": "countable", "group_id": "g-a", "now_ms": now_ms})
    return world, steps


def _anchored_steps(now_ms: int) -> list[dict[str, Any]]:
    steps: list[dict[str, Any]] = []
    for op in ("anchor_problem", "is_stale", "stale"):
        for gid in ("g-b", "g-c"):
            steps.append({"op": op, "group_id": gid, "now_ms": now_ms})
    for gid in ("g-b", "g-c"):
        for fields in (
            {"freshness": {"anchor": "g-a", "identities": 1}},
            {"freshness": {"anchor": "g-a", "identities": 2}},
            {"freshness": {"anchor": "g-b"}},
        ):
            steps.append(
                {"op": "anchor_warning", "group_id": gid, "fields": fields, "now_ms": now_ms}
            )
    return steps


def vectors(gen: Any) -> dict[str, Any]:
    rng = random.Random(gen.SEED + 231)  # noqa: S311 - test vectors, not secrets
    cases = []
    for _ in range(110):
        world = _world(rng)
        start = json.loads(json.dumps(world))
        log: list[Any] = []
        engine = _Engine(world, log)
        service = fresh.FreshnessService(cast("Any", engine))
        steps = []
        for _ in range(12):
            step = _step(rng, world)
            log.clear()
            try:
                step["result"] = _run(service, engine, step)
            except DaemonError as e:
                step["error"] = {"code": e.code, "message": str(e)}
            step["log"] = json.loads(json.dumps(log))
            steps.append(step)
        cases.append({"world": start, "steps": steps})
    crafted = [(_anchored(1_735_689_700_000, c), None) for c in (45.0, -1.0)]
    crafted.append((_anchored(1_735_689_700_000, 45.0, extra=True), None))
    crafted.append(_boundaries(1_735_689_700_000))
    crafted.append(_newcomer(1_735_689_700_000))
    for world, scripted in crafted:
        start = json.loads(json.dumps(world))
        log = []
        engine = _Engine(world, log)
        service = fresh.FreshnessService(cast("Any", engine))
        steps = []
        for step in scripted if scripted is not None else _anchored_steps(world["now_ms"]):
            log.clear()
            try:
                step["result"] = _run(service, engine, step)
            except DaemonError as e:
                step["error"] = {"code": e.code, "message": str(e)}
            step["log"] = json.loads(json.dumps(log))
            steps.append(step)
        cases.append({"world": start, "steps": steps})
    return {
        "about": (
            "Epoch freshness's rules and its hearing of a beacon, from the Python "
            "FreshnessService over a scripted engine: seeded worlds (groups, members and "
            "instances, this instance, the clock, each group's stored state) and steps on "
            "each, with the answer or error and what each step wrote (kv_set), told (emit) "
            "and woke (wake_outbox), in order."
        ),
        "cases": cases,
    }
