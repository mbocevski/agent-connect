"""Vectors of the runtime-freshness-timer.json file: epoch freshness's timer
and hooks (SPEC 9.5, ADR-009), from the Python ``FreshnessService``
(``agentconnect.runtime.freshness``) over a scripted engine, for
``runtime/src/freshness/timer.rs`` (``runtime/tests/freshness_timer_vectors.rs``).

Each case is a seeded world, as ``runtime-freshness.json`` has it: groups
with and without ``freshness`` (an interval, or an anchor), active or not,
in sync or not; their members; this instance; the clock; and each group's
stored state. Its steps run the timer (``step``: the beacons due, each
group's freshness settled, an anchored group's told), record an epoch
entered (``entered_epoch``), merge a commit (``after_commit``, the group,
its policy and its members changed first), seal a beacon (``seal``), hear
one (``on_beacon``), and let a queued beacon go out. Each step has its
answer or its error, and what it wrote, told, sent, drew and woke, in
order. The timer's random draws are logged with what they drew: the Rust
host answers each with the Python's.
"""

# ruff: noqa: PLR2004 - the seeded draws' odds

import asyncio
import importlib.util
import json
import random
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

from agentconnect.runtime import freshness as fresh
from agentconnect.runtime.engine import DaemonError

FILE = "runtime-freshness-timer.json"


def _rules() -> Any:
    """The rules' section (``freshness.py``), for its seeded worlds."""
    path = Path(__file__).with_name("freshness.py")
    spec = importlib.util.spec_from_file_location("_freshness_rules_section", path)
    if spec is None or spec.loader is None:
        msg = f"no module at {path}"
        raise ImportError(msg)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


RULES = _rules()
ME, PEERS, GROUPS = RULES.ME, RULES.PEERS, RULES.GROUPS


class _Draws:
    """The timer's random source, every draw logged with what it drew."""

    def __init__(self, rng: random.Random, log: list[Any]) -> None:
        self._rng, self._log = rng, log

    def uniform(self, low: float, high: float) -> float:
        value = self._rng.uniform(low, high)
        self._log.append(["uniform", low, high, value])
        return value


class _Engine(RULES._Engine):
    """The rules' engine, with what the timer asks besides: every group, a
    queued beacon's state, and sending one."""

    def __init__(self, world: dict[str, Any], log: list[Any]) -> None:
        super().__init__(world, log)
        self.sent = 0
        self.store.groups = lambda: [SimpleNamespace(**g) for g in world["groups"]]
        self.store.outbox_state_of = world["outbox"].get

    def send_message(
        self, group_id: str, body: dict[str, Any], *, kind: str, internal: bool
    ) -> str:
        self.log.append(["send", group_id, body, kind, internal])
        refused = self.world.get("refuse")
        if refused is not None:
            raise DaemonError(refused, "scripted")
        if self.world.get("send_fails"):
            msg = "scripted"
            raise RuntimeError(msg)
        self.sent += 1
        msg_id = f"beacon-{self.sent}"
        self.world["outbox"][msg_id] = "queued"
        return msg_id


def _changed(rng: random.Random, world: dict[str, Any], gid: str) -> dict[str, Any]:
    """A merged commit's changes to group ``gid``: its next epoch, maybe a
    new policy, members joined and gone."""
    group = next(g for g in world["groups"] if g["group_id"] == gid)
    row = dict(group)
    row["epoch"] = group["epoch"] + rng.choice([0, 1, 1, 2])
    if rng.random() < 0.3:
        row["policy"] = RULES._policy(rng, gid)
    people = [m["identity"] for m in world["members"].get(gid, [])]
    joined = rng.sample(PEERS, rng.randrange(3))
    if rng.random() < 0.15:
        joined.append(ME)
    gone = [p for p in people if p != ME and rng.random() < 0.2]
    after = sorted({*people, *joined} - set(gone)) or [ME]
    members = [{"identity": i, "instances": RULES._instances(rng, i)} for i in after]
    return {"group": row, "members": members, "joined": sorted(set(joined))}


def _step(rng: random.Random, world: dict[str, Any]) -> dict[str, Any]:
    gid = rng.choice(GROUPS)
    op = rng.choice(
        ["step"] * 5
        + ["entered_epoch"] * 2
        + ["after_commit", "after_commit", "seal", "sent"]
        + ["on_beacon"] * 2
    )
    step: dict[str, Any] = {"op": op, "group_id": gid}
    group = next(g for g in world["groups"] if g["group_id"] == gid)
    if op == "entered_epoch":
        step["epoch"] = group["epoch"] + rng.choice([-1, 0, 0, 1])
    elif op == "after_commit":
        step |= _changed(rng, world, gid)
    elif op == "seal":
        step["inner"] = rng.choice(
            [
                {"kind": fresh.BEACON, "body": {"epoch": 0, "at": 0}},
                {"kind": "a2a.message", "body": {"text": "hi"}},
                {"kind": fresh.BEACON},
            ]
        )
        step["epoch"] = group["epoch"]
    elif op == "sent":
        queued = sorted(k for k, v in world["outbox"].items() if v == "queued")
        step["msg_id"] = rng.choice(queued) if queued else "beacon-none"
    elif op == "on_beacon":
        # As the rules' section hears one: credit for the timer to settle.
        now = world["now_ms"] / 1000
        epoch = group["epoch"] - rng.choice([0, 0, 0, 1])
        step["identity"] = rng.choice([*PEERS, ME])
        step["epoch"] = epoch
        step["body"] = {"epoch": epoch, "at": int(now + rng.choice([-100, -20, 0, 5]))}
        world["now_ms"] += rng.choice([0, 500, 5_000])
    if op == "step":
        world["refuse"] = "group_not_active" if rng.random() < 0.1 else None
        world["send_fails"] = rng.random() < 0.05
        world["now_ms"] += rng.choice([0, 1_000, 8_000, 20_000, 45_000, 130_000])
    step["refuse"] = world.get("refuse")
    step["send_fails"] = world.get("send_fails", False)
    step["now_ms"] = world["now_ms"]
    return step


def _run(service: Any, engine: _Engine, step: dict[str, Any]) -> Any:
    world, gid, op = engine.world, step["group_id"], step["op"]
    world["refuse"], world["send_fails"] = step["refuse"], step["send_fails"]
    world["now_ms"] = step["now_ms"]
    if op == "step":
        return asyncio.run(service.step())
    if op == "entered_epoch":
        return service.entered_epoch(gid, step["epoch"])
    if op == "after_commit":
        world["groups"] = [step["group"] if g["group_id"] == gid else g for g in world["groups"]]
        world["members"][gid] = step["members"]
        summary = {"epoch": step["group"]["epoch"]}
        return asyncio.run(service.after_commit(gid, summary, step["joined"]))
    if op == "seal":
        inner = json.loads(json.dumps(step["inner"]))
        service.seal(inner, step["epoch"])
        return inner
    if op == "sent":
        if step["msg_id"] in world["outbox"]:
            world["outbox"][step["msg_id"]] = "sent"
        return None
    return RULES._run(service, engine, step)


def _service(engine: _Engine, rng: random.Random, log: list[Any]) -> Any:
    service = cast("Any", fresh.FreshnessService(cast("Any", engine)))
    service._rng = _Draws(rng, log)
    service.wake = lambda: log.append(["wake"])
    return service


def vectors(gen: Any) -> dict[str, Any]:
    rng = random.Random(gen.SEED + 232)  # noqa: S311 - test vectors, not secrets
    cases = []
    for _ in range(56):
        world = RULES._world(rng)
        world["outbox"] = {}
        start = json.loads(json.dumps(world))
        log: list[Any] = []
        engine = _Engine(world, log)
        service = _service(engine, random.Random(rng.randrange(1 << 30)), log)  # noqa: S311
        steps = []
        for _ in range(13):
            step = _step(rng, world)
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
            "Epoch freshness's timer and hooks, from the Python FreshnessService over a "
            "scripted engine: seeded worlds (groups, members, this instance, the clock, "
            "each group's stored state) and steps on each (step, entered_epoch, "
            "after_commit with the group's changes, seal, on_beacon, a beacon sent), with "
            "the answer or error and what each step wrote (kv_set), told (emit), sent "
            "(send), drew (uniform, with the value) and woke (wake, wake_outbox), in order."
        ),
        "cases": cases,
    }
