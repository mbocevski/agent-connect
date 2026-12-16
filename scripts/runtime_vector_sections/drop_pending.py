"""Vectors of the runtime-drop-pending.json file: which of a group's pending
deliveries the end of a sender's connection drops, and what the audit log
records of each, as the Python engine decides it (``Engine.drop_pending_from``
with ``_drop_if_ending``'s ``sent_by``), for ``runtime/src/deliver.rs``
(``deliver::sent_by``, ``runtime/tests/drop_pending_vectors.rs``).

``cases``: seeded inbox rows of one group: deliveries from the peer or
another sender, from one of three instances, of any kind, with inner
messages whose JSON has non-ASCII text, escapes, numbers and nesting (so
its size in characters is the Python's ``len``); a row with no delivery, and
a row with no group. For each: the identity whose connection ends and its
instances (all of them, some, none), and the rows dropped, in order, with
each one's audit fields; or that the Python raised, for a stored delivery
it can't read. A case with such a row has `raises` (the Python's answer:
the step keeps nothing), `unreadable` (the rows the Rust drops for it,
deliberately) and `dropped` as the Python drops them without that row.
"""

# The probabilities below shape random test inputs; naming each one would
# say nothing more.
# ruff: noqa: PLR2004

import contextlib
import random
import types
from typing import Any

from agentconnect.runtime.engine import Engine
from agentconnect.store import InboxRow

FILE = "runtime-drop-pending.json"

GROUP = "Z3JvdXAtb25lLXRlc3Q"
PEER = "ac:v0:peer"
OTHER = "ac:v0:other"
INSTANCES = ["0000000000000001", "0000000000000002", "5e1f0c2a9d3b7e64"]
KINDS = ["text", "data", "a2a.task_status", "control.capabilities"]
TEXTS = ["hi", "hé", "line\nbreak", 'a "quote"', "emoji \U0001f600", "tab\there", ""]


def _inner(rng: random.Random, kind: str) -> dict[str, Any]:
    body: dict[str, Any] = {"text": rng.choice(TEXTS)}
    if rng.random() < 0.4:
        body["n"] = rng.choice([0, -3, 1.5, 10**12, 2.0])
    if rng.random() < 0.3:
        body["nested"] = {"list": [rng.choice(TEXTS), None, True], "z": {}}
    inner: dict[str, Any] = {"kind": kind, "body": body}
    if rng.random() < 0.3:
        inner["reply_to"] = ["m0"]
    return inner


def _delivery(rng: random.Random, msg_id: str, sender: str, instance: str) -> dict[str, Any]:
    kind = rng.choice(KINDS)
    inner = _inner(rng, kind)
    return {
        "group_id": GROUP,
        "msg_id": msg_id,
        "kind": kind,
        "body": inner["body"],
        "sender": {"identity": sender, "instance_id": instance, "verified": rng.random() < 0.5},
        "to": [],
        "addressed_to_me": True,
        "scope": "s",
        "trust_state": {},
        "origin": "o",
        "hop": 0,
        "inner": inner,
    }


def _rows(rng: random.Random, malformed: bool) -> list[InboxRow]:
    rows = []
    for seq in range(1, rng.randint(1, 9) + 1):
        msg_id = f"m{seq}"
        sender = rng.choice([PEER, PEER, OTHER])
        roll = rng.random()
        if roll < 0.08:
            rows.append(InboxRow(seq, sender, msg_id, GROUP, None, "pending"))
        elif roll < 0.14:
            rows.append(InboxRow(seq, sender, msg_id, None, {"any": 1}, "pending"))
        else:
            delivery = _delivery(rng, msg_id, sender, rng.choice(INSTANCES))
            rows.append(InboxRow(seq, sender, msg_id, GROUP, delivery, "pending"))
    if malformed:
        at = rng.randrange(len(rows) + 1)
        rows.insert(at, InboxRow(99, PEER, "m-bad", GROUP, {"sender": {}}, "pending"))
    return rows


def _engine(rows: list[InboxRow], dropped: list[int], audits: list[dict[str, Any]]) -> Any:
    store = types.SimpleNamespace(
        pending_deliveries=lambda group_id: [r for r in rows if group_id == GROUP],
        tx=contextlib.nullcontext,
        set_inbox_state=lambda seq, state: dropped.append(seq) if state == "dropped" else None,
    )

    def audit(group_id: str, direction: str, **fields: Any) -> None:
        audits.append({"group_id": group_id, "direction": direction, **fields})

    engine = types.SimpleNamespace(
        store=store,
        safety=types.SimpleNamespace(audit=audit),
        adapters={},
    )
    engine._drop_if_ending = types.MethodType(Engine._drop_if_ending, engine)
    return engine


def _case(rng: random.Random) -> dict[str, Any]:
    malformed = rng.random() < 0.1
    rows = _rows(rng, malformed)
    identity = rng.choice([PEER, OTHER, "ac:v0:nobody"])
    instances = rng.choice(
        [None, None, [], [rng.choice(INSTANCES)], rng.sample(INSTANCES, 2), INSTANCES]
    )
    case: dict[str, Any] = {
        "rows": [
            {"seq": r.seq, "msg_id": r.msg_id, "group_id": r.group_id, "delivery": r.delivery}
            for r in rows
        ],
        "identity": identity,
        "instances": instances,
    }
    only = None if instances is None else frozenset(instances)
    if malformed:
        # The Python raises on a row it can't read, and the step keeps
        # nothing; the Rust drops that row too (`unreadable`) and the rest
        # as the Python drops them without it.
        try:
            Engine.drop_pending_from(_engine(rows, [], []), GROUP, identity, only)
        except Exception:  # whatever the Python raises
            case["raises"] = True
        case["unreadable"] = [r.seq for r in rows if r.msg_id == "m-bad"]
        rows = [r for r in rows if r.msg_id != "m-bad"]
    dropped: list[int] = []
    audits: list[dict[str, Any]] = []
    Engine.drop_pending_from(_engine(rows, dropped, audits), GROUP, identity, only)
    case["dropped"] = [
        {
            "seq": seq,
            "msg_id": a["msg_id"],
            "kind": a["kind"],
            "size": a["size"],
            "sender": a["sender"],
            "reason": a["reason"],
        }
        for seq, a in zip(dropped, audits, strict=True)
    ]
    return case


def vectors(gen: Any) -> dict[str, Any]:
    rng = random.Random(gen.SEED + 4410)  # noqa: S311 - test vectors, not secrets
    return {
        "about": (
            "Which of a group's pending deliveries the end of a sender's connection drops, as "
            "the Python engine decides it (Engine.drop_pending_from, _drop_if_ending with "
            "sent_by): seeded inbox rows, the identity and its instances (null: all), and the "
            "rows dropped in order with each one's audit fields. For a stored delivery the "
            "Python can't read: raises (the Python's answer), the unreadable rows the Rust "
            "drops, and the drops without them."
        ),
        "cases": [_case(rng) for _ in range(120)],
    }
