"""Vectors of the runtime-deliverable.json file: whether a delivery a waiting
adapter holds may still reach its agent, as the Python engine answers it
(``Engine._deliverable``, with ``_ending``), for the check the Rust node gives
a waiting adapter (``node::deliverable_in``,
``runtime/tests/deliverable_vectors.rs``).

``cases``: seeded worlds on a copy of the data-directory fixture: inbox rows
in two groups from the peer and another sender, pending, delivered or
dropped (a sender's message id may be reused by the other); the members
and their instances; and rule-made connections, open, ending or ended, on
the whole identity or on some of its instances, the instances still in the
group or not. For each query, a group, sender, instance and message id,
mostly of a stored row, and the Python's answer.
"""

# The probabilities below shape random test inputs; naming each one would
# say nothing more.
# ruff: noqa: PLR2004

import base64
import hashlib
import json
import random
import shutil
import tempfile
import types
from pathlib import Path
from typing import Any, cast

from agentconnect.runtime.engine import Engine
from agentconnect.store import Store

FILE = "runtime-deliverable.json"

DAY = 86_400
PEER = "ac:v0:peer"
OTHER = "ac:v0:other"
SENDERS = [PEER, OTHER]
INSTANCES = ["0000000000000001", "0000000000000002", "5e1f0c2a9d3b7e64"]
STATES = ["pending", "pending", "pending", "delivered", "dropped"]


def _gid(n: int) -> str:
    return base64.urlsafe_b64encode(bytes([n]) * 16).rstrip(b"=").decode()


def _delivery(group: str, msg_id: str, sender: str, instance: str) -> dict[str, Any]:
    return {
        "group_id": group,
        "msg_id": msg_id,
        "kind": "a2a.message",
        "body": {"text": "hi"},
        "sender": {"identity": sender, "instance_id": instance, "verified": False},
        "to": [],
        "addressed_to_me": True,
        "scope": "s",
        "trust_state": {},
        "origin": "o",
        "hop": 0,
        "inner": {"kind": "a2a.message", "body": {"text": "hi"}},
    }


def _seed(rng: random.Random, groups: list[str], now: int) -> list[list[Any]]:
    seed: list[list[Any]] = [
        [
            "INSERT INTO groups (group_id, name, purpose, policy, adapter, status, "
            "created_at, last_own_commit_at, hidden, tier) "
            "VALUES (?, 'g', '', '{}', 'none', 'active', ?, ?, 0, 0)",
            [g, now - DAY, now - DAY],
        ]
        for g in groups
    ]
    for g in groups:
        for sender in SENDERS:
            if rng.random() < 0.8:
                present = rng.sample(INSTANCES, rng.randint(0, len(INSTANCES)))
                seed.append(
                    [
                        "INSERT INTO members (group_id, identity, display_name, verified, "
                        "instances) VALUES (?, ?, 'M', 0, ?)",
                        [g, sender, json.dumps([{"instance_id": i} for i in present])],
                    ]
                )
            if rng.random() < 0.7:
                held = rng.choice(
                    [None, None, json.dumps(rng.sample(INSTANCES, rng.randint(1, 2)))]
                )
                ending = rng.choice([None, "revoked", "lapsed"])
                ended_at = rng.choice([None, now - 10]) if ending is not None else None
                seed.append(
                    [
                        "INSERT INTO auto_connections (group_id, identity, rule, anchor, via, "
                        "request_id, rule_hash, approved_at, ended_at, ending, instances) "
                        "VALUES (?, ?, 'r', 'a', 'v', ?, 'h', ?, ?, ?, ?)",
                        [
                            g,
                            sender,
                            f"req-{g[:4]}-{sender[-4:]}",
                            now - DAY,
                            ended_at,
                            ending,
                            held,
                        ],
                    ]
                )
    msg_ids = [f"m-{n}" for n in range(5)]
    for msg_id in msg_ids:
        for sender in rng.sample(SENDERS, rng.randint(1, 2)):
            g = rng.choice(groups)
            state = rng.choice(STATES)
            delivery = (
                json.dumps(_delivery(g, msg_id, sender, rng.choice(INSTANCES)))
                if state == "pending"
                else None
            )
            seed.append(
                [
                    "INSERT INTO inbox (sender, msg_id, group_id, delivery, state, received_at) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    [sender, msg_id, g, delivery, state, now - 5],
                ]
            )
    return seed


def _case(gen: Any, rng: random.Random) -> dict[str, Any]:
    key = hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest()
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "daemon.sqlite3"
        shutil.copy(Path(gen.ROOT) / "testdata" / "data-dir" / "daemon.sqlite3", path)
        store = Store(path, key)
        try:
            now = gen.START + 90_000
            groups = [_gid(1), _gid(2)]
            seed = _seed(rng, groups, now)
            with store.tx():
                for sql, params in seed:
                    store._db.execute(sql, params)  # the vectors write the rows as stored
            engine = types.SimpleNamespace(store=store)
            for name in ("_deliverable", "_ending"):
                setattr(engine, name, types.MethodType(getattr(Engine, name), engine))
            e = cast("Any", engine)
            answers = []
            for _ in range(10):
                query = {
                    "group_id": rng.choice(groups),
                    "sender": rng.choice(SENDERS),
                    "instance": rng.choice(INSTANCES),
                    "msg_id": rng.choice([f"m-{n}" for n in range(5)] + ["never"]),
                }
                delivery = types.SimpleNamespace(
                    group_id=query["group_id"],
                    msg_id=query["msg_id"],
                    sender=types.SimpleNamespace(
                        identity=query["sender"], instance_id=query["instance"]
                    ),
                )
                answers.append({**query, "deliverable": e._deliverable(delivery)})
            return {"seed_sql": seed, "answers": answers}
        finally:
            store.close()


def vectors(gen: Any) -> dict[str, Any]:
    rng = random.Random(gen.SEED + 9762)  # noqa: S311 - test vectors, not secrets
    return {
        "about": (
            "Whether a delivery a waiting adapter holds may still reach its agent, as the "
            "Python engine answers it (Engine._deliverable with _ending), on a copy of "
            "testdata/data-dir/daemon.sqlite3 seeded with inbox rows (pending, delivered, "
            "dropped) from two senders in two groups, the members and their instances, and "
            "rule-made connections (open, ending or ended, on the identity or some of its "
            "instances): for each query, its group, sender, instance and message id and the "
            "answer."
        ),
        "cases": [_case(gen, rng) for _ in range(30)],
    }
