"""Vectors of the runtime-triggered.json file: which of a group's adapters a
message that triggers is for, as the Python engine decides it
(``Engine._triggered_adapter``), for ``runtime/src/triggered.rs``
(``runtime/tests/triggered_vectors.rs``).

``cases``: seeded worlds on a copy of the data-directory fixture: adapters
registered (plain or a restricted tier's endpoint, answering or not), the
config's list (with names nothing registered), a plain group (its list
pinned or not) and a tier group, the messages this instance sent through
each adapter in either group (``sent_via``), and the task requests granted
to a sender (``request_tasks``). For each message, from the peer or
another sender: its ``reply_to`` (this group's messages, the other
group's, ids nothing sent, non-strings, past the 16 read) or a task update
naming a task, and the adapter the Python engine triggers, if any.
"""

# The probabilities below shape random test inputs; naming each one would
# say nothing more.
# ruff: noqa: PLR2004

import base64
import hashlib
import random
import shutil
import tempfile
import types
from pathlib import Path
from typing import Any, cast

from agentconnect.runtime.engine import Engine
from agentconnect.store import Store

FILE = "runtime-triggered.json"

DAY = 86_400
PEER = "ac:v0:peer"
OTHER = "ac:v0:other"
ADAPTERS = ["a", "b", "c", "r1", "r2"]
TASK_KINDS = ["a2a.task_status", "a2a.task_artifact"]


def _gid(n: int) -> str:
    return base64.urlsafe_b64encode(bytes([n]) * 16).rstrip(b"=").decode()


class _Adapter:
    """What ``adapter_names`` and ``_triggered_adapter`` read of an adapter."""

    def __init__(self, *, restricted: bool, answers: bool) -> None:
        self.restricted = restricted
        self._answers = answers

    def capabilities(self) -> Any:
        return types.SimpleNamespace(answers=self._answers)


def _inner(rng: random.Random, msg_ids: list[str]) -> dict[str, Any]:
    pool: list[Any] = [*msg_ids, *msg_ids, "never-sent", 7, None]
    refs = [rng.choice(pool) for _ in range(rng.choice([0, 1, 2, 3, 18]))]
    if rng.random() < 0.15 and len(refs) > 16:
        # A reference past the 16 read names a message an adapter sent.
        refs[16] = rng.choice(msg_ids)
    inner: dict[str, Any] = {"kind": "a2a.message", "body": {}}
    if rng.random() < 0.4:
        inner = {
            "kind": rng.choice(TASK_KINDS),
            "body": {"taskId": rng.choice(["t-1", "t-2", "", "x" * 300])},
        }
        # A task update names messages this instance sent, granted to its
        # sender or not: only the granting request steers.
        refs = rng.sample(msg_ids, 3)
    if rng.random() < 0.9:
        inner["reply_to"] = refs
    elif rng.random() < 0.5:
        inner["reply_to"] = "m-0"  # not a list: nothing read
    return inner


def _case(gen: Any, rng: random.Random) -> dict[str, Any]:
    key = hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest()
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "daemon.sqlite3"
        shutil.copy(Path(gen.ROOT) / "testdata" / "data-dir" / "daemon.sqlite3", path)
        store = Store(path, key)
        try:
            now = gen.START + 90_000
            registered: list[dict[str, Any]] = [
                {
                    "name": n,
                    "restricted": n.startswith("r"),
                    "answers": rng.random() < 0.7,
                }
                for n in rng.sample(ADAPTERS, rng.randint(1, len(ADAPTERS)))
            ]
            config = rng.sample([*ADAPTERS, "gone"], rng.randint(0, 3))
            plain, tier = _gid(1), _gid(2)
            seed: list[list[Any]] = []
            pinned = rng.choice([None, '["b", "a"]', '["gone"]', "[]"])
            for g, is_tier, pin in ((plain, 0, pinned), (tier, 1, None)):
                seed.append(
                    [
                        "INSERT INTO groups (group_id, name, purpose, policy, adapter, status, "
                        "created_at, last_own_commit_at, hidden, tier, adapters) "
                        "VALUES (?, 'g', '', '{}', 'none', 'active', ?, ?, 0, ?, ?)",
                        [g, now - DAY, now - DAY, is_tier, pin],
                    ]
                )
            msg_ids = [f"m-{n}" for n in range(6)]
            for msg_id in msg_ids:
                group = rng.choice([plain, tier])
                # Mostly an adapter this runtime runs, so references steer.
                ran = [r["name"] for r in registered]
                via = rng.choice([*ran, *ran, *ADAPTERS, "gone"])
                seed.append(
                    [
                        "INSERT INTO sent_via (group_id, msg_id, adapter, at) VALUES (?, ?, ?, ?)",
                        [group, msg_id, via, now],
                    ]
                )
                if rng.random() < 0.5:
                    seed.append(
                        [
                            "INSERT INTO request_tasks "
                            "(group_id, msg_id, responder, instance, task_id, at) "
                            "VALUES (?, ?, ?, '00', ?, ?)",
                            [
                                group,
                                msg_id,
                                rng.choice([PEER, OTHER]),
                                rng.choice(["t-1", "t-2"]),
                                now,
                            ],
                        ]
                    )
            with store.tx():
                for sql, params in seed:
                    store._db.execute(sql, params)  # the vectors write the rows as stored

            engine = types.SimpleNamespace(
                store=store,
                adapters={
                    r["name"]: _Adapter(restricted=r["restricted"], answers=r["answers"])
                    for r in registered
                },
                config=types.SimpleNamespace(adapter_names=config),
                _unregistered=set(),
            )
            for name in ("_triggered_adapter", "adapter_names", "listed_adapters"):
                setattr(engine, name, types.MethodType(getattr(Engine, name), engine))
            e = cast("Any", engine)
            answers = []
            for _ in range(8):
                group = rng.choice([plain, plain, tier])
                sender = rng.choice([PEER, PEER, OTHER])
                inner = _inner(rng, msg_ids)
                delivery = types.SimpleNamespace(
                    inner=inner, sender=types.SimpleNamespace(identity=sender)
                )
                answers.append(
                    {
                        "group_id": group,
                        "sender": sender,
                        "inner": inner,
                        "names": e.adapter_names(group),
                        "triggered": e._triggered_adapter(group, delivery),
                    }
                )
            return {
                "registered": registered,
                "config": config,
                "seed_sql": seed,
                "answers": answers,
            }
        finally:
            store.close()


def vectors(gen: Any) -> dict[str, Any]:
    rng = random.Random(gen.SEED + 8608)  # noqa: S311 - test vectors, not secrets
    return {
        "about": (
            "Which of a group's adapters a message that triggers is for, as the Python engine "
            "decides it (Engine._triggered_adapter), on a copy of "
            "testdata/data-dir/daemon.sqlite3 seeded with a plain and a tier group, the "
            "messages sent through each adapter (sent_via) and the task requests granted "
            "(request_tasks): the adapters registered (restricted or not, answering or not), "
            "the config's list, and for each message its group, sender, inner, the group's "
            "adapters and the adapter it triggers."
        ),
        "cases": [_case(gen, rng) for _ in range(60)],
    }
