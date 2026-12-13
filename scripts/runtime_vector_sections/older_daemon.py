"""Vectors of the runtime-older-daemon.json file: whether the journal entry
being finished was written by a daemon from before its commit summaries
reported leaves (``Engine._journalled_by_an_older_daemon``), the real method
over a stand-in core's pending journal, for ``journal::older_daemon``
(``runtime/tests/older_daemon_vectors.rs``).

``cases``: the pending entries (each key and its context's text) and the key
asked about, and the answer.
"""

import json
import random
import types
from typing import Any

FILE = "runtime-older-daemon.json"

KEYS = ["mb1/m1", "mb1/m2", "mb2/m1"]
REPEAT = 0.15  # how often a case repeats a key


def _context(rng: random.Random) -> str:
    env = {"group_id": "g", "msg_id": "m1", "sender": "mb1"}
    good = {"env": env, "from_relay": True}
    return rng.choice(
        [
            json.dumps(good | {"left_reported": True}),
            json.dumps(good | {"left_reported": True}),
            json.dumps(good),
            json.dumps(good | {"left_reported": False}),
            json.dumps(good | {"left_reported": 0}),
            json.dumps(good | {"left_reported": ""}),
            json.dumps(good | {"left_reported": "yes"}),
            json.dumps(good | {"left_reported": []}),
            json.dumps(good | {"left_reported": [0]}),
            json.dumps(good | {"left_reported": None}),
            json.dumps(good | {"left_reported": 0.0}),
            json.dumps([1, 2]),
            json.dumps("text"),
            "null",
            "{not json",
            "",
            "[" * 200 + "]" * 200,
        ]
    )


def _answer(entries: list[dict[str, Any]], key: str) -> bool:
    from agentconnect.runtime.engine import Engine  # noqa: PLC0415

    engine = types.SimpleNamespace(
        client=types.SimpleNamespace(journal_pending=lambda: [dict(e) for e in entries])
    )
    method = types.MethodType(Engine._journalled_by_an_older_daemon, engine)
    return bool(method(key))


def vectors(gen: Any) -> dict[str, Any]:
    rng = random.Random(gen.SEED + 7951)  # noqa: S311 - test vectors, not secrets
    cases = []
    for _ in range(120):
        keys = rng.sample(KEYS, rng.randint(0, len(KEYS)))
        if keys and rng.random() < REPEAT:
            keys.append(keys[0])  # the first entry with the key answers
        entries = [{"key": k, "context": _context(rng)} for k in keys]
        key = rng.choice(KEYS)
        cases.append({"entries": entries, "key": key, "older": _answer(entries, key)})
    marked = json.dumps({"env": {}, "left_reported": True})
    unmarked = json.dumps({"env": {}})
    deep = '{"env": {}, "x": ' + "[" * 200 + "]" * 200 + "}"
    for entries in (
        # A key repeated: the first entry under it answers.
        [{"key": "mb1/m1", "context": unmarked}, {"key": "mb1/m1", "context": marked}],
        [{"key": "mb1/m1", "context": marked}, {"key": "mb1/m1", "context": unmarked}],
        # An object nested past the bound isn't read: not an older daemon's.
        [{"key": "mb1/m1", "context": deep}],
    ):
        cases.append({"entries": entries, "key": "mb1/m1", "older": _answer(entries, "mb1/m1")})
    return {
        "about": "Engine._journalled_by_an_older_daemon over a stand-in core's pending journal",
        "cases": cases,
    }
