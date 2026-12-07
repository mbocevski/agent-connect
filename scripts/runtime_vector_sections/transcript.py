"""Vectors of the runtime-transcript.json file: a group's transcript as the
Python store writes and trims it (``Store.transcript_add``,
``transcript_bytes`` and ``transcript`` in ``agentconnect.store``), for
``store::policy::transcript_add`` (``runtime/tests/transcript_vectors.rs``).

``runs``: seeded runs of ``transcript_add`` on a copy of the data-directory
fixture, with limits small enough that each trim fires (a sender's rows, a
group's rows, a group's bytes, all groups' bytes), each call with a digest
of ``transcript`` and ``transcript_bytes`` after it, the tables in full at
the end, and what the reader answers then.
"""

import hashlib
import json
import random
import shutil
import tempfile
from pathlib import Path
from typing import Any

from agentconnect.store import Store

FILE = "runtime-transcript.json"

TABLES = {
    "transcript": "SELECT * FROM transcript ORDER BY seq",
    "transcript_bytes": "SELECT * FROM transcript_bytes ORDER BY group_id",
}


def _tables(store: Store) -> dict[str, Any]:
    db = store._db  # the vectors read the rows as stored
    return {t: [list(r) for r in db.execute(q).fetchall()] for t, q in TABLES.items()}


def _digest(tables: dict[str, Any]) -> str:
    text = json.dumps(tables, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(text.encode()).hexdigest()


def _inner(rng: random.Random) -> dict[str, Any]:
    """An inner message: its keys out of order, text that isn't ASCII, and
    nesting, as json.dumps(sort_keys=True) writes them."""
    words = ["hello", "grüße", "日本", 'a"quote', "line\nbreak", "x" * rng.randint(1, 60)]
    return {
        "v": 0,
        "kind": rng.choice(["a2a.message", "a2a.task_status", "control.close"]),
        "sender": "ac:v0:s",
        "body": {
            "parts": [{"text": rng.choice(words), "kind": "text"}],
            "n": rng.randint(0, 9),
            "flag": rng.choice([True, False, None]),
            "ratio": rng.choice([0.5, 1.0, 2.25]),
        },
        "to": ["*"],
    }


# One message of a fixed size, for the runs whose limits are counted in it.
FIXED = {"v": 0, "kind": "a2a.message", "body": {"parts": [{"kind": "text", "text": "x"}]}}
FIXED_SIZE = len(json.dumps(FIXED, sort_keys=True))
OPEN = {"max_rows": 1000, "max_sender_rows": 1000, "max_bytes": 1_000_000}


def _story(
    gen: Any, rng: random.Random, n: int, limits: dict[str, int] | None = None
) -> dict[str, Any]:
    key = hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest()
    fixed = limits is not None
    limits = limits or {
        "max_rows": rng.choice([4, 8, 50]),
        "max_sender_rows": rng.choice([2, 3, 50]),
        "max_group_bytes": rng.choice([600, 1500, 100_000]),
        "max_bytes": rng.choice([900, 2500, 100_000]),
    }
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "daemon.sqlite3"
        shutil.copy(Path(gen.ROOT) / "testdata" / "data-dir" / "daemon.sqlite3", path)
        store = Store(path, key)
        try:
            steps, at = [], gen.START
            for i in range(n):
                at += rng.choice([0, 1, 7])
                call = {
                    "group_id": rng.choice(["g", "g", "h", "k"]),
                    "at": at,
                    "direction": rng.choice(["in", "out"]),
                    "sender": rng.choice(["ac:v0:a", "ac:v0:b", "ac:v0:c"]),
                    "msg_id": f"m{i}",
                    "kind": rng.choice(["a2a.message", "a2a.task_status"]),
                    "inner": FIXED if fixed else _inner(rng),
                }
                with store.tx():
                    store.transcript_add(
                        call["group_id"],
                        at=call["at"],
                        direction=call["direction"],
                        sender=call["sender"],
                        msg_id=call["msg_id"],
                        kind=call["kind"],
                        inner=call["inner"],
                        **limits,
                    )
                steps.append({"call": call, "digest": _digest(_tables(store))})
            read = {
                g: {
                    "bytes": store.transcript_bytes(g),
                    "rows": store.transcript(g, after=0, limit=3),
                }
                for g in ("g", "h", "k", "none")
            }
            return {
                "limits": limits,
                "steps": steps,
                "tables": _tables(store),
                "bytes": store.transcript_bytes(),
                "read": read,
            }
        finally:
            store.close()


def vectors(gen: Any) -> dict[str, Any]:
    rng = random.Random(gen.SEED + 7501)  # noqa: S311 - test vectors, not secrets
    return {
        "about": (
            "A group's transcript as the Python store writes and trims it (transcript_add, "
            "transcript_bytes, transcript): seeded runs on a copy of "
            "testdata/data-dir/daemon.sqlite3 with small limits, each call with a digest of "
            "transcript and transcript_bytes after it."
        ),
        "runs": [_story(gen, rng, 60) for _ in range(6)]
        + [
            # A group's bytes one past their limit, and a group whose limit
            # is under one message: its entries go, and its total with them.
            _story(gen, rng, 12, {**OPEN, "max_group_bytes": 2 * FIXED_SIZE - 1}),
            _story(gen, rng, 6, {**OPEN, "max_group_bytes": FIXED_SIZE - 1}),
        ],
    }
