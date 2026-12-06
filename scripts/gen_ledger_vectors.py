#!/usr/bin/env python3
"""Write ``testdata/runtime-ledger.json``: what the Python runtime's replay
ledgers (``agentconnect.runtime.ledger``, SPEC 6.2 "Replays" and 6.6.3 step
6) answer and store, for the Rust runtime to answer the same
(``runtime/tests/ledger_vectors.rs``, ADR-011).

- ``join_quota`` over uses and per-invite limits, the reason each refusal is
  dropped with, and the key the core gives an entry.
- Scenarios on a copy of ``testdata/data-dir/daemon.sqlite3``, each on one
  ledger with a small capacity: requests remembered (a ``remember_in`` that
  inserts the entry into the real core ledger, which refuses a full ledger
  and a knock id that isn't 16 bytes, or one that refuses with a chosen
  kind), loads at a capacity (lower than the rows, too), and purges, with the
  core's entries and the ledger's table after each call.

Run with ``--check`` to fail when the file is stale
(``daemon/tests/test_ledger_vectors.py`` does).
"""

from __future__ import annotations

import hashlib
import json
import random
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any

import agentconnect_core as ac
from agentconnect.relay import b64
from agentconnect.runtime import ledger
from agentconnect.store import Ledger, Store

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "testdata" / "runtime-ledger.json"
SEED = 2026_12_06
NOW = 1_735_689_600
INVITES = ("inv-a", "inv-b")
KINDS = ("replay", "busy", "malformed", "expired")
REMEMBER, PURGE = 0.7, 0.85  # of the calls: remember, then purge, then load
NEW_REF, REFUSED = 0.8, 0.2  # a new KeyPackageRef; a refusal of a chosen kind
AGAIN, WELL_SIZED = 0.3, 0.9  # an id remembered before; a knock id of 16 bytes


def _tables(store: Store) -> dict[str, list[list[Any]]]:
    db = store._db  # the vectors read the rows as stored
    return {
        "knock_ledger": [
            list(r) for r in db.execute("SELECT * FROM knock_ledger ORDER BY knock_id")
        ],
        "join_ledger": [
            list(r) for r in db.execute("SELECT * FROM join_ledger ORDER BY request_id")
        ],
    }


def _entries(core: ac.ReplayLedger) -> list[list[Any]]:
    return [[e[0].hex(), e[1].hex(), e[2]] for e in core.entries()]


def _entry_id(rng: random.Random, which: Ledger, ids: list[str]) -> str:
    if ids and rng.random() < AGAIN:
        return rng.choice(ids)  # a replay of one remembered
    if which == "knock":
        size = 16 if rng.random() < WELL_SIZED else rng.choice([15, 17])
        return b64(rng.randbytes(size))
    return b64(rng.randbytes(12))


def _scenario(rng: random.Random, store: Store, which: Ledger) -> dict[str, Any]:
    capacity = rng.randint(3, 6)
    core = ledger.load(store, which, capacity)
    steps: list[dict[str, Any]] = [
        {
            "op": "load",
            "args": {"capacity": capacity},
            "result": None,
            "entries": _entries(core),
            "tables": _tables(store),
        }
    ]
    ids: list[str] = []
    for _ in range(rng.randint(10, 24)):
        roll = rng.random()
        now = NOW + rng.randint(0, 4000)
        step: dict[str, Any]
        if roll < REMEMBER:
            entry_id = _entry_id(rng, which, ids)
            kp_ref = rng.randbytes(16) if rng.random() < NEW_REF else bytes.fromhex("aa" * 16)
            forget_after = now + rng.randint(-100, 3900)
            invite = rng.choice(INVITES) if which == "join" else None
            refuse = rng.choice(KINDS) if rng.random() < REFUSED else None

            def remember_in(
                c: ac.ReplayLedger,
                *,
                e: str = entry_id,
                k: bytes = kp_ref,
                until: int = forget_after,
                refuse: str | None = refuse,
            ) -> None:
                if refuse is not None:
                    err = ac.AgentConnectError("refused")
                    err.kind = refuse
                    raise err
                key = ledger.entry_key(which, e)
                if c.seen(key, k):
                    err = ac.AgentConnectError("seen")
                    err.kind = "replay"
                    raise err
                c.insert(key, k, until)

            with store.tx():
                result = ledger.remember(
                    store,
                    which,
                    core,
                    remember_in,
                    entry_id=entry_id,
                    kp_ref=kp_ref,
                    forget_after=forget_after,
                    invite_id=invite,
                )
            if result is None:
                ids.append(entry_id)
            args = {
                "entry_id": entry_id,
                "kp_ref": kp_ref.hex(),
                "forget_after": forget_after,
                "invite_id": invite,
                "refuse": refuse,
            }
            step = {"op": "remember", "args": args, "result": result}
        elif roll < PURGE:
            with store.tx():
                ledger.purge(store, which, core, now)
            step = {"op": "purge", "args": {"now": now}, "result": None}
        else:
            capacity = rng.randint(1, 6)
            core = ledger.load(store, which, capacity)
            step = {"op": "load", "args": {"capacity": capacity}, "result": core.capacity}
        step["entries"] = _entries(core)
        step["tables"] = _tables(store)
        steps.append(step)
    return {"ledger": which, "steps": steps}


def _edges(store: Store, which: Ledger) -> dict[str, Any]:
    """Scripted, drawing nothing: an entry purged at exactly its
    ``forget_after`` is kept; one second later it goes."""
    core = ledger.load(store, which, 4)
    steps: list[dict[str, Any]] = [
        {
            "op": "load",
            "args": {"capacity": 4},
            "result": None,
            "entries": _entries(core),
            "tables": _tables(store),
        }
    ]
    entry_id = b64(bytes(16)) if which == "knock" else "edge-1"
    kp_ref, until = bytes(range(16)), NOW + 100
    invite = "inv-a" if which == "join" else None

    def remember_in(c: ac.ReplayLedger) -> None:
        c.insert(ledger.entry_key(which, entry_id), kp_ref, until)

    with store.tx():
        result = ledger.remember(
            store,
            which,
            core,
            remember_in,
            entry_id=entry_id,
            kp_ref=kp_ref,
            forget_after=until,
            invite_id=invite,
        )
    args = {
        "entry_id": entry_id,
        "kp_ref": kp_ref.hex(),
        "forget_after": until,
        "invite_id": invite,
        "refuse": None,
    }
    steps.append(
        {
            "op": "remember",
            "args": args,
            "result": result,
            "entries": _entries(core),
            "tables": _tables(store),
        }
    )
    for now in (until, until + 1):
        with store.tx():
            ledger.purge(store, which, core, now)
        steps.append(
            {
                "op": "purge",
                "args": {"now": now},
                "result": None,
                "entries": _entries(core),
                "tables": _tables(store),
            }
        )
    return {"ledger": which, "steps": steps}


def _bad_rows(key: bytes) -> list[dict[str, Any]]:
    """A stored knock id the ledger can't hold (not 16 bytes, or not
    canonical base64url), as a foreign or hand-edited row: loading the
    ledger fails on it, as the core binding's ``id_len`` and ``unb64`` do,
    rather than dropping it."""
    out = []
    for knock_id in (b64(bytes(15)), b64(bytes(17)), "not base64"):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "daemon.sqlite3"
            shutil.copy(ROOT / "testdata" / "data-dir" / "daemon.sqlite3", path)
            store = Store(path, key)
            try:
                with store.tx():
                    store.ledger_add(knock_id, b64(bytes(16)), NOW, ledger="knock")
                try:
                    ledger.load(store, "knock", 4)
                    error = None
                except ac.AgentConnectError as e:
                    error = e.kind
                except ValueError:
                    error = "not_base64url"
            finally:
                store.close()
        out.append({"knock_id": knock_id, "error": error})
    return out


def vectors() -> dict[str, Any]:
    rng = random.Random(SEED)  # noqa: S311 - test vectors, not secrets
    key = hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest()
    quotas = [
        {"max_uses": u, "per_invite": p, "quota": ledger.join_quota(u, p)}
        for u in (0, 1, 15, 16, 17, 100, 300)
        for p in (10, 64, 100, 1024)
    ]
    reasons = [
        {
            "ledger": which,
            "kind": kind,
            "reason": ledger.REASONS[which].get(kind, f"{which}_check:{kind}"),
        }
        for which in ("knock", "join")
        for kind in KINDS
    ]
    keys = []
    for which in ("knock", "join"):
        texts = ("msg-1", "\xe9t\xe9") if which == "join" else ()
        for entry_id in (b64(bytes(range(16))), b64(b"\xff" * 16), *texts):
            keys.append(
                {"ledger": which, "id": entry_id, "key": ledger.entry_key(which, entry_id).hex()}
            )
    scenarios = []
    for n in range(24):
        which: Ledger = "knock" if n % 2 == 0 else "join"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "daemon.sqlite3"
            shutil.copy(ROOT / "testdata" / "data-dir" / "daemon.sqlite3", path)
            store = Store(path, key)
            try:
                scenarios.append(_scenario(rng, store, which))
            finally:
                store.close()
    for which in ("knock", "join"):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "daemon.sqlite3"
            shutil.copy(ROOT / "testdata" / "data-dir" / "daemon.sqlite3", path)
            store = Store(path, key)
            try:
                scenarios.append(_edges(store, which))
            finally:
                store.close()
    return {
        "join_quota": quotas,
        "reasons": reasons,
        "keys": keys,
        "bad_rows": _bad_rows(key),
        "scenarios": scenarios,
    }


def render(data: dict[str, Any]) -> str:
    """One case per line, compact within it."""
    lines = ["{"]
    items = list(data.items())
    for i, (k, value) in enumerate(items):
        comma = "," if i < len(items) - 1 else ""
        lines.append(f"{json.dumps(k)}: [")
        lines.extend(
            json.dumps(case, separators=(",", ":")) + ("," if j < len(value) - 1 else "")
            for j, case in enumerate(value)
        )
        lines.append("]" + comma)
    lines.append("}")
    return "\n".join(lines) + "\n"


def outputs() -> dict[Path, str]:
    """Each vector file and what it should hold."""
    return {OUT: render(vectors())}


def main(argv: list[str]) -> int:
    for path, text in outputs().items():
        if "--check" not in argv:
            path.write_text(text, encoding="utf-8")
        elif not path.exists() or path.read_text(encoding="utf-8") != text:
            print(
                f"{path.relative_to(ROOT)} is stale: run scripts/gen_ledger_vectors.py",
                file=sys.stderr,
            )
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
