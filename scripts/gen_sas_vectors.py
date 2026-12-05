"""Write the SAS run vectors: what the Python runtime's SAS runs
(``agentconnect.runtime.sas``, SPEC 11) answer and store, so the Rust runtime
(ADR-011, phase 2d) can be checked against them.

* ``testdata/runtime-sas-leaves.json``: the run's limits and texts, and its
  checks on what a peer sends: ``_canonical_b64`` (canonical base64url of a
  given size), ``canonical_identity`` and ``label``
  (``runtime/tests/sas_leaves_vectors.rs``).
* ``testdata/runtime-sas-store.json``: the store's SAS tables
  (``agentconnect.store``: ``sas_answered``, ``sas_sent`` and
  ``sas_warnings``), call by call on a copy of the data-directory fixture,
  with the rows as stored (``runtime/tests/sas_store_vectors.rs``).

``daemon/tests/test_sas_vectors.py`` recomputes every answer, so the files
can't drift from the Python.

usage: gen_sas_vectors.py [--check]
"""

# The probabilities and sizes below shape random test inputs; naming each
# one would say nothing more.
# ruff: noqa: PLR2004

from __future__ import annotations

import base64
import hashlib
import json
import random
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any

from agentconnect.relay import b64
from agentconnect.runtime import sas
from agentconnect.runtime.sas import _canonical_b64, canonical_identity, label

ROOT = Path(__file__).resolve().parents[1]
LEAVES_OUT = ROOT / "testdata" / "runtime-sas-leaves.json"
STORE_OUT = ROOT / "testdata" / "runtime-sas-store.json"
SEED = 2026_12_06
KEY_LEN = 32  # an identity's key (SPEC 2)


def _b64_spellings(rng: random.Random, size: int) -> list[Any]:
    """Spellings of ``size`` random bytes and near misses: other sizes,
    padding, the standard alphabet, trailing bits that aren't zero,
    whitespace, non-ASCII and values that aren't text."""
    raw = rng.randbytes(size)
    good = b64(raw)
    out: list[Any] = [good, b64(raw[:-1]), b64(raw + b"\x00"), "", good + "="]
    std = base64.b64encode(raw).decode().rstrip("=")
    out.append(std)
    if good:
        last = good[-1]
        # A last character whose unused bits aren't zero (size % 3 != 0).
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        idx = alphabet.index(last)
        out.append(good[:-1] + alphabet[idx ^ 1])
        out.append(good[:-1] + alphabet[idx ^ 0b11])
        out.append(" " + good)
        out.append(good[:5] + "\n" + good[5:])
        out.append(good[:-1] + "é")
        out.append(good.upper())
    out.extend([None, 7, [], {"v": good}, True])
    return out


def leaves_vectors() -> dict[str, Any]:
    rng = random.Random(SEED)  # noqa: S311 - test vectors, not secrets
    b64_cases = []
    for size in (32, 32, 32, 16, 1, 2, 3, 31, 33):
        for value in _b64_spellings(rng, size):
            for want in (size, 32):
                got = _canonical_b64(value, want)
                b64_cases.append(
                    {"value": value, "size": want, "bytes": None if got is None else got.hex()}
                )
    identities = []
    for value in _b64_spellings(rng, KEY_LEN):
        for prefix in ("ac:v0:", "ac:v1:", "AC:v0:", "", "ac:v0"):
            candidate = prefix + value if isinstance(value, str) else value
            identities.append({"value": candidate, "canonical": canonical_identity(candidate)})
    labels = []
    for _ in range(20):
        hexed = f"{rng.getrandbits(64):016x}"
        labels.append({"instance": hexed, "label": label(hexed)})
    for short in ("", "abc", "0123456789abcdef0", "ééééééééé"):
        labels.append({"instance": short, "label": label(short)})
    constants = {
        "kinds": [sas.SAS_COMMIT, sas.SAS_REVEAL, sas.SAS_CANCEL],
        "run_timeout_secs": sas.RUN_TIMEOUT_SECS,
        "held_ttl_secs": sas.HELD_TTL_SECS,
        "unpaired_notice_secs": sas.UNPAIRED_NOTICE_SECS,
        "same_window_secs": sas.SAME_WINDOW_SECS,
        "sibling_window_secs": sas.SIBLING_WINDOW_SECS,
        "max_restarts": sas.MAX_RESTARTS,
        "warning_stop": sas.WARNING_STOP,
        "budget": sas.BUDGET,
        "budget_window_secs": sas.BUDGET_WINDOW_SECS,
        "update_defer_secs": sas.UPDATE_DEFER_SECS,
        "max_epoch": sas.MAX_EPOCH,
        "nonce_len": sas.NONCE_LEN,
        "events": sorted(sas.SAS_EVENTS),
        "always_warning": sorted(sas.ALWAYS_WARNING),
        "own_ends": sorted(sas.OWN_ENDS),
        "proposal_pending": sas.PROPOSAL_PENDING,
        "stop_text": sas.STOP_TEXT,
        "unpaired_text": sas.UNPAIRED_TEXT,
        "warning_text": sas.WARNING_TEXT,
        "replicas_text": sas.REPLICAS_TEXT,
    }
    return {
        "constants": constants,
        "canonical_b64": b64_cases,
        "canonical_identity": identities,
        "labels": labels,
    }


# -- the store's SAS tables ---------------------------------------------------

SAS_TABLES = {
    "sas_answered": "group_id, epoch, commitment",
    "sas_sent": "group_id, commitment",
    "sas_warnings": "group_id, peer",
}
GROUPS = ("gSASAAAAAAAAAAAAAAAAAA", "gSASBBBBBBBBBBBBBBBBBB")
PEERS = ("ac:v0:alice", "ac:v0:bob", "ac:v0:éve")


def _cell(value: Any) -> Any:
    return {"hex": bytes(value).hex()} if isinstance(value, (bytes, memoryview)) else value


def _sas_tables(store: Any) -> dict[str, list[list[Any]]]:
    db = store._db  # the vectors read the rows as stored
    return {
        t: [[_cell(c) for c in row] for row in db.execute(f"SELECT * FROM {t} ORDER BY {order}")]  # noqa: S608
        for t, order in SAS_TABLES.items()
    }


def _commitment(rng: random.Random, store: Any) -> bytes:
    """A commitment: one already stored, now and then, else a new one."""
    kept = [bytes(r[0]) for r in store._db.execute("SELECT commitment FROM sas_sent")]
    kept += [bytes(r[0]) for r in store._db.execute("SELECT commitment FROM sas_answered")]
    if kept and rng.random() < 0.5:
        return rng.choice(kept)
    return rng.randbytes(32)


def _sas_op(rng: random.Random, store: Any, now: int) -> dict[str, Any]:  # noqa: PLR0911
    """One store call on the SAS tables, with random arguments, and what it
    answered."""
    group = rng.choice(GROUPS)
    peer = rng.choice(PEERS)
    epoch = rng.randint(0, 4)
    op = rng.choice(
        ["add_sent"] * 3
        + ["add_answered"] * 3
        + ["set_warnings"] * 3
        + ["answered", "warnings", "sent", "forget_sent", "forget_sent_before"]
        + ["forget_answered", "forget_all_sent"]
    )
    if op == "forget_all_sent" and rng.random() < 0.7:
        op = "add_sent"  # a restart is rare
    if op == "answered":
        c = _commitment(rng, store)
        args = {"group_id": group, "epoch": epoch, "commitment": c.hex()}
        return {"op": op, "args": args, "result": store.sas_answered(group, epoch, c)}
    if op == "add_answered":
        c = _commitment(rng, store)
        store.add_sas_answered(group, epoch, c)
        return {"op": op, "args": {"group_id": group, "epoch": epoch, "commitment": c.hex()}}
    if op == "forget_answered":
        store.forget_sas_answered(group, epoch)
        return {"op": op, "args": {"group_id": group, "epoch": epoch}}
    if op == "add_sent":
        c = _commitment(rng, store)
        store.add_sas_sent(group, epoch, peer, c, now)
        args = {"group_id": group, "epoch": epoch, "peer": peer, "commitment": c.hex(), "at": now}
        return {"op": op, "args": args}
    if op == "forget_sent":
        c = _commitment(rng, store)
        store.forget_sas_sent(group, c)
        return {"op": op, "args": {"group_id": group, "commitment": c.hex()}}
    if op == "forget_sent_before":
        store.forget_sas_sent_before(group, epoch)
        return {"op": op, "args": {"group_id": group, "epoch": epoch}}
    if op == "forget_all_sent":
        store.forget_all_sas_sent()
        return {"op": op, "args": {}}
    if op == "sent":
        rows = sorted(store.sas_sent(), key=lambda r: (r["group_id"], r["commitment"]))
        result = [{**r, "commitment": r["commitment"].hex()} for r in rows]
        return {"op": op, "args": {}, "result": result}
    if op == "warnings":
        count, committers = store.sas_warnings(group, peer)
        return {"op": op, "args": {"group_id": group, "peer": peer}, "result": [count, committers]}
    count = rng.choice([0, 1, 2, 3, -1])
    committers = [rng.choice(PEERS) for _ in range(rng.choice([0, 1, 2, 17, 20]))]
    store.set_sas_warnings(group, peer, count, committers)
    args = {"group_id": group, "peer": peer, "count": count, "committers": committers}
    return {"op": "set_warnings", "args": args}


def store_vectors() -> dict[str, Any]:
    """``agentconnect.store``'s SAS calls on a copy of the data-directory
    fixture, for ``testdata/runtime-sas-store.json``."""
    from agentconnect.store import Store  # noqa: PLC0415 - only these vectors open a store

    rng = random.Random(SEED + 1)  # noqa: S311 - test vectors, not secrets
    key = hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest()
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "daemon.sqlite3"
        shutil.copy(ROOT / "testdata" / "data-dir" / "daemon.sqlite3", path)
        store = Store(path, key)
        steps: list[dict[str, Any]] = []
        try:
            for i in range(300):
                step = _sas_op(rng, store, 1_735_689_600 + i)
                step.setdefault("result", None)
                if i % 20 == 19:
                    step["tables"] = _sas_tables(store)
                steps.append(step)
            steps.append({"op": "end", "args": {}, "result": None, "tables": _sas_tables(store)})
        finally:
            store.close()
    return {"steps": steps}


def render(data: dict[str, Any]) -> str:
    """One case per line, compact within it."""
    lines = ["{"]
    items = list(data.items())
    for i, (key, value) in enumerate(items):
        comma = "," if i < len(items) - 1 else ""
        if isinstance(value, list):
            lines.append(f"{json.dumps(key)}: [")
            lines.extend(
                _compact(case) + ("," if j < len(value) - 1 else "") for j, case in enumerate(value)
            )
            lines.append("]" + comma)
        else:
            lines.append(f"{json.dumps(key)}: {_compact(value)}{comma}")
    lines.append("}")
    return "\n".join(lines) + "\n"


def _compact(value: Any) -> str:
    return json.dumps(value, separators=(",", ":"))


def outputs() -> dict[Path, str]:
    """Each vector file and what it should hold."""
    return {LEAVES_OUT: render(leaves_vectors()), STORE_OUT: render(store_vectors())}


def main(argv: list[str]) -> int:
    for path, text in outputs().items():
        if "--check" not in argv:
            path.write_text(text, encoding="utf-8")
        elif not path.exists() or path.read_text(encoding="utf-8") != text:
            print(
                f"{path.relative_to(ROOT)} is stale: run scripts/gen_sas_vectors.py",
                file=sys.stderr,
            )
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
