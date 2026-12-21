"""Write the SAS run vectors: what the Python runtime's SAS runs
(``agentconnect.runtime.sas``, SPEC 11) answer and store, so the Rust runtime
(ADR-011, phase 2d) can be checked against them.

* ``testdata/runtime-sas-leaves.json``: the run's limits and texts, and its
  checks on what a peer sends: ``_canonical_b64`` (canonical base64url of a
  given size), ``canonical_identity`` and ``label``
  (``runtime/tests/sas_leaves_vectors.rs``).
* ``testdata/runtime-sas-runs.json``: the runs themselves
  (``SasService``): seeded scenarios of runs the human starts, views,
  answers, cancels and gives up, the peers' commitments, reveals and
  cancels (in and out of their shape), and the outbox's answers, on the
  real ``SasService`` over a stand-in engine, a scripted core and the real
  store's SAS tables. Each step records every call to the core with its
  answer, the random ids drawn, the messages queued, the events told and
  the tables (``runtime/tests/sas_runs_vectors.rs``).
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
import types
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast, override

from agentconnect.relay import b64
from agentconnect.runtime import sas
from agentconnect.runtime.engine import DaemonError, Engine
from agentconnect.runtime.sas import (
    Run,
    SasError,
    SasService,
    _canonical_b64,
    canonical_identity,
    label,
)
from agentconnect.store import MemberRow

if TYPE_CHECKING:
    from agentconnect.store import GroupRow

ROOT = Path(__file__).resolve().parents[1]
LEAVES_OUT = ROOT / "testdata" / "runtime-sas-leaves.json"
STORE_OUT = ROOT / "testdata" / "runtime-sas-store.json"
RUNS_OUT = ROOT / "testdata" / "runtime-sas-runs.json"
RANDOM_SCENARIOS = 14
START = 1_735_689_600  # 2025-01-01T00:00:00Z, the fake clocks' start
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


# -- the runs (SasService) ----------------------------------------------------


class RefusedError(Exception):
    """The scripted core's refusal (as ``ac.AgentConnectError``)."""

    kind = "other"


class MayPassError(RefusedError):
    """A failure the scripted core says may pass (its ``transient`` kind:
    storage, keys, randomness, internal)."""

    kind = "transient"


class PanickedError(Exception):
    """A panic in the scripted core (as ``ac.CoreError``)."""


def fake_commitment(  # noqa: PLR0913, PLR0917 - the core's own arguments
    group_id: str, epoch: int, sender: str, inst: int, peer: str, nonce: bytes
) -> bytes:
    """The scripted core's commitment: any function of every input will
    do, as the run only compares commitments; the real one is pinned by
    ``testdata/sas-commit-reveal.json``."""
    text = json.dumps([group_id, epoch, sender, inst, peer, nonce.hex()])
    return hashlib.sha256(b"commit" + text.encode()).digest()


class FakeNonce:
    def __init__(self, raw: bytes) -> None:
        self.raw = raw

    def reveal(self) -> bytes:
        return self.raw


class SasWorld:
    """One group as the core and the store see it, the clock, and the
    peers' side of each run."""

    def __init__(self, rng: random.Random) -> None:
        self.rng = rng
        self.group = b64(rng.randbytes(16))
        self.me = "ac:v0:" + b64(rng.randbytes(32))
        self.my_instance = f"{rng.getrandbits(64):016x}"
        self.epoch = rng.choice([1, 2, 5])
        self.now = START
        self.status: str | None = "active"
        self.pending_commit = False
        self.pending_proposals = False
        self.code_fails = False
        # A core call's name -> how many of its next calls fail as ones that
        # may pass; each failure is recorded as the call, answered
        # "transient".
        self.transient: dict[str, int] = {}
        # identity -> (display name, [instance hex])
        self.members: dict[str, tuple[str | None, list[str]]] = {
            self.me: ("me", [self.my_instance]),
        }
        if rng.random() < 0.3:
            self.members[self.me][1].append(f"{rng.getrandbits(64):016x}")
        for i in range(rng.randint(1, 2)):
            peer = "ac:v0:" + b64(rng.randbytes(32))
            insts = [f"{rng.getrandbits(64):016x}" for _ in range(rng.randint(1, 2))]
            self.members[peer] = (rng.choice([f"peer{i}", None]), insts)
        # (peer identity, instance) -> the nonce of its commitment this epoch
        self.nonces: dict[tuple[str, str], bytes] = {}

    def peers(self) -> list[str]:
        return [m for m in self.members if m != self.me]

    def snapshot(self) -> dict[str, Any]:
        return {
            "epoch": self.epoch,
            "now": self.now,
            "status": self.status,
            "pending_commit": self.pending_commit,
            "pending_proposals": self.pending_proposals,
            "code_fails": self.code_fails,
            "members": [
                {"identity": m, "display_name": name, "instances": insts}
                for m, (name, insts) in self.members.items()
            ],
        }


class SasClient:
    """The core as a run asks it, scripted, each call written to ``calls``."""

    def __init__(self, w: SasWorld, calls: list[list[Any]]) -> None:
        self.w, self.calls = w, calls

    def _ours(self, gid: bytes) -> None:
        if b64(gid) != self.w.group:
            msg = "a call about another group"
            raise ValueError(msg)

    def _may_fail(self, name: str, args: list[Any]) -> None:
        """A failure that may pass, if the world scripted one for ``name``."""
        left = self.w.transient.get(name, 0)
        if left:
            self.w.transient[name] = left - 1
            self.calls.append(["core", name, args, "transient"])
            msg = "storage busy"
            raise MayPassError(msg)

    def epoch(self, gid: bytes) -> int:
        self._ours(gid)
        self._may_fail("epoch", [self.w.group])
        return self.w.epoch

    def has_pending_commit(self, gid: bytes) -> bool:
        self._ours(gid)
        return self.w.pending_commit

    def has_pending_proposals(self, gid: bytes) -> bool:
        self._ours(gid)
        return self.w.pending_proposals

    def sas_nonce(self) -> FakeNonce:
        self._may_fail("sas_nonce", [])
        raw = self.w.rng.randbytes(32)
        self.calls.append(["core", "sas_nonce", [], raw.hex()])
        return FakeNonce(raw)

    def sas_commitment(self, gid: bytes, peer: str, nonce: FakeNonce) -> bytes:
        self._ours(gid)
        w = self.w
        self._may_fail("sas_commitment", [w.group, peer, nonce.raw.hex()])
        got = fake_commitment(w.group, w.epoch, w.me, int(w.my_instance, 16), peer, nonce.raw)
        self.calls.append(["core", "sas_commitment", [w.group, peer, nonce.raw.hex()], got.hex()])
        return got

    def sas_code(  # noqa: PLR0913, PLR0917 - the core's own arguments
        self, gid: bytes, epoch: int, nonce: FakeNonce, peer: str, inst: int, peer_nonce: bytes
    ) -> Any:
        self._ours(gid)
        args = [self.w.group, epoch, nonce.raw.hex(), peer, inst, peer_nonce.hex()]
        self._may_fail("sas_code", args)
        if self.w.code_fails or epoch != self.w.epoch:
            self.calls.append(["core", "sas_code", args, None])
            msg = "wrong epoch or no such member"
            raise RefusedError(msg)
        digest = hashlib.sha256(b"code" + json.dumps(args).encode()).digest()
        decimal = "-".join(str(1000 + int.from_bytes(digest[i : i + 2]) % 8192) for i in (0, 2, 4))
        code = {"decimal": decimal, "emoji_indices": [b % 64 for b in digest[6:13]]}
        self.calls.append(["core", "sas_code", args, code])
        return types.SimpleNamespace(**code)


def _static_commitment(calls: list[list[Any]]) -> Any:
    def commitment(  # noqa: PLR0913, PLR0917 - the core's own arguments
        gid: bytes, epoch: int, sender: str, inst: int, peer: str, nonce: bytes
    ) -> bytes:
        got = fake_commitment(b64(gid), epoch, sender, inst, peer, nonce)
        calls.append(
            ["core", "expected", [b64(gid), epoch, sender, inst, peer, nonce.hex()], got.hex()]
        )
        return got

    return commitment


class SasEngine:
    """The engine as SasService sees it, each effect written to ``calls``."""

    def __init__(self, w: SasWorld, store: Any) -> None:
        self.w = w
        self.me = w.me
        self.instance = types.SimpleNamespace(instance_id_hex=w.my_instance)
        self.calls: list[list[Any]] = []
        self.client = SasClient(w, self.calls)
        self.store = store
        self.options = types.SimpleNamespace(backoff_rng=None)
        store.members = lambda g: (
            [
                MemberRow(
                    identity=m,
                    display_name=name,
                    role="member",
                    verified=False,
                    instances=[{"instance_id": i} for i in insts],
                )
                for m, (name, insts) in sorted(w.members.items())
            ]
            if g == w.group
            else []
        )
        store.group = lambda g: (
            types.SimpleNamespace(group_id=g, status=w.status)
            if g == w.group and w.status is not None
            else None
        )
        store.set_verified = self._set_verified
        store.enqueue = self._enqueue_row
        store.drop_queued_sas = self._drop_queued_sas
        self._group_or_raise = types.MethodType(Engine._group_or_raise, self)
        self._core_epoch = types.MethodType(Engine._core_epoch, self)
        self._core_epoch_strict = types.MethodType(Engine._core_epoch_strict, self)
        self._display_name = types.MethodType(Engine._display_name, self)

    def now(self) -> int:
        return self.w.now

    def _drop_queued_sas(self) -> int:
        self.calls.append(["drop_queued_sas"])
        return 0

    def _set_verified(
        self, group_id: str, identity: str, verified: bool, epoch: int | None
    ) -> bool:
        self.calls.append(["set_verified", group_id, identity, verified, epoch])
        return identity in self.w.members

    def _defer(self, action: Any) -> None:
        action()

    def inner(self, kind: str, body: dict[str, Any], to: list[str], **kw: Any) -> dict[str, Any]:
        return {"kind": kind, "body": body, "to": to, **kw}

    def _enqueue(self, kind: str, group_id: str | None, payload: dict[str, Any]) -> int:
        self.calls.append(["enqueue", kind, group_id, json.dumps(payload)])
        return len(self.calls)

    def _enqueue_row(
        self, kind: str, group_id: str | None, payload: dict[str, Any], _now: int
    ) -> int:
        # As `_enqueue`: the recovery queues its cancels at start.
        self.calls.append(["enqueue", kind, group_id, json.dumps(payload)])
        return len(self.calls)


class RecordedService(SasService):
    """``SasService`` with its event sink and its timer's wake written to
    the calls: everything else is the real service."""

    def __init__(self, engine: SasEngine) -> None:
        super().__init__(cast("Engine", engine))
        self.recorder = engine

    @override
    def _emit(self, group_id: str, kind: str, **data: Any) -> None:
        self.recorder.calls.append(["tell", group_id, kind, json.dumps(data)])

    @override
    def wake(self) -> None:
        self.recorder.calls.append(["wake"])


def _ids(rng: random.Random, calls: list[list[Any]]) -> Any:
    def token_bytes(n: int) -> bytes:
        raw = rng.randbytes(n)
        calls.append(["id", b64(raw)])
        return raw

    return types.SimpleNamespace(token_bytes=token_bytes)


def _queued(calls: list[list[Any]]) -> list[dict[str, Any]]:
    """The ceremony messages queued so far in ``calls``, as payloads."""
    return [json.loads(c[3]) for c in calls if c[0] == "enqueue"]


class SasScenario:
    """One group's runs, step by step."""

    def __init__(self, rng: random.Random, store: Any) -> None:
        self.rng = rng
        self.w = SasWorld(rng)
        self.e = SasEngine(self.w, store)
        self.svc = RecordedService(self.e)
        self.sent: list[dict[str, Any]] = []  # every ceremony payload queued
        self.sealed: list[dict[str, Any]] = []  # the metas sealed
        self.steps: list[dict[str, Any]] = []
        self.world: dict[str, Any] | None = None
        self.tables = _sas_tables(store)
        self.first = self.tables

    def record(self, op: str, args: dict[str, Any], result: Any) -> None:
        self.sent += _queued(self.e.calls)
        now = self.w.snapshot()
        step: dict[str, Any] = {}
        if now != self.world:
            step["world"] = self.world = now
        step.update({"op": op, "args": args, "result": result, "calls": self.e.calls})
        self.e.calls = []
        self.e.client.calls = self.e.calls
        after = _sas_tables(self.e.store)
        if after != self.tables:
            step["tables"] = self.tables = after
        self.steps.append(step)

    def human(self, op: str, args: dict[str, Any], call: Any) -> None:
        try:
            result: Any = {"ok": call()}
        except (SasError, DaemonError) as err:
            result = {"error": [err.code, str(err)]}
        except MayPassError:
            # The route answers `internal`: the human asks again.
            result = {"transient": True}
        self.record(op, args, result)


def _runs_of(svc: SasService) -> list[Run]:
    return list(svc._runs.values())


def _message(  # noqa: PLR0913, PLR0917
    sc: SasScenario,
    kind: str,
    sender: str,
    inst: str,
    body: dict[str, Any],
    to: list[str] | None,
    *,
    clean: bool = False,
) -> None:
    """A ceremony message received from ``sender``'s ``inst``, now and then
    out of its shape (never when ``clean``)."""
    rng, w = sc.rng, sc.w
    epoch = w.epoch
    inner: dict[str, Any] = {
        "kind": kind,
        "sender": sender,
        "instance_id": inst,
        "origin": "human",
        "hop": 0,
        "to": to,
        "body": body,
    }
    roll = 1.0 if clean else rng.random()
    if roll < 0.04:
        inner["origin"] = "agent"
    elif roll < 0.08:
        inner["hop"] = rng.choice([1, False, 0.0])
    elif roll < 0.11:
        inner["reply_to"] = ["x"]
    elif roll < 0.13:
        inner["addressee"] = [w.me]
    elif roll < 0.16:
        inner["sender"] = w.me
    elif roll < 0.2:
        body["epoch"] = rng.choice([epoch - 1, epoch + 1, True, str(epoch)])
    elif roll < 0.23:
        epoch = max(epoch - 1, 0)  # sealed in the epoch before
        body["epoch"] = epoch
    group = cast("GroupRow", types.SimpleNamespace(group_id=w.group, status=w.status))
    event = {"sender": {"identity": sender, "instance_id_hex": inst}, "epoch": epoch}
    try:
        sc.svc.on_message(group, event, inner)
        result: Any = None
    except MayPassError:
        # The message is tried again later, nothing of a run changed.
        result = {"transient": True}
    sc.record("on_message", {"event": event, "inner": inner}, result)


def _epoch_change(sc: SasScenario, committer: str | None) -> None:
    """A commit merged by ``committer``: the world moves to the next epoch."""
    w = sc.w
    w.epoch += 1
    w.nonces.clear()
    sc.svc.on_epoch_changed(w.group, committer)
    sc.record("on_epoch_changed", {"committer": committer}, None)


def _recover(sc: SasScenario) -> None:
    """The daemon starts again: runs don't survive it."""
    sc.svc = RecordedService(sc.e)
    sc.sealed = []
    sc.svc.recover()
    sc.record("recover", {}, None)


def _meta_of(sc: SasScenario, run: Run, kind: str) -> dict[str, Any] | None:
    metas = [
        p["sas"] for p in sc.sent if p["sas"]["run"] == run.run_id and p["sas"]["kind"] == kind
    ]
    return metas[-1] if metas else None


def _meta(sc: SasScenario, run: Run, kind: str) -> dict[str, Any]:
    """The meta of ``run``'s last ``kind`` queued, which a story knows is there."""
    meta = _meta_of(sc, run, kind)
    if meta is None:
        msg = f"{run.run_id} queued no {kind}"
        raise ValueError(msg)
    return meta


def _exchange(sc: SasScenario, run: Run) -> None:
    """The peer's side of ``run``, in order: its commitment, the relay
    taking this instance's, this instance's reveal sealed, and the peer's
    reveal; now and then one goes wrong (a nonce that wasn't committed,
    another instance's reveal)."""
    rng, w, svc = sc.rng, sc.w, sc.svc
    insts = w.members[run.peer][1]
    inst = run.want_instance if run.want_instance in insts else rng.choice(insts)
    if run.paired is None:
        nonce = rng.randbytes(32)
        w.nonces[(run.peer, inst)] = nonce
        commitment = fake_commitment(w.group, w.epoch, run.peer, int(inst, 16), w.me, nonce)
        body = {"commitment": b64(commitment), "epoch": w.epoch, "peer": w.me}
        _message(sc, "control.sas_commit", run.peer, inst, body, [w.me], clean=True)
    meta = _meta_of(sc, run, "control.sas_commit")
    if meta is not None and not run.commit_accepted:
        svc.on_sent(meta)
        sc.record("on_sent", {"meta": meta}, None)
    reveal = _meta_of(sc, run, "control.sas_reveal")
    if reveal is not None and reveal not in sc.sealed and not svc.stale(reveal, w.epoch):
        sc.sealed.append(reveal)
        svc.on_sealed(reveal)
        sc.record("on_sealed", {"meta": reveal}, None)
    if run.paired is not None and run.commitment is not None:
        inst = run.paired[0] if rng.random() < 0.9 else rng.choice(insts)
        nonce = w.nonces.get((run.peer, inst), rng.randbytes(32))
        if rng.random() < 0.08:
            nonce = rng.randbytes(32)  # not the committed one: a bad reveal
        body = {"answers": b64(run.commitment), "epoch": w.epoch, "nonce": b64(nonce)}
        _message(sc, "control.sas_reveal", run.peer, inst, body, [w.me], clean=True)


def _run_op(sc: SasScenario) -> None:  # noqa: PLR0911, PLR0912, PLR0915 - one branch per call
    rng, w, svc = sc.rng, sc.w, sc.svc
    runs = _runs_of(svc)
    run = rng.choice(runs) if runs else None
    peers = w.peers()
    op = rng.choice(
        ["start"] * 3
        + ["peer_commit"] * 4
        + ["sent"] * 3
        + ["sealed"] * 3
        + ["peer_reveal"] * 4
        + ["view", "view", "confirm", "labels", "peer_started", "cancel", "mismatch"]
        + ["peer_cancel", "sibling_commit", "send_failed", "stale", "garbage", "tick"]
        + ["epoch_change", "step", "step", "defer", "recover"]
    )
    if op == "epoch_change":
        _epoch_change(sc, rng.choice([w.me, *peers, None]))
        return
    if op == "step":
        w.now += rng.choice([0, 1, 30, 60, 300, 600, 1200])
        sc.record("step", {}, svc.step())
        return
    if op == "defer":
        w.now += rng.choice([0, 60, 600])
        sc.record("defer", {}, svc.defer(w.group))
        return
    if op == "recover":
        _recover(sc)
        return
    if op == "tick":
        w.now += rng.choice([1, 30, 61, 300, 601])
        if rng.random() < 0.2:
            w.pending_commit = not w.pending_commit
        if rng.random() < 0.1:
            w.pending_proposals = not w.pending_proposals
        if rng.random() < 0.1:
            w.code_fails = not w.code_fails
        if rng.random() < 0.05:
            w.status = rng.choice([None, "left", "active"])
        sc.record("tick", {}, None)
        return
    waiting = [r for r in runs if r.state in ("waiting", "exchanging") and r.peer in w.members]
    if waiting and rng.random() < 0.35:
        _exchange(sc, rng.choice(waiting))
        return
    if op == "start" or run is None:
        peer = rng.choice([*peers, *peers, w.me, "ac:v0:nobody"])
        instance = None
        if rng.random() < 0.3 and peer in w.members:
            instance = rng.choice([*w.members[peer][1], "0000000000000000"])
        acknowledge = rng.random() < 0.2
        args = {"peer": peer, "instance": instance, "acknowledge": acknowledge}
        sc.human(
            "start",
            args,
            lambda: svc.start(w.group, peer, instance=instance, acknowledge=acknowledge),
        )
        return
    rid = run.run_id
    if op == "view":
        sc.human("view", {"run": rid}, lambda: svc.view(w.group, rid))
    elif op == "confirm":
        peer = run.peer if rng.random() < 0.85 else rng.choice([*peers, w.me])
        sc.human("confirm", {"run": rid, "peer": peer}, lambda: svc.confirm(w.group, rid, peer))
    elif op == "labels":
        mine, theirs = label(w.my_instance), label(run.paired[0] if run.paired else "x" * 8)
        options = [
            (theirs, mine),
            (mine, theirs),
            (label(rng.choice(w.members[run.peer][1])) if run.peer in w.members else "zzzz", mine),
        ]
        if len(w.members[w.me][1]) > 1:
            options.append((options[2][0], label(w.members[w.me][1][1])))
        pair = rng.choice(options)
        sc.human(
            "labels",
            {"run": rid, "theirs": list(pair)},
            lambda: svc.labels(w.group, rid, pair),
        )
    elif op == "peer_started":
        sc.human("peer_started", {"run": rid}, lambda: svc.peer_started(w.group, rid))
    elif op == "cancel":
        sc.human("cancel", {"run": rid}, lambda: svc.cancel(w.group, rid))
    elif op == "mismatch":
        target = rid if rng.random() < 0.8 else None
        sc.human("mismatch", {"run": target}, lambda: svc.mismatch(w.group, target))
    elif op in ("peer_commit", "sibling_commit"):
        if op == "sibling_commit":
            sender = w.me
            others = [i for i in w.members[w.me][1] if i != w.my_instance] or ["feedfacecafebeef"]
            inst = rng.choice(others)
            target = rng.choice(peers)
        else:
            sender = run.peer if rng.random() < 0.7 else rng.choice(peers)
            if sender not in w.members:
                return
            inst = rng.choice(w.members[sender][1])
            target = w.me if rng.random() < 0.9 else rng.choice([*peers, "ac:v0:x"])
        nonce = rng.randbytes(32)
        w.nonces[(sender, inst)] = nonce
        commitment = fake_commitment(w.group, w.epoch, sender, int(inst, 16), target, nonce)
        body = {"commitment": b64(commitment), "epoch": w.epoch, "peer": target}
        if rng.random() < 0.05:
            body["commitment"] = b64(commitment[:31])
        _message(sc, "control.sas_commit", sender, inst, body, [target])
    elif op == "peer_reveal":
        if run.peer not in w.members:
            return
        inst = (
            run.paired[0]
            if run.paired and rng.random() < 0.85
            else rng.choice(w.members[run.peer][1])
        )
        nonce = w.nonces.get((run.peer, inst), rng.randbytes(32))
        if rng.random() < 0.1:
            nonce = rng.randbytes(32)  # not the committed one
        answers = run.commitment or rng.randbytes(32)
        body = {"answers": b64(answers), "epoch": w.epoch, "nonce": b64(nonce)}
        _message(sc, "control.sas_reveal", run.peer, inst, body, [w.me])
    elif op == "peer_cancel":
        if run.peer not in w.members:
            return
        inst = run.paired[0] if run.paired else rng.choice(w.members[run.peer][1])
        held = [c for (g, s, i), h in svc._held.items() if s == run.peer for c in [h.commitment]]
        commitment = run.paired[1] if run.paired else (held[0] if held else rng.randbytes(32))
        body = {"commitment": b64(commitment), "epoch": w.epoch}
        _message(sc, "control.sas_cancel", run.peer, inst, body, [w.me])
    elif op in ("sent", "sealed", "send_failed", "stale"):
        metas = [p["sas"] for p in sc.sent]
        if not metas:
            return
        meta = rng.choice(metas)
        if op == "sent":
            svc.on_sent(meta)
            sc.record("on_sent", {"meta": meta}, None)
        elif op == "sealed":
            # As the outbox seals: once per message, and never one stale()
            # drops (a reveal of a run that ended keeps its nonce unspent).
            if svc.stale(meta, w.epoch):
                return
            if meta in sc.sealed:
                # Sent again from its stored envelope, it is heard once more
                # before the send: a run that heard it, or that ended, is
                # left as it is.
                svc.on_sealed(meta)
                sc.record("on_sealed", {"meta": meta}, None)
                return
            sc.sealed.append(meta)
            given = meta if rng.random() < 0.95 else None
            svc.on_sealed(given)
            sc.record("on_sealed", {"meta": given}, None)
        elif op == "send_failed":
            code = rng.choice(["proposal_pending", "proposal_pending", "rejected", "sas_stale"])
            svc.on_send_failed(meta, code)
            sc.record("on_send_failed", {"meta": meta, "code": code}, None)
        else:
            epoch = rng.choice([w.epoch, w.epoch - 1])
            sc.record("stale", {"meta": meta, "epoch": epoch}, svc.stale(meta, epoch))
    else:
        inner = {
            "kind": rng.choice(["control.sas_commit", "control.sas_reveal", "control.sas_cancel"]),
            "sender": run.peer,
            "instance_id": "0000000000000001",
            "origin": "human",
            "hop": 0,
            "to": [w.me],
            "body": rng.choice([None, [], {"epoch": w.epoch}, {"epoch": w.epoch, "x": "y"}]),
        }
        group = cast("GroupRow", types.SimpleNamespace(group_id=w.group, status=w.status))
        event = {
            "sender": {"identity": run.peer, "instance_id_hex": "0000000000000001"},
            "epoch": w.epoch,
        }
        svc.on_message(group, event, inner)
        sc.record("on_message", {"event": event, "inner": inner}, None)


class Story:
    """A scripted scenario: the steps a story names, each recorded as the
    random scenarios' are."""

    def __init__(self, sc: SasScenario) -> None:
        self.sc, self.w, self.svc = sc, sc.w, sc.svc
        self.peer = sc.w.peers()[0]
        self.insts = sc.w.members[self.peer][1]

    def try_start(self, peer: str | None = None, instance: str | None = None) -> None:
        sc, peer = self.sc, peer or self.peer
        args = {"peer": peer, "instance": instance, "acknowledge": False}
        sc.human("start", args, lambda: self.svc.start(self.w.group, peer, instance=instance))

    def start(self, peer: str | None = None, instance: str | None = None) -> Run:
        self.try_start(peer, instance)
        return _runs_of(self.svc)[-1]

    def commit(self, inst: str, nonce: bytes | None = None, sender: str | None = None) -> bytes:
        w, sender = self.w, sender or self.peer
        nonce = nonce if nonce is not None else self.sc.rng.randbytes(32)
        w.nonces[(sender, inst)] = nonce
        target = w.me if sender != w.me else self.peer
        commitment = fake_commitment(w.group, w.epoch, sender, int(inst, 16), target, nonce)
        body = {"commitment": b64(commitment), "epoch": w.epoch, "peer": target}
        _message(self.sc, "control.sas_commit", sender, inst, body, [target], clean=True)
        return commitment

    def again(self, inst: str, commitment: bytes) -> None:
        """The same commitment, received again (a replay)."""
        w = self.w
        body = {"commitment": b64(commitment), "epoch": w.epoch, "peer": w.me}
        _message(self.sc, "control.sas_commit", self.peer, inst, body, [w.me], clean=True)

    def cancel_msg(self, inst: str, commitment: bytes) -> None:
        body = {"commitment": b64(commitment), "epoch": self.w.epoch}
        _message(self.sc, "control.sas_cancel", self.peer, inst, body, [self.w.me], clean=True)

    def reveal(self, run: Run, inst: str, nonce: bytes | None = None) -> None:
        w = self.w
        nonce = nonce if nonce is not None else w.nonces[(self.peer, inst)]
        body = {"answers": b64(run.commitment or b""), "epoch": w.epoch, "nonce": b64(nonce)}
        _message(self.sc, "control.sas_reveal", self.peer, inst, body, [w.me], clean=True)

    def sent(self, run: Run) -> None:
        meta = _meta(self.sc, run, "control.sas_commit")
        self.svc.on_sent(meta)
        self.sc.record("on_sent", {"meta": meta}, None)

    def sealed(self, run: Run) -> None:
        meta = _meta(self.sc, run, "control.sas_reveal")
        self.sc.sealed.append(meta)
        self.svc.on_sealed(meta)
        self.sc.record("on_sealed", {"meta": meta}, None)

    def failed(self, run: Run, code: str) -> None:
        meta = _meta(self.sc, run, "control.sas_commit")
        self.svc.on_send_failed(meta, code)
        self.sc.record("on_send_failed", {"meta": meta, "code": code}, None)

    def human(self, op: str, run: Run, **kw: Any) -> None:
        sc, g, rid = self.sc, self.w.group, run.run_id
        calls = {
            "view": lambda: self.svc.view(g, rid),
            "confirm": lambda: self.svc.confirm(g, rid, run.peer),
            "cancel": lambda: self.svc.cancel(g, rid),
        }
        args = {"run": rid, **({"peer": run.peer} if op == "confirm" else {}), **kw}
        sc.human(op, args, calls[op])

    def step(self) -> None:
        self.sc.record("step", {}, self.svc.step())

    def epoch(self, committer: str | None) -> None:
        _epoch_change(self.sc, committer)
        self.svc = self.sc.svc

    def defer(self) -> None:
        self.sc.record("defer", {}, self.svc.defer(self.w.group))

    def recover(self) -> None:
        _recover(self.sc)
        self.svc = self.sc.svc

    def peer_started(self, run: Run) -> None:
        sc, g, rid = self.sc, self.w.group, run.run_id
        sc.human("peer_started", {"run": rid}, lambda: self.svc.peer_started(g, rid))

    def tick(self, secs: int) -> None:
        self.w.now += secs
        self.sc.record("tick", {}, None)

    def done(self, run: Run, inst: str) -> None:
        """Pair ``run`` with ``inst`` and finish it: the code."""
        self.commit(inst)
        self.sent(run)
        self.sealed(run)
        self.reveal(run, inst)


def _story_revealed_abort(st: Story) -> None:
    """After this instance's reveal, an abort is a warning: the core
    refuses the code (another epoch by then)."""
    run, inst = st.start(), st.insts[0]
    st.commit(inst)
    st.sent(run)
    st.sealed(run)
    st.w.code_fails = True
    st.reveal(run, inst)
    st.human("view", run)


def _story_revealed_epoch(st: Story) -> None:
    """An epoch change after this instance's reveal ends the run, as a
    warning, and doesn't start it again: the nonce is spent."""
    run, inst = st.start(), st.insts[0]
    st.commit(inst)
    st.sent(run)
    st.sealed(run)
    st.epoch(st.peer)
    st.step()
    st.human("view", run)


def _story_epoch_after_begin(st: Story) -> None:
    """A run waiting on an own commit begins once it merges; the epoch
    change, told after that, leaves the run (already in the new epoch) under
    way. Paired, a timer pass then only looks at its deadline."""
    sc, w = st.sc, st.w
    w.pending_commit = True
    run = st.start()
    w.pending_commit = False
    w.epoch += 1
    w.nonces.clear()
    st.step()
    st.svc.on_epoch_changed(w.group, w.me)
    sc.record("on_epoch_changed", {"committer": w.me}, None)
    st.commit(st.insts[0])
    st.step()
    st.human("view", run)


def _story_replay(st: Story) -> None:
    """An answered commitment is never answered again: received again it is
    neither held (no prompt) nor paired with a new run."""
    run, inst = st.start(), st.insts[0]
    commitment = st.commit(inst)
    st.sent(run)
    st.sealed(run)
    st.reveal(run, inst)
    st.again(inst, commitment)
    second = st.start()
    st.again(inst, commitment)
    st.human("view", second)


def _story_budget(st: Story) -> None:
    """Twelve ceremony messages a minute from one instance: the thirteenth
    is dropped, the fourteenth a minute later taken."""
    inst = st.insts[0]
    for _ in range(13):
        st.commit(inst)
    st.tick(60)
    st.commit(inst)


def _story_restarted(st: Story) -> None:
    """The paired instance commits again: the run ends (`peer_restarted`)
    and the new commitment is held."""
    run, inst = st.start(), st.insts[0]
    st.commit(inst)
    st.commit(inst)
    st.human("view", run)


def _story_cancels(st: Story) -> None:
    """A held commitment the peer cancels is gone: a run started after
    doesn't pair with it. After this instance's reveal, a cancel is
    ignored."""
    inst = st.insts[0]
    held = st.commit(inst)
    st.cancel_msg(inst, held)
    run = st.start()
    st.human("view", run)
    paired = st.commit(inst)
    st.sent(run)
    st.sealed(run)
    st.cancel_msg(inst, paired)
    st.human("view", run)


def _story_sibling(st: Story) -> None:
    """Another instance of this identity committing to the peer blocks a
    run with it for 600 s of the same epoch, then no more."""
    sibling = "feedfacecafebeef"
    st.commit(sibling, sender=st.w.me)
    st.try_start()
    st.tick(601)
    st.try_start()


def _story_confirm_clears(st: Story) -> None:
    """A bad reveal is a warning; a confirmed code clears the count."""
    run, inst = st.start(), st.insts[0]
    st.commit(inst)
    st.sent(run)
    st.sealed(run)
    st.reveal(run, inst, nonce=st.sc.rng.randbytes(32))
    second = st.start()
    st.done(second, inst)
    st.human("confirm", second)
    st.human("view", second)


def _story_cancel_after_reveal(st: Story) -> None:
    """Once the reveal is queued, a cancel tells the peer nothing."""
    run, inst = st.start(), st.insts[0]
    st.commit(inst)
    st.sent(run)
    st.human("cancel", run)


def _story_proposal_pending(st: Story) -> None:
    """A commitment that can't be sealed while a proposal is pending ends
    its run and starts it again, keeping the command's deadline; a stale
    one is left to the epoch change."""
    run = st.start()
    st.tick(30)
    st.failed(run, "proposal_pending")
    following = _runs_of(st.svc)[-1]
    st.human("view", following)
    st.failed(following, "sas_stale")
    st.human("view", following)


def _story_held_order(st: Story) -> None:
    """Of two held commitments, a new run pairs with the one held earliest
    by its latest time: an instance that commits again moves back."""
    if len(st.insts) < 2:
        extra = f"{st.sc.rng.getrandbits(64):016x}"
        st.insts.append(extra)
    a, b = st.insts[0], st.insts[1]
    st.commit(a)
    st.tick(5)
    st.commit(b)
    st.tick(5)
    st.commit(a)
    run = st.start()
    st.human("view", run)


def _story_same_window(st: Story) -> None:
    """A code may be answered "same" for 600 s after it was shown, not
    after."""
    run, inst = st.start(), st.insts[0]
    st.done(run, inst)
    st.tick(600)
    st.human("view", run)
    st.tick(1)
    st.human("view", run)
    st.human("confirm", run)


def _story_unknowns(st: Story) -> None:
    """Calls about what isn't there, or isn't so any more: a run, an active
    group, an epoch in a run's range, instance ids stored as no string, a
    member gone before its code is confirmed or its labels reported, a
    confirm naming another member; and labels for a run paired but without
    a code."""
    sc, w, svc, g = st.sc, st.w, st.svc, st.w.group
    sc.human("view", {"run": "nope"}, lambda: svc.view(g, "nope"))
    w.status = "left"
    st.try_start()
    w.status, epoch = "active", w.epoch
    w.epoch = 1 << 53
    st.try_start()
    w.epoch = epoch
    name, insts = w.members[st.peer]
    odd: list[Any] = [*insts, None, 5]
    w.members[st.peer] = (name, odd)
    st.human("cancel", st.start(instance="5"))
    st.human("cancel", st.start(instance="None"))
    w.members[st.peer] = (name, insts)
    run, inst = st.start(), st.insts[0]
    st.commit(inst)
    theirs = ["a", "b"]
    rid = run.run_id
    sc.human("labels", {"run": rid, "theirs": theirs}, lambda: svc.labels(g, rid, ("a", "b")))
    st.sent(run)
    st.sealed(run)
    st.sealed(run)  # sealed again: nothing more
    st.reveal(run, inst)
    # A confirm that names another member than the run's: refused.
    other = w.me
    sc.human("confirm", {"run": rid, "peer": other}, lambda: svc.confirm(g, rid, other))
    del w.members[st.peer]
    st.human("confirm", run)
    # Labels for a peer that has gone since its code was shown: codes that
    # differ, the warning counted (the peer can't suppress the report).
    sc.human("labels", {"run": rid, "theirs": theirs}, lambda: svc.labels(g, rid, ("a", "b")))


def _story_peer_messages(st: Story) -> None:
    """Ceremony messages a run ignores or ends on: from this identity, past
    the budget, to no run; the paired instance cancelling before this
    instance's reveal; metas that name no run, none at all, a failure for a
    run that ended and one that ends it."""
    sc, w, svc = st.sc, st.w, st.svc
    inst, mine = st.insts[0], "feedfacecafebeef"
    body = {"commitment": b64(sc.rng.randbytes(32)), "epoch": w.epoch}
    _message(sc, "control.sas_cancel", w.me, mine, dict(body), [w.me], clean=True)
    for _ in range(13):
        st.cancel_msg(inst, sc.rng.randbytes(32))
    st.tick(60)
    reveal = {"answers": b64(sc.rng.randbytes(32)), "epoch": w.epoch, "nonce": b64(b"\1" * 32)}
    _message(sc, "control.sas_reveal", w.me, mine, dict(reveal), [w.me], clean=True)
    _message(sc, "control.sas_reveal", st.peer, inst, dict(reveal), [w.me], clean=True)
    run = st.start()
    paired = st.commit(inst)
    st.cancel_msg(inst, paired)
    st.human("view", run)
    st.failed(run, "rejected")
    odd = {"run": 5, "kind": "control.sas_commit"}
    svc.on_sent(odd)
    sc.record("on_sent", {"meta": odd}, None)
    svc.on_sealed(None)
    sc.record("on_sealed", {"meta": None}, None)
    svc.on_send_failed(odd, "rejected")
    sc.record("on_send_failed", {"meta": odd, "code": "rejected"}, None)
    second = st.start()
    st.failed(second, "rejected")
    st.human("view", second)


def _story_restarts_refused(st: Story) -> None:
    """A run ended while a proposal is pending starts again only within the
    command's time, under the warning limit unless acknowledged, while the
    peer is a member and the group active."""
    sc, w, svc, g = st.sc, st.w, st.svc, st.w.group
    late = st.start()
    st.tick(600)
    st.failed(late, "proposal_pending")
    done, inst = st.start(), st.insts[0]
    st.done(done, inst)
    warned = st.start()
    rid = done.run_id
    for _ in range(2):
        sc.human(
            "labels", {"run": rid, "theirs": ["a", "b"]}, lambda: svc.labels(g, rid, ("a", "b"))
        )
    st.failed(warned, "proposal_pending")
    sc.human("mismatch", {"run": None}, lambda: svc.mismatch(g, None))
    name, insts = w.members[st.peer]
    args = {"peer": st.peer, "instance": None, "acknowledge": True}
    sc.human("start", args, lambda: svc.start(g, st.peer, acknowledge=True))
    gone = _runs_of(svc)[-1]
    del w.members[st.peer]
    st.failed(gone, "proposal_pending")
    w.members[st.peer] = (name, insts)
    sc.human("start", args, lambda: svc.start(g, st.peer, acknowledge=True))
    left = _runs_of(svc)[-1]
    w.status = "left"
    st.failed(left, "proposal_pending")
    w.status = "active"
    st.human("view", _runs_of(svc)[-1])


def _story_labels_one_side(st: Story) -> None:
    """Labels that name an instance on one side only are no replicas: theirs
    one of the peer's but "yours" none of this identity's (the fork
    detection), and the other way round; both are codes that differ."""
    sc, w, svc, g = st.sc, st.w, st.svc, st.w.group
    inst = st.insts[0]
    peer_label, own_label = label(inst), label(w.my_instance)
    stranger = next(x for x in ("00000000", "11111111") if x != own_label)
    for theirs in ((peer_label, stranger), (stranger, own_label)):
        run = st.start()
        st.done(run, inst)
        rid = run.run_id
        sc.human(
            "labels",
            {"run": rid, "theirs": list(theirs)},
            lambda rid=rid, t=theirs: svc.labels(g, rid, t),
        )


def _story_restart_limit(st: Story) -> None:
    """A run ended while a proposal is pending starts again at most
    MAX_RESTARTS times in one command: the last allowed, the next not."""
    run = st.start()
    for _ in range(sas.MAX_RESTARTS + 1):
        st.failed(run, "proposal_pending")
        st.human("view", run)
        run = _runs_of(st.svc)[-1]


def _story_reveal_past_the_budget(st: Story) -> None:
    """The paired instance's ceremony messages past its budget in the minute
    are dropped, its reveal too: cancels that match nothing use it up, and a
    reveal that would open its commitment is then not taken."""
    run, inst = st.start(), st.insts[0]
    st.commit(inst)
    for _ in range(sas.BUDGET - 1):
        st.cancel_msg(inst, st.sc.rng.randbytes(32))
    st.sent(run)
    st.sealed(run)
    st.reveal(run, inst)
    st.human("view", run)


def _story_timeout(st: Story) -> None:
    """An unpaired run tells its human after 60 s; after 600 s it ends,
    cancelling its commitment, as a warning since the human said the peer
    had started."""
    run = st.start()
    st.tick(59)
    st.step()
    st.tick(1)
    st.step()
    # Told once: a later pass while still unpaired says nothing more.
    st.tick(1)
    st.step()
    st.peer_started(run)
    st.tick(539)
    st.step()
    st.human("view", run)


def _story_restarts(st: Story) -> None:
    """An epoch change before the reveal ends a run and starts it again,
    three times per command at most."""
    run, inst = st.start(), st.insts[0]
    st.commit(inst)
    for _ in range(4):
        st.epoch(st.peer)
        st.step()
    runs = _runs_of(st.svc)
    st.human("view", run)
    st.human("view", runs[-1])


def _story_epoch_warnings(st: Story) -> None:
    """After the reveal, an epoch change is a warning, counted with its
    committer; two stop the runs and name who ended them."""
    other = st.w.peers()[-1]
    for committer in (other, st.w.me):
        run, inst = st.start(), st.insts[0]
        st.commit(inst)
        st.sent(run)
        st.sealed(run)
        st.epoch(committer)
        st.human("view", run)
    st.try_start()


def _story_defer(st: Story) -> None:
    """A run defers the cadence Update for 600 s in all, counted again
    from this instance's own commit; a held commitment doesn't defer it."""
    st.commit(st.insts[0])
    st.defer()
    st.start()
    st.defer()
    st.tick(400)
    st.defer()
    st.epoch(st.w.me)
    st.defer()
    st.tick(250)
    st.defer()
    st.tick(350)
    st.defer()


def _story_expiry(st: Story) -> None:
    """A held commitment expires after 600 s; an ended run is forgotten
    once its answers can't come any more."""
    inst = st.insts[0]
    st.commit(inst)
    st.tick(600)
    st.step()
    run = st.start()
    st.human("cancel", run)
    st.tick(1799)
    st.step()
    st.human("view", run)
    st.tick(1)
    st.step()
    st.human("view", run)


def _story_recover(st: Story) -> None:
    """At start, the commitments sent in the last 600 s of the current
    epoch are cancelled; older ones and other epochs' are just forgotten."""
    st.start()
    st.tick(601)
    other = st.w.peers()[-1]
    st.start(peer=other)
    st.recover()
    st.start()
    st.epoch(st.peer)
    st.recover()


def _story_pending_commit(st: Story) -> None:
    """While an own commit or a proposal is pending, a run waits to begin;
    an epoch change leaves it waiting."""
    st.w.pending_commit = True
    run = st.start()
    st.step()
    st.epoch(st.peer)
    st.w.pending_commit = False
    st.w.pending_proposals = True
    st.step()
    st.w.pending_proposals = False
    st.step()
    st.human("view", run)


def _shaped(
    st: Story, kind: str, inst: str, body: dict[str, Any], to: list[str], **shape: Any
) -> None:
    """A ceremony message from the peer's ``inst`` with ``shape`` laid over
    its inner (``hop``, ``addressee``, ...)."""
    w = st.w
    inner = {
        "kind": kind,
        "sender": st.peer,
        "instance_id": inst,
        "origin": "human",
        "hop": 0,
        "to": to,
        "body": body,
        **shape,
    }
    group = cast("GroupRow", types.SimpleNamespace(group_id=w.group, status=w.status))
    event = {"sender": {"identity": st.peer, "instance_id_hex": inst}, "epoch": w.epoch}
    st.svc.on_message(group, event, inner)
    st.sc.record("on_message", {"event": event, "inner": inner}, None)


def _story_shapes(st: Story) -> None:
    """What a received message must be: hop 0 (as Python compares it:
    false and 0.0 are 0), no addressee; a reveal before the run paired ends
    it (`out_of_order`); a reveal from another instance than the paired one
    is ignored."""
    w = st.w
    if len(st.insts) < 2:
        st.insts.append(f"{st.sc.rng.getrandbits(64):016x}")
    a, b = st.insts[0], st.insts[1]
    run = st.start()
    st.commit(a)
    st.sent(run)
    st.sealed(run)
    nonce_b = st.sc.rng.randbytes(32)
    body = {"answers": b64(run.commitment or b""), "epoch": w.epoch, "nonce": b64(nonce_b)}
    _shaped(st, "control.sas_reveal", b, body, [w.me])
    st.human("view", run)
    st.human("cancel", run)
    for shape in ({"hop": 1}, {"addressee": [w.me]}, {"hop": False}, {"hop": 0.0}):
        nonce = st.sc.rng.randbytes(32)
        commitment = fake_commitment(w.group, w.epoch, st.peer, int(a, 16), w.me, nonce)
        body = {"commitment": b64(commitment), "epoch": w.epoch, "peer": w.me}
        _shaped(st, "control.sas_commit", a, body, [w.me], **shape)
    early = st.start(instance=b)  # the held commitments are a's: no pairing
    nonce = b64(st.sc.rng.randbytes(32))
    body = {"answers": b64(early.commitment or b""), "epoch": w.epoch, "nonce": nonce}
    _shaped(st, "control.sas_reveal", b, body, [w.me])
    st.human("view", early)


def _story_no_restart_when_stopped(st: Story) -> None:
    """A run doesn't start again after an epoch change once the warnings
    with its peer reached two: here the second comes from the human's
    labels on an earlier run, while this one waits."""
    inst = st.insts[0]
    first = st.start()
    st.commit(inst)
    st.sent(first)
    st.sealed(first)
    st.reveal(first, inst, nonce=st.sc.rng.randbytes(32))  # a warning
    second = st.start()
    st.done(second, inst)
    third = st.start()
    sc, g = st.sc, st.w.group
    pair = (label(inst), label(st.w.my_instance))
    sc.human(
        "labels",
        {"run": second.run_id, "theirs": list(pair)},
        lambda: st.svc.labels(g, second.run_id, pair),
    )
    st.commit(inst)
    st.epoch(st.peer)
    st.human("view", third)


def _story_defer_forgotten(st: Story) -> None:
    """Once this instance takes part in no run, its deferral is forgotten:
    a run later defers the Update for 600 s again."""
    run = st.start()
    st.defer()
    st.human("cancel", run)
    st.defer()
    st.tick(700)
    st.start()
    st.defer()


def _story_recover_other_epoch(st: Story) -> None:
    """A commitment of an epoch that ended (a commit merged, its
    bookkeeping lost to the crash) isn't cancelled at start."""
    st.start()
    st.w.epoch += 1
    st.recover()


def _story_group_gone_before_begin(st: Story) -> None:
    """A run that waited for an own commit begins only in an active group:
    the group left meanwhile, the timer ends it (`group_gone`)."""
    st.w.pending_commit = True
    run = st.start()
    st.step()
    st.w.pending_commit = False
    st.w.status = "left"
    st.step()
    st.w.status = "active"
    st.human("view", run)


def _story_tombstones(st: Story) -> None:
    """A run that showed a code is forgotten after twice its timeout and the
    same-code window, and leaves a tombstone: a labels report for it then
    counts a warning with its peer and answers a mismatch. A run that ended
    without a code leaves none, so neither it nor an id never known is
    acted on (not_found, pointing at the mismatch route), and nor is a
    tombstone past ENDED_KEEP_SECS."""
    sc, g = st.sc, st.w.group
    cancelled = st.start()
    st.human("cancel", cancelled)
    run = st.start()
    st.done(run, st.insts[0])

    def labels(rid: str) -> None:
        args = {"run": rid, "theirs": ["a", "b"]}
        sc.human("labels", args, lambda: st.svc.labels(g, rid, ("a", "b")))

    st.tick(2 * sas.RUN_TIMEOUT_SECS + sas.SAME_WINDOW_SECS)
    st.step()
    labels(run.run_id)
    labels(cancelled.run_id)
    labels("never-known")
    # Past the keep, gone even before the timer drops it.
    st.tick(sas.ENDED_KEEP_SECS)
    labels(run.run_id)
    st.step()
    labels(run.run_id)


def _story_sealed_again(st: Story) -> None:
    """A reveal sent again from its stored envelope is heard again before
    the send: a run that heard its seal and has its code is left as it is,
    and so is one that ended before its seal was heard."""
    run, inst = st.start(), st.insts[0]
    st.done(run, inst)
    st.human("view", run)
    st.sealed(run)
    st.human("view", run)
    st.tick(601)
    other = st.start()
    st.commit(inst)
    st.sent(other)  # paired, its reveal queued
    st.human("cancel", other)
    st.sealed(other)
    st.human("view", other)


def _story_begin_retried(st: Story) -> None:
    """A begin that meets a core failure that may pass leaves the run
    starting, nothing stored or sent; the timer's next pass draws a new
    nonce and commitment, and only those are committed and revealed."""
    st.w.transient["sas_commitment"] = 1
    run, inst = st.start(), st.insts[0]
    st.human("view", run)
    st.step()
    st.done(run, inst)
    st.human("view", run)


def _story_begin_exhausted(st: Story) -> None:
    """Begins that keep failing that way end the run `failed` once their
    tries run out, before the run's own deadline."""
    st.w.transient["sas_nonce"] = sas.MAX_STEP_TRIES
    run = st.start()
    for _ in range(sas.MAX_STEP_TRIES - 1):
        st.tick(1)
        st.step()
    st.human("view", run)


def _story_code_retried(st: Story) -> None:
    """A code the core can't derive now isn't shown: the timer's next pass
    derives it."""
    run, inst = st.start(), st.insts[0]
    st.w.transient["sas_code"] = 1
    st.done(run, inst)
    st.human("view", run)
    st.tick(1)
    st.step()
    st.human("view", run)


def _story_code_exhausted(st: Story) -> None:
    """A code that keeps failing that way is never shown: once the tries
    run out the run ends `failed`, and no later pass derives one."""
    run, inst = st.start(), st.insts[0]
    st.w.transient["sas_code"] = sas.MAX_STEP_TRIES
    st.done(run, inst)
    for _ in range(sas.MAX_STEP_TRIES - 1):
        st.tick(1)
        st.step()
    st.human("view", run)
    st.tick(1)
    st.step()
    st.human("view", run)


def _story_epoch_unread(st: Story) -> None:
    """An epoch the core can't read now is never taken as another: a start
    is refused for now and asked again, a peer's message is tried again
    with nothing of the run changed, and a merged commit's runs are judged
    on the timer's next pass."""
    st.w.transient["epoch"] = 1
    st.try_start()
    run, inst = st.start(), st.insts[0]
    st.w.transient["epoch"] = 1
    st.commit(inst)
    st.commit(inst)
    st.sent(run)
    st.w.transient["epoch"] = 1
    st.epoch(st.peer)
    st.human("view", run)
    st.step()
    st.human("view", run)


STORIES = (
    _story_shapes,
    _story_no_restart_when_stopped,
    _story_defer_forgotten,
    _story_recover_other_epoch,
    _story_timeout,
    _story_restarts,
    _story_epoch_warnings,
    _story_defer,
    _story_expiry,
    _story_recover,
    _story_pending_commit,
    _story_same_window,
    _story_revealed_abort,
    _story_replay,
    _story_budget,
    _story_restarted,
    _story_cancels,
    _story_sibling,
    _story_confirm_clears,
    _story_cancel_after_reveal,
    _story_proposal_pending,
    _story_held_order,
    _story_unknowns,
    _story_peer_messages,
    _story_restarts_refused,
    _story_labels_one_side,
    _story_restart_limit,
    _story_reveal_past_the_budget,
    _story_group_gone_before_begin,
    _story_tombstones,
    _story_revealed_epoch,
    _story_epoch_after_begin,
    _story_sealed_again,
    _story_begin_retried,
    _story_begin_exhausted,
    _story_code_retried,
    _story_code_exhausted,
    _story_epoch_unread,
)


class Current:
    """The scenario running: the patched randomness and core write to its
    calls."""

    sc: SasScenario | None = None

    def calls(self) -> list[list[Any]]:
        if self.sc is None:
            msg = "no scenario is running"
            raise ValueError(msg)
        return self.sc.e.calls


def runs_vectors() -> dict[str, Any]:
    """Scenarios on the real SasService, for
    ``testdata/runtime-sas-runs.json``: seeded random ones, then the
    stories, which reach paths random ones seldom do."""
    from agentconnect.store import Store  # noqa: PLC0415 - only these vectors open a store

    rng = random.Random(SEED + 2)  # noqa: S311 - test vectors, not secrets
    key = hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest()
    module = vars(sas)  # the run's randomness and core functions, patched
    real_secrets, real_ac = module["secrets"], module["ac"]
    current = Current()
    module["secrets"] = types.SimpleNamespace(
        token_bytes=lambda n: _ids(rng, current.calls()).token_bytes(n)
    )
    module["ac"] = types.SimpleNamespace(
        sas_commitment=lambda *a: _static_commitment(current.calls())(*a),  # noqa: PLW0108 - the calls of the scenario running at call time
        AgentConnectError=RefusedError,
        CoreError=PanickedError,
    )
    scenarios = []
    try:
        for n in range(RANDOM_SCENARIOS + len(STORIES)):
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "daemon.sqlite3"
                shutil.copy(ROOT / "testdata" / "data-dir" / "daemon.sqlite3", path)
                store = Store(path, key)
                try:
                    sc = current.sc = SasScenario(rng, store)
                    if n >= RANDOM_SCENARIOS:
                        STORIES[n - RANDOM_SCENARIOS](Story(sc))
                    else:
                        for _ in range(rng.randint(20, 40)):
                            _run_op(sc)
                    start = {"group_id": sc.w.group, "me": sc.w.me, "instance": sc.w.my_instance}
                    scenarios.append({"start": start, "tables": sc.first, "steps": sc.steps})
                finally:
                    store.close()
    finally:
        module["secrets"], module["ac"] = real_secrets, real_ac
    return {"scenarios": scenarios}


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
    return {
        LEAVES_OUT: render(leaves_vectors()),
        STORE_OUT: render(store_vectors()),
        RUNS_OUT: render(runs_vectors()),
    }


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
