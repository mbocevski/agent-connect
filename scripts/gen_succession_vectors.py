"""Write the succession vectors: what the Python runtime's owner succession
(``agentconnect.runtime.succession`` and the store's ``succession_votes``
table, ADR-008, SPEC 7.3 and 9.2) answers and stores, so the Rust runtime
(``runtime/src/succession.rs``, ADR-011 phase 2) can be checked against it.

* ``testdata/runtime-succession-store.json``: the store's calls on the
  ``succession_votes`` table, call by call on a copy of the data-directory
  fixture, with the rows as stored now and then
  (``runtime/tests/succession_store_vectors.rs``).
* ``testdata/runtime-succession.json``: a seeded run of the real
  ``SuccessionService`` with votes signed by seeded test identities under
  real policies: each operation's answer or refusal, the calls it made to the
  rest of the runtime with what a stand-in answered, and a SHA-256 of the
  ``succession_votes`` table and the ``succession/`` kv rows after each
  (``runtime/tests/succession_vectors.rs``).

``daemon/tests/test_succession_vectors.py`` recomputes every file, so they
can't drift from the Python.

usage: gen_succession_vectors.py [--check]
"""

# The probabilities and counts below shape random test inputs; naming each
# one would say nothing more.
# ruff: noqa: PLR2004

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import logging
import random
import shutil
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import agentconnect_core as ac
from agentconnect import log
from agentconnect.runtime import succession
from agentconnect.runtime.errors import ApiError
from agentconnect.runtime.succession import KIND, SuccessionService
from agentconnect.store import Store

ROOT = Path(__file__).resolve().parents[1]
STORE_OUT = ROOT / "testdata" / "runtime-succession-store.json"
SERVICE_OUT = ROOT / "testdata" / "runtime-succession.json"
SEED = 2026_12_09
START = 1_800_000_000
DAY = 86_400


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _cell(value: Any) -> Any:
    return {"hex": bytes(value).hex()} if isinstance(value, (bytes, memoryview)) else value


def _gid(group: str) -> bytes:
    return base64.urlsafe_b64decode(group + "=" * (-len(group) % 4))


def _canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def _table(store: Store, table: str, rest: str) -> list[list[Any]]:
    db = store._db  # the vectors read the rows as stored
    return [[_cell(c) for c in r] for r in db.execute(f"SELECT * FROM {table} {rest}")]  # noqa: S608


# -- the store's succession_votes table -----------------------------------------


def store_vectors() -> dict[str, Any]:
    rng = random.Random(SEED)  # noqa: S311 - test vectors, not secrets
    key = hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest()
    groups = [_b64(rng.randbytes(16)) for _ in range(2)]
    people = [f"ac:v0:{_b64(rng.randbytes(32))}" for _ in range(4)]
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "daemon.sqlite3"
        shutil.copy(ROOT / "testdata" / "data-dir" / "daemon.sqlite3", path)
        store = Store(path, key)
        steps: list[dict[str, Any]] = []
        now = START
        try:
            steps.append(
                {"op": "next_expiry", "args": {}, "result": store.next_succession_expiry()}
            )
            for i in range(300):
                op = rng.choice(
                    ["put"] * 4 + ["votes", "votes", "delete", "purge", "next_expiry", "tick"]
                )
                group = rng.choice(groups)
                step: dict[str, Any]
                if op == "tick":
                    now += rng.choice([1, 60, 3600, DAY])
                    step = {"op": op, "args": {"now": now}, "result": None}
                elif op == "put":
                    row = {
                        "group_id": group,
                        "voter": rng.choice(people),
                        "old_owner": rng.choice(people[:2]),
                        "new_owner": rng.choice(people),
                        "round": rng.randint(0, 3),
                        "seq": rng.randint(0, 5),
                        "expires_at": now + rng.choice([-10, 0, 1, 3600, 7 * DAY]),
                        "vote": rng.randbytes(rng.randint(1, 40)),
                        "received_at": now - rng.randint(0, 5),
                    }
                    store.put_succession_vote(row)
                    step = {"op": op, "args": {k: _cell(v) for k, v in row.items()}, "result": None}
                elif op == "votes":
                    rows = store.succession_votes(group)
                    result = [{k: _cell(v) for k, v in r.items()} for r in rows]
                    step = {"op": op, "args": {"group_id": group}, "result": result}
                elif op == "delete":
                    args = {
                        "group_id": group,
                        "voter": rng.choice(people),
                        "old_owner": rng.choice(people[:2]),
                    }
                    store.delete_succession_vote(**args)
                    step = {"op": op, "args": args, "result": None}
                elif op == "purge":
                    at = now + rng.choice([0, 1, 3600])
                    step = {
                        "op": op,
                        "args": {"now": at},
                        "result": store.purge_succession_votes(at),
                    }
                else:
                    step = {"op": op, "args": {}, "result": store.next_succession_expiry()}
                if i % 20 == 19:
                    step["table"] = _table(
                        store, "succession_votes", "ORDER BY group_id, voter, old_owner"
                    )
                steps.append(step)
            steps.append(
                {
                    "op": "end",
                    "args": {},
                    "result": None,
                    "table": _table(
                        store, "succession_votes", "ORDER BY group_id, voter, old_owner"
                    ),
                }
            )
        finally:
            store.close()
    return {
        "description": (
            "agentconnect.store's calls on the succession_votes table, call by call on a "
            "copy of testdata/data-dir/daemon.sqlite3, with what each answered and the "
            "table as stored now and then. Written by scripts/gen_succession_vectors.py."
        ),
        "steps": steps,
    }


# -- the service ----------------------------------------------------------------

SERVICE_STEPS = 170
SERVICE_TABLES = {
    "succession_votes": "ORDER BY group_id, voter, old_owner",
    "kv": "WHERE key LIKE 'succession/%' ORDER BY key",
}


class Calls:
    """Each call the service made to the rest of the runtime, and what it
    answered."""

    def __init__(self) -> None:
        self.log: list[list[Any]] = []

    def __call__(self, op: str, args: list[Any], result: Any = None) -> Any:
        # As they were at the call: the world changes after.
        self.log.append(json.loads(json.dumps([op, args, result])))
        return result


class Person:
    """An identity, its instance and a client: the owner, an admin, a member."""

    def __init__(self, rng: random.Random) -> None:
        self.identity_obj = ac.Identity._generate_for_testing(rng.getrandbits(63))
        instance = self.identity_obj._create_instance_for_testing(seed=rng.getrandbits(63))
        self.client = ac.Client._seeded_for_testing(
            None, instance.to_secret_bytes(), rng.getrandbits(63)
        )
        self.client._set_time_for_testing(START)
        self.identity = self.client.identity
        self.instance = instance.instance_id_hex

    def sign(
        self, policy: bytes, gid: bytes, new_owner: str, issued_at: int, lifetime: int
    ) -> bytes:
        return bytes(
            self.identity_obj.sign_succession_vote(
                policy, gid, new_owner, issued_at=issued_at, lifetime_secs=lifetime
            )
        )


class StandInEngine:
    """What ``SuccessionService`` asks of the engine, recorded."""

    def __init__(self, store: Store, world: dict[str, Any], calls: Calls, me: Person) -> None:
        self.store, self.world, self.calls, self.clock, self.me_person = (
            store,
            world,
            calls,
            START,
            me,
        )
        self.me = me.identity
        self.instance = SimpleNamespace(instance_id_hex=me.instance)
        self.client = SimpleNamespace(
            policy=self._policy, succession_commit=self._succession_commit
        )
        self.identity = SimpleNamespace(sign_succession_vote=self._sign)
        self.safety = SimpleNamespace(audit=self._audit)
        self.groups = SimpleNamespace(wake=self._wake)

    def now(self) -> int:
        return self.clock

    def _policy(self, gid: bytes) -> bytes:
        raw = _canonical(self.world["policies"][_b64(gid)])
        self.calls("policy", [_b64(gid)], raw.decode())
        return raw

    def _succession_commit(self, gid: bytes, votes: list[bytes]) -> dict[str, Any]:
        return {"group_id": _b64(gid), "votes": [{"hex": v.hex()} for v in votes]}

    def _sign(self, policy: bytes, gid: bytes, new_owner: str, **kw: Any) -> bytes:
        args = [policy.decode(), _b64(gid), new_owner, kw["issued_at"], kw["lifetime_secs"]]
        try:
            data = self.me_person.sign(policy, gid, new_owner, kw["issued_at"], kw["lifetime_secs"])
        except ac.AgentConnectError as e:
            self.calls("sign_vote", args, {"error": str(e)})
            raise
        self.calls("sign_vote", args, {"hex": data.hex()})
        return data

    def _audit(self, group_id: str, direction: str, **kw: Any) -> None:
        expected = (direction, kw["msg_id"], kw["size"], kw["kind"])
        if expected != ("in", "", 0, KIND):
            raise ValueError("the service audits only incoming votes")
        self.calls("audit", [group_id, kw["sender"], kw["decision"], kw["reason"]])

    def _wake(self) -> None:
        self.calls("wake_groups", [])

    def _record(
        self, group_id: str | None, kind: str, cause: str | None, data: dict[str, Any]
    ) -> dict[str, Any]:
        event = {"kind": kind, "cause": cause}
        self.calls("told", [group_id, kind, cause, data], event)
        return event

    def _notify_soon(self, events: list[Any]) -> None:
        self.calls("notify_soon", [list(events)])

    async def emit(self, group_id: str, kind: str, **data: Any) -> None:
        self.calls("emit", [group_id, kind, data])

    def _refuse_if_ending(self, group_id: str, *, held: bool = True) -> Any:
        refused = self.world["ending"].get(group_id)
        self.calls("refuse_if_ending", [group_id], refused)
        if refused is not None:
            raise ApiError(refused["status"], refused["code"], refused["message"])
        return SimpleNamespace(group_id=group_id)

    def _group_or_raise(self, group_id: str) -> Any:
        refused = (
            None
            if group_id in self.world["policies"]
            else {"status": 404, "code": "not_found", "message": "no such group"}
        )
        self.calls("group_or_raise", [group_id], refused)
        if refused is not None:
            raise ApiError(404, "not_found", "no such group")
        return SimpleNamespace(group_id=group_id)

    def inner(
        self, kind: str, body: dict[str, Any], to: list[str], *, origin: str, hop: int
    ) -> dict[str, Any]:
        inner = {"kind": kind, "body": body, "to": to, "origin": origin, "hop": hop}
        self.calls("inner", [kind, body, to, origin, hop], inner)
        return inner

    def _enqueue(self, kind: str, group_id: str | None, payload: dict[str, Any]) -> int:
        if kind == "commit":
            self.calls("enqueue_commit", [group_id, payload["intent"]])
        else:
            self.calls("enqueue_app", [group_id, payload["inner"], payload["msg_id"]])
        return 1


class MsgIds:
    """``secrets`` for the service's message ids: seeded, and recorded."""

    def __init__(self, rng: random.Random, calls: Calls) -> None:
        self.rng, self.calls = rng, calls

    def token_bytes(self, n: int) -> bytes:
        raw = self.rng.randbytes(n)
        self.calls("msg_id", [], _b64(raw))
        return raw


def _api(e: ApiError) -> dict[str, Any]:
    return {"status": e.status, "code": e.code, "message": str(e)}


class ServiceRun:
    def __init__(self, rng: random.Random, store: Store) -> None:
        self.rng, self.store = rng, store
        self.owner, self.me = Person(rng), Person(rng)
        self.admins = [Person(rng) for _ in range(2)]
        self.member = Person(rng)
        template = json.loads(self.owner.client.policy(self.owner.client.create_group("Fleet", "")))
        self.g1, self.g2 = _b64(rng.randbytes(16)), _b64(rng.randbytes(16))
        everyone = [self.me, *self.admins]
        self.world: dict[str, Any] = {
            "policies": {
                # This daemon an admin; succession on at quorum 2.
                self.g1: template
                | {
                    "owner": self.owner.identity,
                    "admins": sorted(p.identity for p in everyone),
                    "succession": {"quorum": 2},
                },
                # This daemon the owner.
                self.g2: template
                | {
                    "owner": self.me.identity,
                    "admins": sorted(p.identity for p in self.admins),
                    "succession": {"quorum": 2},
                },
            },
            "ending": {},
        }
        self.calls = Calls()
        self.engine = StandInEngine(store, self.world, self.calls, self.me)
        self.svc = SuccessionService(self.engine)  # ty: ignore[invalid-argument-type]
        succession.secrets = MsgIds(rng, self.calls)  # ty: ignore[invalid-assignment]
        self.steps: list[dict[str, Any]] = []
        self.sent: list[tuple[str, dict[str, Any], str]] = []

    def policy(self, group: str) -> bytes:
        return _canonical(self.world["policies"][group])

    def run(self, op: str, args: Any, call: Any) -> None:
        self.calls.log = []
        step: dict[str, Any] = {
            "op": op,
            "args": json.loads(json.dumps(args)),
            "now": self.engine.clock,
        }
        try:
            step["result"] = call()
        except ApiError as e:
            step["result"] = None
            step["error"] = "ApiError"
            step |= _api(e)
        except Exception as e:  # the vectors keep that it raised
            step["result"] = None
            step["error"] = type(e).__name__
        step["calls"], self.calls.log = self.calls.log, []
        tables = {t: _table(self.store, t, rest) for t, rest in SERVICE_TABLES.items()}
        step["digest"] = hashlib.sha256(
            json.dumps(tables, separators=(",", ":"), sort_keys=True).encode()
        ).hexdigest()
        self.steps.append(step)

    def in_tx(self, f: Any) -> Any:
        with self.store.tx():
            return f()

    def changed(self, change: str) -> None:
        self.run("world", [change, self.world["policies"]], lambda: None)

    def receive(
        self, voter: Person | None = None, how: str | None = None, group: str | None = None
    ) -> None:
        """A vote arrives: often good, else wrong in one of the ways the
        checks catch."""
        rng, now = self.rng, self.engine.clock
        voter = voter or rng.choice([*self.admins] * 3 + [self.member, self.owner])
        group = group or rng.choice([self.g1] * 4 + [self.g2])
        how = how or rng.choice(
            ["good"] * 6
            + ["voter", "body", "tamper", "old_round", "late", "early", "group", "replay"]
        )
        policy = self.policy(group)
        new_owner = rng.choice([*(a.identity for a in self.admins), self.me.identity])
        issued = now - (8 * DAY if how == "late" else 0) + (900 if how == "early" else 0)
        sign_policy, sign_group = policy, group
        if how == "old_round":
            # The policy as it was a round ago, spelled as the core spells it:
            # round 0 left out, and the withdrawals of that round unknown here.
            older = dict(self.world["policies"][group])
            older.pop("vote_seq", None)
            round_ = int(older.get("succession_round", 0)) - 1
            if round_ < 0:
                how = "good"
            elif round_ == 0:
                older.pop("succession_round", None)
            else:
                older["succession_round"] = round_
            sign_policy = _canonical(older)
        if how == "group":
            sign_group = self.g2 if group == self.g1 else self.g1
            sign_policy = self.policy(sign_group)
        if how == "replay" and self.sent:
            group, obj, sender = rng.choice(self.sent)
        else:
            try:
                data = voter.sign(
                    sign_policy,
                    base64.urlsafe_b64decode(sign_group + "=="),
                    new_owner,
                    issued,
                    rng.choice([3600, 7 * DAY]),
                )
            except ac.AgentConnectError:
                return
            obj = json.loads(data)
            sender = voter.identity
            self.sent.append((group, obj, sender))
        if how == "voter":
            sender = rng.choice(
                [p.identity for p in self.admins if p.identity != obj["voter"]]
                or [self.member.identity]
            )
        if how == "tamper":
            obj = obj | {"new_owner": self.member.identity}
        inner: dict[str, Any] = {"v": 0, "kind": KIND, "body": {"vote": obj}}
        if how == "body":
            inner["body"] = rng.choice([{}, {"vote": "x"}, None])
        event = {"sender": {"identity": sender}}
        g = SimpleNamespace(group_id=group)
        self.run(
            "receive",
            [group, sender, inner, how],
            lambda: self.in_tx(lambda: self.svc.on_message(g, event, inner)),  # ty: ignore[invalid-argument-type]
        )

    def merged(self, group: str, previous: dict[str, Any], committer: str) -> None:
        summary = {
            "policy_changed": previous != self.world["policies"][group],
            "previous_policy": _canonical(previous).decode(),
            "policy": _canonical(self.world["policies"][group]).decode(),
            "committer": {"identity": committer},
            "epoch": self.rng.randint(2, 40),
        }
        self.run(
            "after_commit",
            [group, summary],
            lambda: asyncio.run(self.svc.after_commit(group, summary)),
        )

    def step(self) -> None:  # noqa: PLR0912, PLR0915 - one branch per operation
        rng, svc = self.rng, self.svc
        op = rng.choice(
            ["receive"] * 7
            + ["vote", "vote", "withdraw", "present", "status", "check", "check", "quorum"]
            + ["build_commit", "after_commit", "next_expiry", "purge", "tick", "tick", "world"]
        )
        group = rng.choice([self.g1] * 3 + [self.g2, "nogroup"])
        known = group if group != "nogroup" else self.g1
        if op == "receive":
            self.receive()
        elif op == "tick":
            self.engine.clock += rng.choice([1, 29, 60, 121, 3600, DAY, 8 * DAY])
            self.run("tick", [self.engine.clock], lambda: None)
        elif op == "vote":
            new_owner = rng.choice(
                [
                    *(a.identity for a in self.admins),
                    self.me.identity,
                    self.member.identity,
                    "not an identity",
                ]
            )
            old_owner = rng.choice([None, None, self.owner.identity, self.member.identity])
            self.me.client._set_time_for_testing(self.engine.clock)
            self.run(
                op,
                [known, new_owner, old_owner],
                lambda: svc.vote(known, new_owner, old_owner),
            )
        elif op == "withdraw":
            self.run(op, [known], lambda: svc.withdraw(known))
        elif op == "present":
            self.run(op, [known], lambda: svc.present(known))
        elif op == "status":
            self.run(op, [group], lambda: svc.status(group))
        elif op == "check":
            self.run(op, [known], lambda: self.in_tx(lambda: svc.check(known)))
        elif op == "quorum":
            self.run(
                op,
                [known],
                lambda: self.in_tx(lambda: _votes(svc.quorum(known))),
            )
        elif op == "build_commit":
            # Queued without a pair (an older daemon's), or for one.
            who = rng.choice([*(a.identity for a in self.admins), self.me.identity])
            policy_now = self.world["policies"].get(known, {})
            intent: dict[str, Any] = rng.choice(
                [
                    {"type": "succession"},
                    {"type": "succession", "old_owner": policy_now.get("owner"), "new_owner": who},
                ]
            )
            self.run(
                op,
                [known, intent],
                lambda: svc.build_commit(_gid(known), intent),
            )
        elif op == "after_commit":
            # A commit lands: nothing about the owner, the owner present, or
            # a succession by the votes kept here.
            previous = dict(self.world["policies"][known])
            kind = rng.choice(["none", "present", "succession", "succession"])
            committer = (
                self.owner.identity
                if kind == "present"
                else rng.choice([a.identity for a in self.admins])
            )
            if kind == "present":
                self.bump(known)
            elif kind == "succession":
                votes = svc.quorum(known)
                new = (
                    votes[0]["new_owner"]
                    if votes is not None and votes
                    else rng.choice([a.identity for a in self.admins])
                )
                self.bump(known, owner=new)
            self.merged(known, previous, committer)
        elif op == "next_expiry":
            self.run(op, [], svc.next_expiry)
        elif op == "purge":
            self.run(op, [self.engine.clock], lambda: self.in_tx(svc.purge))
        elif op == "world":
            change = rng.choice(["ending", "quorum", "off", "admins", "withdrawn", "withdrawn"])
            g = self.world["policies"][self.g1]
            if change == "ending":
                self.world["ending"][self.g1] = (
                    None
                    if self.world["ending"].get(self.g1)
                    else {"status": 409, "code": "ending", "message": "the group is ending"}
                )
            elif change == "quorum":
                g["succession"] = {"quorum": rng.choice([1, 2, 3])}
            elif change == "off":
                if "succession" in g:
                    del g["succession"]
                else:
                    g["succession"] = {"quorum": 2}
            elif change == "withdrawn":
                # An admin withdrew its votes: its counter goes up, and every
                # vote it signed before no longer counts.
                who = rng.choice([a.identity for a in self.admins])
                seq = dict(g.get("vote_seq", {}))
                seq[who] = int(seq.get(who, 0)) + 1
                g["vote_seq"] = seq
            else:
                g["admins"] = sorted(
                    rng.sample(
                        [self.me.identity, *(a.identity for a in self.admins)], rng.randint(1, 3)
                    )
                )
            self.changed(change)

    def bump(self, group: str, owner: str | None = None) -> None:
        """The round ends: the owner's present commit, or a succession."""
        p = self.world["policies"][group]
        p["succession_round"] = int(p.get("succession_round", 0)) + 1
        p.pop("vote_seq", None)  # a new round starts every counter over
        if owner is not None:
            old = p["owner"]
            p["owner"] = owner
            p["admins"] = sorted({*p["admins"], old} - {owner})

    def cast(self, voter: Person, group: str, new_owner: str) -> None:
        """``voter``'s vote for ``new_owner`` arrives, signed under the
        group's policy now."""
        data = voter.sign(self.policy(group), _gid(group), new_owner, self.engine.clock, 7 * DAY)
        inner = {"v": 0, "kind": KIND, "body": {"vote": json.loads(data)}}
        event = {"sender": {"identity": voter.identity}}
        g = SimpleNamespace(group_id=group)
        self.run(
            "receive",
            [group, voter.identity, inner, "good"],
            lambda: self.in_tx(lambda: self.svc.on_message(g, event, inner)),  # ty: ignore[invalid-argument-type]
        )

    def tail(self) -> None:  # noqa: PLR0915 - one scripted edge after another
        """A whole round, and the edges a random run may miss."""
        svc, g1 = self.svc, self.g1
        a2, a3 = self.admins
        self.world["ending"].clear()
        policy = self.world["policies"][g1]
        policy["owner"] = self.owner.identity
        policy["admins"] = sorted(p.identity for p in (self.me, a2, a3))
        policy["succession"] = {"quorum": 2}
        self.bump(g1)  # a round of its own: nothing queued or due in it yet
        self.changed("reset")
        self.engine.clock += 8 * DAY
        self.run("purge", [self.engine.clock], lambda: self.in_tx(svc.purge))
        # Two other admins' votes for the same new owner: a quorum this
        # daemon waits on, then commits exactly at its due time.
        for voter in (a2, a3):
            data = voter.sign(self.policy(g1), _gid(g1), a2.identity, self.engine.clock, 7 * DAY)
            inner = {"v": 0, "kind": KIND, "body": {"vote": json.loads(data)}}
            event = {"sender": {"identity": voter.identity}}
            g = SimpleNamespace(group_id=g1)
            self.run(
                "receive",
                [g1, voter.identity, inner, "good"],
                lambda g=g, event=event, inner=inner: self.in_tx(
                    lambda: self.svc.on_message(g, event, inner)  # ty: ignore[invalid-argument-type]
                ),
            )
        self.run("check", [g1], lambda: self.in_tx(lambda: svc.check(g1)))
        self.run("status", [g1], lambda: svc.status(g1))
        # This daemon's own vote for another owner, while the quorum others
        # reached waits out its delay: it doesn't hurry that succession (the
        # timer wakes, nothing is queued), and it isn't among the voters the
        # succession carries.
        self.me.client._set_time_for_testing(self.engine.clock)
        self.run("vote", [g1, a3.identity, None], lambda: svc.vote(g1, a3.identity, None))
        due = min(json.loads(self.store.kv_get(f"succession/due/{g1}") or "{}")["due"].values())
        for at in (due - 1, due):
            self.engine.clock = at
            self.run("tick", [at], lambda: None)
            self.run("check", [g1], lambda: self.in_tx(lambda: svc.check(g1)))
        self.run("check", [g1], lambda: self.in_tx(lambda: svc.check(g1)))
        # Another pair reaches its quorum with this daemon's own vote while
        # the first one's commit is queued in this round: a round queues one
        # commit, so nothing more is queued and the first is still the one
        # built.
        data = a2.sign(self.policy(g1), _gid(g1), a3.identity, self.engine.clock, 7 * DAY)
        inner = {"v": 0, "kind": KIND, "body": {"vote": json.loads(data)}}
        event = {"sender": {"identity": a2.identity}}
        g = SimpleNamespace(group_id=g1)
        self.run(
            "receive",
            [g1, a2.identity, inner, "good"],
            lambda: self.in_tx(lambda: self.svc.on_message(g, event, inner)),  # ty: ignore[invalid-argument-type]
        )
        self.me.client._set_time_for_testing(self.engine.clock)
        self.run("vote", [g1, a3.identity, None], lambda: svc.vote(g1, a3.identity, None))
        queued = json.loads(self.store.kv_get(f"succession/queued/{g1}") or "{}")
        intent = {"type": "succession"} | {
            k: queued[k] for k in ("old_owner", "new_owner") if k in queued
        }
        self.run(
            "build_commit",
            [g1, intent],
            lambda: svc.build_commit(_gid(g1), intent),
        )
        previous = dict(policy)
        self.bump(g1, owner=a2.identity)
        self.merged(g1, previous, a3.identity)
        # A quorum of three: two votes aren't one; this daemon's own vote
        # completes it and commits at once.
        policy = self.world["policies"][g1]
        policy["admins"] = sorted(p.identity for p in (self.me, a3, self.owner))
        policy["succession"] = {"quorum": 3}
        self.changed("quorum")
        for voter in (a3, self.owner):
            data = voter.sign(self.policy(g1), _gid(g1), a3.identity, self.engine.clock, 7 * DAY)
            inner = {"v": 0, "kind": KIND, "body": {"vote": json.loads(data)}}
            event = {"sender": {"identity": voter.identity}}
            g = SimpleNamespace(group_id=g1)
            self.run(
                "receive",
                [g1, voter.identity, inner, "good"],
                lambda g=g, event=event, inner=inner: self.in_tx(
                    lambda: self.svc.on_message(g, event, inner)  # ty: ignore[invalid-argument-type]
                ),
            )
        self.run("quorum", [g1], lambda: self.in_tx(lambda: _votes(svc.quorum(g1))))
        self.me.client._set_time_for_testing(self.engine.clock)
        self.run(
            "vote",
            [g1, a3.identity, None],
            lambda: svc.vote(g1, a3.identity, None),
        )
        # Merges that aren't successions: the old owner hands over itself,
        # and a round that jumps by two.
        policy = self.world["policies"][g1]
        policy["succession"] = {"quorum": 2}
        for committer, jump in ((None, 1), (a3.identity, 2)):
            previous = dict(policy)
            old = policy["owner"]
            policy["succession_round"] = int(policy.get("succession_round", 0)) + jump
            policy["owner"] = self.me.identity if committer is None else a3.identity
            policy["admins"] = sorted({*policy["admins"], old} - {policy["owner"]})
            self.merged(g1, previous, old if committer is None else committer)
        # Exactly a minute after ten votes, an eleventh is taken.
        flood = self.engine.clock + 60
        self.engine.clock = flood
        for _ in range(10):
            self.cast(a2, self.g2, a3.identity)
        self.cast(a2, self.g2, a3.identity)
        self.engine.clock = flood + 60
        self.cast(a2, self.g2, a3.identity)
        # This daemon both owner and listed an admin: no vote. Neither owner
        # nor admin: no vote, and a due commit is forgotten.
        g2 = self.world["policies"][self.g2]
        g2["owner"] = self.me.identity
        g2["admins"] = sorted({*g2["admins"], self.me.identity})
        g2["succession"] = {"quorum": 2}
        self.changed("owner_admin")
        self.run("vote", [self.g2, a3.identity, None], lambda: svc.vote(self.g2, a3.identity, None))
        policy = self.world["policies"][g1]
        policy["owner"] = self.owner.identity
        policy["admins"] = sorted(p.identity for p in (self.me, a2, a3))
        self.changed("reset")
        self.cast(a2, g1, a3.identity)
        self.cast(a3, g1, a3.identity)
        self.run("check", [g1], lambda: self.in_tx(lambda: svc.check(g1)))
        # The round moves on without a merge here: the due time of the old
        # round isn't this one's.
        policy["succession_round"] = int(policy.get("succession_round", 0)) + 1
        self.changed("round")
        self.engine.clock += 5
        self.cast(a2, g1, a3.identity)
        self.cast(a3, g1, a3.identity)
        self.run("check", [g1], lambda: self.in_tx(lambda: svc.check(g1)))
        self.run("status", [g1], lambda: svc.status(g1))
        policy["admins"] = sorted(p.identity for p in (a2, a3))
        self.changed("not_admin")
        self.run("vote", [g1, a3.identity, None], lambda: svc.vote(g1, a3.identity, None))
        self.run("check", [g1], lambda: self.in_tx(lambda: svc.check(g1)))
        # A succession that is null rather than off.
        policy["admins"] = sorted(p.identity for p in (self.me, a2, a3))
        policy["succession"] = None
        self.changed("null")
        self.run("check", [g1], lambda: self.in_tx(lambda: svc.check(g1)))
        self.run("quorum", [g1], lambda: self.in_tx(lambda: _votes(svc.quorum(g1))))
        policy["succession"] = {"quorum": 2}
        # Two new owners at the quorum at once (four admins): this daemon's
        # own vote completing the second commits that one, with its votes.
        m = self.member
        policy = self.world["policies"][g1]
        policy["owner"] = self.owner.identity
        policy["admins"] = sorted(p.identity for p in (self.me, a2, a3, m))
        policy["succession"] = {"quorum": 2}
        self.bump(g1)
        self.changed("four_admins")
        self.cast(a3, g1, a2.identity)
        self.cast(m, g1, a2.identity)
        self.engine.clock += 1
        self.cast(a2, g1, a3.identity)
        self.me.client._set_time_for_testing(self.engine.clock)
        self.run("vote", [g1, a3.identity, None], lambda: svc.vote(g1, a3.identity, None))
        self.run("quorum", [g1], lambda: self.in_tx(lambda: _votes(svc.quorum(g1))))
        queued = json.loads(self.store.kv_get(f"succession/queued/{g1}") or "{}")
        intent = {
            "type": "succession",
            "old_owner": queued["old_owner"],
            "new_owner": queued["new_owner"],
        }
        self.run(
            "build_commit",
            [g1, intent],
            lambda: svc.build_commit(_gid(g1), intent),
        )
        # A new owner that reaches the quorum late waits its own delay: the
        # first one's due time passes and nothing is queued.
        self.bump(g1)
        self.changed("late")
        self.cast(a3, g1, a2.identity)
        self.cast(m, g1, a2.identity)
        self.run("check", [g1], lambda: self.in_tx(lambda: svc.check(g1)))
        first_due = min(
            json.loads(self.store.kv_get(f"succession/due/{g1}") or "{}")["due"].values()
        )
        self.engine.clock = first_due - 10
        self.run("tick", [self.engine.clock], lambda: None)
        self.cast(m, g1, a3.identity)
        self.cast(a2, g1, a3.identity)
        self.run("check", [g1], lambda: self.in_tx(lambda: svc.check(g1)))
        self.engine.clock = first_due + 1
        self.run("tick", [self.engine.clock], lambda: None)
        self.run("check", [g1], lambda: self.in_tx(lambda: svc.check(g1)))
        self.run("status", [g1], lambda: svc.status(g1))
        # Two new owners at the quorum with their own due times: status shows
        # the earliest.
        x = Person(self.rng)
        policy["admins"] = sorted(p.identity for p in (self.me, a2, a3, m, x))
        self.bump(g1)
        self.changed("five_admins")
        self.cast(a3, g1, a2.identity)
        self.cast(m, g1, a2.identity)
        self.run("check", [g1], lambda: self.in_tx(lambda: svc.check(g1)))
        self.engine.clock += 7
        self.run("tick", [self.engine.clock], lambda: None)
        self.cast(a2, g1, a3.identity)
        self.cast(x, g1, a3.identity)
        self.run("check", [g1], lambda: self.in_tx(lambda: svc.check(g1)))
        self.run("status", [g1], lambda: svc.status(g1))
        # A due row an older daemon kept (one due time for the whole group)
        # reads as no row; a commit queued for a pair without the quorum, or
        # without a pair, builds nothing and frees the round.
        round_ = int(policy.get("succession_round", 0))
        old_row: list[Any] = [
            "INSERT OR REPLACE INTO kv (key, value) VALUES (?, ?)",
            [f"succession/due/{g1}", json.dumps({"round": round_, "due": self.engine.clock + 60})],
        ]
        self.run("sql", old_row, lambda: self.store._db.execute(old_row[0], old_row[1]) and None)
        self.run("status", [g1], lambda: svc.status(g1))
        self.run("check", [g1], lambda: self.in_tx(lambda: svc.check(g1)))
        for intent in (
            {"type": "succession", "old_owner": self.owner.identity, "new_owner": m.identity},
            {"type": "succession"},
        ):
            marker: list[Any] = [
                "INSERT OR REPLACE INTO kv (key, value) VALUES (?, ?)",
                [f"succession/queued/{g1}", json.dumps({"round": round_})],
            ]
            self.run(
                "sql",
                marker,
                lambda marker=marker: self.store._db.execute(marker[0], marker[1]) and None,
            )
            self.run(
                "build_commit",
                [g1, intent],
                lambda intent=intent: svc.build_commit(_gid(g1), intent),
            )
        # One voter's votes out of order: alike in round, counter and time
        # (two instances voting in the same second), ordered by their bytes
        # whichever arrives first, and an older one arriving late.
        policy = self.world["policies"][g1]
        policy["succession"] = {"quorum": 3}
        policy["admins"] = sorted(p.identity for p in (self.me, a2, a3))
        policy["owner"] = self.owner.identity
        self.bump(g1)
        self.changed("reorder")
        now = self.engine.clock
        votes = sorted(
            (
                json.loads(a3.sign(self.policy(g1), _gid(g1), new, now, 7 * DAY))
                for new in (a2.identity, self.me.identity)
            ),
            key=_canonical,
        )
        older = json.loads(a3.sign(self.policy(g1), _gid(g1), a2.identity, now - 1, 7 * DAY))
        for obj in (votes[0], votes[1], votes[0], older):
            inner = {"v": 0, "kind": KIND, "body": {"vote": obj}}
            event = {"sender": {"identity": a3.identity}}
            g = SimpleNamespace(group_id=g1)
            self.run(
                "receive",
                [g1, a3.identity, inner, "good"],
                lambda g=g, event=event, inner=inner: self.in_tx(
                    lambda: self.svc.on_message(g, event, inner)  # ty: ignore[invalid-argument-type]
                ),
            )
        # The human changes its vote within the second: the second is signed
        # a second after the first.
        for new in (a2.identity, a3.identity):
            self.run("vote", [g1, new, None], lambda new=new: svc.vote(g1, new, None))
        self.run("status", [g1], lambda: svc.status(g1))
        self.failures()
        # Succession off: every route refuses.
        del self.world["policies"][g1]["succession"]
        self.changed("off")
        self.run("vote", [g1, a3.identity, None], lambda: svc.vote(g1, a3.identity, None))
        self.run("withdraw", [g1], lambda: svc.withdraw(g1))
        self.run("present", [self.g2], lambda: svc.present(self.g2))
        self.run("check", [g1], lambda: self.in_tx(lambda: svc.check(g1)))

    def failures(self) -> None:
        """A succession commit that fails for good, again and again: its pair
        is committed again after a delay that doubles up to its longest, and
        the human hears of the first failure in the round."""
        svc, g1 = self.svc, self.g1
        a2, a3 = self.admins

        def queued() -> dict[str, Any]:
            raw = json.loads(self.store.kv_get(f"succession/queued/{g1}") or "{}")
            return {"type": "succession", **raw}

        def fail(intent: dict[str, Any]) -> None:
            self.run("commit_failed", [g1, intent], lambda: svc.commit_failed(g1, intent))

        def check() -> None:
            self.run("check", [g1], lambda: self.in_tx(lambda: svc.check(g1)))

        policy = self.world["policies"][g1]
        policy["succession"] = {"quorum": 1}
        self.bump(g1)
        self.changed("failures")
        self.run("vote", [g1, a2.identity, None], lambda: svc.vote(g1, a2.identity, None))
        for _ in range(9):
            fail(queued())
            check()  # not due yet
            self.run("status", [g1], lambda: svc.status(g1))
            due = json.loads(self.store.kv_get(f"succession/due/{g1}") or "{}")["due"]
            self.engine.clock = min(due.values())
            check()  # due: queued again
        # The human votes again: at once, and the count starts over.
        fail(queued())
        self.run("vote", [g1, a2.identity, None], lambda: svc.vote(g1, a2.identity, None))
        fail(queued())
        # An intent of an older daemon, without its round or its pair.
        for keys in (("round",), ("round", "old_owner", "new_owner")):
            self.run("vote", [g1, a3.identity, None], lambda: svc.vote(g1, a3.identity, None))
            fail({k: v for k, v in queued().items() if k not in keys})
        # One that fails after its round ended leaves the new round's alone.
        self.run("vote", [g1, a2.identity, None], lambda: svc.vote(g1, a2.identity, None))
        late = queued()
        self.bump(g1)
        self.changed("failed late")
        self.run("vote", [g1, a2.identity, None], lambda: svc.vote(g1, a2.identity, None))
        fail(late)
        # A restart: no row in the outbox holds the commit the mark names.
        self.run("recover", [], lambda: self.in_tx(svc.recover))


def _votes(rows: Any) -> Any:
    return None if rows is None else [{k: _cell(v) for k, v in r.items()} for r in rows]


def service_vectors() -> dict[str, Any]:
    log.configure(logging.WARNING)  # the service's info lines aren't the vectors'
    rng = random.Random(SEED + 1)  # noqa: S311 - test vectors, not secrets
    key = hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest()
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "daemon.sqlite3"
        shutil.copy(ROOT / "testdata" / "data-dir" / "daemon.sqlite3", path)
        store = Store(path, key)
        saved = succession.secrets
        try:
            run = ServiceRun(rng, store)
            for _ in range(SERVICE_STEPS):
                run.step()
            run.tail()
            run.run("end", [], lambda: None)
            run.steps[-1]["tables"] = {
                t: _table(store, t, rest) for t, rest in SERVICE_TABLES.items()
            }
        finally:
            succession.secrets = saved
            store.close()
    return {
        "description": (
            "SuccessionService (agentconnect.runtime.succession, ADR-008) in a seeded run on "
            "a copy of testdata/data-dir/daemon.sqlite3, with votes signed by seeded test "
            "identities under real policies: each operation's answer or refusal, the calls "
            "it made to the rest of the runtime with what a stand-in answered, and a SHA-256 "
            "of the succession_votes table and the succession/ kv rows after each. Written by "
            "scripts/gen_succession_vectors.py."
        ),
        "start": START,
        "me": run.me.identity,
        "instance": run.me.instance,
        "steps": run.steps,
    }


def render(data: dict[str, Any]) -> str:
    """One case per line, compact within it."""
    lines = ["{"]
    items = list(data.items())
    for i, (key, value) in enumerate(items):
        comma = "," if i < len(items) - 1 else ""
        if isinstance(value, list):
            lines.append(f"{json.dumps(key)}: [")
            lines.extend(
                json.dumps(case, separators=(",", ":"), ensure_ascii=False)
                + ("," if j < len(value) - 1 else "")
                for j, case in enumerate(value)
            )
            lines.append("]" + comma)
        else:
            lines.append(f"{json.dumps(key)}: {json.dumps(value, ensure_ascii=False)}{comma}")
    lines.append("}")
    return "\n".join(lines) + "\n"


def outputs() -> dict[Path, str]:
    """Each vector file and what it should hold."""
    return {STORE_OUT: render(store_vectors()), SERVICE_OUT: render(service_vectors())}


def main(argv: list[str]) -> int:
    for path, text in outputs().items():
        if "--check" not in argv:
            path.write_text(text, encoding="utf-8")
        elif not path.exists() or path.read_text(encoding="utf-8") != text:
            print(
                f"{path.relative_to(ROOT)} is stale: run scripts/gen_succession_vectors.py",
                file=sys.stderr,
            )
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
