"""Vectors of the runtime-welcome.json file: a Welcome on the joiner's side,
as the Python engine handles it (``Engine._on_welcome_env``, ``_on_welcome``,
``_finish_welcome``, ``_rejoin_target``, ``_park``), for the joins' joiner
side (``runtime/src/welcome.rs``).

``cases``: seeded worlds on a copy of the data-directory fixture: up to
three pending joins, made from the invites of ``testdata/invite-kdf.json``
(so the wrapped Welcomes open under the real invite secrets), each with its
secret in the keystore as its invite URL, missing, or the keystore locked; a
rejoin target for a join or not; a group row already held for the joined
group or not; the Welcome-waiting mark set or not; frames parked before the
Welcome (several groups, duplicates, past the bounds); and the Welcome
itself: one invite's real wrapped Welcome, one with a byte flipped, or bytes
that are no Welcome. The core's answer to the join is scripted (the group,
or a transient, duplicate or refused error), and so is the knocks' answer
when no pending join opens it.

For each case: what the engine raised, if anything; the calls it made, in
order (the keystore, the core, the knocks, the groups' rejoin, the
capabilities and the card, the secret forgotten, the ack); the events it
raised; the frames released from the parking; and the store as it is after
(the joins, the groups, the inbox and the kv keys the Welcome writes).
"""

# The probabilities below shape random test inputs; naming each one would
# say nothing more.
# ruff: noqa: PLR2004

import asyncio
import base64
import contextlib
import hashlib
import json
import random
import shutil
import tempfile
import types
from pathlib import Path
from typing import Any

import agentconnect_core as ac
from agentconnect.keystore import KeystoreError
from agentconnect.runtime.engine import (
    CREATOR_KEY,
    MAX_PARKED_GROUPS,
    REJOIN_KEY,
    WELCOME_WAITING,
    Engine,
)
from agentconnect.store import Store

FILE = "runtime-welcome.json"

ME = "ac:v0:node"
INVITER = "InviterMailbox-000000"
CREATOR = "ac:v0:creator"
KNOCK_GROUP = "a25vY2stam9pbmVkLWdyb3Vw"


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _invites(gen: Any) -> list[dict[str, Any]]:
    kdf = json.loads((Path(gen.ROOT) / "testdata" / "invite-kdf.json").read_text())
    out = []
    for n, case in enumerate(kdf["cases"]):
        invite_id = bytes.fromhex(case["invite_id"])
        secret = bytes.fromhex(case["invite_secret"])
        wrapped = bytes.fromhex(case["wrapped_welcome"]["wrapped"])
        out.append(
            {
                "invite_id": _b64(invite_id),
                "url": f"https://relay.example.org/i/{_b64(invite_id)}#v=0&s={_b64(secret)}",
                "wrapped": wrapped,
                # The group each invite's Welcome joins (the core's answer).
                "gid": hashlib.sha256(b"welcome-group" + bytes([n])).digest()[:16],
            }
        )
    return out


class _Refused(ac.AgentConnectError):
    pass


def _core_error(kind: str) -> Exception:
    if kind == "transient":
        return ac.CoreError("storage")
    error = _Refused(kind)
    error.kind = kind
    return error


class _World:
    """The engine's collaborators, scripted by the case, recording calls."""

    def __init__(
        self, store: Store, case: dict[str, Any], now: int, invites: list[dict[str, Any]]
    ) -> None:
        self.store, self.case, self.now, self.invites = store, case, now, invites
        self.calls: list[list[Any]] = []
        self.events: list[dict[str, Any]] = []

    # The keystore.
    def get(self, name: str) -> bytes | None:
        self.calls.append(["read_join_url", name])
        answer = self.case["keystore"].get(name)
        if answer == "locked":
            raise KeystoreError("locked")
        if answer is None:
            return None
        if answer == "bad_url":
            return b"not an invite url"
        # `url:<n>`: invite n's URL (testdata/invite-kdf.json's case n),
        # never written into the vectors.
        return str(self.invites[int(str(answer).split(":")[1])]["url"]).encode()

    def delete(self, name: str) -> None:
        self.calls.append(["delete_join_url", name])

    # The core.
    def join(self, link: Any, meta: bytes, wrapped: bytes, **kw: Any) -> bytes:
        rejoin = kw["rejoin"]
        self.calls.append(
            [
                "core_join",
                _b64(link.invite_id),
                meta.decode(),
                _b64(wrapped),
                kw["key"],
                kw["context"].decode(),
                sorted(_b64(g) for g in kw["known"]),
                None if rejoin is None else [_b64(rejoin[0]), rejoin[1], rejoin[2]],
            ]
        )
        answer = self.case["core"]
        if answer != "joined":
            raise _core_error(answer)
        return bytes.fromhex(self.case["gid"])

    def meta(self, gid: bytes) -> bytes:
        self.calls.append(["core_meta", _b64(gid)])
        return json.dumps({"name": "Trip", "purpose": "Plan", "created_by": CREATOR}).encode()

    def epoch(self, gid: bytes) -> int:
        self.calls.append(["core_epoch", _b64(gid)])
        return 1

    def journal_consume(self, key: str) -> None:
        self.calls.append(["journal_consume", key])

    # The knocks.
    async def on_welcome(self, env: dict[str, Any], wrapped: bytes) -> str | None:
        self.calls.append(["knocks_on_welcome", _b64(wrapped)])
        knock = self.case["knock"]
        return None if knock is None else str(knock)

    # The groups' rejoin.
    async def rejoined(self, group_id: str, meta: dict[str, Any]) -> dict[str, Any]:
        self.calls.append(["groups_rejoined", group_id, meta["name"]])
        return {"members": []}

    async def tell_rejoined(self, group_id: str, before: Any, inviter: str) -> None:
        self.calls.append(["groups_tell_rejoined", group_id, inviter])


def _engine(world: _World) -> Any:
    engine = types.SimpleNamespace(
        store=world.store,
        keystore=world,
        client=world,
        knocks=types.SimpleNamespace(on_welcome=world.on_welcome),
        groups=types.SimpleNamespace(rejoined=world.rejoined, tell_rejoined=world.tell_rejoined),
        config=types.SimpleNamespace(default_adapter="a2a", display_name="node"),
        me=ME,
        failpoints=types.SimpleNamespace(hit=lambda _name: None),
        freshness=types.SimpleNamespace(wake=lambda: world.calls.append(["freshness_wake"])),
        _parked={},
        _followups=[],
        _after=None,
        now=lambda: world.now,
        _pulse=lambda: None,
        _causing=lambda _scope: contextlib.nullcontext(),
        _refresh=lambda group_id: world.calls.append(["refresh", group_id]),
    )

    async def emit(group_id: str | None, kind: str, **data: Any) -> None:
        world.events.append({"group_id": group_id, "kind": kind, "data": data})

    async def ack(msg_id: str) -> None:
        world.calls.append(["ack", msg_id])

    async def send_capabilities(group_id: str) -> None:
        world.calls.append(["send_capabilities", group_id])

    async def send_card(group_id: str, to: list[str]) -> None:
        world.calls.append(["send_card", group_id, to])

    async def apply(path: str, body: Any) -> str:
        # `Engine._apply`: the body in one transaction, its deferred actions
        # once it committed.
        engine._after = []
        with world.store.tx():
            state = await body()
        actions, engine._after = engine._after, None
        for action in actions:
            action()
        world.calls.append(["applied", path, state])
        return str(state)

    engine.emit = emit
    engine._ack = ack
    engine.send_capabilities = send_capabilities
    engine._send_card = send_card
    engine._apply = apply
    for name in (
        "_on_welcome_env",
        "_on_welcome",
        "_finish_welcome",
        "_welcome_done",
        "_rejoin_target",
        "_park",
        "_defer",
        "_forget_secret",
    ):
        setattr(engine, name, types.MethodType(getattr(Engine, name), engine))
    return engine


def _parked(rng: random.Random, gids: list[str]) -> list[list[str]]:
    """Frames parked before the Welcome: (group, sender, msg_id), with
    duplicates, and more groups than the parking keeps."""
    groups = [*gids, *[_b64(bytes([0xA0 + n]) * 16) for n in range(MAX_PARKED_GROUPS + 2)]]
    out = []
    for n in range(rng.choice([0, 0, 2, 5, 14])):
        group = rng.choice(groups)
        sender = rng.choice(["PeerMailbox-000000000", "OtherMailbox-00000000"])
        out.append([group, sender, f"p-{n % 4}"])
    return out


def _seed(gen: Any, rng: random.Random, invites: list[dict[str, Any]], now: int) -> dict[str, Any]:
    pending = rng.sample(invites, rng.randint(0, 3))
    keystore: dict[str, str | None] = {}
    seed: list[list[Any]] = []
    for n, invite in enumerate(pending):
        meta = {"invite_id": invite["invite_id"], "group_name": "Trip", "purpose": "Plan"}
        if rng.random() < 0.5:
            meta["inviter_name"] = rng.choice(["Ann", ""])
        seed.append(
            [
                "INSERT INTO joins (invite_id, meta, display_name, created_at) VALUES (?, ?, ?, ?)",
                [invite["invite_id"], json.dumps(meta), rng.choice(["Bob", "node"]), now - 10 + n],
            ]
        )
        url = f"url:{invites.index(invite)}"
        keystore[f"join/{invite['invite_id']}"] = rng.choice(
            [*[url] * 6, None, "locked", "locked", "bad_url"]
        )
        if rng.random() < 0.15:
            target = {
                "group_id": _b64(invite["gid"]),
                "created_by": CREATOR,
                "roster": ["ac:v0:peer"],
            }
            seed.append(
                [
                    "INSERT INTO kv (key, value) VALUES (?, ?)",
                    [f"{REJOIN_KEY}/{invite['invite_id']}", json.dumps(target)],
                ]
            )
    # The Welcome: one invite's (mostly a pending join's), tampered, or no
    # Welcome.
    source = rng.choice(pending) if pending and rng.random() < 0.75 else rng.choice(invites)
    wrapped = source["wrapped"]
    roll = rng.random()
    if roll < 0.15:
        wrapped = wrapped[:20] + bytes([wrapped[20] ^ 1]) + wrapped[21:]
    elif roll < 0.22:
        wrapped = b"no welcome"
    gid = source["gid"].hex()
    if rng.random() < 0.15:
        seed.append(
            [
                "INSERT INTO groups (group_id, name, purpose, policy, adapter, status, "
                "created_at, last_own_commit_at) VALUES (?, 'Old', 'Old', '{}', 'a2a', ?, 0, 0)",
                [_b64(source["gid"]), rng.choice(["removed", "left", "active"])],
            ]
        )
    if rng.random() < 0.2:
        seed.append(["INSERT INTO kv (key, value) VALUES (?, ?)", [WELCOME_WAITING, str(now - 5)]])
    msg_id = f"w-{rng.randint(0, 3)}"
    env = {
        "v": 0,
        "kind": "welcome_wrapped",
        "msg_id": msg_id,
        "sender": INVITER,
        "group_id": _b64(source["gid"]),
        "ct": _b64(wrapped),
    }
    if rng.random() < 0.1:
        seed.append(
            [
                "INSERT INTO inbox (sender, msg_id, group_id, state, received_at) "
                "VALUES (?, ?, ?, 'done', ?)",
                [f"welcome:{INVITER}", msg_id, env["group_id"], now - 1],
            ]
        )
    return {
        "seed_sql": seed,
        "keystore": keystore,
        "env": env,
        "gid": gid,
        "core": rng.choice(["joined", "joined", "joined", "transient", "duplicate", "rejected"]),
        "knock": rng.choice([None, None, KNOCK_GROUP]),
        "parked": _parked(rng, [_b64(i["gid"]) for i in invites]),
    }


def _rows(store: Store, sql: str) -> list[list[Any]]:
    return [list(r) for r in store._db.execute(sql).fetchall()]


def _case(gen: Any, rng: random.Random, invites: list[dict[str, Any]]) -> dict[str, Any]:
    key = hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest()
    now = gen.START + 90_000
    case = _seed(gen, rng, invites, now)
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "daemon.sqlite3"
        shutil.copy(Path(gen.ROOT) / "testdata" / "data-dir" / "daemon.sqlite3", path)
        store = Store(path, key)
        try:
            with store.tx():
                for sql, params in case["seed_sql"]:
                    store._db.execute(sql, params)  # the vectors write the rows as stored
            world = _World(store, case, now, invites)
            engine = _engine(world)
            for group, sender, msg_id in case["parked"]:
                engine._park(group, {"sender": sender, "msg_id": msg_id, "group_id": group})
            parked = {
                g: [[e["sender"], e["msg_id"]] for e in es] for g, es in engine._parked.items()
            }
            raised = None
            try:
                asyncio.run(engine._on_welcome_env(dict(case["env"])))
            except Exception as e:  # whatever the engine raises
                raised = type(e).__name__
            case["parked_kept"] = parked
            case["raised"] = raised
            case["calls"] = world.calls
            case["events"] = world.events
            case["released"] = [[e["sender"], e["msg_id"]] for e in engine._followups]
            case["after"] = {
                "joins": _rows(
                    store, "SELECT invite_id, status, group_id FROM joins ORDER BY invite_id"
                ),
                "groups": _rows(
                    store,
                    "SELECT group_id, name, purpose, status, out_of_sync, epoch, adapter "
                    "FROM groups ORDER BY group_id",
                ),
                "inbox": _rows(
                    store, "SELECT sender, msg_id, group_id, state FROM inbox ORDER BY seq"
                ),
                "kv": [
                    list(r)
                    for r in store._db.execute(
                        "SELECT key, value FROM kv WHERE key = ? OR key LIKE ? OR key LIKE ? "
                        "ORDER BY key",
                        (WELCOME_WAITING, f"{REJOIN_KEY}/%", f"{CREATOR_KEY}/%"),
                    ).fetchall()
                ],
            }
            return case
        finally:
            store.close()


def vectors(gen: Any) -> dict[str, Any]:
    rng = random.Random(gen.SEED + 6_404)  # noqa: S311 - test vectors, not secrets
    invites = _invites(gen)
    return {
        "about": (
            "A Welcome on the joiner's side as the Python engine handles it "
            "(Engine._on_welcome_env, _on_welcome, _finish_welcome, _rejoin_target, _park), "
            "on a copy of testdata/data-dir/daemon.sqlite3 seeded with pending joins made "
            "from testdata/invite-kdf.json's invites, their secrets in the keystore (the "
            "invite URL, missing, the keystore locked, a URL that doesn't parse), rejoin "
            "targets, a group row already held, the Welcome-waiting mark and frames parked "
            "before it; the core's and the knocks' answers scripted. For each case: what "
            "it raised, the calls in order, the events, the frames released and kept "
            "parked, and the joins, groups, inbox and kv rows after."
        ),
        # Each invite's id and the group its Welcome joins; its URL and wrapped
        # Welcome are invite-kdf.json's case of the same index.
        "invites": [{"invite_id": i["invite_id"], "gid": _b64(i["gid"])} for i in invites],
        "cases": [_case(gen, rng, invites) for _ in range(80)],
    }
