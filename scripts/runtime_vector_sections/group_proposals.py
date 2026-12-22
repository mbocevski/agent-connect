"""Vectors of the runtime-group-proposals.json file: how a leave proposal's
outbox row runs, as the Python runtime runs it (``GroupService.run_proposal``),
for ``runtime/src/groups/proposal.rs`` (``runtime/tests/group_proposal_vectors.rs``).

Each case is a row (with or without the envelope of a proposal built
before, and in which epoch) and a world: the core's epochs, whether the
leave is still under way, whether this owner must hand ownership over
first (asked again after the core refuses), the group's members and its
pending leaves, what the core answers to the proposal (bytes, a refusal,
a failure that may pass), the message ids drawn, and the relay's answer
to the send (taken, refused with a code, not connected). The real method
runs over stand-ins that answer from the case and record each call, as
text both runtimes write the same way; the answer is what it returned
(``done``, ``failed``) or the error it raised.
"""

import asyncio
import base64
import hashlib
import json
import random
import types
from typing import Any
from unittest import mock

import agentconnect_core as ac
from agentconnect.relay import NotConnectedError, RelayError
from agentconnect.runtime import groups as groups_module
from agentconnect.runtime.engine import TransientError
from agentconnect.runtime.groups import GroupService
from agentconnect.store import GroupRow, OutboxRow

FILE = "runtime-group-proposals.json"

GROUP = "AQEBAQEBAQEBAQEBAQEBAQ"
MAILBOX = "bWFpbGJveC1vZi10aGlzLWk"
SEQ = 7
CODES = ("unknown_group", "not_member", "stale_epoch", "rate_limited", "forbidden")
LIKELY, SOMETIMES, HALF = 0.8, 0.3, 0.5
CASES = 160


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _members(rng: random.Random) -> list[dict[str, Any]]:
    """The group's leaves, this instance's among them unless it was
    removed meanwhile."""
    count = rng.randint(1, 4)
    out = []
    for leaf in range(count):
        mailbox = f"bWFpbGJveC1vZi1sZWFmLT{leaf}"
        out.append({"leaf_index": leaf, "mailbox_id": mailbox, "identity": f"ac:v0:m{leaf}"})
    if rng.random() < LIKELY:
        out[rng.randrange(count)]["mailbox_id"] = MAILBOX
    return out


def _case(rng: random.Random, n: int) -> dict[str, Any]:
    epoch = rng.randint(0, 5)
    payload: dict[str, Any] = {}
    if rng.random() < SOMETIMES:
        payload["note"] = "kept"
    if rng.random() < SOMETIMES:
        built_in = epoch if rng.random() < HALF else rng.randint(0, 5)
        payload["env"] = {
            "v": 0,
            "kind": "proposal",
            "group_id": GROUP,
            "epoch": built_in,
            "msg_id": f"built-{n}",
            "sender": MAILBOX,
            "ct": _b64(hashlib.sha256(f"built/{n}".encode()).digest()[:12]),
        }
    members = _members(rng)
    own = [m["leaf_index"] for m in members if m["mailbox_id"] == MAILBOX]
    pending = [m for m in members if rng.random() < SOMETIMES]
    if own and rng.random() < SOMETIMES:
        pending.append(next(m for m in members if m["leaf_index"] == own[0]))
    propose = rng.choice(["bytes", "bytes", "bytes", "refused", "transient"])
    answer: Any = rng.choice(["taken", "taken", "taken", "not_connected"])
    if rng.random() < SOMETIMES:
        answer = {"refused": rng.choice(CODES)}
    return {
        "payload": payload,
        "epochs": [epoch, rng.choice([epoch, epoch + 1])],
        "leaving": rng.random() < LIKELY,
        "owner_must_transfer": [rng.random() < SOMETIMES, rng.random() < HALF],
        "members": members,
        "pending_leaves": pending,
        "propose": propose,
        "proposal": _b64(hashlib.sha256(f"proposal/{n}".encode()).digest()[:12]),
        "msg_ids": [f"msg-{n}"],
        "answer": answer,
    }


class _Script:
    """A case's answers, taken in order, and the calls made."""

    def __init__(self, case: dict[str, Any]) -> None:
        self.case = case
        self.calls: list[str] = []
        self.taken: dict[str, int] = {}

    def next(self, key: str) -> Any:
        i = self.taken.get(key, 0)
        self.taken[key] = i + 1
        answers = self.case[key]
        return answers[min(i, len(answers) - 1)]

    def call(self, text: str) -> None:
        self.calls.append(text)


def _service(script: _Script) -> Any:
    """A stand-in ``GroupService`` whose engine and client answer from the
    case, with the real ``run_proposal`` and ``_own_leaf`` bound to it."""
    case = script.case

    def update_outbox(seq: int, *, payload: Any) -> None:
        script.call(f"update_outbox:{seq}:{json.dumps(payload)}")

    async def request(frame: Any, msg_id: str) -> Any:
        script.call(f"request:{json.dumps(frame)}:{msg_id}")
        answer = case["answer"]
        if answer == "not_connected":
            raise NotConnectedError
        if isinstance(answer, dict):
            raise RelayError(answer["refused"])
        return {}

    async def on_group_refused(group_id: str, code: str) -> None:
        script.call(f"on_group_refused:{group_id}:{code}")

    def refused_for_now(seq: int, group_id: str, code: str) -> None:
        script.call(f"refused_for_now:{seq}:{group_id}:{code}")
        raise TransientError(group_id, code)

    engine = types.SimpleNamespace(
        _refused_for_now=refused_for_now,
        mailbox=MAILBOX,
        store=types.SimpleNamespace(update_outbox=update_outbox),
        _request=request,
        on_group_refused=on_group_refused,
    )

    def epoch(gid: bytes) -> int:
        e = script.next("epochs")
        script.call(f"epoch:{_b64(gid)}:{e}")
        return int(e)

    def members(gid: bytes) -> list[dict[str, Any]]:
        script.call(f"members:{_b64(gid)}")
        return case["members"]

    def pending_leaves(gid: bytes) -> list[dict[str, Any]]:
        script.call(f"pending_leaves:{_b64(gid)}")
        return case["pending_leaves"]

    def propose_leave(gid: bytes) -> bytes:
        script.call(f"propose_leave:{_b64(gid)}")
        if case["propose"] == "refused":
            raise ac.AgentConnectError("unauthorized: refused")
        if case["propose"] == "transient":
            raise ac.CoreError("storage")
        return base64.urlsafe_b64decode(case["proposal"] + "==")

    client = types.SimpleNamespace(
        epoch=epoch, members=members, pending_leaves=pending_leaves, propose_leave=propose_leave
    )

    def leaving(group_id: str) -> bool:
        script.call(f"leaving:{group_id}:{case['leaving']}")
        return bool(case["leaving"])

    def owner_must_transfer(gid: bytes) -> bool:
        must = script.next("owner_must_transfer")
        script.call(f"owner_must_transfer:{_b64(gid)}:{must}")
        return bool(must)

    async def blocked(group_id: str) -> None:
        script.call(f"blocked:{group_id}")

    service: Any = types.SimpleNamespace(
        _engine=engine,
        _client=client,
        leaving=leaving,
        owner_must_transfer=owner_must_transfer,
        _blocked=blocked,
    )
    service._own_leaf = lambda m: GroupService._own_leaf(service, m)
    return service


def _run(case: dict[str, Any]) -> dict[str, Any]:
    script = _Script(case)
    service = _service(script)

    def msg_id() -> str:
        m = script.next("msg_ids")
        script.call(f"new_msg_id:{m}")
        return str(m)

    row = OutboxRow(SEQ, "proposal", GROUP, json.loads(json.dumps(case["payload"])), "queued")
    group = GroupRow(
        group_id=GROUP,
        name="g",
        purpose="",
        policy={},
        adapter="a2a",
        status="active",
        out_of_sync=False,
        out_of_sync_reason=None,
        epoch=0,
        created_at=0,
        last_own_commit_at=0,
        msgs_since_commit=0,
    )
    with mock.patch.object(groups_module, "new_msg_id", msg_id):
        try:
            outcome = asyncio.run(GroupService.run_proposal(service, row, group))
        except Exception as e:
            outcome = f"raises:{type(e).__name__}"
    return {"case": case, "calls": script.calls, "outcome": outcome}


def vectors(gen: Any) -> dict[str, Any]:
    rng = random.Random(gen.SEED + 7307)  # noqa: S311 - test vectors, not secrets
    return {
        "about": "GroupService.run_proposal over scripted stand-ins: the calls and the answer",
        "group": GROUP,
        "mailbox": MAILBOX,
        "seq": SEQ,
        "cases": [_run(_case(rng, n)) for n in range(CASES)],
    }
