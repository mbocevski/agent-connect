"""The inviter's join replay ledger in the daemon tier (SPEC 6.2 "Replays").

Runtimes are never started: the tests create invites with the relay call
stubbed, build JoinRequests with in-memory joiner clients, and drive the
inbound frames themselves on the fake clock. The core's clock is set to the
fake clock for every call, as the runtime does for knocks under test. The
end-to-end scenarios, on both hosts, are in ``harness/tests/test_join_replay.py``.
"""

from __future__ import annotations

import asyncio
import json
import random
import string
from collections.abc import AsyncIterator, Mapping
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import agentconnect_core as ac
from agentconnect.clock import FakeClock
from agentconnect.config import Config
from agentconnect.failpoints import FailpointError, SimulatedCrash
from agentconnect.identity import Seeded
from agentconnect.isolation import PeerGate
from agentconnect.keystore import FileKeystore
from agentconnect.relay import RelayError, b64, unb64
from agentconnect.runtime import Options, Runtime
from agentconnect.runtime import ledger as replay
from agentconnect.runtime.engine import (
    HUMAN_EVENTS,
    JOIN_FAILURE_WINDOW_SECS,
    MAX_PENDING_PER_IDENTITY,
    DaemonError,
    Engine,
)
from agentconnect.runtime.trust import KINDS, Anchor, Caps, KindSpec, Request
from agentconnect.runtime.trust import PINNED as REAL_PINNED
from agentconnect.tasks import cancel_and_wait

RELAY = "127.0.0.1:1"


class Owner:
    """An inviter whose runtime is never started."""

    def __init__(
        self, tmp: Path, rng: random.Random, clock: FakeClock, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self.tmp, self.rng, self.clock, self.monkeypatch = tmp, rng, clock, monkeypatch
        self.cfg: dict[str, Any] = {"auto_approve": False}
        self.rt = self._runtime()

    def _runtime(self) -> Runtime:
        config = Config(
            relay_url=f"ws://{RELAY}",
            relay_host=RELAY,
            data_dir=self.tmp / "data",
            keystore="file",
            api_socket=self.tmp / "s.sock",
            **self.cfg,
        )
        return Runtime(
            config,
            clock=self.clock,
            keystore=FileKeystore(self.tmp / "data" / "keys"),
            options=Options(testing=Seeded(self.rng.getrandbits(63))),
            serve_api=False,
        )

    @property
    def engine(self) -> Engine:
        return self.rt._engine

    @property
    def now(self) -> int:
        return self.clock.unix_millis() // 1000

    async def restart(self, **cfg: Any) -> None:
        await self.rt.stop(flush=0)
        self.cfg |= cfg
        self.rt = self._runtime()

    async def invite(
        self,
        ttl_secs: int = 7 * 86_400,
        max_uses: int = 10,
        *,
        pinned_only: bool = False,
        no_fallback: bool = False,
        or_introduced: bool = False,
    ) -> str:
        async def registered(_meta: dict[str, Any]) -> dict[str, Any]:
            return {}

        self.engine.client._set_time_for_testing(self.now)
        gid = self.engine.create_group("Replay", "")
        self.monkeypatch.setattr(self.engine.rest, "create_invite", registered)
        out = await self.engine.create_invite(
            gid,
            ttl_secs=ttl_secs,
            max_uses=max_uses,
            pinned_only=pinned_only,
            no_fallback=no_fallback,
            or_introduced=or_introduced,
        )
        return str(out["url"])

    async def revoke(self, url: str) -> None:
        async def revoked(_invite_id: str) -> None:
            return None

        self.monkeypatch.setattr(self.engine.rest, "revoke_invite", revoked)
        await self.engine.revoke_invite(invite_id(url))

    def flooded(self) -> list[dict[str, Any]]:
        return [e for e in self.engine.store.events(limit=10_000) if e["type"] == "invite_flooded"]

    async def deliver(self, request: bytes, sender: str, msg_id: str | None = None) -> str:
        msg_id = msg_id or b64(self.rng.randbytes(16))
        env = {"v": 0, "kind": "join_request", "msg_id": msg_id, "sender": sender}
        self.engine.client._set_time_for_testing(self.now)
        await self.engine._handle_frame({"t": "deliver", "env": {**env, "ct": b64(request)}})
        return msg_id

    def audit(self) -> list[str]:
        rows = self.engine.store.audit(limit=10_000)
        return [r["reason"] for r in rows if r["kind"] == "join_request"]

    def ledger(self) -> int:
        return len(self.engine.store.ledger_rows(self.now, ledger="join"))


def invite_id(url: str) -> str:
    return ac.parse_invite_url(url).invite_id_b64


class Joiner:
    def __init__(self, rng: random.Random, now: int, identity: ac.Identity | None = None) -> None:
        identity = identity or ac.Identity._generate_for_testing(rng.getrandbits(63))
        instance = identity._create_instance_for_testing(rng.getrandbits(63), now)
        self._secret = instance.to_secret_bytes()
        self.client = ac.Client._seeded_for_testing(None, self._secret, rng.getrandbits(63))
        self.client._set_time_for_testing(now)

    def request(self, url: str, name: str = "bob") -> bytes:
        return self.client.create_join_request(ac.parse_invite_url(url), name)

    @property
    def mailbox(self) -> str:
        return self.client.mailbox_id

    def sign(self, body: dict[str, Any]) -> dict[str, Any]:
        """``body`` with a fresh ``sig`` (SPEC 6.1) by this joiner's leaf key:
        what only the KeyPackage's owner can make."""

        def lp(field: bytes) -> bytes:
            return len(field).to_bytes(4, "big") + field

        data = (
            b"agentconnect/v0/join-request-sig"
            + b"agentconnect/v0/join-request"
            + lp(unb64(body["invite_id"]))
            + lp(unb64(body["key_package"]))
            + lp(body["mailbox_id"].encode())
            + lp(body["display_name"].encode())
        )
        key = Ed25519PrivateKey.from_private_bytes(unb64(json.loads(self._secret)["sk"]))
        return {**body, "sig": b64(key.sign(data))}


@pytest.fixture
async def owner(
    tmp_path: Path, rng: random.Random, fake_clock: FakeClock, monkeypatch: pytest.MonkeyPatch
) -> AsyncIterator[Owner]:
    o = Owner(tmp_path, rng, fake_clock, monkeypatch)
    yield o
    await o.rt.stop(flush=0)


async def test_a_rejected_request_is_dropped_on_replay_and_after_a_restart(
    owner: Owner, rng: random.Random
) -> None:
    url = await owner.invite()
    bob = Joiner(rng, owner.now)
    request = bob.request(url)
    await owner.deliver(request, bob.mailbox)
    (approval,) = owner.engine.join_approvals()
    owner.engine.reject(approval["request_id"])
    await owner.deliver(request, bob.mailbox)
    await owner.restart()
    await owner.deliver(request, bob.mailbox)
    assert owner.engine.join_approvals() == []
    assert owner.audit() == ["join_replay", "join_replay"]
    assert owner.ledger() == 1
    events = [e["type"] for e in owner.engine.store.events(limit=100)]
    assert events.count("pending_approval") == 1


async def test_a_failed_record_leaves_no_ledger_entry(owner: Owner, rng: random.Random) -> None:
    """The ledger row, the approval, its event and the inbox row commit
    together: a request whose record rolled back is new when redelivered."""
    url = await owner.invite()
    bob = Joiner(rng, owner.now)
    request = bob.request(url)
    first = b64(rng.randbytes(16))
    owner.engine.failpoints.arm("join_request.in_tx")
    with pytest.raises(FailpointError):
        await owner.deliver(request, bob.mailbox, msg_id=first)
    assert owner.ledger() == 0
    assert owner.engine.join_approvals() == []
    await owner.deliver(request, bob.mailbox, msg_id=first)
    assert len(owner.engine.join_approvals()) == 1
    assert owner.audit() == []
    assert owner.ledger() == 1


@pytest.mark.parametrize("shape", ["kn-prefixed", "knock_id", "short", "not_canonical"])
async def test_the_request_id_is_a_16_byte_msg_id(
    owner: Owner, rng: random.Random, shape: str
) -> None:
    """A join's request id is its msg_id, which SPEC 7.1 makes 16 bytes. Any
    such id is accepted, "kn-" at the start included (one random id in 64**3
    starts so); anything else is dropped, which keeps the 19-character knock
    request ids out of reach."""
    url = await owner.invite()
    bob = Joiner(rng, owner.now)
    request = bob.request(url)
    good = b64(rng.randbytes(16))
    # The last of 22 characters carries 4 bits and 2 zero bits: the next
    # character of the alphabet decodes to the same bytes.
    alphabet = string.ascii_uppercase + string.ascii_lowercase + string.digits + "-_"
    msg_id = {
        "kn-prefixed": "kn-" + good[3:],
        "knock_id": "kn-" + b64(rng.randbytes(12)),
        "short": good[:-1],
        "not_canonical": good[:-1] + alphabet[alphabet.index(good[-1]) + 1],
    }[shape]
    await owner.deliver(request, bob.mailbox, msg_id=msg_id)
    approvals = [a["request_id"] for a in owner.engine.join_approvals()]
    assert approvals == ([msg_id] if shape == "kn-prefixed" else [])
    # An envelope with any other id is malformed: no row is kept under it.
    recorded = owner.engine.store.inbox_state(f"join:{bob.mailbox}", msg_id) is not None
    assert recorded == (shape == "kn-prefixed")


async def test_a_request_id_or_key_package_taken_is_dropped_past_the_ledger(
    owner: Owner, rng: random.Random
) -> None:
    """If the ledger forgot a request while its invite is still open (it
    was purged on a clock that ran ahead), the approvals still hold its id
    and KeyPackage: the request id stays taken, and the KeyPackage of a
    pending approval gets no second one. The same request id redelivered
    under another sender (past the inbox's deduplication) is dropped by the
    sender check before it reaches them (SPEC 6.2 step 3)."""
    url = await owner.invite()
    bob, carol = Joiner(rng, owner.now), Joiner(rng, owner.now)
    request = bob.request(url)
    first = await owner.deliver(request, bob.mailbox)
    pending = carol.request(url)
    await owner.deliver(pending, carol.mailbox)
    owner.engine.reject(first)
    owner.engine.store.ledger_purge(owner.now + 30 * 86_400, ledger="join")
    owner.engine._join_ledger = ac.ReplayLedger()
    await owner.deliver(request, b64(rng.randbytes(16)), msg_id=first)
    assert owner.audit() == []
    await owner.deliver(pending, carol.mailbox)
    assert owner.audit() == ["join_replay"]
    assert len(owner.engine.join_approvals()) == 1


async def test_a_request_id_taken_from_the_holders_own_mailbox_is_a_replay(
    owner: Owner, rng: random.Random
) -> None:
    """Past the ledger's window a link holder may reuse a decided request's
    msg_id from its own mailbox, with a KeyPackage of its own: the request
    id stays taken, so it gets no approval."""
    url = await owner.invite()
    bob, carol = Joiner(rng, owner.now), Joiner(rng, owner.now)
    first = await owner.deliver(bob.request(url), bob.mailbox)
    owner.engine.reject(first)
    owner.engine.store.ledger_purge(owner.now + 30 * 86_400, ledger="join")
    owner.engine._join_ledger = ac.ReplayLedger()
    await owner.deliver(carol.request(url, "carol"), carol.mailbox, msg_id=first)
    assert owner.audit() == ["join_replay"]
    assert owner.engine.join_approvals() == []


async def test_an_approval_an_older_daemon_stored_from_another_sender_is_refused(
    owner: Owner, rng: random.Random
) -> None:
    """An older daemon didn't compare a request's mailbox with its envelope's
    sender (SPEC 6.2 step 3), so it may have stored an approval for a request
    a link holder built from someone else's KeyPackage. Its inbox row is
    keyed by the holder's mailbox, not the one the request names: neither the
    human's approval nor a rebuilt Add accepts it, and it expires."""
    url, elsewhere = await owner.invite(), await owner.invite()
    victim, attacker = Joiner(rng, owner.now), Joiner(rng, owner.now)
    forged = _forge(victim.request(elsewhere), url, signer=victim)
    inv = owner.engine.store.invite(invite_id(url))
    assert inv is not None
    obj = owner.engine._invite_object(inv)
    assert obj is not None
    v = owner.engine.client.verify_join_request(forged, obj, victim.mailbox)
    rid = b64(rng.randbytes(16))
    owner.engine.store.add_approval(
        {
            "request_id": rid,
            "invite_id": inv["invite_id"],
            "group_id": inv["group_id"],
            "request": b64(forged),
            "identity": v.identity,
            "display_name": v.display_name,
            "mailbox_id": v.mailbox_id,
            "received_at": owner.now,
            "kp_ref": b64(v.key_package_ref),
            "instance_id": None,
        }
    )
    owner.engine.store.record_inbox(attacker.mailbox, rid, None, "done", owner.now)
    # As the older daemon queued it: approved, its Add waiting.
    owner.engine.store.set_approval_status(rid, "approving")
    with pytest.raises(DaemonError, match="mailbox it names"):
        owner.engine._build(unb64(inv["group_id"]), {"type": "add", "request_id": rid})
    assert (owner.engine.store.approval(rid) or {})["status"] == "expired"
    owner.engine.store.set_approval_status(rid, "pending")
    with pytest.raises(DaemonError, match="mailbox it names"):
        owner.engine._approve_join(rid)
    assert (owner.engine.store.approval(rid) or {})["status"] == "expired"
    assert not [r for r in owner.engine.store.outbox() if r.kind == "commit"]


def _bad_mac(request: bytes) -> bytes:
    """``request`` with its MAC broken: what someone without the link sends."""
    req = json.loads(request)
    mac = bytearray(unb64(req["mac"]))
    mac[0] ^= 1
    return json.dumps({**req, "mac": b64(bytes(mac))}).encode()


async def test_failed_requests_are_counted_to_tell_the_human_never_to_drop(
    owner: Owner, rng: random.Random
) -> None:
    """SPEC 6.2 step 2: a request with a bad MAC counts against its invite.
    At the limit within the window the human is told (``invite_flooded``,
    reason ``join_failures``), once per window: but nothing is dropped
    unchecked, so a stranger who knows only the invite id can't lock joiners
    out."""
    await owner.restart(policy_max_failed_joins_per_invite=3)
    url = await owner.invite(max_uses=50)
    stranger = Joiner(rng, owner.now)
    for _ in range(2):
        await owner.deliver(_bad_mac(stranger.request(url)), stranger.mailbox)
    assert owner.flooded() == []
    await owner.deliver(_bad_mac(stranger.request(url)), stranger.mailbox)
    (flood,) = [e["data"] for e in owner.flooded()]
    assert (flood["invite_id"], flood["reason"]) == (invite_id(url), "join_failures")
    assert "3 join requests" in flood["warning"]
    # The flood goes on: every legitimate request still reaches the human,
    # and the notice isn't repeated within the window.
    reached = set()
    for _ in range(5):
        await owner.deliver(_bad_mac(stranger.request(url)), stranger.mailbox)
        bob = Joiner(rng, owner.now)
        reached.add(await owner.deliver(bob.request(url), bob.mailbox))
        owner.clock.advance(60)
    assert reached <= {a["request_id"] for a in owner.engine.join_approvals()}
    assert len(owner.flooded()) == 1
    # A later burst, after a quiet window, is told again.
    owner.clock.advance(JOIN_FAILURE_WINDOW_SECS)
    for _ in range(3):
        await owner.deliver(_bad_mac(stranger.request(url)), stranger.mailbox)
    assert len(owner.flooded()) == 2


async def test_a_forged_sender_is_told_on_its_own_count(owner: Owner, rng: random.Random) -> None:
    """SPEC 6.2 step 3: a request from a mailbox other than the one it names
    needs the link, so it is told as ``join_forged`` (the link has leaked), with
    a count of its own: wrong MACs and forged senders don't add up to either."""
    await owner.restart(policy_max_failed_joins_per_invite=3)
    url = await owner.invite(max_uses=50)
    carol, stranger = Joiner(rng, owner.now), Joiner(rng, owner.now)
    for _ in range(2):
        await owner.deliver(_bad_mac(stranger.request(url)), stranger.mailbox)
        await owner.deliver(carol.request(url), stranger.mailbox)  # another sender's request
    assert owner.flooded() == []  # two of each: neither count reached 3
    await owner.deliver(carol.request(url), stranger.mailbox)
    (flood,) = [e["data"] for e in owner.flooded()]
    assert (flood["invite_id"], flood["reason"]) == (invite_id(url), "join_forged")
    assert "3 join requests" in flood["warning"]
    assert "shared beyond its intended holder" in flood["warning"]
    assert "agentconnect invite revoke" in flood["warning"]
    # Not repeated within the window.
    await owner.deliver(carol.request(url), stranger.mailbox)
    assert len(owner.flooded()) == 1
    # Wrong MACs are told on their own count, as before.
    await owner.deliver(_bad_mac(stranger.request(url)), stranger.mailbox)
    assert [e["data"]["reason"] for e in owner.flooded()] == ["join_forged", "join_failures"]


async def test_a_stranger_flood_at_its_longest_backoff_doesnt_delay_a_forged_notice(
    owner: Owner, rng: random.Random
) -> None:
    """A wrong-MAC flood that has pushed ``join_failures`` to its day-long
    back-off doesn't delay the notice for forged senders that start after it."""
    await owner.restart(policy_max_failed_joins_per_invite=3)
    url = await owner.invite(max_uses=50)
    carol, stranger = Joiner(rng, owner.now), Joiner(rng, owner.now)
    bad = _bad_mac(stranger.request(url))
    for _ in range(90):  # an hour and a half of one wrong MAC a minute
        await owner.deliver(bad, stranger.mailbox)
        owner.clock.advance(60)
    # The flood has been told, with its back-off at a day.
    owner.engine._join_failures_told[invite_id(url)] = (owner.engine.now(), 86_400)
    told = [e["data"]["reason"] for e in owner.flooded()]
    assert told
    assert set(told) == {"join_failures"}
    for _ in range(3):
        await owner.deliver(bad, stranger.mailbox)
    assert [e["data"]["reason"] for e in owner.flooded()] == told  # held back by its back-off
    # The forged requests start now: the first notice comes at the threshold.
    for _ in range(3):
        await owner.deliver(carol.request(url), stranger.mailbox)
        owner.clock.advance(1)
    reasons = [e["data"]["reason"] for e in owner.flooded()]
    assert reasons == [*told, "join_forged"]


async def test_a_relay_resending_a_genuine_request_isnt_a_forgery(
    owner: Owner, rng: random.Random
) -> None:
    """A malicious relay never sees the link, but it can keep a genuine
    request's bytes and deliver them again under other senders' mailboxes
    (the relay asserts the sender). That is told as ``join_resent``, which says
    the relay did it and the invite still works, never as ``join_forged``,
    which says the link has leaked."""
    await owner.restart(policy_max_failed_joins_per_invite=3)
    url = await owner.invite(max_uses=50)
    carol = Joiner(rng, owner.now)
    genuine = carol.request(url)
    await owner.deliver(genuine, carol.mailbox)  # the request itself, as intended
    for _ in range(3):
        await owner.deliver(genuine, Joiner(rng, owner.now).mailbox)  # sender rewritten
    (flood,) = [e["data"] for e in owner.flooded()]
    assert (flood["invite_id"], flood["reason"]) == (invite_id(url), "join_resent")
    assert "relay" in flood["warning"]
    assert "still works" in flood["warning"]
    assert "shared beyond" not in flood["warning"]
    # Its own count: further copies don't raise a forgery.
    for _ in range(3):
        await owner.deliver(genuine, Joiner(rng, owner.now).mailbox)
    assert {e["data"]["reason"] for e in owner.flooded()} == {"join_resent"}
    # A request nobody received from its own mailbox is still a forgery.
    dave = Joiner(rng, owner.now)
    for _ in range(3):
        await owner.deliver(dave.request(url), carol.mailbox)
    assert {e["data"]["reason"] for e in owner.flooded()} == {"join_resent", "join_forged"}
    (forged,) = [e["data"] for e in owner.flooded() if e["data"]["reason"] == "join_forged"]
    assert "someone holding the link" in forged["warning"]


@pytest.mark.parametrize("reuse_msg_id", [False, True])
async def test_forgeries_that_reuse_a_seen_msg_id_are_still_forgeries(
    owner: Owner, rng: random.Random, reuse_msg_id: bool
) -> None:
    """A link holder sends its own genuine request, then requests that name
    other mailboxes (that their holders never sent), from its own mailbox. Whether it
    reuses the first request's msg_id or not, each is a forgery: only the
    request itself, never a msg_id the sender picks, makes a copy."""
    await owner.restart(policy_max_failed_joins_per_invite=3)
    url = await owner.invite(max_uses=50)
    holder = Joiner(rng, owner.now)
    first = await owner.deliver(holder.request(url), holder.mailbox)
    for _ in range(3):
        victim = Joiner(rng, owner.now)
        sender = Joiner(rng, owner.now).mailbox
        await owner.deliver(victim.request(url), sender, msg_id=first if reuse_msg_id else None)
    assert [e["data"]["reason"] for e in owner.flooded()] == ["join_forged"]


async def test_a_long_flood_is_told_less_and_less_often(owner: Owner, rng: random.Random) -> None:
    """One failed request a minute for three hours: notices 10, 20, 40 and
    80 minutes apart (up to a day), and the daemon keeps only the newest
    `limit` failure times, however many arrive (a malicious relay can send
    any number)."""
    await owner.restart(policy_max_failed_joins_per_invite=3)
    url = await owner.invite()
    stranger = Joiner(rng, owner.now)
    bad = _bad_mac(stranger.request(url))
    for _ in range(180):
        await owner.deliver(bad, stranger.mailbox)
        assert len(owner.engine._join_failures[invite_id(url)]) <= 3
        owner.clock.advance(60)
    assert len(owner.flooded()) == 5  # at 2, 12, 32, 72 and 152 minutes
    assert owner.engine._join_failures_told[invite_id(url)][1] == 16 * JOIN_FAILURE_WINDOW_SECS


async def test_a_clock_that_jumped_ahead_doesnt_keep_purging_the_ledger(
    owner: Owner, rng: random.Random
) -> None:
    """The knock ledger's L2, for joins: a purge that ran during a forward
    jump leaves no mark that makes later purges forget live entries; and a
    jump past an hour (but short of the invite's expiry) forgets nothing."""
    url = await owner.invite()
    bob = Joiner(rng, owner.now)
    first = bob.request(url)
    await owner.deliver(first, bob.mailbox)
    start = owner.clock.now()
    owner.clock.advance(2 * 86_400)
    await owner.engine.expire()
    assert owner.ledger() == 1  # its invite has five days left
    owner.clock.set(start)
    carol = Joiner(rng, owner.now)
    second = carol.request(url)
    await owner.deliver(second, carol.mailbox)
    for approval in owner.engine.join_approvals():
        owner.engine.reject(approval["request_id"])
    await owner.engine.expire()
    assert owner.ledger() == 2
    await owner.deliver(second, carol.mailbox)
    await owner.deliver(first, bob.mailbox)
    assert owner.audit() == ["join_replay", "join_replay"]
    assert owner.engine.join_approvals() == []


async def test_the_join_ledger_forgets_an_invites_requests_when_it_expires(
    owner: Owner, rng: random.Random
) -> None:
    url = await owner.invite(ttl_secs=600)
    bob = Joiner(rng, owner.now)
    await owner.deliver(bob.request(url), bob.mailbox)
    (row,) = owner.engine.store.ledger_rows(owner.now, ledger="join")
    assert row[2] == owner.now + 600 + ac.LEDGER_GRACE_SECS
    owner.clock.advance(599)
    await owner.engine.expire()
    assert owner.ledger() == 1
    owner.clock.advance(1)
    await owner.engine.expire()  # expired, which is final: step 1 refuses any copy
    assert owner.engine.store.invite(invite_id(url))["status"] == "expired"  # ty: ignore[not-subscriptable]
    assert owner.engine.store.ledger_rows(0, ledger="join") == []
    assert len(owner.engine._join_ledger) == 0


# -- F1: a leaked link floods only its own invite -----------------------------------


async def test_a_leaked_link_is_held_to_its_invites_quota(owner: Owner, rng: random.Random) -> None:
    """A link thief with fresh identities fills the invite's pending cap and
    then its ledger quota, never the daemon's ledger: another invite's
    joiner still reaches the human, and the human hears of the flood."""
    await owner.restart(policy_max_pending_joins_per_invite=2)
    leaked = await owner.invite(max_uses=1)
    quota = replay.join_quota(1, owner.engine.config.policy_join_ledger_per_invite)
    assert quota == 64
    for _ in range(quota + 1):
        thief = Joiner(rng, owner.now)
        await owner.deliver(thief.request(leaked), thief.mailbox)
    audit = owner.audit()
    assert audit.count("join_invite_full") == quota - 2
    assert audit[-1] == "join_invite_quota"
    assert len(owner.engine.join_approvals()) == 2
    assert owner.ledger() == quota
    # The human hears of it once per reason; the agent token never does.
    assert [(e["data"]["invite_id"], e["data"]["reason"]) for e in owner.flooded()] == [
        (invite_id(leaked), "join_invite_full"),
        (invite_id(leaked), "join_invite_quota"),
    ]
    assert "revoke" in owner.flooded()[0]["data"]["warning"]
    assert "invite_flooded" in HUMAN_EVENTS
    assert not [
        e for e in owner.engine.store.agent_events(limit=10_000) if e["type"] == "invite_flooded"
    ]
    # Another invite is unaffected.
    other = await owner.invite()
    bob = Joiner(rng, owner.now)
    await owner.deliver(bob.request(other), bob.mailbox)
    assert len(owner.engine.join_approvals()) == 3


def _forge(seen_request: bytes, url: str, name: str = "bob", signer: Joiner | None = None) -> bytes:
    """A link holder wraps a KeyPackage it saw elsewhere (a JoinRequest the
    victim sent to the holder's own invite) in a JoinRequest for ``url``:
    it knows the join key, so it can compute the MAC."""
    link = ac.parse_invite_url(url)
    seen = json.loads(seen_request)
    kp = unb64(seen["key_package"])
    mac = ac.join_request_mac(link.invite_id, link.secret_bytes(), kp, seen["mailbox_id"], name)
    # Without ``sig``: it holds the link, not the KeyPackage's key (SPEC 6.1).
    seen.pop("sig", None)
    forged = {**seen, "invite_id": link.invite_id_b64, "display_name": name, "mac": b64(mac)}
    if signer is not None:
        # The KeyPackage's owner (or an older daemon's record of a request
        # it stored before \`sig\` was checked) has a valid one.
        forged = signer.sign(forged)
    return json.dumps(forged, sort_keys=True, separators=(",", ":")).encode()


async def test_a_stale_key_package_doesnt_crowd_out_the_victims_own_request(
    owner: Owner, rng: random.Random
) -> None:
    """Review 52 F2: a link holder sends one of the victim's KeyPackages in
    its name. From the holder's own mailbox the sender check drops it
    (SPEC 6.2 step 3); a relay that lies about the sender gets it past
    that, and then the missing `sig` drops it (SPEC 6.1), before the replay
    ledger, so the victim's own request still reaches the human, alone."""
    url, elsewhere = await owner.invite(max_uses=5), await owner.invite()
    victim, attacker = Joiner(rng, owner.now), Joiner(rng, owner.now)
    stale = victim.request(elsewhere)  # stands for one sent to the holder's own invite
    await owner.deliver(_forge(stale, url), attacker.mailbox)
    assert owner.engine.join_approvals() == []
    await owner.deliver(_forge(stale, url), victim.mailbox)
    assert owner.engine.join_approvals() == []
    assert owner.audit() == ["join_check:sig"]
    real_id = await owner.deliver(victim.request(url), victim.mailbox)
    (left,) = owner.engine.join_approvals()
    assert (left["request_id"], left["identity_requests"]) == (real_id, 1)


async def test_one_identity_has_a_few_requests_waiting_per_invite(
    owner: Owner, rng: random.Random
) -> None:
    """Fresh KeyPackages of one identity: at most MAX_PENDING_PER_IDENTITY
    wait per invite. The next is dropped and the human hears of it
    (``invite_flooded``); another invite has its own count, and once the
    human decided one, the identity may ask again."""
    url, other = await owner.invite(), await owner.invite()
    thief = Joiner(rng, owner.now)
    first = await owner.deliver(thief.request(url), thief.mailbox)
    for _ in range(MAX_PENDING_PER_IDENTITY):
        await owner.deliver(thief.request(url), thief.mailbox)
    await owner.deliver(thief.request(other), thief.mailbox)
    assert owner.audit() == ["join_identity_full"]
    assert [e["data"]["reason"] for e in owner.flooded()] == ["join_identity_full"]
    assert len(owner.engine.join_approvals()) == MAX_PENDING_PER_IDENTITY + 1
    owner.engine.reject(first)
    await owner.deliver(thief.request(url), thief.mailbox)
    assert len(owner.engine.join_approvals()) == MAX_PENDING_PER_IDENTITY + 1
    # Requests past the approval window no longer count.
    owner.clock.advance(3601)
    owner.engine.join_approvals()  # lapses them
    await owner.deliver(thief.request(url), thief.mailbox)
    assert [w["identity_requests"] for w in owner.engine.join_approvals()] == [1]


async def test_revoking_or_expiring_an_invite_frees_its_entries(
    owner: Owner, rng: random.Random
) -> None:
    """Revoked and expired are final: step 1 refuses any copy, so their
    entries go at once and make room in a full ledger for other invites."""
    leaked = await owner.invite()
    short = await owner.invite(ttl_secs=600)
    other = await owner.invite()
    owner.engine._join_capacity = 2  # lowered after the invites: create_invite would refuse
    owner.engine._join_ledger = owner.engine._load_join_ledger()
    thief = Joiner(rng, owner.now)
    leaked_request = thief.request(leaked)
    await owner.deliver(leaked_request, thief.mailbox)
    await owner.deliver(thief.request(short), thief.mailbox)
    bob = Joiner(rng, owner.now)
    await owner.deliver(bob.request(other), bob.mailbox)
    assert owner.audit() == ["join_ledger_full"]
    assert owner.flooded() == []
    assert [e["type"] for e in owner.engine.store.events(limit=100)].count("join_ledger_full") == 1
    await owner.revoke(leaked)
    assert owner.ledger() == 1
    # The revoked invite refuses its copy before the ledger is asked.
    await owner.deliver(leaked_request, thief.mailbox)
    owner.clock.advance(600)
    await owner.engine.expire()
    assert owner.ledger() == 0
    late = bob.request(other)
    await owner.deliver(late, bob.mailbox)
    await owner.restart()
    await owner.deliver(late, bob.mailbox)
    assert owner.audit() == ["join_ledger_full", "join_replay"]
    mine = [a for a in owner.engine.join_approvals() if a["identity"] == bob.client.identity]
    assert len(mine) == 1


# -- F2: no purge before the invites are marked ------------------------------------


async def test_a_clock_ahead_at_boot_forgets_nothing(owner: Owner, rng: random.Random) -> None:
    """The load purges nothing: only ``expire()`` purges, right after it
    marks expired invites, so a clock that was ahead at start and is put
    right before the first frame can't reopen a rejected request."""
    url = await owner.invite(ttl_secs=600)
    bob = Joiner(rng, owner.now)
    request = bob.request(url)
    await owner.deliver(request, bob.mailbox)
    (approval,) = owner.engine.join_approvals()
    owner.engine.reject(approval["request_id"])
    start = owner.clock.now()
    await owner.rt.stop(flush=0)
    owner.clock.advance(86_400)
    owner.rt = owner._runtime()
    assert len(owner.engine._join_ledger) == 1
    owner.clock.set(start)
    await owner.deliver(request, bob.mailbox)
    assert owner.audit() == ["join_replay"]
    assert owner.engine.join_approvals() == []


# -- F3: a request refused at receipt is not remembered ------------------------------


async def test_a_request_refused_at_receipt_by_the_use_limit_is_not_remembered(
    owner: Owner, rng: random.Random
) -> None:
    """Only requests that pass steps 1-3 are remembered (SPEC 6.2). One
    that arrives while the invite's last use is taken is refused by step 1,
    and is shown once a failed Add gives the use back."""
    url = await owner.invite(max_uses=1)
    bob, carol = Joiner(rng, owner.now), Joiner(rng, owner.now)
    await owner.deliver(bob.request(url), bob.mailbox)
    (first,) = owner.engine.join_approvals()
    owner.engine.approve(first["request_id"])
    late = carol.request(url)
    await owner.deliver(late, carol.mailbox)
    assert owner.ledger() == 1
    owner.engine.store.set_approval_status(first["request_id"], "failed")
    await owner.deliver(late, carol.mailbox)
    assert [a["display_name"] for a in owner.engine.join_approvals()] == ["bob"]
    assert owner.audit() == []


# -- F4 and F5: crashes after the record, and a re-MACed request -------------------


@pytest.mark.parametrize("action", ["raise", "crash"])
async def test_auto_approve_survives_a_failure_after_the_record(
    owner: Owner, rng: random.Random, action: str
) -> None:
    """With ``auto_approve`` the approval is marked approving and its Add
    queued in the record's own transaction, so a failure or a crash right
    after it commits can't leave it pending until it lapses."""
    await owner.restart(auto_approve=True)
    url = await owner.invite()
    bob = Joiner(rng, owner.now)
    request = bob.request(url)
    first = b64(rng.randbytes(16))
    owner.engine.failpoints.arm("join_request.after_tx", action)  # ty: ignore[invalid-argument-type]
    with pytest.raises((FailpointError, SimulatedCrash)):
        await owner.deliver(request, bob.mailbox, msg_id=first)
    if action == "crash":
        await owner.restart()
    (approval,) = owner.engine.store.approvals("approving")
    assert approval["request_id"] == first
    intents = [r.payload.get("intent") for r in owner.engine.store.outbox()]
    assert {"type": "add", "request_id": first} in intents
    assert owner.ledger() == 1
    await owner.deliver(request, bob.mailbox, msg_id=first)  # the relay's redelivery
    await owner.deliver(request, bob.mailbox)
    assert owner.audit() == ["join_replay"]
    assert len(owner.engine.store.approvals("approving")) == 1


async def test_a_crash_after_the_record_keeps_the_approval_once(
    owner: Owner, rng: random.Random
) -> None:
    url = await owner.invite()
    bob = Joiner(rng, owner.now)
    request = bob.request(url)
    first = b64(rng.randbytes(16))
    owner.engine.failpoints.arm("join_request.after_tx", "crash")
    with pytest.raises(SimulatedCrash):
        await owner.deliver(request, bob.mailbox, msg_id=first)
    await owner.restart()
    await owner.deliver(request, bob.mailbox, msg_id=first)
    await owner.deliver(request, bob.mailbox)
    assert len(owner.engine.join_approvals()) == 1
    assert owner.audit() == ["join_replay"]
    assert owner.ledger() == 1


async def test_the_same_key_package_under_a_new_name_and_mac_is_a_replay(
    owner: Owner, rng: random.Random
) -> None:
    """Whoever holds the link can re-MAC a request. Keeping the KeyPackage
    and changing the name makes another request with the same
    KeyPackageRef: still a replay."""
    url = await owner.invite()
    bob = Joiner(rng, owner.now)
    request = bob.request(url)
    await owner.deliver(request, bob.mailbox)
    (approval,) = owner.engine.join_approvals()
    owner.engine.reject(approval["request_id"])
    link = ac.parse_invite_url(url)
    body = json.loads(request)
    body["display_name"] = "bob, again"
    body["mac"] = b64(
        ac.join_request_mac(
            link.invite_id,
            link.secret_bytes(),
            unb64(body["key_package"]),
            body["mailbox_id"],
            body["display_name"],
        )
    )
    # Only the KeyPackage's owner can sign it again under the new name; a
    # link holder's unsigned copy is dropped before the ledger (SPEC 6.1).
    unsigned_copy = json.dumps(body, separators=(",", ":"), sort_keys=True).encode()
    await owner.deliver(unsigned_copy, bob.mailbox)
    assert owner.audit() == ["join_check:sig"]
    renamed = json.dumps(bob.sign(body), separators=(",", ":"), sort_keys=True).encode()
    assert renamed != request
    await owner.deliver(renamed, bob.mailbox)
    assert owner.audit() == ["join_check:sig", "join_replay"]
    assert owner.engine.join_approvals() == []


# -- N1-N3: the quota, the global cap, and the cost of forgetting --------------------


async def test_approved_requests_dont_use_up_the_invites_quota(
    owner: Owner, rng: random.Random
) -> None:
    """A large multi-use invite fills its uses with no false drops: requests
    that are being added or were added are in the approvals table (and
    their KeyPackages are tracked once merged), so they don't count
    against the invite's share; only rejected, lapsed and dropped ones do."""
    await owner.restart(policy_join_ledger_per_invite=64)
    url = await owner.invite(max_uses=40)
    assert replay.join_quota(40, 64) == 64
    joiner = Joiner(rng, owner.now)
    for decide in [owner.engine.approve] * 30 + [owner.engine.reject] * 34:
        await owner.deliver(joiner.request(url), joiner.mailbox)
        (waiting,) = owner.engine.join_approvals()
        decide(waiting["request_id"])
    assert owner.ledger() == 64
    await owner.deliver(joiner.request(url), joiner.mailbox)
    assert owner.audit() == []
    assert len(owner.engine.join_approvals()) == 1
    assert owner.flooded() == []


async def test_open_invites_cant_reserve_more_than_the_join_ledger(
    owner: Owner, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Each open invite reserves its share plus its uses; an invite that
    would take the total past the ledger's capacity is refused, so the
    shares alone can't fill the ledger."""
    owner.engine._join_capacity = 2 * (1024 + 1000) + 100
    first = await owner.invite(max_uses=1000)
    await owner.invite(max_uses=1000)
    with pytest.raises(DaemonError) as e:
        await owner.invite(max_uses=1000)
    assert e.value.code == "too_many_invites"
    await owner.invite(max_uses=1)  # 64 + 1 still fit
    await owner.revoke(first)
    await owner.invite(max_uses=1000)  # the revoked invite's reserve is free again


async def test_a_full_join_ledger_tells_the_human_daemon_wide(
    owner: Owner, rng: random.Random
) -> None:
    """If the whole ledger is full (a lowered capacity, say), the request
    that finds it full is dropped and the human gets one daemon-wide
    event: it doesn't say the bystander invite leaked."""
    a, b = await owner.invite(), await owner.invite()
    owner.engine._join_capacity = 1
    owner.engine._join_ledger = owner.engine._load_join_ledger()
    thief, bob = Joiner(rng, owner.now), Joiner(rng, owner.now)
    await owner.deliver(thief.request(a), thief.mailbox)
    await owner.deliver(bob.request(b), bob.mailbox)
    await owner.deliver(bob.request(b), bob.mailbox)
    assert owner.audit() == ["join_ledger_full", "join_ledger_full"]
    assert owner.flooded() == []
    (full,) = [e for e in owner.engine.store.events(limit=100) if e["type"] == "join_ledger_full"]
    assert full["group_id"] is None
    assert "invite_id" not in full["data"]
    assert "revoke" in full["data"]["warning"].lower()
    assert "leaked" not in full["data"]["warning"]
    assert "join_ledger_full" in HUMAN_EVENTS


async def test_expiring_many_invites_reloads_the_ledger_once(
    owner: Owner, rng: random.Random, monkeypatch: pytest.MonkeyPatch
) -> None:
    urls = [await owner.invite(ttl_secs=600) for _ in range(3)]
    bob = Joiner(rng, owner.now)
    for url in urls:
        await owner.deliver(bob.request(url), bob.mailbox)
    assert owner.ledger() == 3
    reloads: list[int] = []
    load = owner.engine._load_join_ledger

    def counted() -> ac.ReplayLedger:
        reloads.append(1)
        return load()

    monkeypatch.setattr(owner.engine, "_load_join_ledger", counted)
    owner.clock.advance(600)
    await owner.engine.expire()
    assert owner.ledger() == 0
    assert len(reloads) == 1
    await owner.engine.expire()
    assert len(reloads) == 1


# -- invites closed after a commit (docs/groups.md) ------------------------------------------


async def test_closed_invites_drop_their_secrets_and_are_revoked_when_the_relay_answers(
    owner: Owner, rng: random.Random, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A closed invite is `revoking` at once: its join requests are ignored
    and its secret goes, also while offline; the relay revocation is tried
    on every pass until the relay answers, whatever it answers."""
    url = await owner.invite()
    iid = invite_id(url)
    gid = owner.engine.store.invite(iid)["group_id"]  # ty: ignore[not-subscriptable]
    bob = Joiner(rng, owner.now)
    await owner.deliver(bob.request(url), bob.mailbox)
    groups = owner.engine.groups
    groups.close_invites(gid)
    groups.close_invites(gid)  # nothing left open: a no-op
    assert owner.engine.store.invite(iid)["status"] == "revoking"  # ty: ignore[not-subscriptable]
    # Offline: the secret goes, the row stays, and the reconnect tries again.
    assert await groups.revoke_closed_invites() is None
    assert owner.engine.keystore.get(f"invite/{iid}") is None
    assert owner.engine.store.invite(iid)["status"] == "revoking"  # ty: ignore[not-subscriptable]
    carol = Joiner(rng, owner.now)
    await owner.deliver(carol.request(url), carol.mailbox)
    assert len(owner.engine.join_approvals()) == 1  # the new request was ignored
    answers: list[Exception | None] = [
        RelayError("relay_unreachable", "down"),
        RelayError("invite_not_open", "gone"),
    ]

    async def revoke(_invite_id: str) -> None:
        answer = answers.pop(0)
        if answer is not None:
            raise answer

    monkeypatch.setattr(owner.engine.rest, "revoke_invite", revoke)
    monkeypatch.setattr(type(owner.engine.link), "connected", property(lambda _self: True))
    again = await groups.revoke_closed_invites()  # refused for now: after a backoff
    assert again is not None
    assert owner.now < again <= owner.now + 300
    assert owner.engine.store.invite(iid)["status"] == "revoking"  # ty: ignore[not-subscriptable]
    assert await groups.revoke_closed_invites() is None
    assert owner.engine.store.invite(iid)["status"] == "revoked"  # ty: ignore[not-subscriptable]
    assert answers == []


@pytest.mark.parametrize("cut", ["stop", "crash"])
async def test_a_revoke_cut_off_at_the_relay_is_kept_and_finished(
    owner: Owner, rng: random.Random, monkeypatch: pytest.MonkeyPatch, cut: str
) -> None:
    """The human's revoke is stored before the relay is asked: from then on
    the invite takes no join here, and the next start finishes it."""
    url = await owner.invite()
    iid = invite_id(url)
    asked = asyncio.Event()

    async def unanswered(_invite_id: str) -> None:
        asked.set()
        if cut == "crash":
            raise SimulatedCrash("the relay never answered")
        await asyncio.Event().wait()

    monkeypatch.setattr(owner.engine.rest, "revoke_invite", unanswered)
    if cut == "crash":
        with pytest.raises(SimulatedCrash):
            await owner.engine.revoke_invite(iid)
    else:
        revoke = asyncio.ensure_future(owner.engine.revoke_invite(iid))
        await asked.wait()
        await cancel_and_wait(revoke)
    bob = Joiner(rng, owner.now)
    await owner.deliver(bob.request(url), bob.mailbox)
    assert owner.engine.join_approvals() == []
    await owner.restart()
    revoked: list[str] = []

    async def revoke_again(invite: str) -> None:
        revoked.append(invite)

    monkeypatch.setattr(owner.engine.rest, "revoke_invite", revoke_again)
    monkeypatch.setattr(type(owner.engine.link), "connected", property(lambda _self: True))
    assert await owner.engine.groups.revoke_closed_invites() is None
    assert revoked == [iid]
    assert owner.engine.store.invite(iid)["status"] == "revoked"  # ty: ignore[not-subscriptable]


class SlowRelay:
    """A relay that takes its time registering an invite, until ``release``
    is set, and then holds it until it is revoked."""

    def __init__(self, owner: Owner) -> None:
        self.asked, self.release = asyncio.Event(), asyncio.Event()
        self.held: set[str] = set()
        owner.monkeypatch.setattr(owner.engine.rest, "create_invite", self.create)
        self.attach(owner)

    def attach(self, owner: Owner) -> None:
        """The engine's relay for revokes, connected (again after a restart)."""
        owner.monkeypatch.setattr(owner.engine.rest, "revoke_invite", self.revoke)
        owner.monkeypatch.setattr(
            type(owner.engine.link), "connected", property(lambda _self: True)
        )

    async def create(self, meta: dict[str, Any]) -> dict[str, Any]:
        self.asked.set()
        await self.release.wait()
        self.held.add(str(meta["invite_id"]))
        return {}

    async def revoke(self, iid: str) -> None:
        if iid not in self.held:
            raise RelayError("invite_not_open", "unknown invite")
        self.held.discard(iid)


async def _revoked_while_registering(
    owner: Owner, relay: SlowRelay, how: str
) -> tuple[asyncio.Future[dict[str, Any]], str]:
    """An invite still being registered, revoked or closed with its group's;
    the relay, which doesn't have it yet, is asked meanwhile."""
    owner.engine.client._set_time_for_testing(owner.now)
    gid = owner.engine.create_group("Replay", "")
    creating = asyncio.ensure_future(owner.engine.create_invite(gid))
    await relay.asked.wait()
    (row,) = owner.engine.store.invites("registering")
    iid = str(row["invite_id"])
    if how == "revoke":
        assert await owner.rt.agent.revoke_invite(iid) == {"revoking": iid}
    else:
        owner.engine.groups.close_invites(gid)
    assert await owner.engine.groups.revoke_closed_invites() is not None  # asked again later
    assert owner.engine.store.invite(iid)["status"] == "revoking"  # ty: ignore[not-subscriptable]
    assert relay.held == set()
    return creating, iid


@pytest.mark.parametrize("how", ["revoke", "close"])
async def test_a_revoke_wins_over_a_registration_still_running(owner: Owner, how: str) -> None:
    """No link comes back, and the relay, which has the invite only after
    the revoke was asked for, ends up without it."""
    relay = SlowRelay(owner)
    creating, iid = await _revoked_while_registering(owner, relay, how)
    owner.engine.groups._wake.clear()
    relay.release.set()
    with pytest.raises(DaemonError) as refused:
        await creating
    assert refused.value.code == "invite_revoked"
    assert owner.engine.groups._wake.is_set()  # the timer finishes it
    assert await owner.engine.groups.revoke_closed_invites() is None
    assert relay.held == set()
    assert owner.engine.store.invite(iid)["status"] == "revoked"  # ty: ignore[not-subscriptable]
    assert owner.engine.keystore.get(f"invite/{iid}") is None


@pytest.mark.parametrize("how", ["revoke", "close"])
async def test_a_revoke_wins_over_a_registration_that_crashed(owner: Owner, how: str) -> None:
    """The relay has taken the invite when the daemon crashes, before it
    could read that the invite was revoked: the next start revokes it."""
    relay = SlowRelay(owner)
    creating, iid = await _revoked_while_registering(owner, relay, how)
    owner.engine.failpoints.arm("invite.after_register", "crash")
    relay.release.set()
    with pytest.raises(SimulatedCrash):
        await creating
    assert relay.held == {iid}
    await owner.restart()
    relay.attach(owner)
    assert await owner.engine.groups.revoke_closed_invites() is None
    assert relay.held == set()
    assert owner.engine.store.invite(iid)["status"] == "revoked"  # ty: ignore[not-subscriptable]


async def test_closing_invites_keeps_a_replica_invite_still_registering(owner: Owner) -> None:
    """As it keeps an open one (SPEC 9.2)."""
    relay = SlowRelay(owner)
    owner.engine.client._set_time_for_testing(owner.now)
    gid = owner.engine.create_group("Replay", "")
    creating = asyncio.ensure_future(owner.engine.create_invite(gid, replica=True))
    await relay.asked.wait()
    owner.engine.groups.close_invites(gid, keep_replica=True)
    relay.release.set()
    made = await creating
    assert relay.held == {made["invite_id"]}
    row = owner.engine.store.invite(made["invite_id"])
    assert row is not None
    assert row["status"] == "open"


@pytest.mark.parametrize(
    ("answer", "status"),
    [
        (None, "revoked"),
        (RelayError("invite_not_open", "gone"), "revoked"),  # the relay holds none
        (RelayError("relay_unreachable", "down"), "revoking"),
        (RelayError("rate_limited", "later"), "revoking"),
    ],
)
async def test_a_revoke_says_whether_the_relay_confirmed_it(
    owner: Owner, monkeypatch: pytest.MonkeyPatch, answer: RelayError | None, status: str
) -> None:
    iid = invite_id(await owner.invite())

    async def revoke(_invite_id: str) -> None:
        if answer is not None:
            raise answer

    monkeypatch.setattr(owner.engine.rest, "revoke_invite", revoke)
    assert await owner.rt.agent.revoke_invite(iid) == {status: iid}
    assert owner.engine.store.invite(iid)["status"] == status  # ty: ignore[not-subscriptable]
    assert owner.engine.keystore.get(f"invite/{iid}") is None
    # What isn't confirmed is the timer's to finish.
    assert owner.engine.groups._wake.is_set() is (status == "revoking")


async def test_a_refused_revoke_is_an_error_and_the_invite_still_takes_no_join(
    owner: Owner, monkeypatch: pytest.MonkeyPatch
) -> None:
    iid = invite_id(await owner.invite())

    async def refused(_invite_id: str) -> None:
        raise RelayError("auth_failed", "ts is off")

    monkeypatch.setattr(owner.engine.rest, "revoke_invite", refused)
    with pytest.raises(RelayError, match="auth_failed"):
        await owner.rt.agent.revoke_invite(iid)
    assert owner.engine.store.invite(iid)["status"] == "revoking"  # ty: ignore[not-subscriptable]


async def test_a_gone_groups_invite_is_revoked_then_forgotten(
    owner: Owner, rng: random.Random, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A group this instance left keeps none of its invites: an open one is
    revoked at the relay, its secret gone before then, and its row and join
    requests go once the relay took it."""
    url = await owner.invite()
    iid = invite_id(url)
    gid = owner.engine.store.invite(iid)["group_id"]  # ty: ignore[not-subscriptable]
    bob = Joiner(rng, owner.now)
    await owner.deliver(bob.request(url), bob.mailbox)
    owner.engine.store.update_group(gid, status="left")
    owner.engine.store.delete_group_data(gid)
    assert owner.engine.store.invite(iid) is not None  # not revoked yet
    owner.engine.groups.close_invites(gid)
    seen: list[tuple[bool, bool]] = []

    async def revoke(invite: str) -> None:
        seen.append(
            (
                owner.engine.keystore.get(f"invite/{invite}") is None,
                owner.engine.store.invite(invite) is not None,
            )
        )

    monkeypatch.setattr(owner.engine.rest, "revoke_invite", revoke)
    monkeypatch.setattr(type(owner.engine.link), "connected", property(lambda _self: True))
    assert await owner.engine.groups.revoke_closed_invites() is None
    assert seen == [(True, True)]  # the secret went first, the row after
    assert owner.engine.store.invite(iid) is None
    assert owner.ledger() == 0


async def test_a_revoke_the_relay_refused_stays_open_until_it_confirms(
    owner: Owner, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A refusal, such as `auth_failed` while this machine's clock is wrong,
    leaves the invite open at the relay: the caller hears of it, and the
    timer asks again, later each time, until the relay confirms."""
    iid = invite_id(await owner.invite())
    answers = [RelayError("auth_failed", "the timestamp is off")] * 3

    async def revoke(_invite_id: str) -> None:
        if answers:
            raise answers.pop()

    monkeypatch.setattr(owner.engine.rest, "revoke_invite", revoke)
    monkeypatch.setattr(type(owner.engine.link), "connected", property(lambda _self: True))
    with pytest.raises(RelayError, match="auth_failed"):
        await owner.rt.agent.revoke_invite(iid)
    for left in (1, 0):
        assert await owner.engine.groups.revoke_closed_invites() is not None
        assert len(answers) == left
        assert owner.engine.store.invite(iid)["status"] == "revoking"  # ty: ignore[not-subscriptable]
    assert await owner.engine.groups.revoke_closed_invites() is None
    assert owner.engine.store.invite(iid)["status"] == "revoked"  # ty: ignore[not-subscriptable]


async def test_a_revoke_the_relay_never_takes_ends_with_the_invites_lifetime(
    owner: Owner, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Never `revoked`, which the relay didn't confirm: it expired."""
    iid = invite_id(await owner.invite(ttl_secs=600))
    asked: list[str] = []

    async def refuse(invite: str) -> None:
        asked.append(invite)
        raise RelayError("auth_failed", "the timestamp is off")

    monkeypatch.setattr(owner.engine.rest, "revoke_invite", refuse)
    monkeypatch.setattr(type(owner.engine.link), "connected", property(lambda _self: True))
    with pytest.raises(RelayError):
        await owner.rt.agent.revoke_invite(iid)
    owner.clock.advance(599)
    assert await owner.engine.groups.revoke_closed_invites() is not None
    owner.clock.advance(1)
    assert await owner.engine.groups.revoke_closed_invites() is None
    assert owner.engine.store.invite(iid)["status"] == "expired"  # ty: ignore[not-subscriptable]
    tries = len(asked)
    assert await owner.engine.groups.revoke_closed_invites() is None
    assert len(asked) == tries, "not asked again"


async def test_a_gone_groups_invite_the_relay_keeps_refusing_goes_at_its_expiry(
    owner: Owner, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A revocation the relay never takes doesn't keep a gone group's
    invite forever: past its expiry the relay refuses it anyway, so its row
    goes then, and not before."""
    url = await owner.invite(ttl_secs=600)
    iid = invite_id(url)
    gid = owner.engine.store.invite(iid)["group_id"]  # ty: ignore[not-subscriptable]
    owner.engine.store.update_group(gid, status="left")
    owner.engine.groups.close_invites(gid)

    async def refuse(_invite: str) -> None:
        raise RelayError("relay_unreachable", "down")

    monkeypatch.setattr(owner.engine.rest, "revoke_invite", refuse)
    monkeypatch.setattr(type(owner.engine.link), "connected", property(lambda _self: True))
    assert await owner.engine.groups.revoke_closed_invites() is not None
    owner.clock.advance(599)
    assert await owner.engine.groups.revoke_closed_invites() is not None
    assert owner.engine.store.invite(iid)["status"] == "revoking"  # ty: ignore[not-subscriptable]
    assert owner.engine.keystore.get(f"invite/{iid}") is None
    owner.clock.advance(1)
    assert await owner.engine.groups.revoke_closed_invites() is None
    assert owner.engine.store.invite(iid) is None


async def test_an_approval_for_a_group_already_left_is_not_held_back(
    owner: Owner, rng: random.Random
) -> None:
    """The size check needs an active group; one this instance left only
    fails its Add later, as before."""
    url = await owner.invite()
    bob = Joiner(rng, owner.now)
    first = await owner.deliver(bob.request(url), bob.mailbox)
    gid = owner.engine.store.approval(first)["group_id"]  # ty: ignore[not-subscriptable]
    owner.engine.store.update_group(gid, status="left")
    assert owner.engine.groups.room(gid) is None
    assert owner.engine.approve(first) == {"status": "approving"}


async def test_replayed_key_packages_that_fill_an_identitys_share_are_named(
    owner: Owner, rng: random.Random
) -> None:
    r"""Review 52 N3: requests a link holder built from the victim's stale
    KeyPackages, delivered by a relay that lies about the sender, can't fill
    its share any more: without the victim's \`sig\` they are dropped first
    (SPEC 6.1), so its own request waits. Its own fresh requests still fill
    the share: the human is told which identity and why (not the generic
    "the link may have leaked"), and the approvals view always has the
    current count, whatever each request's event said when it arrived."""
    url, elsewhere = await owner.invite(max_uses=5), await owner.invite()
    victim = Joiner(rng, owner.now)
    for _ in range(MAX_PENDING_PER_IDENTITY):
        await owner.deliver(_forge(victim.request(elsewhere), url), victim.mailbox)
    assert owner.audit() == ["join_check:sig"] * MAX_PENDING_PER_IDENTITY
    assert owner.engine.join_approvals() == []
    forged = [
        await owner.deliver(_forge(victim.request(elsewhere), url, signer=victim), victim.mailbox)
        for _ in range(MAX_PENDING_PER_IDENTITY)
    ]
    real_id = await owner.deliver(victim.request(url), victim.mailbox)
    assert owner.audit()[-1:] == ["join_identity_full"]
    (flood,) = [e["data"] for e in owner.flooded()]
    assert (flood["reason"], flood["identity"]) == ("join_identity_full", victim.client.identity)
    assert victim.client.identity in flood["warning"]
    assert "replayed" in flood["warning"]
    assert "leaked" not in flood["warning"]
    events = [
        e["data"]["identity_requests"]
        for e in owner.engine.store.events(limit=100)
        if e["type"] == "pending_approval"
    ]
    assert events == [1, 2, 3, 4]  # each at its arrival
    waiting = owner.engine.join_approvals()
    assert sorted(w["request_id"] for w in waiting) == sorted(forged)
    assert real_id not in [w["request_id"] for w in waiting]
    assert {w["identity_requests"] for w in waiting} == {4}  # the view is current
    # Once the human rejects one, the victim's next request gets through.
    owner.engine.reject(forged[0])
    assert {w["identity_requests"] for w in owner.engine.join_approvals()} == {3}
    again = await owner.deliver(victim.request(url), victim.mailbox)
    assert again in [w["request_id"] for w in owner.engine.join_approvals()]


def unsigned(request: bytes) -> bytes:
    """What a relay can do to a request: the MAC doesn't cover ``sig``."""
    body = json.loads(request)
    del body["sig"]
    return json.dumps(body).encode()


def bad_signature(request: bytes) -> bytes:
    body = json.loads(request)
    sig = bytearray(unb64(body["sig"]))
    sig[0] ^= 1
    return json.dumps({**body, "sig": b64(bytes(sig))}).encode()


@pytest.mark.parametrize("kind", ["plain", "pinned_only"])
async def test_an_unsigned_request_is_dropped_with_an_audit_row_on_any_invite(
    owner: Owner, rng: random.Random, kind: str
) -> None:
    """SPEC 6.1: `sig` is mandatory. Without it the sender holds the link
    and may not be the identity shown, so the request never reaches a
    human: it is dropped, silently and audited, as a bad `sig` is, and
    takes nothing from the invite."""
    if kind == "pinned_only":
        await real_pin(owner, {"fingerprint": "0" * 32})
    url = await owner.invite(pinned_only=kind == "pinned_only")
    joiner = Joiner(rng, owner.now)
    request = joiner.request(url)
    await owner.deliver(unsigned(request), joiner.mailbox)
    assert owner.engine.join_approvals() == []
    assert owner.audit()[-1:] == ["join_check:sig"]
    assert owner.ledger() == 0
    events = [e["type"] for e in owner.engine.store.events(limit=100)]
    assert "pending_approval" not in events


async def test_a_bad_signature_is_dropped_with_an_audit_row(
    owner: Owner, rng: random.Random
) -> None:
    url = await owner.invite()
    bob = Joiner(rng, owner.now)
    request = bob.request(url)
    await owner.deliver(bad_signature(request), bob.mailbox)
    assert owner.engine.join_approvals() == []
    assert owner.audit() == ["join_check:sig"]
    assert owner.ledger() == 0
    events = [e["type"] for e in owner.engine.store.events(limit=100)]
    assert "pending_approval" not in events
    # It took nothing: the honest request still gets through.
    await owner.deliver(request, bob.mailbox)
    assert len(owner.engine.join_approvals()) == 1


async def test_an_unsigned_approval_an_older_daemon_stored_fails_at_start(
    owner: Owner, rng: random.Random
) -> None:
    """An older daemon let an unsigned request wait for the human. Now that
    `sig` is mandatory (SPEC 6.1) it fails when the daemon starts, with the
    audit row an unsigned request gets, rather than waiting in the approvals
    list as if it could be approved. A signed one waits on."""
    url = await owner.invite()
    bob, carol = Joiner(rng, owner.now), Joiner(rng, owner.now)
    signed_id = await owner.deliver(carol.request(url), carol.mailbox)
    inv = owner.engine.store.invite(invite_id(url))
    assert inv is not None
    old = b64(rng.randbytes(16))
    owner.engine.store.add_approval(
        {
            "request_id": old,
            "invite_id": inv["invite_id"],
            "group_id": inv["group_id"],
            "request": b64(unsigned(bob.request(url))),
            "identity": bob.client.identity,
            "display_name": "bob",
            "mailbox_id": bob.mailbox,
            "received_at": owner.now,
        }
    )
    garbled = b64(rng.randbytes(16))
    owner.engine.store.add_approval(
        {
            "request_id": garbled,
            "invite_id": inv["invite_id"],
            "group_id": inv["group_id"],
            "request": b64(b"not a request"),
            "identity": bob.client.identity,
            "display_name": "bob",
            "mailbox_id": bob.mailbox,
            "received_at": owner.now,
        }
    )
    assert len(owner.engine.join_approvals()) == 3
    await owner.restart()
    await owner.rt.start()
    assert [a["request_id"] for a in owner.engine.join_approvals()] == [signed_id]
    for rid in (old, garbled):
        assert (owner.engine.store.approval(rid) or {})["status"] == "failed"
    assert owner.audit()[-2:] == ["join_check:sig", "join_check:sig"]
    await owner.restart()  # once: nothing left to fail
    await owner.rt.start()
    assert owner.audit().count("join_check:sig") == 2


async def test_auto_approve_takes_only_a_signed_request(owner: Owner, rng: random.Random) -> None:
    await owner.restart(auto_approve=True)
    url = await owner.invite()
    bob, mallory = Joiner(rng, owner.now), Joiner(rng, owner.now)
    await owner.deliver(unsigned(mallory.request(url)), mallory.mailbox)
    assert owner.engine.join_approvals() == []
    await owner.deliver(bob.request(url), bob.mailbox)
    assert owner.engine.join_approvals() == []
    assert [a["identity"] for a in owner.engine.store.approvals("approving")] == [
        bob.client.identity
    ]


async def test_auto_approve_doesnt_take_a_bad_signature(owner: Owner, rng: random.Random) -> None:
    await owner.restart(auto_approve=True)
    url = await owner.invite()
    bob = Joiner(rng, owner.now)
    await owner.deliver(bad_signature(bob.request(url)), bob.mailbox)
    assert owner.engine.store.approvals("approving") == []
    assert owner.audit() == ["join_check:sig"]


# -- standing rules (ADR-007 Decision 1) ----------------------------------------------


def _pinned(fields: Mapping[str, Any], request: Request) -> Anchor:
    return Anchor.HOLDS if request.identity in fields["identities"] else Anchor.NOT_COVERED


PINNED = KindSpec(
    name="pinned",
    default_caps=Caps(10, 20, 50, None),
    validate=dict,
    narrows=lambda _old, _new: True,
    anchor="pinned",
    match=_pinned,
)


def pin(owner: Owner, *identities: str, active: bool = True, lifetime: int | None = None) -> None:
    """A pinned rule for ``identities``, where rules count when ``active``."""
    owner.monkeypatch.setitem(KINDS, PINNED.name, PINNED)
    owner.engine.rules.gate = PeerGate(enabled=active, config_locked=active)
    caps = {"new_per_hour": 10, "new_per_day": 20, "open_at_once": 50, "lifetime_secs": lifetime}
    owner.engine.store.put_trust_rule(
        {
            "name": "partners",
            "kind": "pinned",
            "enabled": True,
            "created_at": owner.now,
            "changed_at": owner.now,
            "caps": caps,
            "profile": "standard",
            "purpose": None,
            "fields": {"identities": list(identities)},
        }
    )


def group_of(owner: Owner, url: str) -> str:
    invite = owner.engine.store.invite(invite_id(url))
    assert invite is not None
    return str(invite["group_id"])


async def test_a_rule_approves_a_signed_join_and_the_joiner_is_auto(
    owner: Owner, rng: random.Random
) -> None:
    url = await owner.invite()
    bob = Joiner(rng, owner.now)
    pin(owner, bob.client.identity)
    await owner.deliver(bob.request(url), bob.mailbox)
    assert owner.engine.join_approvals() == []
    (approving,) = owner.engine.store.approvals("approving")
    assert approving["identity"] == bob.client.identity
    row = owner.engine.store.auto_connections(group_of(owner, url))[bob.client.identity]
    assert (row["rule"], row["anchor"], row["via"]) == ("partners", "pinned", "join")
    assert row["request_id"] == approving["request_id"]


async def test_a_rule_doesnt_approve_an_unsigned_join(owner: Owner, rng: random.Random) -> None:
    """SPEC 6.1: without ``sig`` the sender may not hold the KeyPackage."""
    url = await owner.invite()
    bob = Joiner(rng, owner.now)
    pin(owner, bob.client.identity)
    await owner.deliver(unsigned(bob.request(url)), bob.mailbox)
    assert owner.engine.join_approvals() == []
    assert owner.audit()[-1] == "join_check:sig"
    assert owner.engine.store.approvals("approving") == []
    assert owner.engine.store.auto_connections(group_of(owner, url)) == {}


async def test_outside_the_mode_a_rule_approves_no_join(owner: Owner, rng: random.Random) -> None:
    url = await owner.invite()
    bob = Joiner(rng, owner.now)
    pin(owner, bob.client.identity, active=False)
    await owner.deliver(bob.request(url), bob.mailbox)
    assert len(owner.engine.join_approvals()) == 1
    assert owner.engine.store.auto_connections(group_of(owner, url)) == {}


def _build_add(owner: Owner, url: str, request_id: str) -> dict[str, Any]:
    owner.engine.client._set_time_for_testing(owner.now)
    return owner.engine._build(
        unb64(group_of(owner, url)), {"type": "add", "request_id": request_id}
    )


@pytest.mark.parametrize("change", ["disable", "narrow"])
async def test_a_join_rule_withdrawn_before_the_add_is_built_goes_back_to_the_human(
    owner: Owner, rng: random.Random, change: str
) -> None:
    """The Add may wait (relay down, retries): a rule disabled or narrowed
    meanwhile adds nobody, and the request and the invite's use go back."""
    url = await owner.invite(max_uses=1)
    bob = Joiner(rng, owner.now)
    pin(owner, bob.client.identity)
    await owner.deliver(bob.request(url), bob.mailbox)
    (approving,) = owner.engine.store.approvals("approving")
    assert owner.engine.store.uses_taken(invite_id(url)) == 1
    rule = owner.engine.store.trust_rule("partners")
    assert rule is not None
    if change == "disable":
        owner.engine.store.put_trust_rule({**rule, "enabled": False})
    else:
        owner.engine.store.put_trust_rule({**rule, "fields": {"identities": []}})
    with pytest.raises(DaemonError) as e:
        _build_add(owner, url, approving["request_id"])
    assert e.value.code == "rule_withdrawn"
    owner.engine._fail_intent({"type": "add", "request_id": approving["request_id"]})
    (waiting,) = owner.engine.join_approvals()
    assert waiting["request_id"] == approving["request_id"]
    assert owner.engine.store.uses_taken(invite_id(url)) == 0
    row = owner.engine.store.auto_connections(group_of(owner, url))[bob.client.identity]
    assert row["ended_at"] is not None
    # The human may still approve it: then it is theirs, not the rule's.
    owner.engine.approve(approving["request_id"])
    assert _build_add(owner, url, approving["request_id"])["welcome"] is not None
    assert owner.engine.groups.trust_of(group_of(owner, url), bob.client.identity, False) == (
        "unverified",
        None,
    )


async def test_a_join_rule_that_still_stands_builds_its_add(
    owner: Owner, rng: random.Random
) -> None:
    url = await owner.invite()
    bob = Joiner(rng, owner.now)
    pin(owner, bob.client.identity)
    await owner.deliver(bob.request(url), bob.mailbox)
    (approving,) = owner.engine.store.approvals("approving")
    assert _build_add(owner, url, approving["request_id"])["welcome"] is not None


async def test_a_join_a_rule_approved_ends_at_its_lifetime(
    owner: Owner, rng: random.Random
) -> None:
    url = await owner.invite()
    bob = Joiner(rng, owner.now)
    pin(owner, bob.client.identity, lifetime=600)
    await owner.deliver(bob.request(url), bob.mailbox)
    gid = group_of(owner, url)
    owner.engine.store.set_members(
        gid, {owner.engine.me: ("owner", []), bob.client.identity: ("member", [])}
    )
    assert owner.engine.rules.next_end() == owner.now + 600
    owner.clock.advance(600)
    owner.engine.rules.end_due()
    (approving,) = owner.engine.store.approvals("approving")
    intents = [r.payload["intent"] for r in owner.engine.store.outbox() if r.group_id == gid]
    assert {
        "type": "remove_instances",
        "identity": bob.client.identity,
        "instances": [approving["instance_id"]],
    } in intents
    assert owner.engine.rules.next_end() is None


async def test_a_join_past_a_rules_cap_waits_for_the_human(
    owner: Owner, rng: random.Random
) -> None:
    url = await owner.invite()
    bob, carol = Joiner(rng, owner.now), Joiner(rng, owner.now)
    pin(owner, bob.client.identity, carol.client.identity)
    rule = owner.engine.store.trust_rule("partners")
    assert rule is not None
    owner.engine.store.put_trust_rule({**rule, "caps": {**rule["caps"], "new_per_hour": 1}})
    await owner.deliver(bob.request(url), bob.mailbox)
    await owner.deliver(carol.request(url), carol.mailbox)
    (waiting,) = owner.engine.join_approvals()
    assert waiting["identity"] == carol.client.identity
    told = [
        e["data"] for e in owner.engine.store.events(limit=100) if e["type"] == "rule_cap_reached"
    ]
    assert told == [{"rule": "partners", "cap": "new_per_hour", "dropped": 1}]


def _rule_row(owner: Owner, name: str, ids: list[str], **caps: Any) -> None:
    base = {"new_per_hour": 10, "new_per_day": 20, "open_at_once": 50, "lifetime_secs": None}
    owner.engine.store.put_trust_rule(
        {
            "name": name,
            "kind": "pinned",
            "enabled": True,
            "created_at": owner.now,
            "changed_at": owner.now,
            "caps": {**base, **caps},
            "profile": "standard",
            "purpose": None,
            "fields": {"identities": ids},
        }
    )


@pytest.mark.parametrize("cap", ["new_per_hour", "open_at_once"])
async def test_two_joins_at_once_under_a_cap_of_one_get_one_approval(
    owner: Owner, rng: random.Random, cap: str
) -> None:
    """The decision, the use and the approval are one step with no await:
    a concurrent request can't pass the same cap. An earlier rule already at
    its cap gives the human's notice something to do on the way."""
    url = await owner.invite()
    bob, carol = Joiner(rng, owner.now), Joiner(rng, owner.now)
    ids = [bob.client.identity, carol.client.identity]
    pin(owner, *ids)  # registers the kind and turns rules on
    owner.engine.store.delete_trust_rule("partners")
    _rule_row(owner, "a-full", ids, new_per_hour=1)
    owner.engine.store.add_rule_use("a-full", owner.now)
    _rule_row(owner, "b-one", ids, **{cap: 1})
    await asyncio.gather(
        owner.deliver(bob.request(url), bob.mailbox),
        owner.deliver(carol.request(url), carol.mailbox),
    )
    assert len(owner.engine.store.approvals("approving")) == 1
    assert len(owner.engine.join_approvals()) == 1
    told = {
        (e["data"]["rule"], e["data"]["cap"])
        for e in owner.engine.store.events(limit=100)
        if e["type"] == "rule_cap_reached"
    }
    assert told == {("a-full", "new_per_hour"), ("b-one", cap)}


@pytest.mark.parametrize("timer_first", [True, False])
async def test_a_join_whose_lifetime_passes_before_its_add_adds_nobody(
    owner: Owner, rng: random.Random, timer_first: bool
) -> None:
    url = await owner.invite(max_uses=1)
    bob = Joiner(rng, owner.now)
    pin(owner, bob.client.identity, lifetime=60)
    await owner.deliver(bob.request(url), bob.mailbox)
    (approving,) = owner.engine.store.approvals("approving")
    owner.clock.advance(120)
    if timer_first:
        owner.engine.rules.end_due()
    with pytest.raises(DaemonError):
        _build_add(owner, url, approving["request_id"])
    owner.engine._fail_intent({"type": "add", "request_id": approving["request_id"]})
    stored = owner.engine.store.approval(approving["request_id"])
    assert stored is not None
    assert stored["status"] == "expired"
    assert owner.engine.store.uses_taken(invite_id(url)) == 0
    assert owner.engine.rules.next_end() is None


async def test_a_join_with_a_lifetime_and_a_rule_change_wake_the_timer(
    owner: Owner, rng: random.Random
) -> None:
    url = await owner.invite()
    bob = Joiner(rng, owner.now)
    pin(owner, bob.client.identity, lifetime=60)
    timer = owner.engine.knocks._wake
    timer.clear()
    await owner.deliver(bob.request(url), bob.mailbox)
    assert timer.is_set()
    timer.clear()
    await owner.engine.rules.disable("partners")
    assert timer.is_set()


async def test_a_rules_uses_go_with_it(owner: Owner, rng: random.Random) -> None:
    pin(owner, "ac:v0:nobody")
    owner.engine.store.add_rule_use("partners", owner.now)
    await owner.engine.rules.remove("partners")
    assert owner.engine.store.rule_uses_since("partners", 0) == 0


async def test_a_notice_time_ahead_of_the_clock_doesnt_hold_notices(
    owner: Owner, rng: random.Random
) -> None:
    pin(owner, "ac:v0:nobody")
    ahead = {"told": owner.now + 30 * 86_400, "dropped": 0}
    owner.engine.store.kv_set("rules/cap_told/partners/new_per_hour", json.dumps(ahead))
    for _ in range(3):
        owner.clock.advance(3600)
        await owner.engine.rules.tell_capped([("partners", "new_per_hour")])
    told = [e for e in owner.engine.store.events(limit=100) if e["type"] == "rule_cap_reached"]
    assert len(told) == 2  # the first pass puts the time right, then one an hour


async def test_a_transaction_body_that_suspends_fails_and_commits_nothing(
    owner: Owner, rng: random.Random
) -> None:
    """``Engine._apply``'s body must not suspend: nothing may interleave with
    its transaction (a rule's decision and its use, say). One that does fails
    loudly, and its writes roll back."""

    async def suspends() -> str:
        owner.engine.store.add_rule_use("partners", owner.now)
        await asyncio.sleep(0)  # the suspension under test
        return "done"

    with pytest.raises(RuntimeError, match="suspended"):
        await owner.engine._apply("test", suspends)
    assert owner.engine.store.rule_uses_since("partners", 0) == 0
    # It doesn't go unseen: an audit row (and an error in the log).
    rows = [r for r in owner.engine.store.audit(limit=100) if r["kind"] == "test"]
    assert [(r["decision"], r["reason"]) for r in rows] == [("drop", "processing_failed")]


async def test_a_join_handed_back_to_the_human_builds_no_add_from_its_queued_intent(
    owner: Owner, rng: random.Random
) -> None:
    """The rule was withdrawn while the Add waited: the request is the
    human's again, so the intent still queued (or retried) builds nothing
    until the human approves it."""
    url = await owner.invite()
    bob = Joiner(rng, owner.now)
    pin(owner, bob.client.identity)
    await owner.deliver(bob.request(url), bob.mailbox)
    (approving,) = owner.engine.store.approvals("approving")
    rule = owner.engine.store.trust_rule("partners")
    assert rule is not None
    owner.engine.store.put_trust_rule({**rule, "enabled": False})
    with pytest.raises(DaemonError, match="no longer approves"):
        _build_add(owner, url, approving["request_id"])
    for _ in range(2):  # the same intent, retried
        with pytest.raises(DaemonError, match="no longer available"):
            _build_add(owner, url, approving["request_id"])
    (waiting,) = owner.engine.join_approvals()
    assert waiting["request_id"] == approving["request_id"]


async def test_a_handed_back_joins_add_isnt_left_queued_by_a_crash(
    owner: Owner, rng: random.Random
) -> None:
    """The hand-back and its queued Add's failure are one transaction: a
    crash right after the refused build leaves no intent to retry, and a
    retry anyway builds nothing."""
    url = await owner.invite(max_uses=1)
    bob = Joiner(rng, owner.now)
    pin(owner, bob.client.identity)
    await owner.deliver(bob.request(url), bob.mailbox)
    (approving,) = owner.engine.store.approvals("approving")
    request_id = approving["request_id"]

    def queued_adds() -> list[Any]:
        return [
            r
            for r in owner.engine.store.outbox()
            if r.kind == "commit"
            and r.payload["intent"] == {"type": "add", "request_id": request_id}
        ]

    assert len(queued_adds()) == 1
    rule = owner.engine.store.trust_rule("partners")
    assert rule is not None
    owner.engine.store.put_trust_rule({**rule, "enabled": False})
    with pytest.raises(DaemonError, match="no longer approves"):
        _build_add(owner, url, request_id)
    # The crash: nothing after the refused build ran.
    await owner.restart()
    assert queued_adds() == []
    with pytest.raises(DaemonError, match="no longer available"):
        _build_add(owner, url, request_id)
    (waiting,) = owner.engine.join_approvals()
    assert waiting["request_id"] == request_id


async def test_a_sent_add_is_left_to_the_relay_when_its_join_is_handed_back(
    owner: Owner, rng: random.Random
) -> None:
    """Only an Add not built yet fails with its hand-back: one already sent
    may still be accepted, and the commit's own handling decides it."""
    url = await owner.invite()
    bob = Joiner(rng, owner.now)
    pin(owner, bob.client.identity)
    await owner.deliver(bob.request(url), bob.mailbox)
    (approving,) = owner.engine.store.approvals("approving")
    (row,) = [r for r in owner.engine.store.outbox() if r.kind == "commit"]
    sent = {**row.payload, "env": {"kind": "commit", "msg_id": "m"}}
    owner.engine.store.update_outbox(row.seq, payload=sent)
    owner.engine.rules.withdraw_join(
        group_of(owner, url), bob.client.identity, approving["request_id"]
    )
    commits = lambda: [r.seq for r in owner.engine.store.outbox() if r.kind == "commit"]  # noqa: E731
    assert commits() == [row.seq]
    # Not built yet: it fails with the hand-back.
    owner.engine.store.update_outbox(row.seq, payload=row.payload)
    owner.engine.store.fail_queued_add(approving["request_id"])
    assert commits() == []


@pytest.mark.parametrize("change", ["lifetime", "disable", "narrow"])
async def test_a_sent_add_confirmed_after_its_rule_stopped_approving_is_undone(
    owner: Owner, rng: random.Random, change: str
) -> None:
    """The Add was built and sent; then the lifetime passed, or the rule was
    disabled or narrowed; then the relay accepted it. The joiner gets no
    Welcome and is removed again, as a knock's would be."""
    url = await owner.invite(max_uses=1)
    bob = Joiner(rng, owner.now)
    pin(owner, bob.client.identity, lifetime=60)
    await owner.deliver(bob.request(url), bob.mailbox)
    (approving,) = owner.engine.store.approvals("approving")
    gid = group_of(owner, url)
    group = owner.engine.store.group(gid)
    assert group is not None
    (row,) = [r for r in owner.engine.store.outbox() if r.kind == "commit"]
    payload = dict(row.payload)
    owner.engine.client._set_time_for_testing(owner.now)
    assert owner.engine._build_commit(row, group, payload)  # built and sent
    rule = owner.engine.store.trust_rule("partners")
    assert rule is not None
    if change == "lifetime":
        owner.clock.advance(120)
        owner.engine.rules.end_due()
    elif change == "disable":
        owner.engine.store.put_trust_rule({**rule, "enabled": False})
    else:
        owner.engine.store.put_trust_rule({**rule, "fields": {"identities": []}})
    # The relay accepts the commit: bob is a member; the follow-ups run.
    owner.engine.store.set_members(
        gid, {owner.engine.me: ("owner", []), bob.client.identity: ("member", [])}
    )
    sent: list[dict[str, Any]] = []

    async def accepted(frame: dict[str, Any], _msg_id: str, **_kw: Any) -> dict[str, Any]:
        sent.append(frame)
        return {"t": "accepted"}

    owner.monkeypatch.setattr(owner.engine, "_request", accepted)
    current = owner.engine.store.outbox_row(row.seq)
    assert current is not None
    done = await owner.engine._commit_followups(
        current, group, payload["intent"], dict(current.payload)
    )
    assert done is False
    assert sent == []  # no Welcome
    status = owner.engine.store.approval(approving["request_id"])["status"]  # ty: ignore[not-subscriptable]
    assert status in ("expired", "failed")
    assert owner.engine.store.uses_taken(invite_id(url)) == 0
    removes = [
        r.payload["intent"]
        for r in owner.engine.store.outbox()
        if r.kind == "commit" and r.payload["intent"]["type"].startswith("remove")
    ]
    assert len(removes) == 1
    assert removes[0]["identity"] == bob.client.identity
    assert owner.engine.store.auto_connections(gid)[bob.client.identity]["ended_at"] is not None
    assert owner.engine.rules.next_end() is None


async def _sent_then_withdrawn(owner: Owner, rng: random.Random) -> tuple[Any, ...]:
    """A rule's join whose Add was sent, then its rule disabled, then the
    Add confirmed (bob a member): the follow-ups are about to run."""
    url = await owner.invite(max_uses=1)
    bob = Joiner(rng, owner.now)
    pin(owner, bob.client.identity)
    await owner.deliver(bob.request(url), bob.mailbox)
    (approving,) = owner.engine.store.approvals("approving")
    gid = group_of(owner, url)
    group = owner.engine.store.group(gid)
    assert group is not None
    (row,) = [r for r in owner.engine.store.outbox() if r.kind == "commit"]
    payload = dict(row.payload)
    owner.engine.client._set_time_for_testing(owner.now)
    assert owner.engine._build_commit(row, group, payload)
    rule = owner.engine.store.trust_rule("partners")
    assert rule is not None
    owner.engine.store.put_trust_rule({**rule, "enabled": False})
    owner.engine.store.set_members(
        gid, {owner.engine.me: ("owner", []), bob.client.identity: ("member", [])}
    )

    async def accepted(_frame: dict[str, Any], _msg_id: str, **_kw: Any) -> dict[str, Any]:
        return {"t": "accepted"}

    owner.monkeypatch.setattr(owner.engine, "_request", accepted)
    return bob, approving, gid, group, row, payload


def _removals(owner: Owner, gid: str) -> list[dict[str, Any]]:
    return [
        r.payload["intent"]
        for r in owner.engine.store.outbox()
        if r.group_id == gid
        and r.kind == "commit"
        and r.payload["intent"]["type"].startswith("remove")
    ]


async def test_the_agent_hears_nothing_of_a_rule_when_a_join_is_undone(
    owner: Owner, rng: random.Random
) -> None:
    """ADR-007: a rule's name, and that a rule was involved, are the human's."""
    _bob, _approving, _gid, group, row, payload = await _sent_then_withdrawn(owner, rng)
    current = owner.engine.store.outbox_row(row.seq)
    assert current is not None
    assert not await owner.engine._commit_followups(
        current, group, payload["intent"], dict(current.payload)
    )
    await owner.engine._row_failed(current, owner.engine._fail_codes.pop(row.seq, "failed"))
    (failed,) = [
        e["data"] for e in owner.engine.store.events(limit=100) if e["type"] == "commit_failed"
    ]
    assert failed == {"intent": "add", "code": "not_built"}
    assert "rule" not in json.dumps(failed)


async def test_a_join_undone_twice_queues_one_removal(owner: Owner, rng: random.Random) -> None:
    """The follow-ups run again after a crash: the removal isn't queued twice
    (a second would fail to build and tell the agent so)."""
    bob, approving, gid, group, row, payload = await _sent_then_withdrawn(owner, rng)
    for _ in range(2):
        current = owner.engine.store.outbox_row(row.seq)
        assert current is not None
        assert not await owner.engine._commit_followups(
            current, group, payload["intent"], dict(current.payload)
        )
    instance = approving["instance_id"]
    assert _removals(owner, gid) == [
        {"type": "remove_instances", "identity": bob.client.identity, "instances": [instance]}
    ]


async def test_a_join_undone_without_its_instance_removes_no_other(
    owner: Owner, rng: random.Random
) -> None:
    """With no instance recorded, removing the identity would take the
    human-approved instances of it too: nothing is removed."""
    _bob, approving, gid, group, row, payload = await _sent_then_withdrawn(owner, rng)
    owner.engine.store._db.execute(
        "UPDATE approvals SET instance_id = NULL WHERE request_id = ?", (approving["request_id"],)
    )
    current = owner.engine.store.outbox_row(row.seq)
    assert current is not None
    assert not await owner.engine._commit_followups(
        current, group, payload["intent"], dict(current.payload)
    )
    assert _removals(owner, gid) == []


async def test_a_rules_join_approval_is_told_and_audited_for_the_human(
    owner: Owner, rng: random.Random
) -> None:
    url = await owner.invite()
    bob = Joiner(rng, owner.now)
    pin(owner, bob.client.identity, lifetime=600)
    await owner.deliver(bob.request(url), bob.mailbox)
    (approving,) = owner.engine.store.approvals("approving")
    (told,) = [
        e["data"] for e in owner.engine.store.events(limit=100) if e["type"] == "auto_approved"
    ]
    assert {
        k: told[k] for k in ("rule", "anchor", "source", "request_id", "identity", "expires_at")
    } == {
        "rule": "partners",
        "anchor": "pinned",
        "source": "join",
        "request_id": approving["request_id"],
        "identity": bob.client.identity,
        "expires_at": owner.now + 600,
    }
    rows = [r for r in owner.engine.store.audit(limit=100) if r["decision"] == "auto_approved"]
    assert [(r["reason"], r["sender"]) for r in rows] == [("pinned", bob.client.identity)]
    (entry,) = owner.engine.automatic()
    assert (entry["source"], entry["display_name"], entry["state"]) == ("join", "bob", "auto")
    assert "listing" not in entry


async def test_a_rule_approves_no_join_where_this_daemon_cant_remove(
    owner: Owner, rng: random.Random
) -> None:
    """A connection it couldn't end (a lifetime, a revocation) goes to the
    human: with remove=owner and another owner, this member can't remove."""
    url = await owner.invite()
    gid = group_of(owner, url)
    group = owner.engine.store.group(gid)
    assert group is not None
    owner.engine.store.update_group(
        gid, policy={**group.policy, "owner": "ac:v0:someone-else", "remove": "owner"}
    )
    bob = Joiner(rng, owner.now)
    pin(owner, bob.client.identity)
    await owner.deliver(bob.request(url), bob.mailbox)
    assert len(owner.engine.join_approvals()) == 1
    assert owner.engine.store.auto_connections(gid) == {}


async def test_a_second_automatic_approval_of_one_identity_is_told(
    owner: Owner, rng: random.Random
) -> None:
    url = await owner.invite(max_uses=5)
    bob = Joiner(rng, owner.now)
    pin(owner, bob.client.identity)
    gid = group_of(owner, url)
    await owner.deliver(bob.request(url), bob.mailbox)
    owner.engine.store.set_members(
        gid, {owner.engine.me: ("owner", []), bob.client.identity: ("member", [])}
    )
    (first,) = owner.engine.store.approvals("approving")
    owner.engine.store.set_approval_status(first["request_id"], "approved")
    owner.engine.store.set_members(gid, {owner.engine.me: ("owner", [])})
    owner.engine.groups.member_gone(gid, {bob.client.identity})
    owner.clock.advance(3600)
    await owner.deliver(bob.request(url), bob.mailbox)
    (second,) = owner.engine.store.approvals("approving")
    told = [
        e["data"]["request_id"]
        for e in owner.engine.store.events(limit=1000)
        if e["type"] == "auto_approved"
    ]
    assert told == [first["request_id"], second["request_id"]]


# -- the pinned kind on invites (ADR-007 Decision 4) -------------------------------------


async def real_pin(owner: Owner, *entries: dict[str, Any]) -> None:
    """The production `pinned` rule with ``entries``, committed through the
    human's preview, in the separate-OS-user mode."""
    owner.engine.rules.gate = PeerGate(enabled=True, config_locked=True)
    owner.monkeypatch.setitem(KINDS, "pinned", REAL_PINNED)
    rule = owner.engine.store.trust_rule("pinned")
    body: dict[str, Any] = {"name": "pinned", "fields": {"entries": list(entries)}}
    body |= {"action": "change"} if rule is not None else {"action": "create", "kind": "pinned"}
    preview = owner.engine.rules.preview(body)
    await owner.engine.rules.commit({**body, "hash": preview["hash"]})


def fingerprint(identity: str) -> str:
    return str(ac.fingerprint(unb64(identity.removeprefix("ac:v0:"))))


def pending_events(owner: Owner) -> list[dict[str, Any]]:
    return [e for e in owner.engine.store.events(limit=1000) if e["type"] == "pending_approval"]


async def test_a_pinned_only_invite_admits_a_pinned_identity_with_a_valid_sig(
    owner: Owner, rng: random.Random
) -> None:
    bob = Joiner(rng, owner.now)
    await real_pin(owner, {"identity": bob.client.identity, "label": "bob's laptop"})
    url = await owner.invite(pinned_only=True)
    await owner.deliver(bob.request(url), bob.mailbox)
    assert owner.engine.join_approvals() == []
    (approving,) = owner.engine.store.approvals("approving")
    row = owner.engine.store.auto_connections(group_of(owner, url))[bob.client.identity]
    assert (row["rule"], row["anchor"], row["via"]) == ("pinned", "pinned", "join")
    assert row["request_id"] == approving["request_id"]


async def test_a_fingerprint_pin_admits_its_identity(owner: Owner, rng: random.Random) -> None:
    bob = Joiner(rng, owner.now)
    await real_pin(owner, {"fingerprint": fingerprint(bob.client.identity)})
    url = await owner.invite(pinned_only=True)
    await owner.deliver(bob.request(url), bob.mailbox)
    assert owner.engine.join_approvals() == []
    assert bob.client.identity in owner.engine.store.auto_connections(group_of(owner, url))


async def test_an_ordinary_invite_from_a_pinned_identity_waits_for_the_human(
    owner: Owner, rng: random.Random
) -> None:
    """A pin is authority for joins only on an invite that says so."""
    bob = Joiner(rng, owner.now)
    await real_pin(owner, {"identity": bob.client.identity})
    url = await owner.invite()
    await owner.deliver(bob.request(url), bob.mailbox)
    (waiting,) = owner.engine.join_approvals()
    assert waiting["identity"] == bob.client.identity
    assert owner.engine.store.auto_connections(group_of(owner, url)) == {}


async def test_a_pinned_only_invite_sends_anyone_else_to_the_human(
    owner: Owner, rng: random.Random
) -> None:
    await real_pin(owner, {"identity": Joiner(rng, owner.now).client.identity})
    url = await owner.invite(pinned_only=True)
    carol = Joiner(rng, owner.now)
    await owner.deliver(carol.request(url), carol.mailbox)
    (waiting,) = owner.engine.join_approvals()
    assert waiting["identity"] == carol.client.identity


async def test_with_no_fallback_anyone_else_is_dropped_silently(
    owner: Owner, rng: random.Random
) -> None:
    await real_pin(owner, {"identity": Joiner(rng, owner.now).client.identity})
    url = await owner.invite(pinned_only=True, no_fallback=True)
    carol = Joiner(rng, owner.now)
    await owner.deliver(carol.request(url), carol.mailbox)
    assert owner.engine.join_approvals() == []
    assert owner.engine.store.approvals("approving") == []
    assert pending_events(owner) == []
    assert owner.audit()[-1] == "join_not_pinned"


@pytest.mark.parametrize("no_fallback", [False, True])
async def test_a_pinned_identitys_unsigned_request_isnt_approved(
    owner: Owner, rng: random.Random, no_fallback: bool
) -> None:
    """SPEC 6.1: without `sig` a relay with the link may be sending it."""
    bob = Joiner(rng, owner.now)
    await real_pin(owner, {"identity": bob.client.identity})
    url = await owner.invite(pinned_only=True, no_fallback=no_fallback)
    await owner.deliver(unsigned(bob.request(url)), bob.mailbox)
    assert owner.engine.store.approvals("approving") == []
    assert owner.engine.store.auto_connections(group_of(owner, url)) == {}
    # Dropped before any rule looks at it, with or without a fallback.
    assert owner.engine.join_approvals() == []
    assert owner.audit()[-1] == "join_check:sig"


async def test_a_pinned_identitys_bad_sig_is_dropped(owner: Owner, rng: random.Random) -> None:
    bob = Joiner(rng, owner.now)
    await real_pin(owner, {"identity": bob.client.identity})
    url = await owner.invite(pinned_only=True)
    await owner.deliver(bad_signature(bob.request(url)), bob.mailbox)
    assert owner.engine.join_approvals() == []
    assert owner.engine.store.approvals("approving") == []
    assert owner.audit()[-1] == "join_check:sig"


async def test_auto_approve_doesnt_approve_on_a_pinned_only_invite(
    owner: Owner, rng: random.Random
) -> None:
    await owner.restart(auto_approve=True)
    await real_pin(owner, {"identity": Joiner(rng, owner.now).client.identity})
    url = await owner.invite(pinned_only=True)
    carol = Joiner(rng, owner.now)
    await owner.deliver(carol.request(url), carol.mailbox)
    assert owner.engine.store.approvals("approving") == []
    assert [w["identity"] for w in owner.engine.join_approvals()] == [carol.client.identity]


async def test_unpinning_stops_the_next_approval(owner: Owner, rng: random.Random) -> None:
    bob, carol = Joiner(rng, owner.now), Joiner(rng, owner.now)
    await real_pin(owner, {"identity": bob.client.identity}, {"identity": carol.client.identity})
    await real_pin(owner, {"identity": carol.client.identity})
    url = await owner.invite(pinned_only=True)
    await owner.deliver(bob.request(url), bob.mailbox)
    assert [w["identity"] for w in owner.engine.join_approvals()] == [bob.client.identity]


async def test_a_pinned_join_still_stands_when_its_add_is_built(
    owner: Owner, rng: random.Random
) -> None:
    """The re-check before the Add reads the invite as the decision did."""
    bob = Joiner(rng, owner.now)
    await real_pin(owner, {"identity": bob.client.identity})
    url = await owner.invite(pinned_only=True)
    await owner.deliver(bob.request(url), bob.mailbox)
    (approving,) = owner.engine.store.approvals("approving")
    assert _build_add(owner, url, approving["request_id"])["welcome"] is not None
    assert not owner.engine._join_withdrawn(group_of(owner, url), approving)


async def test_a_settled_join_moves_but_an_ending_or_pinned_connection_doesnt(
    owner: Owner, rng: random.Random
) -> None:
    """`trust pin` moves another rule's settled connection; one already the
    pinned rule's, or one ending, stays as it is."""
    bob, carol, dave, eve = (Joiner(rng, owner.now) for _ in range(4))
    # The stand-in, `partners`, connects eve too, whom the pins don't cover.
    pin(owner, bob.client.identity, carol.client.identity, eve.client.identity)
    url = await owner.invite()
    for joiner in (bob, carol, eve):
        await owner.deliver(joiner.request(url), joiner.mailbox)
    gid = group_of(owner, url)
    for approval in owner.engine.store.approvals("approving"):
        owner.engine.store.set_approval_status(approval["request_id"], "approved")
    owner.engine.store.set_auto_ending(gid, carol.client.identity, "revoked")
    owner.monkeypatch.setitem(KINDS, "pinned", REAL_PINNED)
    entries = [{"identity": j.client.identity} for j in (bob, carol, dave)]
    body = {"action": "create", "name": "pinned", "kind": "pinned", "fields": {"entries": entries}}
    moves = owner.engine.rules.preview(body)["moves"]
    assert [(m["identity"], m["rule"], m["ends_before"]) for m in moves] == [
        (bob.client.identity, "partners", None)
    ]
    await owner.engine.rules.commit({**body, "hash": owner.engine.rules.preview(body)["hash"]})
    # Already the pinned rule's: nothing to move the second time.
    again = {"action": "change", "name": "pinned", "fields": {"entries": entries[:2]}}
    assert owner.engine.rules.preview(again)["moves"] == []
    assert owner.engine.rules.detail("pinned", dave.client.identity) is None
    assert owner.engine.rules.detail("pinned", eve.client.identity) is None
    assert owner.engine.rules.detail("partners", bob.client.identity) is None


async def test_an_unpin_outside_the_mode_moves_nothing(owner: Owner, rng: random.Random) -> None:
    """Moves belong to a change that widens (a pin, an enable). An unpin
    narrows: it works in any mode and moves nothing, even when a connection
    the pinned rule covers was still being made at pin time and has settled
    since."""
    bob, carol = Joiner(rng, owner.now), Joiner(rng, owner.now)
    pin(owner, bob.client.identity)  # the stand-in, `partners`, connects bob
    url = await owner.invite()
    await owner.deliver(bob.request(url), bob.mailbox)
    (approving,) = owner.engine.store.approvals("approving")
    entries = [{"identity": bob.client.identity}, {"identity": carol.client.identity}]
    await real_pin(owner, *entries)  # bob's connection isn't settled: no move
    owner.engine.store.set_approval_status(approving["request_id"], "approved")
    owner.engine.rules.gate = PeerGate(enabled=False, config_locked=False)
    unpin = {"action": "change", "name": "pinned", "fields": {"entries": entries[:1]}}
    preview = owner.engine.rules.preview(unpin)
    assert (preview["moves"], preview["widens"]) == ([], False)
    await owner.engine.rules.commit({**unpin, "hash": preview["hash"]})
    (connection,) = owner.engine.store.auto_connections(group_of(owner, url)).values()
    assert connection["rule"] == "partners"


def _add_row(owner: Owner, request_id: str) -> Any:
    (row,) = [
        r
        for state in ("queued", "failed")
        for r in owner.engine.store.outbox(state)
        if r.kind == "commit" and r.payload["intent"] == {"type": "add", "request_id": request_id}
    ]
    return row


async def test_withdraw_expires_a_join_whose_add_waits(owner: Owner, rng: random.Random) -> None:
    """ADR-007 Decision 8: --withdraw ends what the rule approved and isn't
    carried out yet, instead of handing it to the human: the approval
    expires, the invite's use comes back, and the queued Add fails."""
    url = await owner.invite(max_uses=1)
    bob = Joiner(rng, owner.now)
    pin(owner, bob.client.identity)
    await owner.deliver(bob.request(url), bob.mailbox)
    (approving,) = owner.engine.store.approvals("approving")
    await owner.engine.rules.disable("partners", withdraw=True)
    stored = owner.engine.store.approval(approving["request_id"])
    assert stored is not None
    assert stored["status"] == "expired"
    assert owner.engine.join_approvals() == []
    assert owner.engine.store.uses_taken(invite_id(url)) == 0
    assert _add_row(owner, approving["request_id"]).state == "failed"
    with pytest.raises(DaemonError):
        _build_add(owner, url, approving["request_id"])
    row = owner.engine.store.auto_connections(group_of(owner, url))[bob.client.identity]
    assert row["ended_at"] is not None
    assert [m.identity for m in owner.engine.store.members(group_of(owner, url))] == [
        owner.engine.me
    ]


async def test_removing_a_rule_expires_its_join_though_it_is_made_again(
    owner: Owner, rng: random.Random
) -> None:
    """Removing a rule ends the join approvals it made that aren't carried
    out yet, at removal: the same rule made again under its name doesn't
    revive the approval, and its Add can't be built."""
    url = await owner.invite(max_uses=1)
    bob = Joiner(rng, owner.now)
    pin(owner, bob.client.identity)
    await owner.deliver(bob.request(url), bob.mailbox)
    (approving,) = owner.engine.store.approvals("approving")
    await owner.engine.rules.remove("partners")
    pin(owner, bob.client.identity)
    stored = owner.engine.store.approval(approving["request_id"])
    assert stored is not None
    assert stored["status"] == "expired"
    assert owner.engine.store.uses_taken(invite_id(url)) == 0
    assert _add_row(owner, approving["request_id"]).state == "failed"
    with pytest.raises(DaemonError):
        _build_add(owner, url, approving["request_id"])


async def test_withdraw_leaves_a_built_join_add_to_the_check_after_it(
    owner: Owner, rng: random.Random
) -> None:
    """The Add on its way stays (failing it would put this state out of step
    with the relay's), and once the relay takes it the joiner is removed."""
    url = await owner.invite()
    bob = Joiner(rng, owner.now)
    pin(owner, bob.client.identity)
    await owner.deliver(bob.request(url), bob.mailbox)
    (approving,) = owner.engine.store.approvals("approving")
    row = _add_row(owner, approving["request_id"])
    owner.engine.store.update_outbox(row.seq, payload={**row.payload, "env": {"t": "commit"}})
    await owner.engine.rules.disable("partners", withdraw=True)
    assert _add_row(owner, approving["request_id"]).state == "queued"
    stored = owner.engine.store.approval(approving["request_id"])
    assert stored is not None
    assert owner.engine._join_withdrawn(group_of(owner, url), stored)
    assert owner.engine.join_approvals() == []


async def test_withdraw_leaves_the_humans_own_approvals(owner: Owner, rng: random.Random) -> None:
    url = await owner.invite()
    bob, carol = Joiner(rng, owner.now), Joiner(rng, owner.now)
    pin(owner, bob.client.identity)
    await owner.deliver(carol.request(url), carol.mailbox)
    (theirs,) = owner.engine.join_approvals()
    owner.engine.approve(theirs["request_id"])
    await owner.engine.rules.disable("partners", withdraw=True)
    stored = owner.engine.store.approval(theirs["request_id"])
    assert stored is not None
    assert stored["status"] == "approving"


# -- introductions (ADR-007 Decision 5) -------------------------------------------


def _introduced_by(
    owner: Owner, rng: random.Random, joiner: Joiner, *, origin: str = "human"
) -> str:
    """A peer B, in a group of two with the owner, introduces ``joiner``
    under an `introductions` rule that lists B. Returns B's identity. An
    introduction B's agent asked for (``origin``) comes under a rule that
    accepts agents, with the restricted profile, and a restricted tier."""
    from agentconnect.store import GroupRow  # noqa: PLC0415

    agent = origin == "agent"
    owner.engine.rules.gate = PeerGate(
        enabled=True,
        config_locked=True,
        restricted_uids=[60_001] if agent else [],
        restricted_dir=Path("/run/agentconnect-restricted") if agent else None,
    )
    identity = ac.Identity._generate_for_testing(rng.getrandbits(63))
    instance = identity._create_instance_for_testing(rng.getrandbits(63), owner.now)
    b = ac.Client._seeded_for_testing(None, instance.to_secret_bytes(), rng.getrandbits(63))
    store = owner.engine.store
    gid = b64(rng.randbytes(16))
    store.add_group(GroupRow(gid, "pair", "", {}, "none", "active", False, None, 0, 0, 0, 0))
    leaf = {
        "instance_id": instance.instance_id_hex,
        "mailbox_id": "m",
        "leaf_index": 1,
        "joined_epoch": 1,
    }
    store.set_members(gid, {owner.engine.me: ("owner", []), b.identity: ("member", [leaf])})
    store.set_verified(gid, b.identity, True)
    caps = {"new_per_hour": 10, "new_per_day": 20, "open_at_once": 50, "lifetime_secs": None}
    store.put_trust_rule(
        {
            "name": "intros",
            "kind": "introductions",
            "enabled": True,
            "created_at": owner.now,
            "changed_at": owner.now,
            "caps": caps,
            "profile": "restricted" if agent else "standard",
            "purpose": None,
            "fields": {"from": [b.identity], "require_verified": True, "accept_agent": agent},
        }
    )
    data = b.create_introduction(
        unb64(gid),
        owner.engine.me,
        joiner.client.identity,
        issued_at=owner.now,
        lifetime_secs=600,
        origin=origin,
    )
    inner = {
        "kind": "control.introduction",
        "origin": origin,
        "body": {"introduction": json.loads(data)},
    }
    event = {
        "sender": {
            "identity": b.identity,
            "instance_id_hex": instance.instance_id_hex,
            "signature_key": instance.public_key,
        }
    }
    group = store.group(gid)
    assert group is not None
    owner.engine.introductions.on_message(group, event, inner)
    return b.identity


async def test_an_introduced_joiner_is_approved_on_an_or_introduced_invite(
    owner: Owner, rng: random.Random
) -> None:
    bob = Joiner(rng, owner.now)
    introducer = _introduced_by(owner, rng, bob)
    url = await owner.invite(pinned_only=True, or_introduced=True)
    await owner.deliver(bob.request(url), bob.mailbox)
    (approving,) = owner.engine.store.approvals("approving")
    gid = group_of(owner, url)
    connection = owner.engine.store.auto_connections(gid)[bob.client.identity]
    assert (connection["anchor"], connection["introducer"]) == ("introduction", introducer)
    assert approving["identity"] == bob.client.identity
    assert not owner.engine._join_withdrawn(gid, approving)


async def test_a_joiner_an_agent_introduced_waits_for_the_human(
    owner: Owner, rng: random.Random
) -> None:
    """The rule that accepts agents has the restricted profile, and an
    invite's group isn't the restricted tier's: the join is the human's."""
    bob = Joiner(rng, owner.now)
    _introduced_by(owner, rng, bob, origin="agent")
    (waiting,) = owner.engine.introductions.candidates(bob.client.identity, owner.now, owner.now)
    assert waiting.origin == "agent"
    url = await owner.invite(pinned_only=True, or_introduced=True)
    await owner.deliver(bob.request(url), bob.mailbox)
    assert owner.engine.store.approvals("approving") == []
    assert [w["identity"] for w in owner.engine.join_approvals()] == [bob.client.identity]


async def test_an_introduction_from_before_a_rejoin_no_longer_counts(
    owner: Owner, rng: random.Random
) -> None:
    """An introduction received from a member of the old membership is that
    membership's trust (SPEC §9.1): after a rejoin it no longer satisfies an
    `introductions` rule, so it can't let a knock or a join through. One
    received in another group stays."""
    bob = Joiner(rng, owner.now)
    _introduced_by(owner, rng, bob)
    store = owner.engine.store
    (kept,) = store.unused_introductions(introduced=bob.client.identity, now=owner.now)
    rejoining = group_of(owner, await owner.invite())
    store.add_introduction({**kept, "intro_id": "intro-old", "group_id": rejoining})

    def found() -> list[str]:
        candidates = owner.engine.introductions.candidates(
            bob.client.identity, owner.now, owner.now
        )
        return sorted(c.intro_id for c in candidates)

    assert found() == sorted(["intro-old", kept["intro_id"]])
    await owner.engine.groups.rejoined(rejoining, {"name": "Again", "purpose": ""})
    assert found() == [kept["intro_id"]]


async def test_an_introduced_joiner_waits_on_an_ordinary_pinned_only_invite(
    owner: Owner, rng: random.Random
) -> None:
    bob = Joiner(rng, owner.now)
    _introduced_by(owner, rng, bob)
    url = await owner.invite(pinned_only=True)
    await owner.deliver(bob.request(url), bob.mailbox)
    assert owner.engine.store.approvals("approving") == []
    assert [w["identity"] for w in owner.engine.join_approvals()] == [bob.client.identity]


async def test_or_introduced_goes_with_pinned_only(owner: Owner) -> None:
    owner.engine.rules.gate = PeerGate(enabled=True, config_locked=True)
    with pytest.raises(DaemonError) as e:
        await owner.invite(or_introduced=True)
    assert e.value.code == "bad_request"
