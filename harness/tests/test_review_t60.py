"""The daemon and relay items of T-60 in ``docs/security-review-v0.md``: tests
the review found missing. (5) received messages count towards the cadence
Update; (7) the relay never holds a knock's identity, name or KeyPackage in
clear; (10) a standing rule decides no join on a replica invite, nor one into
a full group."""

from __future__ import annotations

import random
from pathlib import Path

import pytest

import agentconnect.runtime.groups as groups_module
from agentconnect.isolation import PeerGate
from agentconnect.runtime.trust import KINDS
from agentconnect_harness.cluster import Cluster
from agentconnect_harness.directory import DirectoryProcess
from agentconnect_harness.relay import RelayProcess

from .test_knocks import knocker, listed
from .test_rules_auto import PINNED


async def test_received_messages_count_towards_the_cadence_update(
    cluster: Cluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    """(5) The counter behind the SPEC §3.1 cadence counts what a member
    receives, not only what it sends: a member that only listens still
    renews its leaf, at its next send."""
    monkeypatch.setattr(groups_module, "update_threshold", lambda *_: 3)
    (a, b), gid = await cluster.group(2)
    # b's capabilities (SPEC 7.3), sent once it joined, are received
    # messages too: counted before the test's own.
    await a.wait(
        lambda: any(d.inner.get("kind") == "control.capabilities" for d in a.adapter.deliveries)
    )
    before = a.daemon.store.group(gid)
    assert before is not None
    for i in range(3):
        b.daemon.send_message(gid, {"text": f"m{i}"})
    assert await a.wait_texts(gid, 3) == ["m0", "m1", "m2"]
    row = a.daemon.store.group(gid)
    assert row is not None
    assert row.msgs_since_commit == before.msgs_since_commit + 3, "counted on receipt"
    assert a.daemon.groups.update_due(row)
    epoch = a.epoch(gid)
    a.daemon.send_message(gid, {"text": "after three"})
    await b.wait(lambda: b.epoch(gid) == epoch + 1)
    assert await b.wait_texts(gid, 1) == ["after three"]
    # b has the text as soon as the relay writes it; a counts its own send once
    # the relay's answer has reached it, and its outbox is empty then.
    await a.idle()
    row = a.daemon.store.group(gid)
    assert row is not None
    # The Update started the count again; the send after it is its first.
    assert row.msgs_since_commit == 1


def _relay_files(relay: RelayProcess) -> bytes:
    out = b""
    for path in sorted(Path(relay.db).parent.glob(Path(relay.db).name + "*")):
        out += path.read_bytes()
    return out


async def test_the_relay_holds_no_knock_in_clear(
    cluster: Cluster, directory: DirectoryProcess, rng: random.Random
) -> None:
    """(7) A knock waits at the relay for an owner who is offline, as
    ciphertext: neither the relay's files (the database, its WAL and
    journal) nor its log hold the knocker's identity, its display name, the
    listing's name or the KeyPackage (its instance certificate)."""
    owner, ref = await listed(cluster, directory, rng)
    name = f"kn-{rng.getrandbits(48):012x}"
    k = await knocker(cluster, directory, name=name)
    await owner.stop()
    shown = await k.runtime.agent.knock(
        ref, listing_sha256=(await k.runtime.agent.knock_inspect(ref))["listing"]["sha256"]
    )
    await k.wait(lambda: [x["status"] for x in k.daemon.knocks.knocks()] == ["sent"])
    assert shown["status"] == "queued"
    secrets = {
        "identity": k.me.encode(),
        "display name": name.encode(),
        "listing name": ref.rsplit("/", 1)[1].encode(),
        "instance certificate": bytes(k.daemon.instance.cert_json),
    }
    files = _relay_files(cluster.relay)
    log = "".join(cluster.relay.output).encode()
    # What the relay may know, its mailboxes, is there: the right files.
    assert owner.daemon.mailbox.encode() in files
    for what, value in secrets.items():
        assert value not in files, f"{what} in the relay's files"
        assert value not in log, f"{what} in the relay's log"
    await owner.start()


async def test_a_rule_decides_no_join_on_a_replica_invite(
    cluster: Cluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    """(10) Every request on a replica invite claims the owner's own
    identity: a rule that pins it doesn't approve one, the human does."""
    monkeypatch.setitem(KINDS, PINNED.name, PINNED)
    a = await cluster.node("alice", auto_approve=False)
    a.daemon.rules.gate = PeerGate(enabled=True, config_locked=True)
    a.daemon.store.put_trust_rule(_pinning(a.me))
    gid = a.daemon.create_group("Mine", "Replicas")
    await a.idle()
    url = (await a.daemon.create_invite(gid, replica=True))["url"]
    a2 = await cluster.node("alice-2", identity_of=a)
    await a2.daemon.accept_invite(url)
    await a.wait(lambda: len(a.daemon.join_approvals()) == 1)
    assert a.daemon.store.group(gid) is not None
    assert a2.daemon.store.group(gid) is None, "waits for the human"
    assert a.daemon.store.auto_connections(gid) == {}


async def test_a_rule_decides_no_join_into_a_full_group(
    cluster: Cluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    """(10) A group at its `max_members` has no room: the request a rule
    would approve waits for the human, who can make room first."""
    monkeypatch.setitem(KINDS, PINNED.name, PINNED)
    a = await cluster.node("alice", auto_approve=False)
    b = await cluster.node("bob")
    a.daemon.rules.gate = PeerGate(enabled=True, config_locked=True)
    a.daemon.store.put_trust_rule(_pinning(b.me))
    gid = a.daemon.create_group("Full", "No room", {"max_members": 1})
    await a.idle()
    url = (await a.daemon.create_invite(gid))["url"]
    await b.daemon.accept_invite(url)
    await a.wait(lambda: len(a.daemon.join_approvals()) == 1)
    assert b.daemon.store.group(gid) is None, "waits for the human"
    assert a.daemon.store.auto_connections(gid) == {}


def _pinning(identity: str) -> dict[str, object]:
    return {
        "name": "partners",
        "kind": "pinned",
        "enabled": True,
        "created_at": 0,
        "changed_at": 0,
        "caps": {"new_per_hour": 10, "new_per_day": 20, "open_at_once": 50, "lifetime_secs": None},
        "profile": "standard",
        "purpose": None,
        "fields": {"identities": [identity]},
    }
