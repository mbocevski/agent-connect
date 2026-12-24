"""SAS runs (SPEC 11.3, 11.5, 11.7) between real daemons on the real relay.

A malicious member is a node whose ceremony messages the test writes itself
(:class:`Crafted`): sealed by its own core, so the receivers authenticate
them as that member's, exactly as an attacker's would be.
"""

from __future__ import annotations

import asyncio
import random
from collections.abc import Awaitable, Callable
from typing import Any

import pytest

import agentconnect_core as ac
from agentconnect.runtime.engine import DaemonError, TransientError
from agentconnect.runtime.sas import SAS_EVENTS, SAS_KINDS, Run
from agentconnect.store import SAS_RESET_NOTICE, SAS_RUN_MARKER, Store
from agentconnect_harness.cluster import (
    WAIT,
    Cluster,
    Node,
    advance_until,
    compare,
    unpaired,
    verify,
)
from agentconnect_harness.limits import (
    SAS_BUDGET,
    SAS_CANCEL,
    SAS_COMMIT,
    SAS_ENDED_KEEP_SECS,
    SAS_REVEAL,
    SAS_RUN_TIMEOUT_SECS,
    SAS_SAME_WINDOW_SECS,
    SAS_UNPAIRED_NOTICE_SECS,
    SAS_UPDATE_DEFER_SECS,
)
from agentconnect_harness.proxy import RelayProxy
from agentconnect_harness.rust_node import ApiCallError
from agentconnect_harness.wire import b64, new_msg_id, unb64

from .test_freshness import ran

GroupFixture = Callable[..., Awaitable[tuple[list[Node], str]]]
Advance = Callable[[float], Awaitable[None]]
Proxy = Callable[[Node], RelayProxy]
ENDED = ("done", "aborted")

pytestmark = pytest.mark.rust_wired
CRAFTED = "a run's state, which the crafted messages need, isn't readable from outside"


class Crafted:
    """A member that writes its own ceremony messages (an attacker's)."""

    def __init__(self, node: Node, rng: random.Random) -> None:
        self.node, self.rng = node, rng

    @property
    def me(self) -> str:
        return self.node.me

    @property
    def instance(self) -> int:
        return int(self.node.daemon.instance.instance_id_hex, 16)

    def nonce(self) -> bytes:
        return self.rng.randbytes(32)

    def send(self, gid: str, kind: str, body: dict[str, Any], to: list[str]) -> None:
        d = self.node.daemon
        inner = d.inner(kind, body, to, origin="human", hop=0)
        d._enqueue("app", gid, {"inner": inner, "msg_id": new_msg_id()})

    def commit(self, gid: str, peer: str, nonce: bytes, epoch: int | None = None) -> bytes:
        e = self.node.epoch(gid) if epoch is None else epoch
        c = bytes(ac.sas_commitment(unb64(gid), e, self.me, self.instance, peer, nonce))
        self.send(gid, SAS_COMMIT, {"commitment": b64(c), "epoch": e, "peer": peer}, [peer])
        return c

    def cancel(self, gid: str, peer: str, commitment: bytes) -> None:
        body = {"commitment": b64(commitment), "epoch": self.node.epoch(gid)}
        self.send(gid, SAS_CANCEL, body, [peer])

    def reveal(self, gid: str, peer: str, answers: bytes, nonce: bytes) -> None:
        body = {"answers": b64(answers), "epoch": self.node.epoch(gid), "nonce": b64(nonce)}
        self.send(gid, SAS_REVEAL, body, [peer])


async def moved_on(nodes: list[Node], gid: str, epoch: int) -> None:
    """Wait until every node is past ``epoch``."""
    await nodes[0].wait(lambda: all(n.epoch(gid) > epoch for n in nodes))


def run(node: Node, run_id: str) -> Run:
    return node.daemon.sas._runs[run_id]


def view(node: Node, gid: str, run_id: str) -> dict[str, Any]:
    return node.sas_run(gid, run_id)


async def act(
    node: Node, gid: str, run_id: str, action: str, body: dict[str, Any] | None = None
) -> dict[str, Any]:
    """The human's ``action`` on a run, over the node's API."""
    return await node.api("POST", f"/v0/groups/{gid}/sas/runs/{run_id}/{action}", body)


async def start(node: Node, gid: str, peer: str, **body: Any) -> dict[str, Any]:
    """The human starts a run with ``peer``, over the node's API."""
    return await node.api("POST", f"/v0/groups/{gid}/members/{peer}/sas", body)


async def refused(code: str, call: Awaitable[object]) -> str:
    """``call`` is refused with ``code``; the refusal's message."""
    with pytest.raises(ApiCallError) as e:
        await call
    assert e.value.body["code"] == code
    return str(e.value.body["message"])


def instances(node: Node, gid: str, identity: str) -> list[str]:
    """The instance ids of a member, as ``node`` has them."""
    info = node.group_info(gid)
    assert info is not None
    (member,) = [m for m in info["members"] if m["identity"] == identity]
    return [i["instance_id"] for i in member["instances"]]


def verified(node: Node, gid: str) -> set[str]:
    info = node.group_info(gid)
    assert info is not None
    return {m["identity"] for m in info["members"] if m["verified"]}


async def committed(node: Node, gid: str) -> None:
    """The owner's human queues a commit that leaves the members alone."""
    info = node.group_info(gid)
    assert info is not None
    pinned = info["policy"]["floor_pinned"]
    assert await node.change_policy(gid, {"floor_pinned": not pinned}) == "committing"


async def sent_out(node: Node, gid: str, peer: Node) -> str:
    """Start a run, and wait until ``peer``'s human is asked for it."""
    before = len(peer.human_events(gid, "sas_requested"))
    run_id = str((await node.sas_start(gid, peer.me))["run"])
    await peer.wait(lambda: len(peer.human_events(gid, "sas_requested")) > before)
    return run_id


async def ended(node: Node, gid: str, run_id: str) -> dict[str, Any]:
    await node.wait(lambda: view(node, gid, run_id)["state"] in ENDED)
    return view(node, gid, run_id)


def events(node: Node, kind: str) -> list[dict[str, Any]]:
    return [e["data"] for e in node.daemon.store.events(limit=10_000) if e["type"] == kind]


async def started(node: Node, gid: str, peer: str) -> str:
    """Start a run and wait until its commitment is out (relay accepted)."""
    run_id = str(node.daemon.sas_start(gid, peer)["run"])
    await node.wait(lambda: run(node, run_id).commit_accepted)
    return run_id


# -- the messages themselves ---------------------------------------------------------------


@pytest.mark.rust_pending(CRAFTED)
async def test_a_reveal_that_doesnt_open_its_commitment_aborts(
    group: GroupFixture, rng: random.Random
) -> None:
    (a, m_node), gid = await group(2)
    m = Crafted(m_node, rng)
    run_id = await started(a, gid, m.me)
    nonce = m.nonce()
    m.commit(gid, a.me, nonce)
    await a.wait(lambda: run(a, run_id).revealed)
    assert view(a, gid, run_id)["state"] == "exchanging"
    m.reveal(gid, a.me, run(a, run_id).commitment or b"", m.nonce())  # another nonce
    seen = await ended(a, gid, run_id)
    assert (seen["reason"], seen["warning"]) == ("bad_reveal", True)
    assert "sas" not in seen


@pytest.mark.rust_pending(CRAFTED)
async def test_a_reveal_before_its_commitment_aborts(
    group: GroupFixture, rng: random.Random
) -> None:
    (a, m_node), gid = await group(2)
    m = Crafted(m_node, rng)
    run_id = await started(a, gid, m.me)
    m.reveal(gid, a.me, run(a, run_id).commitment or b"", m.nonce())
    seen = await ended(a, gid, run_id)
    assert (seen["reason"], seen["warning"]) == ("out_of_order", True)
    assert not run(a, run_id).revealed  # its nonce never went out


@pytest.mark.rust_pending(CRAFTED)
async def test_old_epochs_and_old_runs_never_pair_or_complete(
    group: GroupFixture, rng: random.Random, advance: Advance
) -> None:
    (a, m_node, b), gid = await group(3)
    m = Crafted(m_node, rng)
    # A commitment whose body names another epoch than the one it was sealed in.
    first = await started(a, gid, m.me)
    m.commit(gid, a.me, m.nonce(), epoch=a.epoch(gid) - 1)
    await m.node.idle()
    await a.wait(lambda: not a.daemon.status()["inbox_pending"])
    assert view(a, gid, first)["state"] == "waiting"
    # A reveal answering an earlier run's commitment in the same epoch: ignored.
    old_commitment = run(a, first).commitment or b""
    await advance(SAS_RUN_TIMEOUT_SECS + 1)  # the first run times out
    assert (await ended(a, gid, first))["reason"] == "timed_out"
    second = await started(a, gid, m.me)
    m.reveal(gid, a.me, old_commitment, m.nonce())
    await m.node.idle()
    await a.wait(lambda: not a.daemon.status()["inbox_pending"])
    assert view(a, gid, second)["state"] == "waiting"
    # A held commitment of epoch e is gone once the epoch ends (b's restart
    # in the new epoch sends a new one).
    b_run = await started(b, gid, a.me)
    await a.wait(lambda: bool(a.daemon.sas._held))
    epoch = a.epoch(gid)
    b.daemon.update(gid)
    await moved_on([a, b], gid, epoch)
    await b.wait(lambda: view(b, gid, b_run)["reason"] == "epoch_changed")
    await a.wait(lambda: all(h.epoch == epoch + 1 for h in a.daemon.sas._held.values()))


@pytest.mark.rust_pending(CRAFTED)
async def test_a_commit_before_the_reveal_restarts_after_it_warns(
    group: GroupFixture, rng: random.Random
) -> None:
    (a, m_node, b), gid = await group(3)
    m = Crafted(m_node, rng)
    # Before a's reveal: no warning, a new run with a fresh nonce.
    first = await started(a, gid, m.me)
    commitment = run(a, first).commitment
    b.daemon.update(gid)
    await a.wait(lambda: view(a, gid, first)["state"] == "aborted")
    seen = view(a, gid, first)
    assert (seen["reason"], seen["warning"], seen["committer"]) == ("epoch_changed", False, b.me)
    assert seen["next"] is not None
    second = str(seen["next"])
    await a.wait(lambda: run(a, second).commit_accepted)
    assert run(a, second).commitment != commitment
    assert run(a, second).epoch == a.epoch(gid)
    # After a's reveal: a warning naming the committer, and no restart.
    await m_node.wait(lambda: m_node.epoch(gid) == a.epoch(gid))
    m.commit(gid, a.me, m.nonce())
    await a.wait(lambda: run(a, second).revealed)
    m_node.daemon.update(gid)  # m withholds its reveal and commits instead
    seen = await ended(a, gid, second)
    assert (seen["reason"], seen["warning"], seen["committer"]) == ("epoch_changed", True, m.me)
    assert seen["next"] is None
    await a.wait(lambda: any(e["run"] == second for e in events(a, "sas_aborted")))
    (told,) = [e for e in events(a, "sas_aborted") if e["run"] == second]
    assert (told["committer"], told["warning"]) == (m.me, True)


@pytest.mark.rust_pending(CRAFTED)
async def test_a_second_commitment_after_the_reveal_is_never_answered(
    group: GroupFixture, rng: random.Random
) -> None:
    (a, m_node), gid = await group(2)
    m = Crafted(m_node, rng)
    run_id = await started(a, gid, m.me)
    first = m.commit(gid, a.me, m.nonce())
    await a.wait(lambda: run(a, run_id).revealed)
    second = m.commit(gid, a.me, m.nonce())
    seen = await ended(a, gid, run_id)
    assert (seen["reason"], seen["warning"]) == ("peer_restarted", True)
    epoch = a.epoch(gid)
    assert a.daemon.store.sas_answered(gid, epoch, first)
    assert not a.daemon.store.sas_answered(gid, epoch, second)


async def test_commitments_for_other_members_are_ignored(group: GroupFixture) -> None:
    """B compares with A and with C at once: neither run aborts, nobody is
    prompted for a run that isn't theirs."""
    (a, b, c), gid = await group(3)
    with_a = (await b.sas_start(gid, a.me))["run"]
    with_c = (await b.sas_start(gid, c.me))["run"]
    for node in (a, c):
        await node.wait(lambda n=node: bool(n.human_events(gid, "sas_requested")))
        (prompt,) = node.human_events(gid, "sas_requested")
        assert prompt["peer"] == b.me
    a_run = (await a.sas_start(gid, b.me))["run"]
    c_run = (await c.sas_start(gid, a.me))["run"]  # c compares with a meanwhile
    c_b = (await c.sas_start(gid, b.me))["run"]
    for node, run_id in ((b, with_a), (b, with_c), (a, a_run), (c, c_b)):
        assert (await ended(node, gid, run_id))["state"] == "done"
    assert view(b, gid, with_a)["sas"] == view(a, gid, a_run)["sas"]
    assert view(b, gid, with_c)["sas"] == view(c, gid, c_b)["sas"]
    assert view(c, gid, c_run)["state"] == "waiting"  # a never started its side
    assert len(c.human_events(gid, "sas_requested")) == 1
    assert not a.human_events(gid, "sas_aborted")
    assert not b.human_events(gid, "sas_aborted")


# -- answers -------------------------------------------------------------------------------


async def test_differ_is_always_acted_on(group: GroupFixture) -> None:
    (a, b, c), gid = await group(3)
    run_b, _ = await compare(b, a, gid)
    epoch = a.epoch(gid)
    await committed(a, gid)  # the epoch moves on after the code was shown
    await moved_on([a, b, c], gid, epoch)
    assert await b.sas_mismatch(gid, run_b["run"]) == {"status": "left"}
    await b.wait(lambda: bool(b.human_events(gid, "sas_mismatch")))
    assert b.human_events(gid, "sas_mismatch")[-1]["run"] == run_b["run"]


async def test_same_for_another_member_records_nothing(cluster: Cluster) -> None:
    """Regression: "same" naming another member than the run's peer is
    refused before anything is recorded."""
    (a, b, c), gid = await cluster.group(3, serve_api=True)
    run_a, _ = await compare(a, b, gid)
    path = f"/v0/groups/{gid}/members/{c.me}/verify"
    await refused("bad_request", a.api("POST", path, {"run": run_a["run"]}))
    assert verified(a, gid) == set()
    await a.mark_verified(gid, b.me, run_a["run"])  # still answerable
    assert verified(a, gid) == {b.me}


async def test_same_within_600_s_also_after_an_epoch_change(
    cluster: Cluster, advance: Advance
) -> None:
    (a, b, c), gid = await cluster.group(3, serve_api=True)

    def same(peer: Node, run_id: str) -> Awaitable[dict[str, Any]]:
        return a.api("POST", f"/v0/groups/{gid}/members/{peer.me}/verify", {"run": run_id})

    run_a, _ = await compare(a, b, gid)
    epoch = a.epoch(gid)
    await committed(a, gid)
    await moved_on([a, b, c], gid, epoch)
    await same(b, run_a["run"])
    assert b.me in verified(a, gid)
    # Too late.
    run_a, _ = await compare(a, c, gid)
    assert run_a["state"] == "done"
    await advance(SAS_SAME_WINDOW_SECS + 1)
    await refused("stale_epoch", same(c, run_a["run"]))
    # A newer run with the peer ends the window of the earlier one.
    run_a, _ = await compare(a, c, gid)
    await a.sas_start(gid, c.me)
    await refused("stale_epoch", same(c, run_a["run"]))


@pytest.mark.rust_pending(CRAFTED)
async def test_two_warnings_stop_and_the_count_survives_a_restart(
    group: GroupFixture, rng: random.Random, advance: Advance
) -> None:
    (a, m_node, b), gid = await group(3)
    m = Crafted(m_node, rng)
    for _ in range(2):
        run_id = await started(a, gid, m.me)
        m.reveal(gid, a.me, run(a, run_id).commitment or b"", m.nonce())  # out_of_order
        assert (await ended(a, gid, run_id))["warning"]
    seen = view(a, gid, run_id)
    assert (seen["warnings"], seen["stopped"]) == (2, True)
    assert "attacker in the middle" in seen["stop_text"]
    assert "ordinary commit by another member" in seen["stop_text"]
    await a.wait(lambda: bool(events(a, "sas_stopped")))
    with pytest.raises(DaemonError) as stopped:
        a.daemon.sas_start(gid, m.me)
    assert stopped.value.code == "sas_stopped"
    # (m still holds a's last commitment, which no cancel message withdraws:
    # let it expire, as a human would wait before trying again.)
    # Wait until it has arrived: a hold that lands after the clock moved gets a fresh
    # timestamp and, on a frozen clock, never expires.
    last = run(a, run_id).commitment
    await m_node.wait(lambda: any(h.commitment == last for h in m_node.daemon.sas._held.values()))
    await advance(SAS_RUN_TIMEOUT_SECS + 1)
    await m_node.wait(lambda: not m_node.daemon.sas._held)
    await a.restart()
    assert a.daemon.store.sas_warnings(gid, m.me)[0] == 2
    with pytest.raises(DaemonError):
        a.daemon.sas_start(gid, m.me)
    # Acknowledged, a run goes ahead; a confirmed one resets the count.
    a.daemon.sas_start(gid, m.me, acknowledge=True)
    m_node.daemon.sas_start(gid, a.me)
    await a.wait(lambda: any(r.state == "done" for r in a.daemon.sas._runs.values()))
    done = next(r for r in a.daemon.sas._runs.values() if r.state == "done")
    a.daemon.mark_verified(gid, m.me, True, done.run_id)
    assert a.daemon.store.sas_warnings(gid, m.me) == (0, [])
    assert a.daemon.store.sas_warnings(gid, b.me) == (0, [])


async def test_an_unpaired_run_reports_a_possible_fork(cluster: Cluster, advance: Advance) -> None:
    (a, b), gid = await cluster.group(2, serve_api=True)
    run_id = await sent_out(a, gid, b)
    assert not view(a, gid, run_id)["unpaired"]
    await advance(SAS_UNPAIRED_NOTICE_SECS + 1)
    await a.wait(lambda: view(a, gid, run_id)["unpaired"])
    assert "don't see the same group" in view(a, gid, run_id)["unpaired_text"]
    assert a.human_events(gid, "sas_unpaired")
    await act(a, gid, run_id, "peer-started")
    await advance(SAS_RUN_TIMEOUT_SECS)
    seen = await ended(a, gid, run_id)
    # Told the peer had started, a run that never paired is a warning.
    assert (seen["reason"], seen["warning"]) == ("timed_out", True)


async def test_a_held_commitment_expires(group: GroupFixture, advance: Advance) -> None:
    (a, b), gid = await group(2)
    await sent_out(b, gid, a)
    peer = b.me
    await b.stop()  # it can't cancel it
    await advance(SAS_RUN_TIMEOUT_SECS + 1)
    await ran([a])  # the timer that drops it
    # Nothing is left to pair with: a's own run waits.
    run_a = (await a.sas_start(gid, peer))["run"]
    await a.idle()
    assert view(a, gid, run_a)["state"] == "waiting"


async def test_one_run_per_pair_of_identities_and_labels(cluster: Cluster) -> None:
    (a, b), gid = await cluster.group(2, serve_api=True)
    a_id = instances(a, gid, a.me)[0]
    (b_id,) = instances(a, gid, b.me)
    a2 = await cluster.node(identity_of=a, serve_api=True)
    await cluster.invite(a, a2, gid)
    await sent_out(a, gid, b)
    # a2 has a's commitment once it has b's next message, sent after it.
    await b.send(gid, {"text": "after the commitment"})
    await a2.wait_texts(gid, 1)
    await refused("conflict", start(a2, gid, b.me))
    await refused("bad_request", start(a2, gid, a.me))
    b_run = str((await start(b, gid, a.me, instance=a_id))["run"])
    seen_b = await ended(b, gid, b_run)
    assert seen_b["labels"] == {"self": b_id[:8], "peer": a_id[:8]}
    assert seen_b["peer_instance"] == a_id


@pytest.mark.rust_pending("a rust node's step can't be failed from outside")
async def test_a_reveal_whose_seal_step_failed_completes_from_its_stored_envelope(
    group: GroupFixture, advance: Advance
) -> None:
    """A reveal whose seal committed (its envelope stored) and whose
    ``Sas.on_sealed`` then failed goes out later from the stored envelope,
    never sealed again: the run hears its seal before that send, and both
    sides reach the same code. Hearing it once more changes nothing."""
    (a, b), gid = await group(2)
    sas = a.daemon.sas
    real, failed = sas.on_sealed, []

    def failing_once(meta: dict[str, Any] | None) -> None:
        if meta is not None and meta.get("kind") == SAS_REVEAL and not failed:
            failed.append(dict(meta))
            raise TransientError(gid, "failpoint")
        real(meta)

    sas.on_sealed = failing_once
    run_a = str(a.daemon.sas_start(gid, b.me)["run"])
    run_b = str(b.daemon.sas_start(gid, a.me)["run"])
    await a.wait(lambda: bool(failed))
    stored = [
        r for r in a.daemon.store.outbox() if (r.payload.get("sas") or {}).get("kind") == SAS_REVEAL
    ]
    assert len(stored) == 1, "the reveal waits, sealed"
    assert "env" in stored[0].payload
    await advance(2)  # its backoff
    seen_a, seen_b = await ended(a, gid, run_a), await ended(b, gid, run_b)
    assert seen_a["state"] == seen_b["state"] == "done", (seen_a, seen_b)
    assert seen_a["sas"] == seen_b["sas"]
    real(failed[0])
    assert view(a, gid, run_a) == seen_a, "heard again: nothing changes"


# -- interaction with the instance's own sends ------------------------------------------------


def make_update_due(node: Node, gid: str) -> None:
    node.daemon.store.update_group(gid, last_own_commit_at=0)
    row = node.daemon.store.group(gid)
    assert row is not None
    assert node.daemon.groups.update_due(row)


@pytest.mark.rust_pending("a rust node's update can't be made due from outside")
async def test_ceremony_sends_never_trigger_the_cadence_update(group: GroupFixture) -> None:
    (a, b), gid = await group(2)
    make_update_due(a, gid)
    epoch = a.epoch(gid)
    run_a, run_b = await compare(a, b, gid)
    assert run_a["state"] == run_b["state"] == "done"
    assert a.epoch(gid) == epoch


@pytest.mark.rust_pending("a rust node's update can't be made due from outside")
async def test_a_due_update_is_deferred_at_most_600_s(
    group: GroupFixture, advance: Advance, rng: random.Random
) -> None:
    (a, b, m_node), gid = await group(3)
    m = Crafted(m_node, rng)
    epoch = a.epoch(gid)
    make_update_due(a, gid)
    # A held commitment doesn't defer it.
    m.commit(gid, a.me, m.nonce())
    await a.wait(lambda: bool(a.daemon.sas._held))
    a.daemon.send_message(gid, {"text": "one"})
    await a.wait(lambda: a.epoch(gid) == epoch + 1)
    make_update_due(a, gid)
    # A run under way does, for 600 s in total, also across runs.
    run_id = await started(a, gid, b.me)
    a.daemon.send_message(gid, {"text": "two"})
    await a.idle()
    assert a.epoch(gid) == epoch + 1
    await advance(SAS_UPDATE_DEFER_SECS - 100)
    a.daemon.sas.mismatch(gid, run_id)  # ends the run, keeps the deferral clock
    await started(a, gid, b.me)
    a.daemon.send_message(gid, {"text": "three"})
    await a.idle()
    assert a.epoch(gid) == epoch + 1
    await advance(101)
    a.daemon.send_message(gid, {"text": "four"})
    await a.wait(lambda: a.epoch(gid) == epoch + 2)


@pytest.mark.rust_pending("a rust node's outbox isn't writable from outside")
async def test_a_queued_ceremony_message_of_an_old_epoch_is_dropped(
    group: GroupFixture, malicious_relay: Proxy
) -> None:
    (a, b), gid = await group(2)
    seen: list[dict[str, Any]] = []

    def record(frame: dict[str, Any]) -> list[dict[str, Any]]:
        if frame.get("t") == "send":
            seen.append(frame)
        return [frame]

    malicious_relay(a).client_filters.append(record)
    d = a.daemon
    inner = d.inner(SAS_COMMIT, {"commitment": b64(b"x" * 32), "epoch": 0, "peer": b.me}, [b.me])
    meta = {"run": "gone", "kind": SAS_COMMIT, "epoch": a.epoch(gid) - 1}
    d._enqueue("app", gid, {"inner": inner, "msg_id": new_msg_id(), "sas": meta})
    await a.idle()
    assert seen == []
    assert not [e for e in d.store.events(limit=10_000) if e["type"] == "send_failed"]


async def test_an_error_for_the_commitment_ends_the_run(
    group: GroupFixture, malicious_relay: Proxy
) -> None:
    (a, b), gid = await group(2)
    malicious_relay(a).fail_next("send", "bad_request", kind="application")
    run_id = (await a.sas_start(gid, b.me))["run"]
    seen = await ended(a, gid, run_id)
    assert (seen["reason"], seen["warning"]) == ("send_failed", False)
    assert "unpaired_text" in seen  # it never paired


@pytest.mark.rust_pending(CRAFTED)
async def test_the_ceremony_budget_counts_only_what_is_addressed_here(
    group: GroupFixture, rng: random.Random
) -> None:
    (a, b, m_node), gid = await group(3)
    m = Crafted(m_node, rng)
    for _ in range(2 * SAS_BUDGET):
        m.commit(gid, b.me, m.nonce())  # for b: not a's budget
    last = None
    for _ in range(SAS_BUDGET + 1):
        last = m.commit(gid, a.me, m.nonce())
    await m.node.idle()
    await a.wait(lambda: not a.daemon.status()["inbox_pending"])
    (held,) = a.daemon.sas._held.values()
    assert held.commitment != last  # the 13th of the minute was dropped
    # One prompt per sending instance while it holds, not one per commitment.
    await a.wait(lambda: bool(events(a, "sas_requested")))
    assert len(events(a, "sas_requested")) == 1


@pytest.mark.rust_pending(CRAFTED)
async def test_the_answered_commitment_is_stored_before_the_reveal(
    group: GroupFixture, rng: random.Random
) -> None:
    (a, m_node), gid = await group(2)
    m = Crafted(m_node, rng)
    run_id = await started(a, gid, m.me)
    c1 = m.commit(gid, a.me, m.nonce())
    await a.wait(lambda: run(a, run_id).revealed)
    assert a.daemon.store.sas_answered(gid, a.epoch(gid), c1)
    await a.restart()
    again = await started(a, gid, m.me)
    # The same commitment again after the restart: never answered twice.
    m.send(gid, SAS_COMMIT, {"commitment": b64(c1), "epoch": a.epoch(gid), "peer": a.me}, [a.me])
    await m.node.idle()
    await a.wait(lambda: not a.daemon.status()["inbox_pending"])
    assert view(a, gid, again)["state"] == "waiting"
    m.commit(gid, a.me, m.nonce())
    await a.wait(lambda: view(a, gid, again)["state"] == "exchanging")


# -- human-only by type --------------------------------------------------------------------------


async def test_agents_never_see_a_run_or_a_code(cluster: Cluster) -> None:
    (a, b), gid = await cluster.group(2, serve_api=True)
    await verify(a, b, gid)

    def codes(value: Any) -> bool:
        if isinstance(value, dict):
            return "sas" in value or any(codes(v) for v in value.values())
        if isinstance(value, list):
            return any(codes(v) for v in value)
        return False

    for node in (a, b):
        await node.wait(lambda n=node: bool(n.human_events(gid, "sas_code")))
        assert not [d for d in node.adapter.deliveries if d.kind in SAS_KINDS]
        agent = (await node.api("GET", f"/v0/events?group={gid}", scope="agent"))["events"]
        assert agent
        assert not [e for e in agent if e["type"] in SAS_EVENTS or codes(e["data"])]
        assert not [e for e in node.adapter.events if e.type in SAS_EVENTS or codes(e.data)]
        assert "sas" not in (node.group_info(gid) or {"sas": None})


async def test_a_forked_view_shows_as_runs_that_never_pair(
    group: GroupFixture, malicious_relay: Proxy
) -> None:
    (a, b, c), gid = await group(3)
    malicious_relay(a).fork_own_commits()
    await committed(a, gid)
    await a.wait(lambda: a.epoch(gid) == b.epoch(gid) + 1)
    await verify(b, c, gid)  # the honest side agrees
    await unpaired(b, a, gid)


# -- the one-time reset (SPEC 11.8) ------------------------------------------------------------


def test_verified_flags_are_reset_once(tmp_path: Any, rng: random.Random) -> None:
    key = rng.randbytes(32)
    path = tmp_path / "daemon.sqlite3"
    store = Store(path, key)
    assert store.kv_get(SAS_RUN_MARKER[0]) == SAS_RUN_MARKER[1]
    assert store.kv_get(SAS_RESET_NOTICE) is None  # nothing was verified
    # A store from before: the marker missing, a member verified.
    store.set_members("g", {"ac:v0:x": ("member", [])})
    store.set_verified("g", "ac:v0:x", True, 3)
    store.kv_set(SAS_RUN_MARKER[0], "")
    store.close()
    store = Store(path, key)
    assert not next(m for m in store.members("g")).verified
    assert store.kv_get(SAS_RESET_NOTICE) == "1"
    # Once: a flag set after the reset stays.
    store.set_verified("g", "ac:v0:x", True, 4)
    store.close()
    store = Store(path, key)
    assert next(m for m in store.members("g")).verified
    store.close()


def test_a_crash_in_the_reset_leaves_it_to_do(
    tmp_path: Any, rng: random.Random, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The reset and its marker are one transaction: a crash between them
    leaves neither, and the next start resets."""
    key = rng.randbytes(32)
    path = tmp_path / "daemon.sqlite3"
    store = Store(path, key)
    store.set_members("g", {"ac:v0:x": ("member", [])})
    store.set_verified("g", "ac:v0:x", True, 3)
    store.kv_set(SAS_RUN_MARKER[0], "")
    store.close()
    real = Store.kv_set

    def crash(self: Store, k: str, value: str) -> None:
        if k == SAS_RUN_MARKER[0]:
            raise RuntimeError("crash")
        real(self, k, value)

    monkeypatch.setattr(Store, "kv_set", crash)
    with pytest.raises(RuntimeError):
        Store(path, key)
    monkeypatch.undo()
    store = Store(path, key)
    assert not next(m for m in store.members("g")).verified
    assert store.kv_get(SAS_RUN_MARKER[0]) == SAS_RUN_MARKER[1]
    store.close()


# -- review 67 regressions -----------------------------------------------------------------


def inject_commit(node: Node, gid: str, sender: tuple[str, str], commitment: bytes) -> None:
    """A commitment as the engine hands it over for an authenticated leaf of
    ``sender`` (identity, instance hex): what a member that certified an
    instance under any id it likes can send."""
    row = node.daemon.store.group(gid)
    assert row is not None
    epoch = node.epoch(gid)
    inner = {
        "v": 0,
        "sender": sender[0],
        "instance_id": sender[1],
        "to": [node.me],
        "hop": 0,
        "origin": "human",
        "kind": SAS_COMMIT,
        "body": {"commitment": b64(commitment), "epoch": epoch, "peer": node.me},
    }
    event = {"sender": {"identity": sender[0], "instance_id_hex": sender[1]}, "epoch": epoch}
    with node.daemon.store.tx():
        node.daemon.sas.on_message(row, event, inner)


@pytest.mark.rust_pending(CRAFTED)
async def test_another_member_cant_use_up_a_peers_budget(
    group: GroupFixture, rng: random.Random
) -> None:
    """Finding 2: Mallory certifies an instance under Bob's instance id and
    floods Alice. The budget is Mallory's own: Bob's run with Alice pairs."""
    (a, b, m), gid = await group(3)
    for _ in range(2 * SAS_BUDGET):
        inject_commit(a, gid, (m.me, b.daemon.instance.instance_id_hex), rng.randbytes(32))
    run_a, run_b = await compare(a, b, gid)
    assert run_a["state"] == run_b["state"] == "done"
    assert run_a["sas"] == run_b["sas"]
    assert a.daemon.store.sas_warnings(gid, b.me) == (0, [])
    # Only Mallory's own prompt came, once.
    await a.wait(lambda: bool(events(a, "sas_requested")))
    assert [e["peer"] for e in events(a, "sas_requested")] == [m.me]


@pytest.mark.rust_pending(CRAFTED)
async def test_a_leave_that_ends_a_run_names_the_leaver(
    group: GroupFixture, rng: random.Random
) -> None:
    """Finding 3: a pending leave stops every application message, the
    ceremony messages included, so its commit can't wait; when this
    instance commits it, the warning names the member that left, not this
    instance."""
    (a, m_node, c), gid = await group(3)
    m = Crafted(m_node, rng)
    run_id = await started(a, gid, m.me)
    m.commit(gid, a.me, m.nonce())
    await a.wait(lambda: run(a, run_id).revealed)
    await c.daemon.leave(gid)
    seen = await ended(a, gid, run_id)
    assert (seen["reason"], seen["warning"], seen["committer"]) == ("epoch_changed", True, c.me)
    assert a.daemon.store.sas_warnings(gid, m.me) == (1, [c.me])


async def test_a_restart_cancels_the_commitment_it_left(
    group: GroupFixture, advance: Advance
) -> None:
    """Finding 4: a restart cancels its unrevealed commitment, so the peer
    doesn't pair with it and ends with no warning."""
    (a, b), gid = await group(2)
    await sent_out(b, gid, a)
    await b.restart()
    await b.connected()
    await b.idle()
    # a has the cancel once it has b's next message, sent after it.
    await b.send(gid, {"text": "after the restart"})
    await a.wait_texts(gid, 1)
    run_a = (await a.sas_start(gid, b.me))["run"]
    await a.idle()
    assert view(a, gid, run_a)["state"] == "waiting"
    await advance(SAS_RUN_TIMEOUT_SECS + 1)
    seen = await ended(a, gid, run_a)
    assert (seen["reason"], seen["warning"], seen["warnings"]) == ("timed_out", False, 0)


async def test_a_timeout_and_the_human_cancel_before_the_reveal(
    cluster: Cluster, advance: Advance
) -> None:
    (a, b), gid = await cluster.group(2, serve_api=True)

    async def b_pairs_with_nothing(text: str) -> None:
        """b no longer holds a's commitment: its own run waits."""
        await a.idle()
        await a.send(gid, {"text": text})  # sent after a's cancel
        await b.wait(lambda: text in b.adapter.texts(gid))
        run_b = (await b.sas_start(gid, a.me))["run"]
        await b.idle()
        assert view(b, gid, run_b)["state"] == "waiting"
        await act(b, gid, run_b, "cancel")
        await b.idle()
        await b.send(gid, {"text": f"{text}, heard"})  # sent after b's cancel
        await a.wait(lambda: f"{text}, heard" in a.adapter.texts(gid))

    # The human gives the run up.
    run_a = await sent_out(a, gid, b)
    seen = await act(a, gid, run_a, "cancel")
    assert (seen["reason"], seen["warning"]) == ("cancelled", False)
    await b_pairs_with_nothing("given up")
    # A timeout before the reveal cancels too. b holds the commitment for as
    # long as the run lasts from when it got it, a second after a started.
    before = len(b.human_events(gid, "sas_requested"))
    late: list[dict[str, Any]] = []
    held = asyncio.Event()

    def hold(frame: dict[str, Any]) -> list[dict[str, Any]]:
        if frame.get("t") != "deliver" or held.is_set():
            return [frame]
        late.append(frame)
        held.set()
        return []

    b.proxy.server_filters.append(hold)
    run_a = str((await a.sas_start(gid, b.me))["run"])
    await asyncio.wait_for(held.wait(), WAIT)
    await advance(1)
    await b.proxy.inject(late[0])
    await b.wait(lambda: len(b.human_events(gid, "sas_requested")) > before)
    await advance(SAS_RUN_TIMEOUT_SECS - 1)
    assert (await ended(a, gid, run_a))["reason"] == "timed_out"
    await b_pairs_with_nothing("timed out")


@pytest.mark.rust_pending(CRAFTED)
async def test_cancels_honoured_only_before_the_reveal_and_from_the_sender(
    cluster: Cluster, rng: random.Random, advance: Advance
) -> None:
    (a, m_node), gid = await cluster.group(2)
    m = Crafted(m_node, rng)
    m2_node = await cluster.node(identity_of=m_node)
    await cluster.invite(a, m2_node, gid)
    m2 = Crafted(m2_node, rng)
    # A held commitment: dropped by its sender's cancel, not by another
    # instance's of the same identity.
    c1 = m.commit(gid, a.me, m.nonce())
    await a.wait(lambda: bool(a.daemon.sas._held))
    m2.cancel(gid, a.me, c1)
    await m2_node.idle()
    await a.wait(lambda: not a.daemon.status()["inbox_pending"])
    assert a.daemon.sas._held
    m.cancel(gid, a.me, c1)
    await a.wait(lambda: not a.daemon.sas._held)
    # After the reveal: ignored, and the run still ends as a warning.
    run_id = await started(a, gid, m.me)
    c2 = m.commit(gid, a.me, m.nonce())
    await a.wait(lambda: run(a, run_id).revealed)
    m.cancel(gid, a.me, c2)
    await m_node.idle()
    await a.wait(lambda: not a.daemon.status()["inbox_pending"])
    assert view(a, gid, run_id)["state"] == "exchanging"
    await advance(SAS_RUN_TIMEOUT_SECS + 1)
    seen = await ended(a, gid, run_id)
    assert (seen["reason"], seen["warning"]) == ("timed_out", True)


@pytest.mark.rust_pending(CRAFTED)
async def test_a_cancel_of_a_paired_run_before_its_reveal_counts_nothing(
    group: GroupFixture, rng: random.Random
) -> None:
    (a, m_node), gid = await group(2)
    m = Crafted(m_node, rng)
    proxy = a.proxy
    state: dict[str, Any] = {"msg_id": None}

    def client(frame: dict[str, Any]) -> list[dict[str, Any]]:
        env = frame.get("env") or {}
        if (
            state["msg_id"] is None
            and frame.get("t") == "send"
            and env.get("kind") == "application"
        ):
            state["msg_id"] = env["msg_id"]
        return [frame]

    def server(frame: dict[str, Any]) -> list[dict[str, Any]]:
        # Hold `accepted` for a's commitment: a pairs but can't reveal yet.
        held = frame.get("t") == "accepted" and frame.get("msg_id") == state["msg_id"]
        return [] if held else [frame]

    proxy.client_filters.append(client)
    proxy.server_filters.append(server)
    run_id = a.daemon.sas_start(gid, m.me)["run"]
    await a.wait(lambda: state["msg_id"] is not None)
    c1 = m.commit(gid, a.me, m.nonce())
    await a.wait(lambda: run(a, run_id).paired is not None)
    assert not run(a, run_id).revealed
    m.cancel(gid, a.me, c1)
    seen = await ended(a, gid, run_id)
    assert (seen["reason"], seen["warning"]) == ("peer_cancelled", False)
    assert a.daemon.store.sas_warnings(gid, m.me) == (0, [])


async def test_labels_of_crossed_replicas_or_of_a_fork(cluster: Cluster) -> None:
    """Finding 1, the daemon's half: labels that don't mirror count a
    warning. Replicas paired crosswise (both labels name instances in the
    local view) restart; anything else leaves as codes that differ."""
    (a, b), gid = await cluster.group(2, serve_api=True)
    (a_id,), (b_id,) = instances(a, gid, a.me), instances(a, gid, b.me)
    await cluster.invite(a, await cluster.node(identity_of=a), gid)
    await cluster.invite(a, await cluster.node(identity_of=b), gid)
    (a2_id,) = set(instances(a, gid, a.me)) - {a_id}
    (b2_id,) = set(instances(a, gid, b.me)) - {b_id}
    run_a = str((await start(a, gid, b.me, instance=b_id))["run"])
    run_b = str((await start(b, gid, a.me, instance=a_id))["run"])
    assert (await ended(a, gid, run_a))["state"] == "done"
    assert (await ended(b, gid, run_b))["state"] == "done"
    out = await act(a, gid, run_a, "labels", {"self": b2_id[:8], "peer": a2_id[:8]})
    assert (out["outcome"], out["instance"]) == ("replicas", b2_id)
    assert view(a, gid, run_a)["warnings"] == 1
    path = f"/v0/groups/{gid}/members/{b.me}/verify"
    await refused("stale_epoch", a.api("POST", path, {"run": run_a}))  # nothing recorded
    assert verified(a, gid) == set()
    # Labels the local view can't explain: a fork, the mismatch.
    out = await act(b, gid, run_b, "labels", {"self": "0" * 8, "peer": "f" * 8})
    assert (out["outcome"], out["status"]) == ("mismatch", "left")
    assert (b.group_info(gid) or {})["status"] == "left"


FORGOTTEN = 2 * SAS_RUN_TIMEOUT_SECS + SAS_SAME_WINDOW_SECS + 1  # a run is forgotten after this


async def test_labels_for_a_forgotten_run_act_on_what_it_left(
    cluster: Cluster, advance: Advance
) -> None:
    """A run that showed a code is forgotten 2 x 600 s after it started, but
    a tombstone (its group and peer) stays for SAS_ENDED_KEEP_SECS: a labels
    report for it is still acted on as codes that differ."""
    (a, b), gid = await cluster.group(2, serve_api=True)
    run_id = str((await compare(a, b, gid))[0]["run"])
    await advance(FORGOTTEN)
    await a.wait(lambda: forgotten(a, gid, run_id))
    out = await act(a, gid, run_id, "labels", {"self": "0" * 8, "peer": "f" * 8})
    assert (out["outcome"], out["status"]) == ("mismatch", "left")
    await a.wait(lambda: bool(a.human_events(gid, "sas_mismatch")))
    assert a.human_events(gid, "sas_mismatch")[-1]["run"] == run_id


def forgotten(node: Node, gid: str, run_id: str) -> bool:
    """Whether the node no longer knows the run."""
    try:
        view(node, gid, run_id)
    except (DaemonError, KeyError):
        return True
    return False


async def refused_and_stays(node: Node, gid: str, run_id: str) -> None:
    """A labels report for ``run_id`` is refused, naming the mismatch
    action, and the group stays active."""
    labels = {"self": "0" * 8, "peer": "f" * 8}
    message = await refused("not_found", act(node, gid, run_id, "labels", labels))
    assert f"/v0/groups/{gid}/sas/mismatch" in message
    assert (node.group_info(gid) or {})["status"] == "active"


async def test_labels_for_a_run_not_known_never_leave(cluster: Cluster, advance: Advance) -> None:
    """A run id never known, or whose tombstone has gone, is refused and the
    group stays: a mistyped or stale id can't make the human leave. The
    refusal names the mismatch action, so the human can still take it."""
    (a, b), gid = await cluster.group(2, serve_api=True)
    await refused_and_stays(a, gid, "never-a-run")
    run_id = str((await compare(a, b, gid))[0]["run"])
    await advance(FORGOTTEN)
    await a.wait(lambda: forgotten(a, gid, run_id))
    await advance(SAS_ENDED_KEEP_SECS)
    await refused_and_stays(a, gid, run_id)


async def test_labels_for_a_forgotten_run_without_a_code_never_leave(
    cluster: Cluster, advance: Advance
) -> None:
    """Only a run that showed a code leaves a tombstone: one cancelled before
    it had one is forgotten whole."""
    (a, b), gid = await cluster.group(2, serve_api=True)
    run_id = await sent_out(a, gid, b)
    await act(a, gid, run_id, "cancel")
    await advance(FORGOTTEN)
    await a.wait(lambda: forgotten(a, gid, run_id))
    await refused_and_stays(a, gid, run_id)


# The Python runtime forgets it only when something else wakes its timer.
@pytest.mark.hosts("rust")
async def test_an_ended_run_is_forgotten_after_a_commit_too(
    cluster: Cluster, advance: Advance
) -> None:
    """A commit that wakes the SAS timer between a run's end and the time it
    is forgotten doesn't make the timer lose that time."""
    (a, b), gid = await cluster.group(2)
    run_id = await sent_out(a, gid, b)
    await act(a, gid, run_id, "cancel")
    epoch = a.epoch(gid)
    await committed(a, gid)
    await cluster.settle(gid, epoch + 1)
    await advance(FORGOTTEN)
    await a.wait(lambda: forgotten(a, gid, run_id))


async def test_labels_naming_another_groups_run_never_leave(
    cluster: Cluster, advance: Advance
) -> None:
    """A tombstone acts only in its own group: a report in another group
    naming its run id is refused, and neither group is left."""
    (a, b), first = await cluster.group(2, serve_api=True)
    second = await a.create_group("Second", "Another group of the same two")
    await a.idle()
    await cluster.invite(a, b, second)
    run_id = str((await compare(a, b, first))[0]["run"])
    await advance(FORGOTTEN)
    await a.wait(lambda: forgotten(a, first, run_id))
    await refused_and_stays(a, second, run_id)
    assert (a.group_info(first) or {})["status"] == "active"


async def test_labels_after_the_peer_left_still_count_and_leave(cluster: Cluster) -> None:
    """A labels report for a peer that left (or was removed) after its code
    was shown still leaves as codes that differ: the peer can't suppress the
    report by going."""
    (a, b, _c), gid = await cluster.group(3, serve_api=True)
    run_id = str((await compare(a, b, gid))[0]["run"])
    await b.leave(gid)
    await a.wait(lambda: len((a.group_info(gid) or {})["members"]) == 2)
    out = await act(a, gid, run_id, "labels", {"self": "0" * 8, "peer": "f" * 8})
    assert (out["outcome"], out["status"]) == ("mismatch", "left")
    await a.wait(lambda: bool(a.human_events(gid, "sas_mismatch")))
    assert a.human_events(gid, "sas_mismatch")[-1]["run"] == run_id
    assert (a.group_info(gid) or {})["status"] == "left"


@pytest.mark.rust_pending("a rust node's update can't be made due from outside")
async def test_a_finished_run_waiting_for_its_answer_defers_the_update(
    group: GroupFixture,
) -> None:
    """Info: from step 1 until the human answers (SPEC 11.3)."""
    (a, b), gid = await group(2)
    run_a, _ = await compare(a, b, gid)
    make_update_due(a, gid)
    epoch = a.epoch(gid)
    a.daemon.send_message(gid, {"text": "while the code waits"})
    await a.idle()
    assert a.epoch(gid) == epoch
    a.daemon.mark_verified(gid, b.me, True, run_a["run"])
    a.daemon.send_message(gid, {"text": "answered"})
    await a.wait(lambda: a.epoch(gid) == epoch + 1)


# -- the edges of the human API and of the message checks ----------------------------------


async def test_the_human_api_refuses_what_it_should(cluster: Cluster) -> None:
    (a, b), gid = await cluster.group(2, serve_api=True)

    def same(run_id: str) -> Awaitable[dict[str, Any]]:
        return a.api("POST", f"/v0/groups/{gid}/members/{b.me}/verify", {"run": run_id})

    labels = {"self": "0" * 8, "peer": "1" * 8}
    for code, call in (
        ("not_found", start(a, gid, "ac:v0:nobody")),
        ("not_found", start(a, gid, b.me, instance="0" * 16)),
        ("bad_request", start(a, gid, b.me, instance="XYZ")),
        ("bad_request", start(a, gid, a.me)),
        ("not_found", a.api("GET", f"/v0/groups/{gid}/sas/runs/nope")),
        ("not_found", act(a, gid, "nope", "peer-started")),
        ("not_found", act(a, gid, "nope", "cancel")),
        ("bad_request", act(a, gid, "nope", "labels", {"self": "nope", "peer": "x" * 8})),
        ("not_found", act(a, gid, "nope", "labels", labels)),
        ("not_found", same("nope")),
    ):
        await refused(code, call)
    run_id = await sent_out(a, gid, b)
    await refused("not_done", act(a, gid, run_id, "labels", labels))
    await refused("not_done", same(run_id))
    # Cancelling an ended run changes nothing.
    assert (await act(a, gid, run_id, "cancel"))["reason"] == "cancelled"
    assert (await act(a, gid, run_id, "cancel"))["reason"] == "cancelled"


@pytest.mark.rust_pending(CRAFTED)
async def test_malformed_ceremony_messages_are_ignored(
    group: GroupFixture, rng: random.Random
) -> None:
    (a, m_node), gid = await group(2)
    m = Crafted(m_node, rng)
    run_id = await started(a, gid, m.me)
    epoch = a.epoch(gid)
    for body in (
        {"commitment": "é" * 43, "epoch": epoch, "peer": a.me},  # not ASCII
        {"commitment": "!!" * 21, "epoch": epoch, "peer": a.me},  # not base64url
        {"commitment": b64(rng.randbytes(31)), "epoch": epoch, "peer": a.me},  # 31 bytes
        {"commitment": b64(rng.randbytes(32)), "epoch": epoch, "peer": "ac:v0:x"},
        {"commitment": b64(rng.randbytes(32)), "epoch": epoch + 1, "peer": a.me},
        {"commitment": b64(rng.randbytes(32)), "epoch": True, "peer": a.me},
    ):
        m.send(gid, SAS_COMMIT, body, [a.me])
    m.send(gid, SAS_COMMIT, {"commitment": b64(rng.randbytes(32)), "epoch": epoch}, [a.me])
    m.send(gid, SAS_CANCEL, {"commitment": b64(rng.randbytes(32)), "epoch": epoch}, [m.me])
    m.send(gid, SAS_REVEAL, {"answers": "x", "epoch": epoch, "nonce": "y"}, [a.me])
    await m_node.idle()
    await a.wait(lambda: not a.daemon.status()["inbox_pending"])
    assert view(a, gid, run_id)["state"] == "waiting"
    assert not a.daemon.sas._held


# -- a pending proposal (review 67 V-2) ------------------------------------------------------


async def last(node: Node, gid: str, run_id: str) -> dict[str, Any]:
    """The end of a command's runs: the last run, once it ended."""
    seen = await ended(node, gid, run_id)
    while seen.get("next"):
        seen = await ended(node, gid, str(seen["next"]))
    return seen


def run_ended(node: Node, gid: str, run_id: str) -> bool:
    """Whether the last of a command's runs ended."""
    seen = view(node, gid, run_id)
    while seen.get("next"):
        seen = view(node, gid, str(seen["next"]))
    return seen["state"] in ENDED


async def until_epoch_after(node: Node, gid: str, epoch: int, advance: Advance) -> None:
    for _ in range(30):
        if node.epoch(gid) > epoch:
            return
        await advance(10)
    await node.wait(lambda: node.epoch(gid) > epoch)


async def test_a_pending_proposal_holds_a_run_until_it_is_committed(
    group: GroupFixture, advance: Advance, partition: Callable[[Node], Awaitable[None]]
) -> None:
    """Probe P7: while a proposal is pending, MLS seals no application
    message. The lowest leaf stays away, as a member that never commits
    would, and c proposes its leave; b and d start a run with each other.
    The runs wait as for a pending commit, and go on once the next leaf
    commits the leave: no `send_failed`, no warning."""
    (a, b, c, d), gid = await group(4)
    await partition(a)
    await c.leave(gid)
    for n in (b, d):
        await n.wait(lambda n=n: bool((n.group_info(gid) or {})["pending_leaves"]))
    epoch = b.epoch(gid)
    rb = str((await b.sas_start(gid, d.me))["run"])
    rd = str((await d.sas_start(gid, b.me))["run"])
    await b.idle()
    await d.idle()
    assert view(b, gid, rb)["state"] == view(d, gid, rd)["state"] == "starting"
    await until_epoch_after(b, gid, epoch, advance)
    # A run that found the commit still pending looks again a second later.
    await advance_until(
        advance, 1, lambda: all(run_ended(n, gid, run) for n, run in ((b, rb), (d, rd)))
    )
    seen_b, seen_d = await last(b, gid, rb), await last(d, gid, rd)
    assert seen_b["state"] == seen_d["state"] == "done"
    assert seen_b["sas"] == seen_d["sas"]
    assert seen_b["warnings"] == seen_d["warnings"] == 0
    for n in (b, d):
        told = n.human_events(gid, "sas_aborted")
        assert not [x for x in told if x["reason"] == "send_failed"]


@pytest.mark.rust_pending(CRAFTED)
async def test_a_reveal_held_by_a_pending_proposal_is_no_warning(
    group: GroupFixture,
    rng: random.Random,
    advance: Advance,
    partition: Callable[[Node], Awaitable[None]],
) -> None:
    """Probe P8: a pairs, and a leave proposal arrives before a's reveal is
    sealed (the relay's `accepted` for a's commitment held back meanwhile;
    the lowest leaf away, so the leave waits). A reveal counts once it is
    sealed: this one never was, so a's nonce never left. The run aborts
    `proposal_pending`, with no warning, and starts again, waiting for the
    commit."""
    (x, a, m_node, c), gid = await group(4)
    await partition(x)
    m = Crafted(m_node, rng)
    proxy = a.proxy
    state: dict[str, Any] = {"msg_id": None, "release": False}
    held: list[dict[str, Any]] = []

    def client(frame: dict[str, Any]) -> list[dict[str, Any]]:
        env = frame.get("env") or {}
        if (
            state["msg_id"] is None
            and frame.get("t") == "send"
            and env.get("kind") == "application"
        ):
            state["msg_id"] = env["msg_id"]
        return [frame]

    def server(frame: dict[str, Any]) -> list[dict[str, Any]]:
        ours = frame.get("t") == "accepted" and frame.get("msg_id") == state["msg_id"]
        if ours and not state["release"]:
            held.append(frame)
            return []
        return [frame]

    proxy.client_filters.append(client)
    proxy.server_filters.append(server)
    run_id = a.daemon.sas_start(gid, m.me)["run"]
    await a.wait(lambda: bool(held))
    m.commit(gid, a.me, m.nonce())
    await a.wait(lambda: run(a, run_id).paired is not None)
    await c.daemon.leave(gid)
    await a.wait(lambda: a.daemon.client.has_pending_proposals(unb64(gid)))
    epoch = a.epoch(gid)
    state["release"] = True
    await proxy.inject(held[0])
    seen = await ended(a, gid, run_id)
    assert (seen["reason"], seen["warning"]) == ("proposal_pending", False)
    assert not run(a, run_id).revealed
    assert a.daemon.store.sas_warnings(gid, m.me) == (0, [])
    nxt = str(seen["next"])
    assert view(a, gid, nxt)["state"] == "starting"  # waits for the commit
    await until_epoch_after(a, gid, epoch, advance)
    await a.wait(lambda: run(a, nxt).commit_accepted)
    assert run(a, nxt).epoch == epoch + 1
