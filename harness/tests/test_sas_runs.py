"""SAS runs (SPEC 11.3, 11.5, 11.7) between real daemons on the real relay.

A malicious member is a node whose ceremony messages the test writes itself
(:class:`Crafted`): sealed by its own core, so the receivers authenticate
them as that member's, exactly as an attacker's would be.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from typing import Any

import pytest

from agentconnect_harness.cluster import (
    WAIT,
    Cluster,
    Held,
    Node,
    advance_until,
    compare,
    unpaired,
    verify,
)
from agentconnect_harness.limits import (
    SAS_CANCEL,
    SAS_COMMIT,
    SAS_ENDED_KEEP_SECS,
    SAS_EVENTS,
    SAS_PAIR,
    SAS_REVEAL,
    SAS_RUN_TIMEOUT_SECS,
    SAS_SAME_WINDOW_SECS,
    SAS_UNPAIRED_NOTICE_SECS,
)
from agentconnect_harness.proxy import RelayProxy
from agentconnect_harness.rust_node import ApiCallError

from .test_freshness import ran

GroupFixture = Callable[..., Awaitable[tuple[list[Node], str]]]
Advance = Callable[[float], Awaitable[None]]
Proxy = Callable[[Node], RelayProxy]
ENDED = ("done", "aborted")
#: The kinds of a run's messages.
SAS_KINDS = {SAS_COMMIT, SAS_PAIR, SAS_REVEAL, SAS_CANCEL}


async def moved_on(nodes: list[Node], gid: str, epoch: int) -> None:
    """Wait until every node is past ``epoch``."""
    await nodes[0].wait(lambda: all(n.epoch(gid) > epoch for n in nodes))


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
    return {m["identity"] for m in info["members"] if m["verified"] and not m["self"]}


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


# -- the messages themselves ---------------------------------------------------------------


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
    (a, b, c), gid = await cluster.group(3)
    run_a, _ = await compare(a, b, gid)
    path = f"/v0/groups/{gid}/members/{c.me}/verify"
    await refused("bad_request", a.api("POST", path, {"run": run_a["run"]}))
    assert verified(a, gid) == set()
    await a.mark_verified(gid, b.me, run_a["run"])  # still answerable
    assert verified(a, gid) == {b.me}


async def test_same_within_600_s_also_after_an_epoch_change(
    cluster: Cluster, advance: Advance
) -> None:
    (a, b, c), gid = await cluster.group(3)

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


async def test_an_unpaired_run_reports_a_possible_fork(cluster: Cluster, advance: Advance) -> None:
    (a, b), gid = await cluster.group(2)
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
    (a, b), gid = await cluster.group(2)
    a_id = instances(a, gid, a.me)[0]
    (b_id,) = instances(a, gid, b.me)
    a2 = await cluster.node(identity_of=a)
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


# -- interaction with the instance's own sends ------------------------------------------------


async def test_an_error_for_the_commitment_ends_the_run(
    group: GroupFixture, malicious_relay: Proxy
) -> None:
    (a, b), gid = await group(2)
    malicious_relay(a).fail_next("send", "bad_request", kind="application")
    run_id = (await a.sas_start(gid, b.me))["run"]
    seen = await ended(a, gid, run_id)
    assert (seen["reason"], seen["warning"]) == ("send_failed", False)
    assert "unpaired_text" in seen  # it never paired


# -- human-only by type --------------------------------------------------------------------------


async def test_agents_never_see_a_run_or_a_code(cluster: Cluster) -> None:
    (a, b), gid = await cluster.group(2)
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


# -- review 67 regressions -----------------------------------------------------------------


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
    (a, b), gid = await cluster.group(2)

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


async def test_a_run_started_after_a_cancel_waits_and_then_finishes(group: GroupFixture) -> None:
    """b starts before a's cancel arrives, so it pairs with what a gave up,
    and the cancel ends its run. Its own commitment ends with it: a's next
    run waits for b to start again instead of pairing with it, and then both
    show the same code, with no warning."""
    (a, b), gid = await group(2)
    run_a = await sent_out(a, gid, b)
    held = Held(b)
    await act(a, gid, run_a, "cancel")
    await a.idle()
    run_b = str((await start(b, gid, a.me))["run"])
    assert view(b, gid, run_b)["state"] == "exchanging"
    # The cancel reached the relay first. b handles it before it hears that
    # its own commitment was taken, so its reveal isn't queued yet.
    await b.wait(lambda: held.answered("accepted"))
    while held.frames[0].get("t") != "accepted":
        await b.proxy.inject(held.frames.pop(0))
    gone = await ended(b, gid, run_b)
    assert (gone["reason"], gone["warning"]) == ("peer_cancelled", False)
    await held.release()
    await b.idle()
    await b.send(gid, {"text": "sent after what the run sent"})
    await a.wait_texts(gid, 1)
    run_a = await sent_out(a, gid, b)
    assert view(a, gid, run_a)["state"] == "waiting"
    run_b = str((await start(b, gid, a.me))["run"])
    seen = [await ended(n, gid, r) for n, r in ((a, run_a), (b, run_b))]
    assert [(v["state"], v["reason"], v["warnings"]) for v in seen] == [("done", None, 0)] * 2
    assert seen[0]["sas"] == seen[1]["sas"]


async def test_a_cancel_after_the_relay_took_the_answer_warns_nobody(
    group: GroupFixture,
) -> None:
    """b starts before a's cancel arrives, and the relay has taken b's
    commitment by the time b handles the cancel. b has revealed nothing: a's
    run never said that it is paired with b's commitment. So neither side is
    warned, and started again they show the same code."""
    (a, b), gid = await group(2)
    run_a = await sent_out(a, gid, b)
    held = Held(b)
    await act(a, gid, run_a, "cancel")
    await a.idle()
    run_b = str((await start(b, gid, a.me))["run"])
    await b.wait(lambda: held.answered("accepted"))
    accepted = [f for f in held.frames if f.get("t") == "accepted"]
    held.frames[:] = [f for f in held.frames if f.get("t") != "accepted"]
    for frame in accepted:
        await b.proxy.inject(frame)
    await b.idle()
    assert view(b, gid, run_b)["state"] == "exchanging"
    await held.release()
    gone = await ended(b, gid, run_b)
    assert (gone["reason"], gone["warning"], gone["warnings"]) == ("peer_cancelled", False, 0)
    await b.idle()
    await b.send(gid, {"text": "sent after what the run sent"})
    await a.wait_texts(gid, 1)
    run_a = await sent_out(a, gid, b)
    run_b = str((await start(b, gid, a.me))["run"])
    seen = [await ended(n, gid, r) for n, r in ((a, run_a), (b, run_b))]
    assert [(v["state"], v["reason"], v["warnings"]) for v in seen] == [("done", None, 0)] * 2
    assert seen[0]["sas"] == seen[1]["sas"]


@pytest.mark.parametrize("then", ["b starts", "a cancels, b starts", "a cancels and starts"])
async def test_a_cancel_and_a_new_start_at_once_warn_nobody(group: GroupFixture, then: str) -> None:
    """a gives up and starts again while b starts, so b answers a run that is
    over. a's new run doesn't take that answer for its own and waits, and
    whatever the humans do next, both get the same code with no warning."""
    (a, b), gid = await group(2)
    run_a = await sent_out(a, gid, b)
    held = Held(b)
    await act(a, gid, run_a, "cancel")
    run_a = str((await start(a, gid, b.me))["run"])
    await a.idle()
    run_b = str((await start(b, gid, a.me))["run"])
    await b.wait(lambda: held.answered("accepted"))
    await held.release()
    gone = await ended(b, gid, run_b)
    assert (gone["reason"], gone["warning"], gone["warnings"]) == ("peer_cancelled", False, 0)
    await b.idle()
    await b.send(gid, {"text": "sent after what the run sent"})
    await a.wait_texts(gid, 1)
    assert view(a, gid, run_a)["state"] == "waiting"
    if then != "b starts":
        await act(a, gid, run_a, "cancel")
        await a.idle()
        await a.send(gid, {"text": "sent after the cancel"})
        await b.wait_texts(gid, 1)
    if then == "a cancels and starts":
        run_a = await sent_out(a, gid, b)
    run_b = str((await start(b, gid, a.me))["run"])
    if then == "a cancels, b starts":
        run_a = str((await start(a, gid, b.me))["run"])
    seen = [await ended(n, gid, r) for n, r in ((a, run_a), (b, run_b))]
    assert [(v["state"], v["reason"], v["warnings"]) for v in seen] == [("done", None, 0)] * 2
    assert seen[0]["sas"] == seen[1]["sas"]


async def test_labels_of_crossed_replicas_or_of_a_fork(cluster: Cluster) -> None:
    """Finding 1, the daemon's half: labels that don't mirror count a
    warning. Replicas paired crosswise (both labels name instances in the
    local view) restart; anything else leaves as codes that differ."""
    (a, b), gid = await cluster.group(2)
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
    (a, b), gid = await cluster.group(2)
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
    except KeyError:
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
    (a, b), gid = await cluster.group(2)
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
    (a, b), gid = await cluster.group(2)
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
    (a, b), first = await cluster.group(2)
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
    (a, b, _c), gid = await cluster.group(3)
    run_id = str((await compare(a, b, gid))[0]["run"])
    await b.leave(gid)
    await a.wait(lambda: len((a.group_info(gid) or {})["members"]) == 2)
    out = await act(a, gid, run_id, "labels", {"self": "0" * 8, "peer": "f" * 8})
    assert (out["outcome"], out["status"]) == ("mismatch", "left")
    await a.wait(lambda: bool(a.human_events(gid, "sas_mismatch")))
    assert a.human_events(gid, "sas_mismatch")[-1]["run"] == run_id
    assert (a.group_info(gid) or {})["status"] == "left"


# -- the edges of the human API and of the message checks ----------------------------------


async def test_the_human_api_refuses_what_it_should(cluster: Cluster) -> None:
    (a, b), gid = await cluster.group(2)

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
