"""SPEC §11: when the human says the codes differ, the instance leaves the
group and raises ``sas_mismatch``. Human-only, like verification."""

from __future__ import annotations

import asyncio
import shutil
from collections.abc import Awaitable, Callable
from typing import Any, override

import pytest

import agentconnect_core as ac
from agentconnect.adapter import Delivery, DeliveryResult, GroupView, RecordingAdapter, Sender
from agentconnect.deliveries import LEASE_SECS, DeliveryQueue
from agentconnect.relay import unb64
from agentconnect.runtime.engine import TRANSFER_TIMEOUT_SECS, DaemonError
from agentconnect_harness.cluster import Cluster, Node, advance_until, core_of
from agentconnect_harness.proxy import RelayProxy
from agentconnect_harness.rust_node import ApiCallError, RustNode

GroupFixture = Callable[..., Awaitable[tuple[list[Node], str]]]
Proxy = Callable[[Node], RelayProxy]

pytestmark = pytest.mark.rust_wired


def _info(node: Node, gid: str) -> dict[str, Any]:
    """The group as ``node`` holds it, or an empty one."""
    return node.group_info(gid) or {"status": None, "members": [], "policy": {}}


def _members(node: Node, gid: str) -> set[str]:
    return {m["identity"] for m in _info(node, gid)["members"]}


async def _make_admin(cluster: Cluster, owned: Node, member: Node, gid: str) -> None:
    epoch = owned.epoch(gid)
    assert await owned.set_role(gid, member.me, "admin") == "committing"
    await cluster.settle(gid, epoch + 1)


async def test_a_mismatch_leaves_and_alerts(
    cluster: Cluster, group: GroupFixture, malicious_relay: Proxy
) -> None:
    (a, _b, c), gid = await group(3)
    await _make_admin(cluster, a, c, gid)  # c's human may commit
    # A fork: c's next commit reaches only c, so c's code differs.
    malicious_relay(c).fork_own_commits()
    assert await c.change_policy(gid, {"floor": "moderated"}) == "committing"
    await c.wait(lambda: c.epoch(gid) == a.epoch(gid) + 1)
    assert c.state(gid) != a.state(gid)
    epoch = c.epoch(gid)
    # "Differ" is always accepted (SPEC 11.5), for an unknown run too.
    assert await c.sas_mismatch(gid, "no-such-run") == {"status": "left"}
    await c.wait(lambda: bool(c.adapter.of_type("sas_mismatch")))
    (alert,) = c.adapter.of_type("sas_mismatch")
    assert alert.data == {"epoch": epoch, "run": "no-such-run"}
    assert _info(c, gid)["status"] == "left"
    assert _info(c, gid)["out_of_sync_reason"] == "sas_mismatch"
    with pytest.raises((DaemonError, ApiCallError)):
        await c.send(gid, {"text": "gone"})


async def test_a_non_owner_mismatch_removes_its_leaf(cluster: Cluster, group: GroupFixture) -> None:
    (a, b, _c), gid = await group(3)
    assert await b.sas_mismatch(gid) == {"status": "left"}
    # The leave proposal went out; the remaining members commit it from
    # their group timer, on the test clock.
    await advance_until(cluster.advance, 1, lambda: b.me not in _members(a, gid))
    assert _info(b, gid)["status"] == "left"


def owner(node: Node, gid: str) -> str | None:
    info = node.group_info(gid)
    return None if info is None else str(info["policy"].get("owner"))


async def test_the_owner_hands_over_then_deletes(cluster: Cluster, group: GroupFixture) -> None:
    (a, b, c), gid = await group(3)
    assert await a.sas_mismatch(gid) == {"status": "left"}
    assert _info(a, gid)["status"] == "left"
    await a.wait(lambda: bool(a.adapter.of_type("sas_mismatch")))
    (alert,) = a.adapter.of_type("sas_mismatch")
    # b has the lowest leaf after a (no admins): it is the new owner.
    assert alert.data["transfer"] == {"new_owner": b.me, "confirmed": True}
    for n in (b, c):
        await n.wait(lambda n=n: owner(n, gid) == b.me)
    # No longer the owner, the old leaf is removed under the normal rules
    # (here through the leave proposal it sent after the transfer).
    for n in (b, c):
        await advance_until(cluster.advance, 1, lambda n=n: a.me not in _members(n, gid))
    assert _info(b, gid)["status"] == _info(c, gid)["status"] == "active"


async def test_the_owner_hands_over_to_an_admin_first(
    cluster: Cluster, group: GroupFixture
) -> None:
    # b has the lower leaf, but c is an admin: an admin takes over first.
    (a, b, c), gid = await group(3)
    await _make_admin(cluster, a, c, gid)
    assert await a.sas_mismatch(gid) == {"status": "left"}
    await a.wait(lambda: bool(a.adapter.of_type("sas_mismatch")))
    (alert,) = a.adapter.of_type("sas_mismatch")
    assert alert.data["transfer"] == {"new_owner": c.me, "confirmed": True}
    for n in (b, c):
        await n.wait(lambda n=n: owner(n, gid) == c.me)


async def test_an_unconfirmed_transfer_still_deletes(
    cluster: Cluster, group: GroupFixture, malicious_relay: Proxy
) -> None:
    (a, b), gid = await group(2)

    def swallow(frame: dict[str, Any]) -> list[dict[str, Any]]:
        env = frame.get("env") or {}
        return [] if frame.get("t") == "send" and env.get("kind") == "commit" else [frame]

    malicious_relay(a).client_filters.append(swallow)
    task = asyncio.ensure_future(a.sas_mismatch(gid))
    # The transfer's wait runs on the test clock.
    for _ in range(10):
        await cluster.advance(TRANSFER_TIMEOUT_SECS)
        await asyncio.wait([task], timeout=0.5)
        if task.done():
            break
    assert await task == {"status": "left"}
    assert _info(a, gid)["status"] == "left"
    await a.wait(lambda: bool(a.adapter.of_type("sas_mismatch")))
    (alert,) = a.adapter.of_type("sas_mismatch")
    assert alert.data["transfer"] == {"new_owner": b.me, "confirmed": False}
    # Nothing reached b: the group stays as it was there.
    assert owner(b, gid) == a.me
    # An owner's last instance can't leave: no leave is tried, nothing is kept.
    assert _info(a, gid).get("mismatch_leave") is None
    await a.stop()
    with pytest.raises(ac.AgentConnectError):
        core_of(a).epoch(unb64(gid))


async def _nothing_passes(a: Node, b: Node, gid: str, other: str, text: str) -> None:
    """Neither ``b``'s message in ``gid`` reaches ``a``'s agent, nor may the
    agent send there. ``b``'s next message in another group shows that ``a``
    has handled the first one."""
    await b.send(gid, {"text": text})
    await b.idle()
    before = len(a.adapter.texts(other))
    await b.send(other, {"text": text})
    await a.wait_texts(other, before + 1)
    assert a.adapter.texts(gid) == []
    with pytest.raises(ApiCallError) as refused:
        await a.api("POST", f"/v0/groups/{gid}/messages", {"body": {"text": "x"}}, scope="agent")
    assert refused.value.body["code"] == "not_found"


def _reported(a: Node, gid: str, cut: str) -> asyncio.Future[Any]:
    """The human's mismatch under way: a call in the process, or a request
    over the node's socket."""
    path = f"/v0/groups/{gid}/sas/mismatch"
    if cut != "call":
        return asyncio.ensure_future(a.api("POST", path, {}))
    if not isinstance(a, RustNode):
        return asyncio.ensure_future(a.sas_mismatch(gid))
    native, token = a.native, a.token()
    assert native is not None
    return asyncio.ensure_future(
        asyncio.to_thread(
            lambda: native.call("POST", path, token=token, restricted_socket=False, body=b"{}")
        )
    )


@pytest.mark.parametrize("cut", ["socket", "call", "crash"])
async def test_a_mismatch_holds_when_its_hand_over_is_cut_off(
    cluster: Cluster, malicious_relay: Proxy, cut: str
) -> None:
    """The relay never answers the owner's hand-over, and the node stops
    (the request came over the socket, or was a call in the process) or
    crashes meanwhile. The mismatch was recorded before the wait: nothing
    passes from then on, and after a restart the group is left, the human
    told once and the agent still cut off."""
    a = await cluster.node("a", serve_api=True)
    b = await cluster.node("b")
    gid = await a.create_group("Suspect", "")
    other = await a.create_group("Other", "")
    await a.idle()
    for group in (gid, other):
        await cluster.invite(a, b, group)
    held = asyncio.Event()

    def hold(frame: dict[str, Any]) -> list[dict[str, Any]]:
        env = frame.get("env") or {}
        if frame.get("t") == "send" and env.get("kind") == "commit":
            held.set()
            return []
        return [frame]

    malicious_relay(a).client_filters.append(hold)
    request = _reported(a, gid, cut)
    await asyncio.wait_for(held.wait(), 10)
    info = _info(a, gid)
    assert (info["status"], info["out_of_sync_reason"]) == ("left", "sas_mismatch")
    await _nothing_passes(a, b, gid, other, "during")

    data = a.data_dir if isinstance(a, RustNode) else a.config.data_dir
    crashed = cluster.tmp / "crashed"
    if cut == "crash":  # what a crash now would leave on disk
        # Its socket lies there too when the path is short enough for one.
        no_socket = shutil.ignore_patterns("*.sock")
        await asyncio.to_thread(shutil.copytree, data, crashed, ignore=no_socket)
    if isinstance(a, RustNode):
        # The clock stands still, so the wait doesn't run out first: a request
        # over the socket is dropped after the server's own 5 s, in real time.
        await a.stop()
    else:
        # A Python host's stop lets the request finish: its wait runs on the
        # test clock.
        stopping = asyncio.ensure_future(a.stop())
        await advance_until(cluster.advance, TRANSFER_TIMEOUT_SECS, stopping.done)
        await stopping
    (answer,) = await asyncio.gather(request, return_exceptions=True)
    if cut == "call" and isinstance(a, RustNode):
        assert isinstance(answer, ac.CallInterruptedError), "dropped where it waited"
    if cut == "crash":
        await asyncio.to_thread(shutil.rmtree, data)
        await asyncio.to_thread(shutil.move, crashed, data)
    malicious_relay(a).client_filters.clear()
    await a.start()

    info = _info(a, gid)
    assert (info["status"], info["out_of_sync_reason"]) == ("left", "sas_mismatch")
    await _nothing_passes(a, b, gid, other, "after")
    events = await a.api("GET", "/v0/events?after=0")
    alerts = [e["data"] for e in events["events"] if e["type"] == "sas_mismatch"]
    assert [d["transfer"] for d in alerts] == [{"new_owner": b.me, "confirmed": False}]


@pytest.mark.parametrize("ends", ["wait", "restart"])
async def test_a_rejoin_during_the_hand_over_still_raises_the_alert(
    cluster: Cluster, malicious_relay: Proxy, ends: str
) -> None:
    """The hand-over reached the group and the relay's answer is late. The
    new owner removes this instance and invites it again, and it rejoins
    while it still waits: the alert is raised once, and neither the wait's
    end nor a restart before it touches the new membership."""
    a = await cluster.node("a", serve_api=True)
    b, gid = await _pair(cluster, a, owns=False)
    # b made the group: a rust node doesn't rejoin one it made itself.
    b.daemon.transfer_ownership(gid, a.me)
    await a.wait(lambda: owner(a, gid) == a.me)
    await b.idle()
    sent: set[str] = set()

    def note(frame: dict[str, Any]) -> list[dict[str, Any]]:
        env = frame.get("env") or {}
        if frame.get("t") == "send" and env.get("kind") == "commit":
            sent.add(env["msg_id"])
        return [frame]

    def late(frame: dict[str, Any]) -> list[dict[str, Any]]:
        return [] if frame.get("msg_id") in sent else [frame]

    malicious_relay(a).client_filters.append(note)
    malicious_relay(a).server_filters.append(late)
    request = asyncio.ensure_future(a.api("POST", f"/v0/groups/{gid}/sas/mismatch", {}))
    await b.wait(lambda: owner(b, gid) == b.me)
    assert _info(a, gid)["status"] == "left"
    b.daemon.remove_member(gid, a.me)
    await b.wait(lambda: _members(b, gid) == {b.me})
    invite = await b.create_invite(gid)
    await a.api("POST", "/v0/invites/accept", {"url": invite["url"], "rejoin": gid})
    await a.wait(lambda: _info(a, gid)["status"] == "active")
    assert not request.done(), "the hand-over still waits"

    async def alerts() -> list[Any]:
        events = await a.api("GET", "/v0/events?after=0")
        return [e["data"]["transfer"] for e in events["events"] if e["type"] == "sas_mismatch"]

    told = [{"new_owner": b.me, "confirmed": False}]
    assert await alerts() == told
    if ends == "wait":
        await advance_until(cluster.advance, TRANSFER_TIMEOUT_SECS, request.done)
        assert await request == {"status": "left"}
    else:
        stopping = asyncio.ensure_future(a.stop())
        if not isinstance(a, RustNode):  # its stop lets the request finish
            await advance_until(cluster.advance, TRANSFER_TIMEOUT_SECS, stopping.done)
        await stopping
        await asyncio.gather(request, return_exceptions=True)
        await a.start()
    assert await alerts() == told, "once"
    info = _info(a, gid)
    assert (info["status"], info["out_of_sync"]) == ("active", False)
    await b.send(gid, {"text": "welcome back"}, to=[a.me])
    assert (await a.wait_texts(gid, 1))[-1] == "welcome back"
    await a.send(gid, {"text": "thanks"}, to=[b.me])
    assert await b.wait_texts(gid, 1) == ["thanks"]


async def _pair(cluster: Cluster, a: Node, *, owns: bool) -> tuple[Node, str]:
    """``a`` and its peer in a group ``a`` owns, or the peer does."""
    b = await cluster.node("b", host="daemon")
    owner, other = (a, b) if owns else (b, a)
    gid = await owner.create_group("Suspect", "")
    await owner.idle()
    await cluster.invite(owner, other, gid)
    return b, gid


def _handled(a: Node, b: Node, msg_id: str, state: str = "done") -> Callable[[], bool]:
    def check() -> bool:
        return a.inbox_state(b.daemon.mailbox, msg_id) == state

    return check


async def _take(node: Node, queue: Any) -> tuple[Any, list[int]]:
    """What a session's take gets now: its lease and the messages' ids."""
    if isinstance(node, RustNode):
        lease, items, _more = (await queue.take(wait_secs=0.0)).claim()
        return lease, [i for i, _ in items]
    batch = await queue.take()
    return batch.lease, [t.delivery_id for t in batch.items]


async def _with_a_queue(cluster: Cluster) -> Node:
    """A node whose agent pulls from the delivery queue, itself: nothing in
    the harness takes from it."""
    if cluster.host == "rust":
        a = await cluster.node("a", serve_api=True)
        assert isinstance(a, RustNode)
        return a
    return await cluster.node(
        "a",
        serve_api=True,
        default_adapter="mcp",
        make_adapters=lambda _cfg, clock: [DeliveryQueue(clock)],
    )


def _queue_of(a: Node) -> Any:
    if isinstance(a, RustNode):
        assert a.native is not None
        assert a._recording is not None
        a._recording.cancel()
        return a.native.delivery_queue()
    return a.daemon.adapters["mcp"]


@pytest.mark.parametrize("owns", [True, False], ids=["owner", "member"])
async def test_nothing_queued_before_a_mismatch_can_be_taken_after_it(
    cluster: Cluster, *, owns: bool
) -> None:
    """The agent's session holds one message and another is queued. After
    the mismatch neither is offered again, not when the lease runs out nor
    after a restart, and the held one can't be acknowledged."""
    a = await _with_a_queue(cluster)
    b, gid = await _pair(cluster, a, owns=owns)
    queue = _queue_of(a)
    first = b.daemon.send_message(gid, {"text": "leased"})
    await a.wait(_handled(a, b, first))
    lease, held = await _take(a, queue)
    assert lease is not None
    assert len(held) == 1
    second = b.daemon.send_message(gid, {"text": "queued"})
    await a.wait(_handled(a, b, second))
    assert await a.api("POST", f"/v0/groups/{gid}/sas/mismatch", {}) == {"status": "left"}
    assert (await _take(a, queue))[1] == []
    assert not queue.ack(lease, held)
    await cluster.advance(LEASE_SECS + 1)
    assert (await _take(a, queue))[1] == []
    audit = (await a.api("GET", f"/v0/audit?group={gid}&after=0"))["audit"]
    dropped = {(r["msg_id"], r["sender"]) for r in audit if r["reason"] == "sas_mismatch"}
    assert dropped == {(first, b.me), (second, b.me)}
    await a.restart()
    assert (await _take(a, _queue_of(a)))[1] == []
    # On the rust host the harness's recorder may have taken first.
    assert a.adapter.texts(gid) == []


async def test_an_ordinary_leave_keeps_what_was_queued(cluster: Cluster) -> None:
    a = await _with_a_queue(cluster)
    b, gid = await _pair(cluster, a, owns=False)
    queue = _queue_of(a)
    msg_id = b.daemon.send_message(gid, {"text": "before the leave"})
    await a.wait(_handled(a, b, msg_id))
    await a.leave(gid)
    lease, held = await _take(a, queue)
    assert len(held) == 1
    assert queue.ack(lease, held) == held


@pytest.mark.hosts("daemon")
async def test_nothing_the_store_keeps_for_the_agent_outlasts_a_mismatch(
    cluster: Cluster,
) -> None:
    """From a former member too, and for an adapter that isn't registered
    now. A delivery that can't be read is dropped and doesn't fail the
    mismatch; another group's messages and the group's own events stay.
    (The node's counterpart is a unit test of the runtime crate.)"""
    a = await cluster.node("a", serve_api=True)
    _b, gid = await _pair(cluster, a, owns=True)
    store, former = a.daemon.store, "ac:v0:former"

    def message(group: str, msg_id: str) -> dict[str, Any]:
        sender = {"identity": former, "instance_id": "00"}
        return {"event": "message", "msg_id": msg_id, "sender": sender, "group": {"id": group}}

    # One step, so no delivery worker sees the rows before the mismatch.
    store.record_inbox("m", "x-bad", gid, "pending", 0, delivery={"sender": {}})
    for group, tag in ((gid, "x"), ("another", "y")):
        store.adapter_event_add("not-registered", tag, message(group, f"{tag}-queued"))
        for audience in ("agent", "restricted"):
            feed = message(group, f"{tag}-{audience}")
            store.feed_add(f"{tag}-{audience}", group, feed, 0, audience=audience)
    store.feed_add("x-event", gid, {"event": "joined"}, 0)
    with store.tx():
        a.daemon.drop_waiting(gid, "sas_mismatch")
    assert store.inbox_state("m", "x-bad") == "dropped"
    assert [p["msg_id"] for p in store.kept_withdraw("another", former)] == [
        "y-queued",
        "y-agent",
        "y-restricted",
    ]
    assert store.kept_withdraw(gid, former) == []
    assert "x-event" in str(store._all("SELECT key FROM feed WHERE group_id = ?", gid)[0][0])
    audit = [(r["msg_id"], r["reason"]) for r in store.audit(gid) if r["sender"] in ("", former)]
    assert audit == [
        ("x-bad", "unreadable_delivery"),
        ("x-queued", "sas_mismatch"),
        ("x-agent", "sas_mismatch"),
        ("x-restricted", "sas_mismatch"),
    ]


async def test_a_message_held_for_approval_cant_be_approved_after_a_mismatch(
    cluster: Cluster,
) -> None:
    """Its approval is refused, after a restart as well."""
    a = await cluster.node("a", serve_api=True)
    b, gid = await _pair(cluster, a, owns=True)
    changes = {"set": {"require_approval": "inbound"}}
    await a.api("POST", f"/v0/groups/{gid}/safety", changes)
    msg_id = b.daemon.send_message(gid, {"text": "suspect"})
    await a.wait(_handled(a, b, msg_id, "held"))
    (item,) = (await a.api("GET", "/v0/approvals"))["messages"]
    await a.api("POST", f"/v0/groups/{gid}/sas/mismatch", {})
    for restarted in (False, True):
        if restarted:
            await a.restart()
        with pytest.raises(ApiCallError) as refused:
            await a.api("POST", f"/v0/approvals/messages/{item['hold_id']}/approve")
        assert refused.value.status in (404, 409)
        assert a.adapter.texts(gid) == []


class _Later(RecordingAdapter):
    """Its agent isn't ready: each message is to be tried again."""

    ready = False
    given: Delivery | None = None

    @override
    async def deliver(
        self, group: GroupView, sender: Sender, to: list[str], inner: Delivery
    ) -> DeliveryResult:
        if inner.kind != "a2a.message":
            return DeliveryResult.ACK
        self.given = inner
        if not self.ready:
            return DeliveryResult.RETRY
        return await super().deliver(group, sender, to, inner)


async def test_a_delivery_an_adapter_put_off_isnt_made_after_a_mismatch(cluster: Cluster) -> None:
    later = _Later("later")
    if cluster.host == "rust":
        a = await cluster.node("a", serve_api=True, python_adapter=later)
    else:
        a = await cluster.node(
            "a", serve_api=True, default_adapter=later.name, make_adapters=lambda *_: [later]
        )
    b, gid = await _pair(cluster, a, owns=True)
    await b.send(gid, {"text": "suspect"})
    await a.wait(lambda: later.given is not None)
    await a.api("POST", f"/v0/groups/{gid}/sas/mismatch", {})
    later.ready = True
    if not isinstance(a, RustNode):
        # What an adapter that waits before it hands over asks.
        assert later.given is not None
        assert not a.daemon._deliverable(later.given)
    await cluster.advance(600)  # past any backoff
    # An event still being handed over as the clock moved has timed out, and
    # the ones after it wait for its backoff: the clock moves on until then.
    try:
        await advance_until(cluster.advance, 60, lambda: bool(later.of_type("sas_mismatch")))
    except TimeoutError:
        arrived = [e.type for e in later.events]
        pytest.fail(f"no sas_mismatch event reached the adapter, which got {arrived}")
    assert later.texts(gid) == []
    await a.restart()
    await cluster.advance(600)
    assert later.texts(gid) == []


async def test_a_sole_owner_just_deletes(cluster: Cluster) -> None:
    a = await cluster.node("solo")
    gid = await a.create_group("Alone", "")
    await a.idle()
    assert await a.sas_mismatch(gid) == {"status": "left"}
    assert _info(a, gid)["status"] == "left"
    await a.wait(lambda: bool(a.adapter.of_type("sas_mismatch")))
    (alert,) = a.adapter.of_type("sas_mismatch")
    assert "transfer" not in alert.data


# The route is called with each token over the node's own socket.
async def test_the_api_operation_is_human_only(cluster: Cluster) -> None:
    a = await cluster.node("a", serve_api=True)
    b = await cluster.node("b")
    gid = await a.create_group("Harness", "Exercise the daemon")
    await a.idle()
    await cluster.invite(a, b, gid)
    path = f"/v0/groups/{gid}/sas/mismatch"
    with pytest.raises(ApiCallError) as refused:
        await a.api("POST", path, {}, scope="agent")
    assert (refused.value.status, refused.value.body["code"]) == (403, "human_only")
    # Never refused for its body: an old `epoch` is ignored (SPEC 11.5).
    assert await a.api("POST", path, {"epoch": "1"}) == {"status": "left"}
