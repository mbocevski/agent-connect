"""SPEC §11: when the human says the codes differ, the instance leaves the
group and raises ``sas_mismatch``. Human-only, like verification."""

from __future__ import annotations

import asyncio
import shutil
from collections.abc import Awaitable, Callable
from typing import Any

import pytest

from agentconnect.runtime.engine import TRANSFER_TIMEOUT_SECS, DaemonError
from agentconnect_harness.cluster import Cluster, Node, advance_until, status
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


# The fork is shown by each member's view fingerprint.
@pytest.mark.rust_pending("a rust node's view fingerprint isn't readable yet")
async def test_a_mismatch_leaves_and_alerts(group: GroupFixture, malicious_relay: Proxy) -> None:
    (a, _b, c), gid = await group(3)
    # A fork: c's next commit reaches only c, so c's code differs.
    malicious_relay(c).fork_own_commits()
    c.daemon.update(gid)
    await c.wait(lambda: c.epoch(gid) == a.epoch(gid) + 1)
    assert c.state(gid) != a.state(gid)
    epoch = c.epoch(gid)
    # "Differ" is always accepted (SPEC 11.5), for an unknown run too.
    assert await c.daemon.sas_mismatch(gid, "no-such-run") == "left"
    await c.wait(lambda: bool(c.adapter.of_type("sas_mismatch")))
    (alert,) = c.adapter.of_type("sas_mismatch")
    assert alert.data == {"epoch": epoch, "run": "no-such-run"}
    assert "sas" not in alert.data
    assert status(c, gid) == "left"
    assert c.daemon.group_info(gid)["out_of_sync_reason"] == "sas_mismatch"
    with pytest.raises(DaemonError):
        c.daemon.send_message(gid, {"text": "gone"})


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


# The admin is named through a policy change.
@pytest.mark.rust_pending("the policy change needs a helper on both node kinds")
async def test_the_owner_hands_over_to_an_admin_first(group: GroupFixture) -> None:
    # b has the lower leaf, but c is an admin: an admin takes over first.
    (a, b, c), gid = await group(3)
    assert a.daemon.set_policy(gid, admins=[c.me]) == "committing"

    def admins(n: Node) -> list[str]:
        g = n.daemon.store.group(gid)
        return [] if g is None else list(g.policy.get("admins", []))

    for n in (a, b, c):
        await n.wait(lambda n=n: c.me in admins(n))
    assert await a.daemon.sas_mismatch(gid) == "left"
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
    path = f"/v0/groups/{gid}/sas/mismatch"
    request: asyncio.Future[Any]
    if cut == "call" and isinstance(a, RustNode):
        native = a.native
        assert native is not None
        request = asyncio.ensure_future(
            asyncio.to_thread(
                lambda: native.call(
                    "POST", path, token=a.token(), restricted_socket=False, body=b"{}"
                )
            )
        )
    elif cut == "call":
        request = asyncio.ensure_future(a.sas_mismatch(gid))
    else:
        request = asyncio.ensure_future(a.api("POST", path, {}))
    await asyncio.wait_for(held.wait(), 10)
    info = _info(a, gid)
    assert (info["status"], info["out_of_sync_reason"]) == ("left", "sas_mismatch")
    await _nothing_passes(a, b, gid, other, "during")

    data = a.data_dir if isinstance(a, RustNode) else a.config.data_dir
    crashed = cluster.tmp / "crashed"
    if cut == "crash":  # what a crash now would leave on disk
        await asyncio.to_thread(shutil.copytree, data, crashed)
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
    await asyncio.gather(request, return_exceptions=True)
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
