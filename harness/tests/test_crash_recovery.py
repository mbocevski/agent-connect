"""A node cut off around a step that changes a group's roles, its members or
its floor (ADR-004): after the restart the step is done, and the human and
the agent hear of it, once.

``crash`` cuts the node off at a failpoint, as a killed process is
(``test_crash_is_a_kill.py``); ``raise`` is a failure there the node retries.
Which events the agent heard before the crash is a race with the step: the
restart here always finds them untold (:func:`cut_off`)."""

from __future__ import annotations

import asyncio
import base64
from collections.abc import Awaitable, Callable
from typing import Any

import pytest

import agentconnect_core as ac
from agentconnect.adapter import Event
from agentconnect.keystore import FileKeystore
from agentconnect_harness.cluster import WAIT, Cluster, Node, converged, status
from agentconnect_harness.proxy import RelayProxy
from agentconnect_harness.rust_node import RustNode
from agentconnect_harness.twin import dump

pytestmark = [pytest.mark.rust_wired, pytest.mark.hosts("daemon", "rust")]

Advance = Callable[..., Awaitable[None]]
Proxy = Callable[[Node], RelayProxy]

LEAVE_TIMEOUT = 3600  # the lowest groups.leave_timeout_secs
#: The longest backoff a retried step waits out.
RETRY_SECS = 60


async def until(predicate: Callable[[], bool]) -> None:
    """Poll until ``predicate`` holds: a crashed node announces nothing."""

    async def loop() -> None:
        while not predicate():  # noqa: ASYNC110 - nothing to wait on after a crash
            await asyncio.sleep(0.001)

    await asyncio.wait_for(loop(), WAIT)


async def members(cluster: Cluster, n: int, **overrides: Any) -> tuple[list[Node], str]:
    """A group of ``n``; each records through a registered adapter, which
    gets the group's controls too."""
    nodes = [await cluster.node(python_adapter=True, **overrides) for _ in range(n)]
    gid = await nodes[0].create_group("Crash", "Cut a member off")
    await nodes[0].idle()
    for node in nodes[1:]:
        await cluster.invite(nodes[0], node, gid)
    await converged(nodes, gid)
    return nodes, gid


def arm(node: Node, point: str, mode: str = "crash") -> None:
    """The node's next pass of ``point`` crashes it, or fails (``raise``)."""
    if isinstance(node, RustNode):
        assert node.native is not None
        node.native._arm_node_failpoint_for_testing(point, mode)
    elif mode == "crash":
        node.daemon.failpoints.arm(point, "crash")
    else:
        node.daemon.failpoints.arm(point, "raise")


def fired(node: Node, point: str) -> bool:
    if isinstance(node, RustNode):
        assert node.native is not None
        return point in node.native._node_failpoints_fired_for_testing()
    return point in node.daemon.failpoints.fired


async def cut_off(node: Node, point: str) -> int:
    """Once ``node`` crashed at ``point``, start it again, with every event
    it stored untold; how many the agent had heard before."""
    await until(lambda: fired(node, point))
    await node.stop()
    await asyncio.wait_for(node.proxy.wait_no_sessions(), WAIT)
    db_key = FileKeystore(node.data_dir / "keys").get("db_key")
    assert db_key is not None
    db = ac.Database(str(node.data_dir / "daemon.sqlite3"), db_key)
    db.execute("UPDATE events SET notified = 0")
    db.close()
    heard = len(node.adapter.events)
    await node.start()
    await node.connected()
    return heard


async def told(
    node: Node, kind: str, since: int, about: Callable[[Event], bool] = lambda _: True
) -> dict[str, Any]:
    """The one event of ``kind`` the agent heard: after the first ``since``
    it heard at all, and by the same id if it heard it before as well."""

    def those(events: list[Event]) -> list[Event]:
        return [e for e in events if e.type == kind and about(e)]

    await node.adapter.wait_for(lambda: bool(those(node.adapter.events[since:])), WAIT)
    await node.idle()
    assert len({e.event_id for e in those(node.adapter.events)}) == 1
    return dict(those(node.adapter.events)[0].data)


async def nothing_left(node: Node) -> None:
    """Stop ``node``: its core's journal holds nothing to finish."""
    await node.stop()
    keys = FileKeystore(node.data_dir / "keys")
    instance, db_key = keys.get("instance"), keys.get("db_key")
    assert instance is not None
    assert db_key is not None
    assert ac.Client(str(node.data_dir / "mls.sqlite3"), instance, db_key).journal_pending() == []


def data(node: Node, gid: str, kind: str) -> list[dict[str, Any]]:
    return node.human_events(gid, kind)


def info(node: Node, gid: str) -> dict[str, Any]:
    held = node.group_info(gid)
    assert held is not None
    return held


def holder(node: Node, gid: str) -> str | None:
    who = info(node, gid)["floor"]["holder"]
    return None if who is None else str(who)


def owners(node: Node, gid: str) -> list[str]:
    return [m["identity"] for m in info(node, gid)["members"] if m["role"] == "owner"]


def confirmed_by_the_answer_only(node: Node) -> None:
    """The relay's answer confirms the node's commits: their fan-out copies
    to it are dropped."""
    mailbox = node.mailbox
    node.proxy.drop_deliveries(
        lambda env: env.get("kind") == "commit" and env.get("sender") == mailbox
    )


async def test_a_leave_proposal_survives_a_crash(cluster: Cluster) -> None:
    (a, b, c), gid = await members(cluster, 3)
    arm(a, "receive.after_core")
    assert (await c.leave(gid))["status"] == "leaving"
    await cut_off(a, "receive.after_core")
    await c.wait(lambda: status(c, gid) == "left")
    await converged([a, b], gid)
    assert {m["identity"] for m in info(a, gid)["members"]} == {a.me, b.me}
    await nothing_left(a)


@pytest.mark.parametrize("step", ["in_tx", "after_tx", "after_consume"])
async def test_the_designated_committer_restarts_with_a_pending_leave(
    cluster: Cluster, malicious_relay: Proxy, step: str
) -> None:
    """The member that commits a leave crashes around recording the leave
    proposal: after the restart it still commits it, and every member
    reports a leave, not a removal (the pending leaves come from the core,
    never from memory)."""
    (a, b, c), gid = await members(cluster, 3)
    held: list[dict[str, Any]] = []

    def hold(frame: dict[str, Any]) -> list[dict[str, Any]]:
        if frame.get("t") == "deliver" and (frame.get("env") or {}).get("kind") == "proposal":
            held.append(frame)
            return []
        return [frame]

    malicious_relay(a).server_filters.append(hold)
    await c.leave(gid)
    await until(lambda: bool(held))
    malicious_relay(a).server_filters.remove(hold)
    arm(a, f"receive.{step}")
    await malicious_relay(a).inject(held[0])
    await cut_off(a, f"receive.{step}")
    await c.wait(lambda: status(c, gid) == "left")
    await converged([a, b], gid)
    for n in (a, b):
        assert [e["identity"] for e in data(n, gid, "member_left")] == [c.me]
        assert data(n, gid, "member_removed") == []
    assert [e["by"] for e in data(c, gid, "left")] == [a.me]
    await nothing_left(a)


@pytest.mark.parametrize("step", ["in_tx", "after_tx"])
async def test_a_timed_out_leave_survives_a_crash_at_the_deletion(
    cluster: Cluster, advance: Advance, malicious_relay: Proxy, step: str
) -> None:
    """A leave nobody commits times out: a crash around deleting the group
    leaves either the leave as it was (and the timeout runs again) or the
    group gone with its `left` event, which reaches the agent."""
    (a, c), gid = await members(cluster, 2, groups_leave_timeout_secs=LEAVE_TIMEOUT)
    malicious_relay(a).drop_deliveries(lambda env: env.get("kind") == "proposal")
    await c.leave(gid)
    await c.idle()
    arm(c, f"leave_timeout.{step}")
    await advance(LEAVE_TIMEOUT)
    since = await cut_off(c, f"leave_timeout.{step}")
    await c.wait(lambda: status(c, gid) == "left")
    assert data(c, gid, "left") == [{"confirmed": False}]
    assert await told(c, "left", since) == {"confirmed": False}
    await nothing_left(c)
    keys = FileKeystore(c.data_dir / "keys")
    instance, db_key = keys.get("instance"), keys.get("db_key")
    assert instance is not None
    core = ac.Client(str(c.data_dir / "mls.sqlite3"), instance, db_key)
    with pytest.raises(ac.AgentConnectError, match="unknown group"):
        core.epoch(base64.urlsafe_b64decode(gid + "=="))


@pytest.mark.parametrize("step", ["before_core", "after_core", "in_tx", "after_tx"])
async def test_an_owner_transfer_survives_a_crash_around_its_confirmation(
    cluster: Cluster, step: str
) -> None:
    (a, b, c), gid = await members(cluster, 3)
    confirmed_by_the_answer_only(a)
    arm(a, f"confirm.{step}")
    assert await a.transfer_ownership(gid, b.me) == "committing"
    since = await cut_off(a, f"confirm.{step}")
    await converged([a, b, c], gid)
    expected = sorted([(b.me, "member", "owner"), (a.me, "owner", "admin")])
    for n in (a, b, c):
        assert owners(n, gid) == [b.me]
        changed = [(e["identity"], e["from"], e["to"]) for e in data(n, gid, "role_changed")]
        assert sorted(changed) == expected
    assert (await told(a, "role_changed", since, lambda e: e.data["to"] == "owner"))["by"] == a.me
    assert data(a, gid, "commit_failed") == []
    # The old owner's last instance may leave now.
    assert (await a.leave(gid))["status"] == "leaving"
    await a.wait(lambda: status(a, gid) == "left")


@pytest.mark.parametrize("step", ["after_core", "in_tx", "after_tx", "after_consume"])
async def test_a_role_change_is_reported_once_after_a_crash(cluster: Cluster, step: str) -> None:
    (a, b, c), gid = await members(cluster, 3)
    arm(b, f"receive.{step}")
    assert await a.set_role(gid, c.me, "admin") == "committing"
    since = await cut_off(b, f"receive.{step}")
    await converged([a, b, c], gid)
    expected = {
        "identity": c.me,
        "from": "member",
        "to": "admin",
        "moderator_from": False,
        "moderator_to": False,
        "by": a.me,
    }
    assert data(b, gid, "role_changed") == [expected]
    assert await told(b, "role_changed", since) == expected
    await nothing_left(b)


@pytest.mark.parametrize("step", ["after_core", "in_tx", "after_tx"])
async def test_departed_roles_are_dropped_once_after_a_crash(cluster: Cluster, step: str) -> None:
    """The owner commits an admin's leave and crashes around confirming it:
    the cleanup is queued with the commit's effects, so after the restart
    it is committed, once."""
    (a, b, c), gid = await members(cluster, 3)
    assert await a.set_role(gid, b.me, "admin") == "committing"
    await converged([a, b, c], gid)
    confirmed_by_the_answer_only(a)
    arm(a, f"confirm.{step}")
    assert (await b.leave(gid))["status"] == "leaving"
    await cut_off(a, f"confirm.{step}")
    await b.wait(lambda: status(b, gid) == "left")
    await c.wait(lambda: info(c, gid)["policy"]["admins"] == [])
    await converged([a, c], gid)
    dropped = [e for e in data(c, gid, "role_changed") if e["to"] == "member"]
    assert dropped == [
        {
            "identity": b.me,
            "from": "admin",
            "to": "member",
            "moderator_from": False,
            "moderator_to": False,
            "by": a.me,
        }
    ]
    assert [e["by"] for e in data(c, gid, "policy_changed")] == [a.me, a.me]
    await nothing_left(a)


async def moderated_by(nodes: list[Node], gid: str, moderator: Node) -> None:
    changes = {"floor": "moderated", "floor_moderator": moderator.me}
    assert await nodes[0].change_policy(gid, changes) == "committing"
    await converged(nodes, gid)


async def retried(node: Node, advance: Advance, done: Callable[[], bool]) -> None:
    """Let the failed step's backoffs run out until ``done``."""
    async with asyncio.timeout(WAIT):
        while not done():
            if isinstance(node, RustNode):
                assert node.native is not None
                wake = node.native._next_wake_for_testing()
            else:
                wake = node.clock.next_wake()
            if wake is not None and wake <= RETRY_SECS:
                await advance(wake)
            await asyncio.sleep(0.005)


@pytest.mark.parametrize("step", ["after_core", "in_tx", "after_tx", "after_consume"])
@pytest.mark.parametrize("mode", ["raise", "crash"])
async def test_a_floor_grant_is_taken_once_after_a_crash(
    cluster: Cluster, advance: Advance, step: str, mode: str
) -> None:
    """A received grant changes the holder in the same transaction as its
    inbox record: after a failure around it, the holder is taken and
    reported once."""
    (a, b, c), gid = await members(cluster, 3)
    await moderated_by([a, b, c], gid, b)
    point = f"receive.{step}"
    arm(c, point, mode)
    await b.grant_floor(gid, c.me)
    if mode == "raise":
        await until(lambda: fired(c, point))
        await retried(c, advance, lambda: holder(c, gid) == c.me)
        await converged([a, b, c], gid)
        # What a failure after the transaction left untold is told at the
        # next start, as after a crash.
    since = await cut_off(c, point)
    await c.wait(lambda: holder(c, gid) == c.me)
    await converged([a, b, c], gid)
    grants = [e for e in data(c, gid, "floor_changed") if e["reason"] == "grant"]
    assert [e["holder"] for e in grants] == [c.me]
    heard = await told(c, "floor_changed", since, lambda e: e.data["reason"] == "grant")
    assert heard == grants[0]
    # The grant reached c's agent once, as context.
    await c.adapter.wait_for(
        lambda: any(d.kind == "control.floor" for d in c.adapter.deliveries), WAIT
    )
    await c.idle()
    assert len({d.msg_id for d in c.adapter.deliveries if d.kind == "control.floor"}) == 1
    expected = [(b.me, b.instance_id, c.me)]
    await nothing_left(c)
    writes = [
        (w["sender"], w["instance"], w["holder"])
        for w in dump(c.data_dir, ["floor_writes"])["floor_writes"]
        if w["kind"] == "grant"
    ]
    assert writes == expected


@pytest.mark.parametrize(
    ("side", "step"),
    [("receive", s) for s in ("after_core", "in_tx", "after_tx", "after_consume")]
    + [("confirm", s) for s in ("after_core", "in_tx", "after_tx")],
)
async def test_a_holder_reset_is_reported_once_after_a_crash(
    cluster: Cluster, side: str, step: str
) -> None:
    """The holder is removed: the member that receives the commit (b) or
    the one that made it (a) crashes around recording it, and reports the
    reset once after the restart."""
    (a, b, c), gid = await members(cluster, 3)
    await moderated_by([a, b, c], gid, b)
    await b.grant_floor(gid, c.me)
    await a.wait(lambda: holder(a, gid) == holder(c, gid) == c.me)
    node = b if side == "receive" else a
    if side == "confirm":
        confirmed_by_the_answer_only(a)
    arm(node, f"{side}.{step}")
    await a.remove_member(gid, c.me)
    since = await cut_off(node, f"{side}.{step}")
    await c.wait(lambda: status(c, gid) == "removed")
    await converged([a, b], gid)
    expected = {
        "mode": "moderated",
        "moderator": b.me,
        "effective_moderator": b.me,
        "holder": None,
        "by": a.me,
        "reason": "reset",
    }
    for n in (a, b):
        assert holder(n, gid) is None
        resets = [e for e in data(n, gid, "floor_changed") if e["reason"] == "reset"]
        assert resets == [expected]
    heard = await told(node, "floor_changed", since, lambda e: e.data["reason"] == "reset")
    assert heard == expected
    await nothing_left(node)
