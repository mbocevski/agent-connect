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
from collections.abc import Callable
from typing import Any

import pytest

import agentconnect_core as ac
from agentconnect.keystore import FileKeystore
from agentconnect_harness.cluster import WAIT, Cluster, Node, converged, status
from agentconnect_harness.crash import (
    Advance,
    arm,
    confirmed_by_the_answer_only,
    cut_off,
    data,
    fired,
    holder,
    info,
    members,
    moderated_by,
    nothing_left,
    retried,
    told,
    until,
)
from agentconnect_harness.proxy import Frame, RelayProxy
from agentconnect_harness.twin import dump

pytestmark = [pytest.mark.rust_wired, pytest.mark.hosts("daemon", "rust")]

Proxy = Callable[[Node], RelayProxy]

LEAVE_TIMEOUT = 3600  # the lowest groups.leave_timeout_secs


def owners(node: Node, gid: str) -> list[str]:
    return [m["identity"] for m in info(node, gid)["members"] if m["role"] == "owner"]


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


async def two_admins(cluster: Cluster) -> tuple[list[Node], str]:
    """The owner a and the admins b and c."""
    (a, b, c), gid = await members(cluster, 3)
    assert await a.change_policy(gid, {"invite": "admins", "remove": "admins"}) == "committing"
    await converged([a, b, c], gid)
    for who in (b, c):
        assert await a.set_role(gid, who.me, "admin") == "committing"
        await converged([a, b, c], gid)
    return [a, b, c], gid


async def removes_an_admin(cluster: Cluster, point: str, mode: str) -> tuple[list[Node], str]:
    """The owner a removes the admin c, and is cut off or fails at ``point``,
    around recording what follows from that; b is an admin too."""
    (a, b, c), gid = await two_admins(cluster)
    confirmed_by_the_answer_only(a)
    arm(a, point, mode)
    await a.remove_member(gid, c.me)
    await until(lambda: fired(a, point))
    return [a, b, c], gid


async def comes_back(cluster: Cluster, by: Node, gone: Node, gid: str) -> Node:
    await gone.wait(lambda: status(gone, gid) == "removed")
    back = await cluster.node(identity_of=gone)
    await cluster.invite(by, back, gid, approve=False)
    await back.wait(lambda: back.has_group(gid))
    return back


@pytest.mark.parametrize("step", ["after_core", "in_tx", "after_tx"])
async def test_an_admin_added_back_while_the_owner_is_down_loses_the_role(
    cluster: Cluster, step: str
) -> None:
    """The owner crashes before it recorded an admin's removal. Another admin
    adds the removed one again, and the Add waits at the relay for the
    restart: the removal is recorded first, so the role goes."""
    (a, b, c), gid = await removes_an_admin(cluster, f"confirm.{step}", "crash")
    await a.stop()  # nothing of it runs any more
    back = await comes_back(cluster, b, c, gid)
    await a.start()
    await b.wait(lambda: c.me not in info(b, gid)["policy"]["admins"])
    await converged([a, b, back], gid)
    assert info(back, gid)["policy"]["admins"] == [b.me]
    await nothing_left(a)


# The Python runtime reads the departure from the group as it is by then, and
# keeps the role.
@pytest.mark.hosts("rust")
@pytest.mark.parametrize("step", ["after_core", "in_tx", "after_tx"])
async def test_an_admin_added_back_before_the_removal_is_tried_again_loses_the_role(
    cluster: Cluster, advance: Advance, step: str
) -> None:
    """Recording an admin's removal fails, and the Add that brings it back
    comes before the next try: the role is gone all the same."""
    (a, b, c), gid = await removes_an_admin(cluster, f"confirm.{step}", "raise")
    back = await comes_back(cluster, b, c, gid)
    await retried(a, advance, lambda: a.outbox_queued == 0 and a.epoch(gid) == b.epoch(gid))
    await converged([a, b, back], gid)
    assert info(back, gid)["policy"]["admins"] == [b.me]
    await nothing_left(a)


def identities(node: Node, gid: str) -> set[str]:
    return {m["identity"] for m in info(node, gid)["members"]}


def member_and_admin(node: Node, gid: str, who: str) -> tuple[bool, bool]:
    """Whether ``who`` is a member and whether it is an admin, in one view:
    the node may go on between two."""
    seen = info(node, gid)
    return who in {m["identity"] for m in seen["members"]}, who in seen["policy"]["admins"]


# The Python runtime takes the role with a second commit.
@pytest.mark.hosts("rust")
@pytest.mark.parametrize(
    "point",
    [
        "confirm.before_core",
        "core.confirm.after_merge",
        "core.confirm.before_commit",
        "confirm.after_core",
        "confirm.in_tx",
        "confirm.after_tx",
        "confirm.after_consume",
    ],
)
async def test_an_owners_removal_takes_member_and_role_together_after_a_crash(
    cluster: Cluster, point: str
) -> None:
    """The owner crashes as it confirms its removal of an admin. Before the
    restart and after it, a member's view has both the member and its role
    or neither, and one commit did it."""
    (a, b, c), gid = await two_admins(cluster)
    epoch = a.epoch(gid)
    confirmed_by_the_answer_only(a)
    arm(a, point)
    await a.remove_member(gid, c.me)
    await b.wait(lambda: b.epoch(gid) == epoch + 1)
    assert member_and_admin(b, gid, c.me) == (False, False)
    await cut_off(a, point)
    assert member_and_admin(a, gid, c.me) in {(True, True), (False, False)}
    await a.wait(lambda: a.epoch(gid) == epoch + 1)
    await converged([a, b], gid)
    assert a.epoch(gid) == epoch + 1
    assert identities(a, gid) == {a.me, b.me}
    assert info(a, gid)["policy"]["admins"] == [b.me]
    assert data(a, gid, "commit_failed") == []
    await nothing_left(a)


@pytest.mark.hosts("rust")
@pytest.mark.parametrize("meanwhile", ["nothing", "removal", "removal and return"])
@pytest.mark.parametrize("taken", [False, True])
async def test_an_owner_that_crashed_with_its_removal_unanswered_takes_the_role(
    cluster: Cluster, malicious_relay: Proxy, taken: bool, meanwhile: str
) -> None:
    """The owner built its removal of an admin, and dies before the relay
    took it, or after that and before it knows (``taken``). Whatever another
    admin does until the restart, the member's old role is gone after it."""
    if taken and meanwhile == "removal":
        pytest.skip("the owner's own commit removed it")
    (a, b, c), gid = await two_admins(cluster)
    epoch = a.epoch(gid)
    proxy = malicious_relay(a)
    kept: list[Frame] = []

    def is_commit(frame: Frame) -> bool:
        return bool((frame.get("env") or {}).get("kind") == "commit")

    def send(frame: Frame) -> list[Frame]:
        if not taken and frame.get("t") == "send" and is_commit(frame):
            kept.append(frame)
            return []
        return [frame]

    def answer(frame: Frame) -> list[Frame]:
        if frame.get("t") == "accepted" or is_commit(frame):
            kept.append(frame)
            return []
        return [frame]

    proxy.client_filters.append(send)
    proxy.server_filters.append(answer)
    await a.remove_member(gid, c.me)
    await until(lambda: bool(kept))
    if taken:
        await b.wait(lambda: b.epoch(gid) == epoch + 1)
    assert a.epoch(gid) == epoch
    await a.stop()
    await asyncio.wait_for(proxy.wait_no_sessions(), WAIT)
    proxy.client_filters.remove(send)
    proxy.server_filters.remove(answer)

    others = [b]
    if meanwhile != "nothing" and not taken:
        await b.remove_member(gid, c.me)
    if meanwhile == "removal and return":
        others.append(await comes_back(cluster, b, c, gid))
    await converged(others, gid)
    await a.start()
    await b.wait(lambda: c.me not in info(b, gid)["policy"]["admins"])
    await a.idle()
    # Taken by the relay, the removal was over before the member came back.
    # Built again, it removes the one that came back too.
    left = others if taken else [b]
    await converged([a, *left], gid)
    assert identities(a, gid) == {a.me, *(n.me for n in left)}
    assert info(a, gid)["policy"]["admins"] == [b.me]
    assert data(a, gid, "commit_failed") == []
    await nothing_left(a)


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
