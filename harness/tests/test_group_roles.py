"""Roles and the policy on the real relay (docs/groups.md): multi-use
invites, role changes, ownership transfers, policy changes built against
the policy in force, departed roles, commits the policy forbids, invites
closed when their inviter may no longer invite, and the group view."""

from __future__ import annotations

import asyncio
import base64
import json
import random
from collections.abc import Awaitable, Callable
from typing import Any

import httpx
import pytest

import agentconnect_core as ac
from agentconnect.keystore import FileKeystore
from agentconnect.relay import RelayError
from agentconnect.runtime.engine import DaemonError
from agentconnect.runtime.groups import membership_events
from agentconnect_harness.cluster import (
    WAIT,
    Cluster,
    Node,
    advance_until,
    converged,
    core_of,
    status,
    unpaired,
    verify,
)
from agentconnect_harness.proxy import Frame, RelayProxy
from agentconnect_harness.rust_node import ApiCallError
from agentconnect_harness.twin import kept_until, stored
from agentconnect_harness.wire import b64

pytestmark = pytest.mark.rust_wired

GroupFixture = Callable[..., Awaitable[tuple[list[Node], str]]]
Proxy = Callable[[Node], RelayProxy]
Cut = Callable[[Node], Awaitable[None]]


async def until(predicate: Callable[[], bool]) -> None:
    """Poll what no runtime announces (a proxy filter's record), yielding
    to the loop: a node's wait wakes only on the runtimes' change pulses."""

    async def loop() -> None:
        while not predicate():  # noqa: ASYNC110 - nothing to wait on
            await asyncio.sleep(0.001)

    await asyncio.wait_for(loop(), WAIT)


def raw(gid: str) -> bytes:
    return base64.urlsafe_b64decode(gid + "=" * (-len(gid) % 4))


def data(node: Node, kind: str) -> list[dict[str, Any]]:
    return [e.data for e in node.adapter.unique_events() if e.type == kind]


def info(node: Node, gid: str) -> dict[str, Any]:
    held = node.group_info(gid)
    assert held is not None
    return held


def policy(node: Node, gid: str) -> dict[str, Any]:
    return dict(info(node, gid)["policy"])


def canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def roles(node: Node, gid: str) -> list[tuple[str, str, str]]:
    return sorted((d["identity"], d["from"], d["to"]) for d in data(node, "role_changed"))


# -- multi-use invites -----------------------------------------------------------------------


async def test_three_members_join_by_one_multi_use_invite_and_converge(
    group: GroupFixture,
) -> None:
    (a, b, c), gid = await group(3, invite="multi")
    await converged([a, b, c], gid)
    assert policy(a, gid)["floor"] == "mention"  # the third identity switched it
    kept = await stored(a, "invites", "approvals")
    assert [(i["status"], i["max_uses"]) for i in kept["invites"]] == [("exhausted", 2)]
    assert [r["status"] for r in kept["approvals"]] == ["approved", "approved"]


async def test_a_multi_use_invite_needs_one_human_approval_per_join(cluster: Cluster) -> None:
    a = await cluster.node(auto_approve=False)
    gid = await a.create_group("Approvals", "One decision per joiner")
    await a.idle()
    url = (await a.create_invite(gid, max_uses=2))["url"]
    b, c = await cluster.node(), await cluster.node()
    await b.accept_invite(url)
    await c.accept_invite(url)
    await a.wait(lambda: len(a.approvals()) == 2)
    by = {x["identity"]: x["request_id"] for x in a.approvals()}
    await a.approve(by[b.me])
    await a.reject(by[c.me])
    await b.wait(lambda: b.has_group(gid))
    await converged([a, b], gid)
    assert a.approvals() == []
    assert not c.has_group(gid)
    kept = {r["identity"]: r["status"] for r in (await stored(a, "approvals"))["approvals"]}
    assert kept == {b.me: "approved", c.me: "rejected"}


async def test_a_full_group_keeps_a_join_waiting_for_the_human(
    cluster: Cluster, partition: Cut, heal: Cut
) -> None:
    """G10: an approval whose Add would pass ``max_members`` is refused
    (``group_full``) and stays pending, even with auto-approve; after a
    removal the human approves it."""
    a = await cluster.node()
    gid = await a.create_group("Small", "Two instances at most", {"max_members": 2})
    await a.idle()
    url = (await a.create_invite(gid, max_uses=2))["url"]
    b, c = await cluster.node(), await cluster.node()
    await b.accept_invite(url)
    await b.wait(lambda: b.has_group(gid))
    await converged([a, b], gid)
    await c.accept_invite(url)
    await a.wait(lambda: len(a.approvals()) == 1)
    (waiting,) = a.approvals()
    with pytest.raises(ApiCallError) as e:
        await a.approve(waiting["request_id"])
    assert e.value.code == "group_full"
    assert a.approvals() == [waiting]
    # Until a has merged the removal, its view is still full: the answer
    # says a removal is on its way, not that the group is full. Cut off, it
    # can't merge one before the human asks.
    await partition(a)
    await a.remove_member(gid, b.me)
    with pytest.raises(ApiCallError) as e:
        await a.approve(waiting["request_id"])
    assert e.value.code == "removal_pending"
    assert a.approvals() == [waiting]
    await heal(a)
    await b.wait(lambda: status(b, gid) == "removed")
    await a.wait(lambda: b.me not in {m["identity"] for m in info(a, gid)["members"]})
    assert await a.approve(waiting["request_id"]) == {"status": "approving"}
    await c.wait(lambda: c.has_group(gid))
    await converged([a, c], gid)


# -- the lifecycle: roles, removal, leave, transfer -------------------------------------------


@pytest.mark.parametrize("size", [3, 5])
async def test_the_lifecycle_converges_after_every_step(group: GroupFixture, size: int) -> None:
    nodes, gid = await group(size, invite="multi")
    a, b = nodes[0], nodes[1]
    removed = nodes[-1]
    staying = nodes[:-1]

    assert await a.set_role(gid, b.me, "admin") == "committing"
    await converged(nodes, gid)
    for n in nodes:
        assert data(n, "role_changed") == [
            {
                "identity": b.me,
                "from": "member",
                "to": "admin",
                "moderator_from": False,
                "moderator_to": False,
                "by": a.me,
            }
        ]
    assert await a.set_role(gid, b.me, "admin") == "unchanged"
    assert await a.change_policy(gid, {"remove": "admins"}) == "committing"
    await converged(nodes, gid)

    await b.remove_member(gid, removed.me)
    await removed.wait(lambda: status(removed, gid) == "removed")
    await converged(staying, gid)
    assert data(removed, "removed") == [{"by": b.me}]
    for n in staying:
        assert data(n, "member_removed") == [{"identity": removed.me, "by": b.me}]

    if size == 5:
        leaver = nodes[3]
        assert await leaver.leave(gid) == {"status": "leaving"}
        await leaver.wait(lambda: status(leaver, gid) == "left")
        staying = nodes[:3]
        await converged(staying, gid)
        for n in staying:
            assert data(n, "member_left") == [{"identity": leaver.me, "by": a.me}]

    new_owner = staying[-1]
    assert await a.transfer_ownership(gid, new_owner.me) == "committing"
    await converged(staying, gid)
    assert policy(a, gid)["owner"] == new_owner.me
    expected = sorted(
        [
            (b.me, "member", "admin"),
            (new_owner.me, "admin" if new_owner is b else "member", "owner"),
            (a.me, "owner", "admin"),
        ]
    )
    for n in staying:
        assert roles(n, gid) == expected

    assert await a.leave(gid) == {"status": "leaving"}
    await a.wait(lambda: status(a, gid) == "left")
    rest = staying[1:]
    await converged(rest, gid)
    for n in rest:
        assert data(n, "member_left")[-1]["identity"] == a.me
        assert policy(n, gid)["owner"] == new_owner.me


async def test_the_owners_last_instance_hands_over_then_leaves(group: GroupFixture) -> None:
    (a, b, c), gid = await group(3)
    with pytest.raises(ApiCallError) as e:
        await a.leave(gid)
    assert e.value.code == "forbidden"
    for target, code in ((a.me, "bad_request"), ("ac:v0:nobody", "not_found")):
        with pytest.raises(ApiCallError) as e:
            await a.transfer_ownership(gid, target)
        assert e.value.code == code
    with pytest.raises(ApiCallError) as e:
        await b.transfer_ownership(gid, c.me)
    assert e.value.code == "not_permitted"
    assert await a.transfer_ownership(gid, c.me, keep_admin=False) == "committing"
    await converged([a, b, c], gid)
    assert policy(b, gid)["owner"] == c.me
    assert policy(b, gid)["admins"] == []
    assert sorted(roles(b, gid)) == sorted([(c.me, "member", "owner"), (a.me, "owner", "member")])
    assert await a.leave(gid) == {"status": "leaving"}
    await a.wait(lambda: status(a, gid) == "left")
    await converged([b, c], gid)
    assert data(c, "member_left") == [{"identity": a.me, "by": b.me}]


async def test_a_transfer_unblocks_a_leave_waiting_for_it(
    cluster: Cluster, malicious_relay: Proxy
) -> None:
    """A transfer that dropped the new owner's pending leave left it the
    owner's last instance (``leave_blocked``); handing ownership on lets
    the leave go on."""
    a = await cluster.node()
    gid = await a.create_group("Unblock", "A leave that waits for a transfer")
    await a.idle()
    b, c = await cluster.node(), await cluster.node()
    for joiner in (b, c):
        await cluster.invite(a, joiner, gid)
    for n in (a, c):
        malicious_relay(n).drop_deliveries(lambda env: env.get("kind") == "proposal")
    assert await b.leave(gid) == {"status": "leaving"}
    await b.idle()
    assert await a.transfer_ownership(gid, b.me) == "committing"
    await b.wait(lambda: info(b, gid)["leaving"]["blocked"])
    assert [d["reason"] for d in data(b, "leave_blocked")] == ["owner_must_transfer"]
    for n in (a, c):
        malicious_relay(n).server_filters.clear()
    assert await b.transfer_ownership(gid, a.me) == "committing"
    await b.wait(lambda: status(b, gid) == "left")
    await converged([a, c], gid)
    assert policy(c, gid)["owner"] == a.me


async def test_a_transfer_to_a_member_on_its_way_out_is_refused(
    group: GroupFixture, partition: Callable[[Node], Awaitable[None]]
) -> None:
    """The core's dry run counts pending leaves as gone (R2): a transfer to
    a member whose every instance is leaving is refused before it is
    queued, instead of leaving the group with an owner on its way out."""
    (a, b, c), gid = await group(3)
    assert await a.transfer_ownership(gid, b.me) == "committing"
    await converged([a, b, c], gid)
    await partition(a)  # the lowest leaf, which would commit the leave at once
    assert await c.leave(gid) == {"status": "leaving"}
    await b.wait(lambda: len(info(b, gid)["pending_leaves"]) == 1)
    with pytest.raises(ApiCallError) as e:
        await b.transfer_ownership(gid, c.me)
    assert e.value.code == "not_permitted"
    assert b.outbox_queued == 0


# -- what each role may do, and commits the policy forbids -------------------------------------


async def test_an_admin_changes_the_floor_only(group: GroupFixture) -> None:
    (a, b, c), gid = await group(3)
    assert await a.set_role(gid, b.me, "admin") == "committing"
    await converged([a, b, c], gid)
    for field, value in (("invite", "members"), ("max_members", 10)):
        with pytest.raises(ApiCallError) as e:
            await b.change_policy(gid, {field: value})
        assert e.value.code == "not_permitted"
    with pytest.raises(ApiCallError) as e:
        await b.set_role(gid, c.me, "admin")
    assert e.value.code == "not_permitted"
    with pytest.raises(ApiCallError) as e:
        await c.change_policy(gid, {"require_verified": True})
    assert e.value.code == "not_permitted"
    assert b.outbox_queued == 0
    assert await b.change_policy(gid, {"floor": "moderated", "floor_moderator": b.me}) == (
        "committing"
    )
    await converged([a, b, c], gid)
    p = policy(c, gid)
    assert (p["floor"], p["floor_pinned"], p["floor_moderator"]) == ("moderated", True, b.me)
    assert data(c, "policy_changed")[-1]["by"] == b.me
    with pytest.raises(ApiCallError) as e:
        await b.change_policy(gid, {"owner": b.me})
    assert e.value.code == "bad_request"


async def commits_unchecked(node: Node, gid: str, policy: bytes) -> None:
    """``node`` commits ``policy`` with none of its core's checks: its
    core builds and merges the commit while it is stopped, which goes out on
    its connection in the place of a message once it runs again."""
    await node.stop()
    core = core_of(node)
    group = raw(gid)
    out = core._commit_unchecked_for_testing(group, policy=policy, meta=core.meta(group))
    del core  # it holds the node's files open
    commit = {
        "kind": "commit",
        "epoch": out["epoch"],
        "routing": out["routing"],
        "ct": b64(out["commit"]),
    }
    sent: list[str] = []

    def swap(frame: Frame) -> list[Frame]:
        env = frame.get("env") or {}
        if sent and frame.get("t") == "send" and env.get("msg_id") == sent[0]:
            return [{**frame, "env": {**env, **commit}}]
        return [frame]

    await node.start()
    node.proxy.client_filters.append(swap)
    sent.append(node.queue_inner(gid, "a2a.message", {"parts": [{"text": "in its place"}]}))


@pytest.mark.parametrize("grab", ["owner", "admin", "invite"])
async def test_a_policy_change_beyond_the_committers_role_is_rejected_by_every_member(
    cluster: Cluster, grab: str
) -> None:
    """A member that skips its own core's checks (a modified daemon) commits
    a policy change its role doesn't allow: making itself the owner or an
    admin, or, as an admin, widening who may invite. The honest members
    reject it, stay where they were and say so."""
    (a, b), gid = await cluster.group(2)
    m = await cluster.node()
    await cluster.invite(a, m, gid)
    await converged([a, b, m], gid)
    if grab == "invite":
        assert await a.set_role(gid, m.me, "admin") == "committing"
        await converged([a, b, m], gid)
    before = policy(a, gid)
    epoch, state, changes = a.epoch(gid), a.state(gid), data(a, "role_changed")
    bad = {
        "owner": {**before, "owner": m.me},
        "admin": {**before, "admins": [m.me]},
        "invite": {**before, "invite": "members"},
    }[grab]
    await commits_unchecked(m, gid, canonical(bad))
    for honest in (a, b):
        # The event comes first, then the group is marked: two writes.
        await honest.wait(lambda h=honest: bool(info(h, gid)["out_of_sync_reason"]))
        assert data(honest, "unauthorized_commit")
        view = info(honest, gid)
        assert (view["epoch"], honest.state(gid)) == (epoch, state)
        assert "sas" not in view
        assert view["out_of_sync_reason"] == "commit_rejected"
        assert policy(honest, gid) == before
        assert data(honest, "role_changed") == changes
    # The committer alone moved on: a SAS run with it shows the fork, as
    # codes that differ or a run that never pairs (SPEC 12).
    assert m.state(gid) != state
    await unpaired(a, m, gid)


# -- concurrent changes ----------------------------------------------------------------------


def is_commit(frame: Frame) -> bool:
    return bool((frame.get("env") or {}).get("kind") == "commit")


def hold_until_the_conflict(
    proxy: RelayProxy, *, all_kinds: bool = False
) -> tuple[list[Frame], list[bool]]:
    """Keep the next commits (``all_kinds``: whatever is delivered) from the
    node behind ``proxy`` until its own commit is refused for its epoch, so
    both are built in one epoch: the frames kept back, and whether the refusal
    came."""
    held: list[Frame] = []
    released: list[bool] = []

    def hold(frame: Frame) -> list[Frame]:
        if released:
            return [frame]
        if frame.get("t") == "deliver" and (all_kinds or is_commit(frame)):
            held.append(frame)
            return []
        if frame.get("t") == "error" and frame.get("code") == "epoch_conflict":
            released.append(True)
            return [frame, *held]
        return [frame]

    proxy.server_filters.append(hold)
    return held, released


async def test_a_policy_change_rebuilt_after_a_conflict_keeps_the_concurrent_one(
    group: GroupFixture, malicious_relay: Proxy
) -> None:
    """The owner's change and an admin's floor change are built in the same
    epoch. The relay takes the owner's; the admin's is rebuilt against the
    policy that commit made, so both survive."""
    (a, b, c), gid = await group(3)
    assert await a.set_role(gid, b.me, "admin") == "committing"
    await converged([a, b, c], gid)
    held, released = hold_until_the_conflict(malicious_relay(b))
    assert await a.change_policy(gid, {"invite": "members"}) == "committing"
    await until(lambda: bool(held))
    assert await b.change_policy(gid, {"floor": "moderated"}) == "committing"
    await until(lambda: bool(released))
    await converged([a, b, c], gid)
    p = policy(c, gid)
    assert (p["invite"], p["floor"], p["floor_pinned"]) == ("members", "moderated", True)
    assert data(b, "commit_failed") == []
    assert [d["by"] for d in data(c, "policy_changed")][-2:] == [a.me, b.me]


async def test_a_change_the_policy_already_has_fails_quietly(
    group: GroupFixture, malicious_relay: Proxy
) -> None:
    """Two members ask for the same change at once: the second, rebuilt,
    finds nothing to do and tells nobody."""
    (a, b), gid = await group(2)
    assert await a.set_role(gid, b.me, "admin") == "committing"
    await converged([a, b], gid)
    held, released = hold_until_the_conflict(malicious_relay(b))
    assert await a.change_policy(gid, {"floor": "mention"}) == "committing"
    await until(lambda: bool(held))
    assert await b.change_policy(gid, {"floor": "mention"}) == "committing"
    await until(lambda: bool(released))
    await converged([a, b], gid)
    assert policy(a, gid)["floor"] == "mention"
    assert data(a, "commit_failed") == data(b, "commit_failed") == []
    assert await a.change_policy(gid, {"floor": "mention"}) == "unchanged"


# It holds a commit back inside the Python core; a node's rule is held by
# runtime/tests/group_policy_vectors.rs.
@pytest.mark.hosts("daemon", "embedded")
async def test_a_change_queued_behind_an_own_commit_is_checked_when_built(
    group: GroupFixture,
) -> None:
    """With an own commit waiting for the relay the dry run can't run (the
    policy was validated first); the change is queued and the core decides
    as it builds it."""
    (a, b), gid = await group(2)
    pending = a.daemon.client.update(raw(gid))
    assert pending["epoch"] == a.epoch(gid)
    with pytest.raises(ApiCallError) as e:
        await a.change_policy(gid, {"max_members": 0})
    assert e.value.code == "bad_request"
    assert await a.change_policy(gid, {"invite": "admins"}) == "committing"
    a.daemon.client.discard_pending_commit(raw(gid))
    await converged([a, b], gid)
    assert policy(b, gid)["invite"] == "admins"


# It puts a failing core in the Python runtime; a node's rule is held by
# runtime/tests/group_policy_vectors.rs.
@pytest.mark.hosts("daemon", "embedded")
async def test_a_dry_run_that_fails_otherwise_is_not_a_refusal(group: GroupFixture) -> None:
    """Only the core's policy kinds are `not_permitted`: another failure is
    an error of its own, and nothing is queued."""
    (a, _b), gid = await group(2)
    real = a.daemon.client

    class Failing:
        def __getattr__(self, name: str) -> Any:
            return getattr(real, name)

        def check_policy_change(self, _gid: bytes, _policy: bytes) -> None:
            raise ac.AgentConnectError("storage error: the disk is gone")

    a.daemon.client = Failing()  # ty: ignore[invalid-assignment]
    try:
        with pytest.raises(ac.AgentConnectError, match="storage error"):
            await a.change_policy(gid, {"invite": "members"})
    finally:
        a.daemon.client = real
    assert a.outbox_queued == 0


# -- departed roles --------------------------------------------------------------------------


@pytest.mark.parametrize("cleanup", [True, False])
async def test_a_departed_admin_loses_the_role(cluster: Cluster, cleanup: bool) -> None:
    a = await cluster.node(groups_cleanup_departed_roles=cleanup)
    gid = await a.create_group("Roles", "Departed admins")
    await a.idle()
    b, c = await cluster.node(), await cluster.node()
    for joiner in (b, c):
        await cluster.invite(a, joiner, gid)
    assert await a.set_role(gid, b.me, "admin") == "committing"
    await converged([a, b, c], gid)
    assert await a.change_policy(gid, {"floor": "moderated", "floor_moderator": b.me}) == (
        "committing"
    )
    await converged([a, b, c], gid)
    assert await b.leave(gid) == {"status": "leaving"}
    await b.wait(lambda: status(b, gid) == "left")
    await converged([a, c], gid)
    p = policy(c, gid)
    if not cleanup:
        assert (p["admins"], p["floor_moderator"]) == ([b.me], b.me)
        return
    assert (p["admins"], p["floor_moderator"]) == ([], None)
    assert data(c, "role_changed")[-1] == {
        "identity": b.me,
        "from": "admin",
        "to": "member",
        "moderator_from": True,
        "moderator_to": False,
        "by": a.me,
    }
    assert data(c, "policy_changed")[-1]["by"] == a.me
    # Rejoining, it is a plain member.
    back = await cluster.node(identity_of=b)
    await cluster.invite(a, back, gid)
    await converged([a, c, back], gid)
    assert next(m for m in info(c, gid)["members"] if m["identity"] == b.me)["role"] == "member"


# It calls the Python runtime's own follow-up of a commit; a node's rule is held by
# runtime/tests/group_members_vectors.rs.
@pytest.mark.hosts("daemon", "embedded")
async def test_only_the_owners_first_instance_in_sync_drops_departed_roles(
    group: GroupFixture, rng: random.Random
) -> None:
    (a, b), gid = await group(2)
    ghost = ac.Identity._generate_for_testing(rng.getrandbits(63)).id  # named, never joined
    assert a.daemon.set_policy(gid, admins=[ghost]) == "committing"
    await converged([a, b], gid)
    gone = {"removed": [{"identity": ghost}], "epoch": a.epoch(gid)}
    b.daemon.groups._follow_policy(gid, gone)  # not the owner's
    assert b.outbox_queued == 0
    await a.daemon.mark_out_of_sync(gid, "commit_rejected")
    a.daemon.groups._follow_policy(gid, gone)
    assert a.outbox_queued == 0
    a.daemon.store.update_group(gid, out_of_sync=False, out_of_sync_reason=None)
    a.daemon.groups._follow_policy(gid, gone)
    (row,) = a.daemon.store.outbox()
    assert row.payload["intent"] == {"type": "drop_roles", "identities": [ghost]}
    await converged([a, b], gid)
    assert policy(b, gid)["admins"] == []


# -- invites and the view --------------------------------------------------------------------


async def revoked_at_relay(cluster: Cluster, invite_id: str) -> None:
    """Wait until the relay answers that the invite is revoked."""
    url = f"{cluster.relay.http_url}/v0/invites/{invite_id}"
    async with asyncio.timeout(WAIT), httpx.AsyncClient() as relay:
        while (await relay.get(url)).json()["status"] != "revoked":  # noqa: ASYNC110 - it announces nothing
            await asyncio.sleep(0.01)


async def test_an_inviter_that_may_no_longer_invite_closes_its_invites(
    cluster: Cluster,
) -> None:
    (a, b), gid = await cluster.group(2)
    assert await a.change_policy(gid, {"invite": "members"}) == "committing"
    await converged([a, b], gid)
    made = await b.create_invite(gid, max_uses=3)
    assert await a.change_policy(gid, {"invite": "owner"}) == "committing"
    await converged([a, b], gid)
    await revoked_at_relay(cluster, made["invite_id"])
    await kept_until(
        b, lambda kept: [i["status"] for i in kept["invites"]] == ["revoked"], "invites"
    )
    assert FileKeystore(b.data_dir / "keys").get(f"invite/{made['invite_id']}") is None
    await b.start()
    # The owner may still invite: its invites stay open.
    mine = await a.create_invite(gid)
    assert await a.change_policy(gid, {"remove": "admins"}) == "committing"
    await converged([a, b], gid)
    kept = {i["invite_id"]: i["status"] for i in (await stored(a, "invites"))["invites"]}
    assert kept[mine["invite_id"]] == "open"


async def test_a_removed_member_closes_its_invites(cluster: Cluster) -> None:
    (a, b), gid = await cluster.group(2)
    assert await a.change_policy(gid, {"invite": "members"}) == "committing"
    await converged([a, b], gid)
    made = await b.create_invite(gid)
    await a.remove_member(gid, b.me)
    await b.wait(lambda: status(b, gid) == "removed")
    # Revoked at the relay, then forgotten with the group it was for.
    await revoked_at_relay(cluster, made["invite_id"])
    await kept_until(b, lambda kept: kept["invites"] == [], "invites")
    assert FileKeystore(b.data_dir / "keys").get(f"invite/{made['invite_id']}") is None


async def test_the_view_shows_the_policy_the_floor_and_new_instances(cluster: Cluster) -> None:
    """G12 and G8: the policy summary and the floor; each instance's first
    epoch; a new instance of a verified member flagged, the flag kept (SPEC
    11); pending leaves."""
    a = await cluster.node()
    gid = await a.create_group("View", "What the human sees", {"floor": "mention"})
    await a.idle()
    b = await cluster.node()
    await cluster.invite(a, b, gid)
    await verify(a, b, gid)
    b2 = await cluster.node(identity_of=b)
    await cluster.invite(a, b2, gid)
    view = info(a, gid)
    assert view["policy_summary"] == {
        "invite": "owner",
        "remove": "owner",
        "max_members": 50,
        "max_agent_turns": 20,
        "freshness": None,
    }
    assert view["floor"] == {
        "mode": "mention",
        "pinned": True,
        "moderator": None,
        "effective_moderator": a.me,
        "holder": None,
    }
    bob = next(m for m in view["members"] if m["identity"] == b.me)
    assert bob["verified"] is True
    first = b.instance_id
    second = b2.instance_id
    epochs = {i["instance_id"]: i["joined_epoch"] for i in bob["instances"]}
    assert epochs == {first: 1, second: 2}
    assert bob["instances_since_verified"] == [second]
    # The verification is per epoch: verifying again covers the new instance.
    await verify(a, b, gid)
    bob = next(m for m in info(a, gid)["members"] if m["identity"] == b.me)
    assert bob["instances_since_verified"] == []
    assert view["pending_leaves"] == []
    me = next(m for m in view["members"] if m["self"])
    assert [i["joined_epoch"] for i in me["instances"]] == [0]


# -- review 52 regressions --------------------------------------------------------------------


def member_view(node: Node, gid: str, identity: str) -> dict[str, Any]:
    return next(m for m in info(node, gid)["members"] if m["identity"] == identity)


# It feeds the Python runtime a member list no core gives; a node's rule is held by
# runtime/tests/group_members_vectors.rs.
@pytest.mark.hosts("daemon", "embedded")
async def test_a_leaf_repeating_an_instance_id_never_passes_for_that_instance(
    cluster: Cluster,
) -> None:
    """F1: the core refuses a commit that repeats an instance id (SPEC 9.2),
    and the runtime doesn't take such a leaf for the instance either: its
    first epoch, the new-since-verified flag and the events go by id and
    mailbox. (The twin is fed in as the core's member list would show it.)"""
    a = await cluster.node()
    gid = await a.create_group("View", "Twin instance")
    await a.idle()
    b, c = await cluster.node(), await cluster.node()
    await cluster.invite(a, b, gid)
    await verify(a, b, gid)
    await cluster.invite(a, c, gid)  # a later epoch
    real = a.daemon.client
    src = next(m for m in real.members(raw(gid)) if m["identity"] == b.me)
    twin = {**src, "leaf_index": 7, "mailbox_id": "twin-mailbox"}

    class WithTwin:
        def __getattr__(self, name: str) -> Any:
            return getattr(real, name)

        def members(self, g: bytes) -> list[dict[str, Any]]:
            return [*real.members(g), twin]

    a.daemon.client = WithTwin()  # ty: ignore[invalid-assignment]
    try:
        a.daemon.groups.refresh(gid)
        bob = member_view(a, gid, b.me)
        events = membership_events(
            {"committer": {"identity": a.me}, "added": [twin], "removed": []},
            a.daemon.client.members(raw(gid)),
        )
    finally:
        a.daemon.client = real
    epochs = sorted((i["leaf_index"], i["joined_epoch"]) for i in bob["instances"])
    assert epochs == [(src["leaf_index"], 1), (7, a.epoch(gid))]
    assert bob["instances_since_verified"] == [src["instance_id_hex"]]
    assert [k for k, _ in events] == ["instance_joined"]


# It edits the running store; a node's rule is held by runtime/tests/api_routes_vectors.rs.
@pytest.mark.hosts("daemon", "embedded")
async def test_a_verification_from_before_the_upgrade_is_unknown(cluster: Cluster) -> None:
    """F3: a member verified by a daemon that didn't record the epoch: what
    joined since can't be told, so the view says unknown (null), not "none"."""
    a = await cluster.node()
    gid = await a.create_group("View", "Legacy verification")
    await a.idle()
    b = await cluster.node()
    await cluster.invite(a, b, gid)
    await verify(a, b, gid)
    # What the store's migration leaves for a row an older daemon verified.
    a.daemon.store._db.execute("UPDATE members SET verified_epoch = NULL")
    b2 = await cluster.node(identity_of=b)
    await cluster.invite(a, b2, gid)
    bob = member_view(a, gid, b.me)
    assert (bob["verified"], bob["instances_since_verified"]) == (True, None)
    await verify(a, b, gid)
    assert member_view(a, gid, b.me)["instances_since_verified"] == []


async def test_a_departed_admin_back_before_the_owner_saw_it_go_loses_the_role(
    cluster: Cluster, partition: Cut, heal: Cut
) -> None:
    """F4(a): an admin removed and added again while the owner was offline is
    present when the owner builds the cleanup. It departed all the same: its
    instances are newer than the departure, so the role goes."""
    a = await cluster.node()
    gid = await a.create_group("Roles", "Back before the owner looked")
    await a.idle()
    b, c = await cluster.node(), await cluster.node()
    for joiner in (b, c):
        await cluster.invite(a, joiner, gid)
    assert await a.change_policy(gid, {"invite": "admins", "remove": "admins"}) == "committing"
    await converged([a, b, c], gid)
    for who in (b, c):
        assert await a.set_role(gid, who.me, "admin") == "committing"
        await converged([a, b, c], gid)
    await partition(a)
    await b.remove_member(gid, c.me)
    await c.wait(lambda: status(c, gid) == "removed")
    back = await cluster.node(identity_of=c)
    await cluster.invite(b, back, gid, approve=False)
    await back.wait(lambda: back.has_group(gid))
    await heal(a)
    await a.wait(lambda: c.me not in policy(a, gid)["admins"])
    await converged([a, b, back], gid)
    assert policy(back, gid)["admins"] == [b.me]
    assert member_view(b, gid, c.me)["role"] == "member"
    assert data(a, "commit_failed") == []
    # Granted again on purpose, it keeps the role.
    assert await a.set_role(gid, c.me, "admin") == "committing"
    await converged([a, b, back], gid)
    assert c.me in policy(b, gid)["admins"]
    kv = {r["key"]: r["value"] for r in (await stored(a, "kv"))["kv"]}
    assert json.loads(kv.get(f"departed_roles/{gid}") or "{}") == {}


async def admins_that_may_do_all(nodes: list[Node], gid: str, admins: list[Node]) -> None:
    a = nodes[0]
    assert await a.change_policy(gid, {"invite": "admins", "remove": "admins"}) == "committing"
    await converged(nodes, gid)
    for who in admins:
        assert await a.set_role(gid, who.me, "admin") == "committing"
        await converged(nodes, gid)
    assert await a.change_policy(gid, {"floor_moderator": admins[-1].me}) == "committing"
    await converged(nodes, gid)


# The Python runtime takes the role in a commit of its own after the removal.
@pytest.mark.hosts("rust")
async def test_an_owners_removal_takes_the_role_whatever_the_owner_sees_next(
    cluster: Cluster, group: GroupFixture, malicious_relay: Proxy
) -> None:
    """The owner removes an admin, and the relay keeps the answer from the
    owner, lets another admin add the one that went, and hands the owner that
    Add first. The owner falls out of sync and commits nothing more; the
    role went with the removal, for a member on the Python runtime too."""
    (a, b, d, c), gid = await group(4, python=[2])
    await admins_that_may_do_all([a, b, d, c], gid, [b, c])
    held: list[Frame] = []

    def hold(frame: Frame) -> list[Frame]:
        if frame.get("t") == "accepted" or is_commit(frame):
            held.append(frame)
            return []
        return [frame]

    proxy = malicious_relay(a)
    proxy.server_filters.append(hold)
    epoch = b.epoch(gid)
    await a.remove_member(gid, c.me)
    await c.wait(lambda: status(c, gid) == "removed")
    for x in (b, d):
        await x.wait(lambda x=x: x.epoch(gid) == epoch + 1)
        assert (policy(x, gid)["admins"], policy(x, gid)["floor_moderator"]) == ([b.me], None)
    back = await cluster.node(identity_of=c)
    await cluster.invite(b, back, gid, approve=False)
    await back.wait(lambda: back.has_group(gid))
    await until(lambda: any((f.get("env") or {}).get("sender") == b.mailbox for f in held))
    proxy.server_filters.remove(hold)
    held.sort(key=lambda f: (f.get("env") or {}).get("sender") != b.mailbox)
    for frame in held:
        await proxy.inject(frame)
    await a.wait(lambda: bool(info(a, gid)["out_of_sync"]))
    await converged([b, d, back], gid)
    for x in (b, d, back):
        assert policy(x, gid)["admins"] == [b.me]
        assert member_view(x, gid, c.me)["role"] == "member"


@pytest.mark.hosts("rust")
@pytest.mark.parametrize("beaten_by", ["removal", "leave", "removal and return"])
async def test_an_owners_removal_beaten_by_another_commit_still_takes_the_role(
    cluster: Cluster,
    group: GroupFixture,
    malicious_relay: Proxy,
    advance: Callable[[float], Awaitable[None]],
    beaten_by: str,
) -> None:
    """The relay takes another admin's commit that removes the same member
    first, or carries the member's own leave, and the owner's is refused for
    its epoch. Built again, it has nobody to remove, or the member that came
    back meanwhile: the role goes either way."""
    (a, b, d, c), gid = await group(4, python=[2])
    await admins_that_may_do_all([a, b, d, c], gid, [b, c])
    held, released = hold_until_the_conflict(malicious_relay(a), all_kinds=True)
    if beaten_by == "leave":
        assert await c.leave(gid) == {"status": "leaving"}
        await b.wait(lambda: len(info(b, gid)["pending_leaves"]) == 1)
        # The owner, the lowest leaf, doesn't hear of it: another commits it.
        await advance_until(advance, 60, lambda: status(c, gid) == "left")
        await b.idle()
        await d.idle()
    else:
        await b.remove_member(gid, c.me)
        await c.wait(lambda: status(c, gid) == "removed")
    others = [b, d]
    returns = beaten_by == "removal and return"
    if returns:
        back = await cluster.node(identity_of=c)
        await cluster.invite(b, back, gid, approve=False)
        await back.wait(lambda: back.has_group(gid))
    await until(lambda: sum(map(is_commit, held)) == 1 + returns)
    await a.remove_member(gid, c.me)
    await until(lambda: bool(released))
    for x in (a, *others):
        await x.wait(lambda x=x: policy(x, gid)["admins"] == [b.me])
    await converged([a, *others], gid)
    assert policy(d, gid)["floor_moderator"] is None
    assert c.me not in {m["identity"] for m in info(d, gid)["members"]}
    assert data(a, "commit_failed") == []


async def test_a_returned_admin_loses_the_role_after_a_cleanup_with_nothing_to_drop(
    cluster: Cluster, partition: Cut, heal: Cut
) -> None:
    """Two admins were removed and added again while the owner's first
    instance was offline, and its second one made the first of them a plain
    member. The cleanup for that one finds nothing left to drop. The other
    one's role goes all the same: it isn't taken for a part of that cleanup."""
    a = await cluster.node()
    gid = await a.create_group("Roles", "Two back before the owner looked")
    await a.idle()
    b, c, d = [await cluster.node() for _ in range(3)]
    for joiner in (b, c, d):
        await cluster.invite(a, joiner, gid)
    a2 = await cluster.node(identity_of=a)
    await cluster.invite(a, a2, gid)
    assert await a.change_policy(gid, {"invite": "admins", "remove": "admins"}) == "committing"
    await converged([a, a2, b, c, d], gid)
    for who in (b, c, d):
        assert await a.set_role(gid, who.me, "admin") == "committing"
        await converged([a, a2, b, c, d], gid)
    await partition(a)

    async def back(gone: Node, others: list[Node]) -> Node:
        await b.remove_member(gid, gone.me)
        await gone.wait(lambda: status(gone, gid) == "removed")
        again = await cluster.node(identity_of=gone)
        await cluster.invite(b, again, gid, approve=False)
        await again.wait(lambda: again.has_group(gid))
        await converged([a2, b, again, *others], gid)
        return again

    d2 = await back(d, [c])
    assert await a2.set_role(gid, d.me, "member") == "committing"
    await converged([a2, b, c, d2], gid)
    c2 = await back(c, [d2])
    assert policy(b, gid)["admins"] == [b.me, c.me]
    await heal(a)
    await a.wait(lambda: c.me not in policy(a, gid)["admins"])
    await converged([a, a2, b, c2, d2], gid)
    assert policy(c2, gid)["admins"] == [b.me]
    assert data(a, "commit_failed") == []


async def test_a_role_for_a_member_gone_before_the_build_is_not_given(
    group: GroupFixture, partition: Cut, heal: Cut, advance: Callable[[float], Awaitable[None]]
) -> None:
    """F4(b): a role asked for while the owner was offline, for a member that
    left before the commit was built, is refused as it is built."""
    (a, b, c), gid = await group(3)
    await partition(a)
    assert await a.set_role(gid, c.me, "admin") == "committing"
    assert await c.leave(gid) == {"status": "leaving"}
    await b.wait(lambda: len(info(b, gid)["pending_leaves"]) == 1)
    # a, the lowest leaf, is away: b commits after the grace.
    await advance_until(advance, 60, lambda: status(c, gid) == "left")
    await b.idle()  # its commit is answered: `heal` moves the clock
    await heal(a)
    await a.wait(lambda: bool(data(a, "commit_failed")))
    await converged([a, b], gid)
    assert data(a, "commit_failed") == [{"intent": "role", "code": "not_permitted"}]
    assert c.me not in policy(b, gid)["admins"]


# It queues a row as an older Python daemon did; a node's rule is held by
# runtime/tests/group_policy_vectors.rs.
@pytest.mark.hosts("daemon", "embedded")
async def test_a_legacy_whole_policy_row_changes_only_require_verified(
    group: GroupFixture,
) -> None:
    """F5: a row an older daemon queued holds the whole policy it cached;
    only require_verified (the one change such a row could carry) is
    applied, so a transfer that landed meanwhile stays."""
    (a, b, c), gid = await group(3)
    stale = {**policy(b, gid), "require_verified": True}  # cached while a was the owner
    assert await a.transfer_ownership(gid, b.me, keep_admin=False) == "committing"
    await converged([a, b, c], gid)
    b.daemon._enqueue("commit", gid, {"intent": {"type": "policy", "policy": stale}})
    await converged([a, b, c], gid)
    p = policy(c, gid)
    assert (p["owner"], p["admins"], p["require_verified"]) == (b.me, [], True)


async def test_an_add_whose_welcome_is_on_its_way_counts_once(
    cluster: Cluster, malicious_relay: Proxy
) -> None:
    """F6: between an Add's merge and its Welcome the joiner is a member and
    its approval still `approving`: it counts once, so at max_members - 1
    the next join is approved."""
    a = await cluster.node()
    gid = await a.create_group("Small", "Room for four", {"max_members": 4})
    await a.idle()
    b = await cluster.node()
    await cluster.invite(a, b, gid)
    held: list[Frame] = []

    def hold_welcomes(frame: Frame) -> list[Frame]:
        env = frame.get("env") or {}
        if frame.get("t") == "send" and env.get("kind") == "welcome_wrapped" and not held:
            held.append(frame)
            return []
        return [frame]

    malicious_relay(a).client_filters.append(hold_welcomes)
    url = (await a.create_invite(gid, max_uses=2))["url"]
    c, d = await cluster.node(), await cluster.node()
    await c.accept_invite(url)
    await until(lambda: bool(held))
    await a.wait(lambda: len(info(a, gid)["members"]) == 3)
    await d.accept_invite(url)

    def request() -> Frame | None:
        asked = (f["env"] for f in malicious_relay(a).delivered if f["env"]["sender"] == d.mailbox)
        return next((e for e in asked if e["kind"] == "join_request"), None)

    await a.wait(lambda: request() is not None)
    msg_id = (request() or {})["msg_id"]
    await a.wait(lambda: a.inbox_state(f"join:{d.mailbox}", msg_id) == "done")
    # Auto-approved (it would wait for the human, refused `group_full`, if
    # c counted twice); its Add queues behind c's Welcome.
    assert a.approvals() == []
    kept = {r["identity"]: r["status"] for r in (await stored(a, "approvals"))["approvals"]}
    assert kept[d.me] == "approving"


# It answers in the relay's place in the Python client; a node's rule is held by
# runtime/tests/group_invites_vectors.rs.
@pytest.mark.hosts("daemon", "embedded")
async def test_a_revocation_the_relay_refuses_for_now_is_tried_again(
    group: GroupFixture,
    monkeypatch: pytest.MonkeyPatch,
    advance: Callable[[float], Awaitable[None]],
) -> None:
    """F7: the timer tries a closed invite's revocation again, after a
    backoff, when the relay answered `rate_limited` or `internal`, with
    no other wake-up."""
    (a, b), gid = await group(2)
    assert await a.change_policy(gid, {"invite": "members"}) == "committing"
    await converged([a, b], gid)
    made = await b.create_invite(gid)
    calls: list[str] = []
    real = b.daemon.rest.revoke_invite

    async def refuse_twice(invite_id: str) -> None:
        calls.append(invite_id)
        if len(calls) == 1:
            raise RelayError("rate_limited", "slow down")
        if len(calls) == 2:
            raise RelayError("internal", "try later")
        await real(invite_id)

    monkeypatch.setattr(b.daemon.rest, "revoke_invite", refuse_twice)
    assert await a.change_policy(gid, {"invite": "owner"}) == "committing"
    await converged([a, b], gid)

    def revoked() -> bool:
        invite = b.daemon.store.invite(made["invite_id"])
        return invite is not None and str(invite["status"]) == "revoked"

    # Small steps: the relay checks signed requests against its own clock.
    for _ in range(20):
        await until(lambda: bool(calls))
        if revoked():
            break
        await advance(5)
    await b.wait(revoked)
    assert len(calls) == 3
    assert (await b.daemon.rest.invite_meta(made["invite_id"]))["status"] == "revoked"


# It writes the departure into the running store; a node's rule is held by
# runtime/tests/group_policy_vectors.rs.
@pytest.mark.hosts("daemon", "embedded")
async def test_a_grant_to_a_departed_admin_that_came_back_sticks(group: GroupFixture) -> None:
    """Review 52 N4: an admin recorded as departed that came back still holds
    the role until the owner's cleanup lands. The human granting it admin
    then must not answer `unchanged` and leave the cleanup to drop it: the
    grant is committed (after dropping the stale role), which every member
    reads as a grant, so their departure records go and the role stays."""
    (a, b, c), gid = await group(3)
    assert await a.set_role(gid, c.me, "admin") == "committing"
    await converged([a, b, c], gid)
    # As the owner's instance sees c after a removal and a re-add it hadn't
    # cleaned up yet: departed at epoch 0, every instance newer.
    for n in (a, b):
        n.daemon.store.kv_set(f"departed_roles/{gid}", json.dumps({c.me: 0}))
    assert await a.set_role(gid, c.me, "admin") == "committing"
    await converged([a, b, c], gid)
    assert c.me in policy(b, gid)["admins"]
    for n in (a, b):
        assert n.daemon.groups._departed(gid) == {}
    a.daemon.update(gid)  # any later commit: no cleanup follows
    await converged([a, b, c], gid)
    assert c.me in policy(b, gid)["admins"]
    changes = [(d["from"], d["to"]) for d in data(b, "role_changed") if d["identity"] == c.me]
    assert changes == [("member", "admin"), ("admin", "member"), ("member", "admin")]
    # Without a departure record, the same grant is just unchanged.
    assert await a.set_role(gid, c.me, "admin") == "unchanged"


# It sets a Python node's store back by hand; a node's build is held by
# runtime/src/node/commits.rs, in a test of the same name.
@pytest.mark.hosts("daemon", "embedded")
async def test_a_departed_admin_the_store_doesnt_show_back_yet_loses_the_role(
    group: GroupFixture,
) -> None:
    """The core merged the commit that brought a departed admin back, and
    the store hasn't recorded it yet: a cleanup built in between drops the
    role all the same."""
    (a, b, c), gid = await group(3)
    assert a.daemon.set_role(gid, c.me, "admin") == "committing"
    await converged([a, b, c], gid)
    store = a.daemon.store
    store.kv_set(f"departed_roles/{gid}", json.dumps({c.me: 0}))
    store._db.execute("DELETE FROM members WHERE group_id = ? AND identity = ?", (gid, c.me))
    a.daemon._enqueue("commit", gid, {"intent": {"type": "drop_roles", "identities": [c.me]}})
    await b.wait(lambda: policy(b, gid)["admins"] == [])
    await converged([a, b, c], gid)
    assert data(a, "commit_failed") == []


# No route sends a close; a node's rule is held by runtime/tests/queue_message_vectors.rs.
@pytest.mark.hosts("daemon", "embedded")
async def test_only_the_owner_queues_a_close(cluster: Cluster) -> None:
    """SPEC 7.3: control.close is the owner's. A member that isn't the
    owner is refused at once, instead of sending one every receiver drops;
    the owner's reaches the others as close_requested."""
    (a, b), gid = await cluster.group(2)
    body = {"reason": "done"}
    with pytest.raises(DaemonError) as e:
        b.daemon.queue_message(gid, body, kind="control.close", origin="human")
    assert e.value.code == "forbidden"
    a.daemon.queue_message(gid, body, kind="control.close", origin="human")
    await b.wait(lambda: any(ev["type"] == "close_requested" for ev in b.daemon.store.events()))
