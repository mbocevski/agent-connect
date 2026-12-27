"""An instance of the owner that didn't see a removed admin go can't tell the
role left over from one that was granted (docs/groups.md, "Departed roles").
Its human hears who holds a role: after a rejoin, and when a new instance
joins. A removal whose outcome isn't known names whom it was for. All of it is
the human's alone."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, override

import pytest

from agentconnect.a2a_adapter import A2AAdapter, A2AOptions
from agentconnect.adapter import Event, GroupView
from agentconnect_harness.cluster import WAIT, Cluster, Node, advance_until, converged, status
from agentconnect_harness.headless import headless
from agentconnect_harness.proxy import Frame
from agentconnect_harness.wire import new_msg_id
from agentconnect_sdk import Event as SdkEvent

Advance = Callable[[float], Awaitable[None]]
GroupFixture = Callable[..., Awaitable[tuple[list[Node], str]]]


def info(n: Node, gid: str) -> dict[str, Any]:
    held = n.group_info(gid)
    assert held is not None
    return held


def instances(n: Node, gid: str, identity: str) -> set[str]:
    return {
        str(i["instance_id"])
        for m in info(n, gid)["members"]
        if m["identity"] == identity
        for i in m["instances"]
    }


async def lose_sync(n: Node, gid: str) -> None:
    """The relay tells the node that it dropped a commit meant for it."""
    lost = {"t": "queue_overflow", "group_id": gid, "msg_id": new_msg_id()}
    await n.proxy.inject({**lost, "epoch": n.epoch(gid), "lost": "handshake"})
    await n.wait(lambda: bool(info(n, gid)["out_of_sync"]))


def hold_commits(n: Node) -> Callable[[], None]:
    """The relay keeps every commit, and the answer to the node's own, from
    the node, until the answer is called."""

    def hold(frame: Frame) -> list[Frame]:
        commit = (frame.get("env") or {}).get("kind") == "commit"
        return [] if commit or frame.get("t") == "accepted" else [frame]

    n.proxy.server_filters.append(hold)
    return lambda: n.proxy.server_filters.remove(hold)


@pytest.mark.hosts("rust")
@pytest.mark.parametrize("back_as", ["the same instance", "a new instance"])
async def test_the_owner_hears_who_holds_a_role_after_a_rejoin_and_as_a_new_instance(
    cluster: Cluster, group: GroupFixture, back_as: str
) -> None:
    (a, b, c), gid = await group(3)
    everyone = [a, b, c]
    await a.change_policy(gid, {"invite": "admins", "remove": "admins"})
    await converged(everyone, gid)
    for who in (b, c):
        await a.set_role(gid, who.me, "admin")
        await converged(everyone, gid)
    first = instances(a, gid, c.me)

    # The owner's instance loses sync. Bob removes carol and adds her again.
    release = hold_commits(a)
    await lose_sync(a, gid)
    await b.remove_member(gid, c.me)
    await c.wait(lambda: status(c, gid) == "removed")
    if back_as == "the same instance":
        back = c
        await c.accept_invite((await b.create_invite(gid))["url"], rejoin=gid)
        # Still an admin by the policy: b's human is asked.
        await b.wait(lambda: len(b.approvals()) == 1)
        await b.approve(b.approvals()[0]["request_id"])
        await c.wait(lambda: status(c, gid) == "active")
    else:
        back = await cluster.node(identity_of=c)
        await cluster.invite(b, back, gid, approve=False)
        await cluster.admitted(b, back, gid)
    await converged([b, back], gid)
    assert c.me in info(b, gid)["policy"]["admins"], "the role was left over"

    # A new instance of the owner: nothing to compare with.
    second = await cluster.node(identity_of=a)
    await cluster.invite(b, second, gid, approve=False)
    await cluster.admitted(b, second, gid)
    await converged([b, back, second], gid)
    (told,) = second.human_events(gid, "roles_held")
    assert {r["identity"]: r["seen"] for r in told["roles"]} == {
        b.me: "unknown",
        c.me: "unknown",
    }

    # It takes the lost instance out, which then rejoins.
    (lost,) = instances(second, gid, a.me) - {second.instance_id}
    await second.api("POST", f"/v0/groups/{gid}/members/{a.me}/remove", {"instances": [lost]})
    await second.wait(lambda: instances(second, gid, a.me) == {second.instance_id})
    release()
    # As the human adds a device of one's own: by a replica invite pinned to it.
    invite = await second.create_invite(gid, replica=True, instance=a.device_key)
    await a.accept_invite(invite["url"], rejoin=gid)
    await a.wait(lambda: not info(a, gid)["out_of_sync"])
    await converged([a, b, back, second], gid)
    (told,) = a.human_events(gid, "group_rejoined")
    now = instances(b, gid, c.me)
    same = back is c
    assert (now == first) is same
    held = {r["identity"]: r for r in told["roles"]}
    assert set(held) == {b.me, c.me}
    assert held[b.me]["seen"] == "known"
    assert held[c.me] == {
        "identity": c.me,
        "roles": ["admin"],
        "seen": "known" if same else "new",
        "known_instances": sorted(now) if same else [],
        "new_instances": [] if same else sorted(now),
    }


@pytest.mark.hosts("rust")
async def test_a_removal_with_an_unknown_outcome_names_whom_it_was_for_to_the_human(
    group: GroupFixture, advance: Advance
) -> None:
    (a, b, c), gid = await group(3)
    # Never let go: an answer that came after it would confirm the commit, and
    # alice would hear that carol was removed instead of a failure.
    hold_commits(a)
    await a.remove_member(gid, c.me)
    await c.wait(lambda: status(c, gid) == "removed")
    await lose_sync(a, gid)
    # `removal_failed` is written after `commit_failed`: wait for the second.
    await advance_until(advance, 30, lambda: bool(a.human_events(gid, "removal_failed")))
    (failed,) = [e for e in a.event_rows(gid) if e["type"] == "commit_failed"]
    assert failed["data"] == {"intent": "remove", "code": "out_of_sync", "outcome": "unknown"}
    (told,) = a.human_events(gid, "removal_failed")
    assert told == {
        "identity": c.me,
        "intent": "remove",
        "code": "out_of_sync",
        "outcome": "unknown",
        "commit_failed_event_id": failed["event_id"],
    }
    # The outcome was unknown to alice alone: it had landed.
    await b.wait(lambda: c.me not in {m["identity"] for m in info(b, gid)["members"]})


def refuse_landed(n: Node, code: str) -> Callable[[], None]:
    """The relay hands the node's commits on, keeps every commit from the node
    and answers its own with ``code``, until the answer is called."""
    sent: dict[str, int] = {}

    def seen(frame: Frame) -> list[Frame]:
        env = frame.get("env") or {}
        if frame.get("t") == "send" and env.get("kind") == "commit":
            sent[env["msg_id"]] = env["epoch"]
        return [frame]

    def lying(frame: Frame) -> list[Frame]:
        env = frame.get("env") or {}
        if frame.get("t") == "deliver" and env.get("kind") == "commit":
            return []
        if frame.get("t") in ("accepted", "error") and frame.get("msg_id") in sent:
            refusal = {"t": "error", "msg_id": frame["msg_id"], "code": code, "detail": "no"}
            if code == "epoch_conflict":
                refusal["current_epoch"] = sent[frame["msg_id"]] + 1
            return [refusal]
        return [frame]

    n.proxy.client_filters.append(seen)
    n.proxy.server_filters.append(lying)
    return lambda: n.proxy.server_filters.remove(lying)


async def test_the_human_hears_later_that_a_refused_removal_landed(
    cluster: Cluster, group: GroupFixture, advance: Advance
) -> None:
    """Nothing says so while the relay keeps the commits back. The next one
    that arrives shows that the group moved on, and the rejoin who is gone."""
    (a, b, c), gid = await group(3)
    second = await cluster.node(identity_of=a)
    await cluster.invite(a, second, gid)
    await converged([a, b, c, second], gid)
    honest = refuse_landed(a, "bad_request")
    await a.api("POST", f"/v0/groups/{gid}/members/{c.me}/remove", {})
    await b.wait(lambda: c.me not in {m["identity"] for m in info(b, gid)["members"]})
    await advance_until(advance, 30, lambda: bool(a.human_events(gid, "removal_failed")))
    assert not info(a, gid)["out_of_sync"]
    assert c.me in {m["identity"] for m in info(a, gid)["members"]}

    honest()
    # Only the owner may take out the instance that is behind, to rejoin.
    path = f"/v0/groups/{gid}/members/{a.me}/remove"
    await second.api("POST", path, {"instances": [a.instance_id]})
    await second.wait(lambda: instances(second, gid, a.me) == {second.instance_id})
    await a.wait(lambda: bool(info(a, gid)["out_of_sync"]))
    # As the human adds a device of one's own: by a replica invite pinned to it.
    invite = await second.create_invite(gid, replica=True, instance=a.device_key)
    await a.accept_invite(invite["url"], rejoin=gid)
    await a.wait(lambda: bool(a.human_events(gid, "group_rejoined")))
    (told,) = a.human_events(gid, "group_rejoined")
    assert told["members_gone"] == [c.me]


@pytest.mark.parametrize("named", [False, True], ids=["identity", "instance"])
@pytest.mark.parametrize("code", ["bad_request", "not_member", "epoch_conflict"])
async def test_a_removal_the_relay_only_says_failed_has_an_unknown_outcome(
    cluster: Cluster, group: GroupFixture, advance: Advance, code: str, named: bool
) -> None:
    """The relay hands the owner's commit on, keeps the owner's own copy back
    and answers with an error: the removal landed, whatever it says."""
    (a, b, c), gid = await group(3)
    refuse_landed(a, code)
    body = {"instances": [c.instance_id]} if named else {}
    await a.api("POST", f"/v0/groups/{gid}/members/{c.me}/remove", body)
    await b.wait(lambda: c.me not in {m["identity"] for m in info(b, gid)["members"]})
    await advance_until(advance, 30, lambda: bool(a.human_events(gid, "removal_failed")))
    (told,) = a.human_events(gid, "removal_failed")
    assert (told["identity"], told["outcome"]) == (c.me, "unknown")
    assert told.get("instances") == ([c.instance_id] if named else None)


@pytest.mark.parametrize("code", ["bad_request", "not_member", "epoch_conflict"])
async def test_an_undone_join_the_relay_only_says_failed_names_no_member_to_the_agent(
    cluster: Cluster, group: GroupFixture, advance: Advance, code: str
) -> None:
    """The inviter takes a joiner out again whose invite was revoked. The relay
    hands that commit on, keeps the inviter's own copy back and answers with an
    error. The joiner is gone, so nobody is told that it is still a member."""
    (a, b), gid = await group(2)
    joiner = await cluster.node("joiner")
    refused: list[str] = []

    def refuse_the_welcome(frame: Frame) -> list[Frame]:
        env = frame.get("env") or {}
        if frame.get("t") != "send" or env.get("kind") != "welcome_wrapped":
            return [frame]
        refused.append(env["msg_id"])
        a.proxy._forged.append({"t": "error", "msg_id": env["msg_id"], "code": "internal"})
        return []

    a.proxy.client_filters.append(refuse_the_welcome)
    invite = await a.create_invite(gid, ttl_secs=86_400)
    await joiner.accept_invite(invite["url"])
    await a.wait(lambda: bool(refused))
    await b.wait(lambda: joiner.me in {m["identity"] for m in info(b, gid)["members"]})
    refuse_landed(a, code)
    await a.api("DELETE", f"/v0/invites/{invite['invite_id']}")
    await advance_until(
        advance, 2, lambda: joiner.me not in {m["identity"] for m in info(b, gid)["members"]}
    )
    await advance_until(advance, 30, lambda: bool(a.human_events(gid, "removal_failed")))
    (told,) = a.human_events(gid, "removal_failed")
    assert (told["identity"], told["instances"]) == (joiner.me, [joiner.instance_id])
    assert told["outcome"] == "unknown"
    for scope in ("human", "agent"):
        page = await a.api("GET", "/v0/events", scope=scope)
        failed = [e["data"] for e in page["events"] if e["type"] == "commit_failed"]
        (undo,) = [d for d in failed if d["intent"] == "remove_instances"]
        expected = {"intent": "remove_instances", "code": told["code"], "outcome": "unknown"}
        assert undo == expected, scope


HUMANS_EVENTS = {"group_rejoined", "removal_failed", "roles_held"}


async def tell_all(cluster: Cluster, a: Node, n: Node, gid: str, advance: Advance) -> None:
    """Every event of the human's, on ``n``: another instance of the owner
    ``a`` of a group with an admin and a member."""
    (admin,) = info(a, gid)["policy"]["admins"]
    member = next(m["identity"] for m in info(a, gid)["members"] if m["role"] == "member")
    await cluster.invite(a, n, gid, approve=False)
    await cluster.admitted(a, n, gid)
    await cluster.settle(gid, a.epoch(gid))

    release = hold_commits(n)
    path = f"/v0/groups/{gid}/members"
    await n.api("POST", f"{path}/{member}/remove", {})
    await a.wait(lambda: member not in {m["identity"] for m in info(a, gid)["members"]})
    await lose_sync(n, gid)
    await advance_until(advance, 30, lambda: bool(n.human_events(gid, "removal_failed")))
    epoch = a.epoch(gid)
    await a.api("POST", f"{path}/{a.me}/remove", {"instances": [n.instance_id]})
    await a.wait(lambda: a.epoch(gid) > epoch)
    release()
    invite = await a.create_invite(gid, replica=True, instance=n.device_key)
    await n.accept_invite(invite["url"], rejoin=gid)
    await n.wait(lambda: not info(n, gid)["out_of_sync"])
    await n.wait(lambda: bool(n.human_events(gid, "group_rejoined")))

    told = {e["type"]: e["data"] for e in n.event_rows(gid)}
    assert set(told) >= HUMANS_EVENTS
    assert told["removal_failed"]["identity"] == member
    for kind in ("roles_held", "group_rejoined"):
        assert [r["identity"] for r in told[kind]["roles"]] == [admin]


class HeardA2A(A2AAdapter):
    """The A2A adapter, with the events the node hands it kept."""

    heard: list[Event]

    @override
    async def on_event(self, group: GroupView | None, event: Event) -> None:
        self.heard.append(event)
        await super().on_event(group, event)


@dataclass
class Agent:
    """A node, with the events its agent was handed, by the way under test."""

    node: Node
    hear: Callable[[], Awaitable[list[tuple[str, Any]]]]
    close: Callable[[], Awaitable[None]]


async def nothing() -> None:
    """An agent that ends with its node."""


async def headless_agent(
    cluster: Cluster, owner: Node, sockdir: Path, mode: Literal["webhook", "sse"]
) -> Agent:
    served = await headless(cluster, "n", sockdir, mode, host="daemon", identity_of=owner)
    heard: list[tuple[str, Any]] = []

    @served.sdk.on_event
    async def on_event(event: SdkEvent, _group: Any) -> None:
        heard.append((event.type, event.data))

    stream = asyncio.create_task(served.sdk.stream()) if mode == "sse" else None

    async def hear() -> list[tuple[str, Any]]:
        return heard

    async def close() -> None:
        if stream is not None:
            stream.cancel()
            await asyncio.gather(stream, return_exceptions=True)
        await served.close()

    return Agent(served.node, hear, close)


async def embedded_agent(cluster: Cluster, owner: Node, sockdir: Path) -> Agent:
    n = await cluster.hosted("n", host="embedded", data_dir=sockdir / "n", identity_of=owner)

    async def hear() -> list[tuple[str, Any]]:
        return [(e.type, e.data) for e in n.handled if isinstance(e, SdkEvent)]

    return Agent(n, hear, nothing)


async def a2a_agent(cluster: Cluster, owner: Node) -> Agent:
    adapter = HeardA2A(A2AOptions(local_agent_url="http://127.0.0.1:1/", facade_port=None))
    adapter.heard = []
    n = await cluster.node(
        "n",
        host="rust",
        default_adapter="a2a",
        make_adapters=lambda _config, _clock: [adapter],
        identity_of=owner,
    )

    async def hear() -> list[tuple[str, Any]]:
        return [(e.type, e.data) for e in adapter.heard]

    return Agent(n, hear, nothing)


async def mcp_agent(cluster: Cluster, owner: Node, sockdir: Path) -> Agent:
    n = await cluster.node(
        "n", host="rust", data_dir=sockdir / "n", default_adapter="mcp", identity_of=owner
    )
    session = await cluster.mcp("session", data_dir=n.data_dir)

    async def hear() -> list[tuple[str, Any]]:
        page = await session.client.ok("agentconnect_events", {})
        return [(e["type"], e["data"]) for e in page["events"]]

    return Agent(n, hear, nothing)


@pytest.mark.hosts("rust")  # once: each case starts the host it is about
@pytest.mark.parametrize("way", ["webhook", "sse", "embedded", "a2a", "mcp"])
async def test_no_agent_hears_who_holds_a_role_or_whom_a_removal_was_for(
    cluster: Cluster, sockdir: Path, advance: Advance, way: str
) -> None:
    """By every way events reach an agent (the restricted tier's are in
    ``runtime/tests/api_restricted_tier.rs``). What it may hear comes the same
    way: the failure without a name, and that the group was rejoined."""
    a = await cluster.node("owner", host="rust")
    gid = await a.create_group("Roles", "Who holds one")
    await a.idle()
    b, c = await cluster.node("admin", host="rust"), await cluster.node("member", host="rust")
    for joiner in (b, c):
        await cluster.invite(a, joiner, gid)
    await a.set_role(gid, b.me, "admin")
    await converged([a, b, c], gid)
    match way:
        case "webhook" | "sse":
            agent = await headless_agent(cluster, a, sockdir, way)
        case "embedded":
            agent = await embedded_agent(cluster, a, sockdir)
        case "a2a":
            agent = await a2a_agent(cluster, a)
        case _:
            agent = await mcp_agent(cluster, a, sockdir)

    await tell_all(cluster, a, agent.node, gid, advance)

    async def rejoined() -> list[tuple[str, Any]]:
        while True:
            heard = await agent.hear()
            if "rejoined" in {kind for kind, _ in heard}:
                return heard
            await asyncio.sleep(0.01)

    heard = await asyncio.wait_for(rejoined(), WAIT)
    page = await agent.node.api("GET", "/v0/events", scope="agent")
    logged = [(e["type"], e["data"]) for e in page["events"]]
    for got in (heard, logged):
        kinds = {kind for kind, _ in got}
        assert not kinds & HUMANS_EVENTS
        failed = [data for kind, data in got if kind == "commit_failed"]
        assert failed == [{"intent": "remove", "code": "out_of_sync", "outcome": "unknown"}]
        assert not [data for _, data in got if "roles" in data]
    await agent.close()
