"""A node fails or crashes at every step of publishing a listing and of a
knock (ADR-004, docs/discovery.md, SPEC 6.6), against the real relay and
directory. Nothing is lost and nothing is done twice: one listing with one
door, one approval, one Welcome and one group, and no knock's secret kept
once it is over.

Each scenario reads the node's database where the failure left it, and again
at the end. The relay and the directory use the system clock and the nodes
the cluster's, which starts at the real time: a scenario moves it by less
than the 300 s a signed request may be off."""

from __future__ import annotations

import json
import random
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

import httpx
import pytest

import agentconnect_core as ac
from agentconnect_harness.cluster import (
    WAIT,
    Cluster,
    Node,
    advance_until,
    converged,
    core_of,
    status,
)
from agentconnect_harness.crash import Advance, arm, fired, retried, started, until
from agentconnect_harness.directory import DirectoryProcess
from agentconnect_harness.stored import dump, stored
from agentconnect_harness.wire import b64

MODES = ("raise", "crash")
STEPS = ("before_core", "after_core", "in_tx", "after_tx", "after_consume")

CARD: dict[str, Any] = {
    "name": "Release planner",
    "description": "Plans release trains.",
    "version": "1.0.0",
    "defaultInputModes": ["text/plain"],
    "defaultOutputModes": ["text/plain"],
    "skills": [{"id": "plan", "name": "Planning", "description": "Plans.", "tags": ["planning"]}],
}

#: How long before a token expires the human is warned (SPEC 13.2.1).
TOKEN_WARNING = 14 * 86_400

Rows = list[dict[str, Any]]


@dataclass
class World:
    """What every scenario here runs on."""

    cluster: Cluster
    directory: DirectoryProcess
    rng: random.Random
    advance: Advance

    async def node(self, name: str) -> Node:
        return await self.cluster.node(name, directories=(self.directory.config,))

    def request(self, node: Node, lifetime: int = 30 * 86_400) -> tuple[str, dict[str, Any]]:
        """A listing name of this scenario's own (the directory is shared),
        and the request that publishes it, with a token for ``lifetime``
        seconds."""
        name = f"c{self.rng.getrandbits(48):012x}"
        now = int(self.cluster.clock.now().timestamp())
        token = json.loads(self.directory.token(name, node.me, now, lifetime))
        return name, {"directory": self.directory.host, "card": CARD, "token": token}

    async def pair(self) -> tuple[Node, Node, str]:
        """An owner with a published listing, a knocker, and the listing's
        reference."""
        owner, k = await self.node("owner"), await self.node("knocker")
        name, request = self.request(owner)
        assert (await publish(owner, request))["state"] == "published"
        return owner, k, f"{self.directory.host}/a/{name}"

    async def published_and_quiet(self, node: Node) -> str:
        """Publish a listing, and wait until nothing wakes the node's listing
        worker any more; the listing's name. A pass the publish woke would
        take up a withdrawal asked for meanwhile, before the request does.

        The token's warning is due a second after the publish. The worker
        sleeps until then once a pass is over; the warning comes from a pass
        that began after that, and a withdrawal is only looked for as a pass
        begins."""
        name, request = self.request(node, TOKEN_WARNING + 1)
        assert (await publish(node, request))["state"] == "published"

        def asleep() -> bool:
            wake = started(node)._next_wake_for_testing()
            return wake is not None and 0 < wake <= 1

        def warned() -> bool:
            page = node.api_now("GET", "/v0/events?after=0") or {"events": []}
            return any(e["type"] == "listing_token_expiring" for e in page["events"])

        await until(asleep)
        await self.advance(1.001)
        await node.wait(warned)
        return name

    async def listed(self, name: str) -> httpx.Response:
        """The directory's answer for the listing ``name``."""
        async with httpx.AsyncClient(trust_env=False) as http:
            return await http.get(f"{self.directory.url}/a/{name}.json")

    async def goes_on(self, node: Node, mode: str, done: Callable[[], bool]) -> None:
        """After the failure: its retry, or a new start, gets ``node`` to
        ``done``."""
        if mode == "crash":
            await node.restart()
            await node.wait(done)
            return
        await retried(node, self.advance, done)


@pytest.fixture
def world(
    cluster: Cluster, directory: DirectoryProcess, rng: random.Random, advance: Advance
) -> World:
    return World(cluster, directory, rng, advance)


# What a scenario asks of a node.


async def publish(node: Node, request: dict[str, Any]) -> dict[str, Any]:
    """The human publishes the listing they were shown."""
    shown = await node.api("POST", "/v0/listing/preview", request)
    body = {**request, "content_sha256": shown["content_sha256"]}
    return await node.api("POST", "/v0/listing/publish", body)


async def withdraw(node: Node) -> dict[str, Any]:
    return await node.api("POST", "/v0/listing/withdraw", {}, scope="agent")


async def knock(node: Node, ref: str) -> str:
    """The agent knocks on the listing ``ref``; the knock's id."""
    sent = await node.api("POST", "/v0/knocks", {"listing": ref}, scope="agent")
    assert sent["status"] == "queued"
    return str(sent["knock_id"])


def listing_state(node: Node) -> str | None:
    row = (node.api_now("GET", "/v0/listing") or {}).get("listing")
    return None if row is None else str(row["state"])


async def fails(node: Node, point: str, asked: Awaitable[Any]) -> None:
    """What was asked fails, and does so at ``point``."""
    with pytest.raises(Exception):  # noqa: B017, PT011 - whichever way it was cut off
        await asked
    await until(lambda: fired(node, point))


# What it leaves.


async def waiting(owner: Node) -> str:
    """The one knock the owner's human is asked about."""
    await owner.wait(lambda: bool(owner.approvals()))
    (request,) = owner.approvals()
    assert request["kind"] == "knock"
    return str(request["request_id"])


def acks(node: Node) -> set[str]:
    """The ``msg_id`` of every frame ``node`` acks from here on."""
    acked: set[str] = set()

    def note(frame: dict[str, Any]) -> list[dict[str, Any]]:
        if frame.get("t") == "ack":
            acked.add(frame["msg_id"])
        return [frame]

    node.proxy.client_filters.append(note)
    return acked


def told(rows: dict[str, Rows], kind: str) -> Rows:
    return [e for e in rows["events"] if e["type"] == kind]


def knocks_in(rows: dict[str, Rows]) -> Rows:
    """The knocks' own frames waiting in the outbox."""
    return [r for r in rows["outbox"] if '"door_id"' in str(r["payload"])]


# -- a listing --------------------------------------------------------------------

#: What a crash at each step leaves: the listing's state, whether it is
#: signed, and its door's state.
PUBLISHING = {
    "door.after_register": ("publishing", False, "registering"),
    "listing.after_sign": ("publishing", True, "registered"),
    "listing.after_post": ("publishing", True, "registered"),
}


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("point", PUBLISHING)
async def test_a_listing_is_published_once(world: World, point: str, mode: str) -> None:
    node = await world.node("owner")
    name, request = world.request(node)
    arm(node, point, mode)
    await fails(node, point, publish(node, request))
    if mode == "crash":
        left = await stored(node, "listings", "doors", "events")
        (row,), (door,) = left["listings"], left["doors"]
        assert (row["state"], row["pending"] is not None, door["state"]) == PUBLISHING[point]
        assert told(left, "listing_published") == []
        await node.start()
        await node.wait(lambda: listing_state(node) == "published")
    else:
        # The human heard that it failed, and publishes it again.
        assert (await publish(node, request))["state"] == "published"
    listing = ac.verify_listing((await world.listed(name)).content)
    assert listing.door is not None
    left = await stored(node, "listings", "doors", "events")
    assert [(d["door_id"], d["state"]) for d in left["doors"]] == [
        (b64(listing.door["id"]), "current")
    ]
    assert [r["state"] for r in left["listings"]] == ["published"]
    assert len(told(left, "listing_published")) == 1


@pytest.mark.parametrize("mode", MODES)
async def test_a_listing_is_withdrawn_once(world: World, mode: str) -> None:
    node = await world.node("owner")
    name = await world.published_and_quiet(node)
    # A crash here is a panic of one task: the request's end wakes the listing
    # worker, which would finish the withdrawal before the node has stopped,
    # so its pass of the point panics too.
    arm(node, "withdraw.after_close", mode, times=2 if mode == "crash" else 1)
    await fails(node, "withdraw.after_close", withdraw(node))
    if mode == "crash":
        # The doors' keys are gone, and the directory still lists it.
        left = await stored(node, "listings", "doors")
        assert (await world.listed(name)).status_code == 200
        assert ([r["state"] for r in left["listings"]], left["doors"]) == (["withdrawing"], [])
        await node.start()
        await node.wait(lambda: listing_state(node) == "withdrawn")
    else:
        await retried(node, world.advance, lambda: listing_state(node) == "withdrawn")
    assert (await world.listed(name)).status_code == 410
    left = await stored(node, "doors", "events")
    assert left["doors"] == []
    assert len(told(left, "listing_withdrawn")) == 1


# -- a knock ----------------------------------------------------------------------


@pytest.mark.parametrize("mode", MODES)
async def test_a_knock_that_wasnt_recorded_leaves_nothing(world: World, mode: str) -> None:
    """The core made the knock, and nothing kept it: no secret, nothing to
    send, and the agent may knock again."""
    owner, k, ref = await world.pair()
    arm(k, "knock_send.after_core", mode)
    await fails(k, "knock_send.after_core", knock(k, ref))
    left = await stored(k, "knocks", "outbox")
    assert (left["knocks"], knocks_in(left)) == ([], [])
    await k.start()
    await knock(k, ref)
    gid = (await owner.approve(await waiting(owner)))["group_id"]
    await k.wait(lambda: status(k, gid) == "active")


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("step", ["in_tx", "after_tx"])
async def test_a_received_knock_is_recorded_once(world: World, step: str, mode: str) -> None:
    owner, k, ref = await world.pair()
    point = f"knock.{step}"
    acked = acks(owner)
    arm(owner, point, mode)
    await knock(k, ref)
    await until(lambda: fired(owner, point))
    if mode == "crash":
        # Recorded whole, or not at all.
        await owner.stop()
        left = dump(owner.data_dir, ("knock_requests", "knock_ledger", "inbox", "events"))
        kept = 1 if step == "after_tx" else 0
        assert [len(left[t]) for t in ("knock_requests", "knock_ledger")] == [kept, kept]
        assert len(told(left, "knock_received")) == kept
        assert len([r for r in left["inbox"] if str(r["sender"]).startswith("knock:")]) == kept
    await world.goes_on(owner, mode, lambda: bool(owner.approvals()))
    request = await waiting(owner)
    # A knock recorded before the failure comes again and changes nothing. Its
    # frame is acked once that has happened, and the retry's timer may not be
    # set yet: move the clock until it is.
    await advance_until(
        world.advance, 1, lambda: {f["env"]["msg_id"] for f in owner.proxy.delivered} <= acked
    )
    await world.advance(60)
    await owner.idle()
    gid = (await owner.approve(request))["group_id"]
    await k.wait(lambda: status(k, gid) == "active")
    left = await stored(owner, "knock_requests", "knock_ledger", "events")
    assert [len(left[t]) for t in ("knock_requests", "knock_ledger")] == [1, 1]
    assert len(told(left, "knock_received")) == 1


@pytest.mark.parametrize("mode", MODES)
async def test_an_approval_without_its_group_can_be_made_again(world: World, mode: str) -> None:
    owner, k, ref = await world.pair()
    await knock(k, ref)
    request = await waiting(owner)
    arm(owner, "knock_approve.after_group", mode)
    await fails(owner, "knock_approve.after_group", owner.approve(request))
    # Still the human's to decide: it waits with its secret, nobody was let
    # in and nothing of an approval is queued.
    left = await stored(owner, "knock_requests", "groups", "outbox", "events")
    (row,) = left["knock_requests"]
    assert (row["status"], row["group_id"], row["knock"] is not None) == ("pending", None, True)
    assert (left["groups"], left["outbox"], told(left, "knock_approved")) == ([], [], [])
    await owner.start()
    assert await waiting(owner) == request
    gid = (await owner.approve(request))["group_id"]
    await k.wait(lambda: status(k, gid) == "active")
    await converged([owner, k], gid)
    left = await stored(owner, "groups", "events")
    assert [g["group_id"] for g in left["groups"]] == [gid]
    assert len(told(left, "knock_approved")) == 1


@pytest.mark.parametrize("mode", MODES)
async def test_the_welcome_of_an_approval_goes_once(world: World, mode: str) -> None:
    owner, k, ref = await world.pair()
    await knock(k, ref)
    request = await waiting(owner)
    arm(owner, "knock_add.after_welcome", mode)
    gid = (await owner.approve(request))["group_id"]
    await until(lambda: fired(owner, "knock_add.after_welcome"))
    if mode == "crash":
        # The approval still runs, and the group is still kept from the agent.
        await owner.stop()
        left = dump(owner.data_dir, ("knock_requests", "groups"))
        assert [r["status"] for r in left["knock_requests"]] == ["approving"]
        assert [g["hidden"] for g in left["groups"]] == [1]
    await world.goes_on(owner, mode, lambda: owner.outbox_queued == 0)
    await k.wait(lambda: status(k, gid) == "active")
    await converged([owner, k], gid)
    welcomes = [f for f in k.proxy.delivered if f["env"].get("kind") == "welcome_wrapped"]
    assert len({f["env"]["msg_id"] for f in welcomes}) == 1
    left = await stored(owner, "knock_requests", "groups")
    # Done, and the knock's secret went with it.
    assert [(r["status"], r["knock"]) for r in left["knock_requests"]] == [("approved", None)]
    assert [g["hidden"] for g in left["groups"]] == [0]
    assert len(told(await stored(k, "events"), "joined")) == 1


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("step", [*STEPS, "consume"])
async def test_a_knocks_welcome_joins_once(world: World, step: str, mode: str) -> None:
    owner, k, ref = await world.pair()
    acked: list[str] = []

    def acks(frame: dict[str, Any]) -> list[dict[str, Any]]:
        if frame.get("t") == "ack":
            acked.append(frame["msg_id"])
        return [frame]

    k.proxy.client_filters.append(acks)
    await knock(k, ref)
    request = await waiting(owner)
    await k.wait(lambda: k.outbox_queued == 0)
    point = "core.consume.before_commit" if step == "consume" else f"knock_welcome.{step}"
    arm(k, point, mode)
    gid = (await owner.approve(request))["group_id"]
    await until(lambda: fired(k, point))
    if mode == "crash":
        # The group, the knock and `joined` are recorded together or not at
        # all; the knock keeps its secret until then.
        await k.stop()
        left = dump(k.data_dir, ("knocks", "groups", "events"))
        recorded = step in ("after_tx", "consume", "after_consume")
        (row,) = left["knocks"]
        assert (row["status"], row["secret"] is None) == (
            ("joined", True) if recorded else ("sent", False)
        )
        assert [g["group_id"] for g in left["groups"]] == ([gid] if recorded else [])
        assert len(told(left, "joined")) == int(recorded)
    await world.goes_on(k, mode, lambda: status(k, gid) == "active" and not k.outbox_queued)
    await converged([owner, k], gid)
    # The Welcome's journal entry may go with a retry still to come, which may
    # not be scheduled yet: move the clock as its timer is armed, not once. The
    # ack tells that it went: the running node's own core isn't opened to look,
    # since opening one writes and would lock the node out.
    (welcome,) = {
        f["env"]["msg_id"] for f in k.proxy.delivered if f["env"].get("kind") == "welcome_wrapped"
    }
    await retried(k, world.advance, lambda: welcome in acked)
    await k.idle()
    left = await stored(k, "knocks", "groups", "events")
    assert [(r["status"], r["secret"]) for r in left["knocks"]] == [("joined", None)]
    assert [g["group_id"] for g in left["groups"]] == [gid]
    assert len(told(left, "joined")) == 1
    assert core_of(k).journal_pending() == []


async def test_a_message_in_the_hidden_window_waits_for_the_agent(world: World) -> None:
    """The Welcome went out and the approval isn't recorded done yet: a
    message the knocker sends meanwhile, and the group's events, reach the
    owner's agent only once the group is the agent's."""
    owner, k, ref = await world.pair()
    await knock(k, ref)
    request = await waiting(owner)
    arm(owner, "knock_add.after_welcome", "raise")
    gid = (await owner.approve(request))["group_id"]
    await until(lambda: fired(owner, "knock_add.after_welcome"))
    await k.wait(lambda: status(k, gid) == "active")
    seen = len(owner.proxy.delivered)
    await k.send(gid, {"text": "early"})
    await owner.wait(
        lambda: any(
            f["env"].get("kind") == "application" and f["env"].get("group_id") == gid
            for f in owner.proxy.delivered[seen:]
        )
    )
    assert owner.adapter.texts(gid) == []
    assert [e for e in owner.adapter.events if e.group_id == gid] == []
    await retried(owner, world.advance, lambda: owner.outbox_queued == 0)
    await owner.adapter.wait_for(lambda: owner.adapter.texts(gid) == ["early"], WAIT)
    await owner.adapter.wait_for(
        lambda: any(e.type == "member_joined" and e.group_id == gid for e in owner.adapter.events),
        WAIT,
    )
    mine = [e.type for e in owner.adapter.events if e.group_id == gid]
    assert (mine[0], mine.count("member_joined")) == ("member_joined", 1)
