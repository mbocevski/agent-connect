"""What the crash scenarios share: a node cut off or failed at a failpoint
(ADR-004), on either runtime, started again, and read afterwards.

``crash`` cuts the node off at the failpoint, as a killed process is;
``raise`` is a failure there the node retries. A failpoint is ``<path>.<step>``,
or ``core.<point>`` for one of the node's core: there ``crash`` is a panic,
which the node takes as a failure too, so its scenario restarts it."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from typing import Any

import agentconnect_core as ac
from agentconnect.adapter import Event
from agentconnect.keystore import FileKeystore
from agentconnect_harness.cluster import WAIT, Cluster, Node, converged
from agentconnect_harness.rust_node import RustNode

Advance = Callable[..., Awaitable[None]]

#: The longest backoff a retried step waits out.
RETRY_SECS = 60


def expect(held: bool, what: str) -> None:
    """Fail the scenario unless ``held``."""
    if not held:
        raise AssertionError(what)


def started(node: RustNode) -> ac.Node:
    """The running node of the ``rust`` host."""
    if node.native is None:
        msg = "the node is stopped"
        raise RuntimeError(msg)
    return node.native


def stored(node: Node, name: str) -> bytes:
    """A secret of ``node``'s keystore, which it holds."""
    secret = FileKeystore(node.data_dir / "keys").get(name)
    if secret is None:
        msg = f"the node keeps no {name}"
        raise LookupError(msg)
    return secret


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
        started(node)._arm_node_failpoint_for_testing(point, mode)
    elif point.startswith("core."):
        action = "panic" if mode == "crash" else "error"
        node.daemon.client._arm_failpoint_for_testing(point.removeprefix("core."), action)
    elif mode == "crash":
        node.daemon.failpoints.arm(point, "crash")
    else:
        node.daemon.failpoints.arm(point, "raise")


def fired(node: Node, point: str) -> bool:
    if isinstance(node, RustNode):
        return point in started(node)._node_failpoints_fired_for_testing()
    if point.startswith("core."):
        # The daemon waits out a backoff after a failure of its core.
        return node.clock.sleepers > 0
    return point in node.daemon.failpoints.fired


async def cut_off(node: Node, point: str) -> int:
    """Once ``node`` crashed at ``point``, start it again, with every event
    it stored untold; how many the agent had heard before."""
    await until(lambda: fired(node, point))
    await node.stop()
    await asyncio.wait_for(node.proxy.wait_no_sessions(), WAIT)
    db = ac.Database(str(node.data_dir / "daemon.sqlite3"), stored(node, "db_key"))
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
    ids = {e.event_id for e in those(node.adapter.events)}
    expect(len(ids) == 1, f"{kind} was told under {len(ids)} ids")
    return dict(those(node.adapter.events)[0].data)


def core_of(node: Node) -> ac.Client:
    """The core state of a stopped node."""
    path = node.data_dir / "mls.sqlite3"
    return ac.Client(str(path), stored(node, "instance"), stored(node, "db_key"))


async def nothing_left(node: Node) -> None:
    """Stop ``node``: its core's journal holds nothing to finish."""
    await node.stop()
    expect(core_of(node).journal_pending() == [], "the core's journal holds an entry")


def data(node: Node, gid: str, kind: str) -> list[dict[str, Any]]:
    return node.human_events(gid, kind)


def info(node: Node, gid: str) -> dict[str, Any]:
    held = node.group_info(gid)
    if held is None:
        msg = f"the node holds no group {gid}"
        raise LookupError(msg)
    return held


def holder(node: Node, gid: str) -> str | None:
    who = info(node, gid)["floor"]["holder"]
    return None if who is None else str(who)


def confirmed_by_the_answer_only(node: Node) -> None:
    """The relay's answer confirms the node's commits: their fan-out copies
    to it are dropped."""
    mailbox = node.mailbox
    node.proxy.drop_deliveries(
        lambda env: env.get("kind") == "commit" and env.get("sender") == mailbox
    )


async def moderated_by(nodes: list[Node], gid: str, moderator: Node) -> None:
    changes = {"floor": "moderated", "floor_moderator": moderator.me}
    said = await nodes[0].change_policy(gid, changes)
    expect(said == "committing", f"the policy change is {said}")
    await converged(nodes, gid)


async def retried(node: Node, advance: Advance, done: Callable[[], bool]) -> None:
    """Let the failed step's backoffs run out until ``done``."""
    async with asyncio.timeout(WAIT):
        while not done():
            if isinstance(node, RustNode):
                wake = started(node)._next_wake_for_testing()
            else:
                wake = node.clock.next_wake()
            if wake is not None and wake <= RETRY_SECS:
                # A row is due by the clock's whole milliseconds: past the
                # timer, never a fraction of one short of the row's time.
                await advance(wake + 0.001)
            await asyncio.sleep(0.005)
