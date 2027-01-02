"""A member that was added and never says anything (SPEC 9.1): its software
announces itself right after a join, so the human of the node that added it is
told once when a day has brought nothing at all. A member whose agent is only
quiet is never named."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any

from agentconnect_harness.cluster import Cluster, Node, advance_until
from agentconnect_harness.limits import SILENT_AFTER_SECS

Advance = Callable[[float], Awaitable[None]]
Cut = Callable[[Node], Awaitable[None]]
#: How much later the second one is added, in seconds.
LATER = 30


def silent(node: Node, gid: str) -> list[str]:
    """Whom the human of ``node`` was told of."""
    return [str(e["identity"]) for e in node.human_events(gid, "member_silent")]


def listed(node: Node, gid: str) -> list[str]:
    info = node.group_info(gid)
    assert info is not None
    return [m["identity"] for m in info["members"]]


async def added_without_welcome(cluster: Cluster, inviter: Node, gid: str) -> Node:
    """A node that ``inviter`` added and that never gets its Welcome."""
    joiner = await cluster.node()
    joiner.proxy.drop_deliveries(lambda env: env.get("kind") == "welcome_wrapped")
    await cluster.invite(inviter, joiner, gid, approve=False)
    await inviter.wait(lambda: joiner.me in listed(inviter, gid))
    await inviter.idle()
    return joiner


async def test_only_a_member_that_sent_nothing_is_named_and_once(cluster: Cluster) -> None:
    """``b`` joined and its agent says nothing; ``c`` and, a little later,
    ``d`` never got the group. ``c`` is named after a day, to the human of the
    node that added it only, and not again after a restart, when ``d``'s day
    is up."""
    (a, b), gid = await cluster.group(2)
    c = await added_without_welcome(cluster, a, gid)
    await cluster.advance(LATER)
    d = await added_without_welcome(cluster, a, gid)
    await cluster.advance(SILENT_AFTER_SECS - LATER, until=lambda: silent(a, gid) != [])
    (told,) = a.human_events(gid, "member_silent")
    assert (told["identity"], told["mailbox_id"]) == (c.me, c.mailbox)
    assert not a.adapter.of_type("member_silent"), "the human's only"
    await a.restart()
    await a.connected()
    # More than once: a pass before `a` has caught up with the relay names nobody
    # and looks again a minute later.
    await advance_until(cluster.advance, LATER, lambda: d.me in silent(a, gid))
    assert silent(a, gid) == [c.me, d.me]
    assert silent(b, gid) == [], "b added nobody"


async def test_what_waited_at_the_relay_is_handled_before_anyone_is_named(
    cluster: Cluster, advance: Advance, partition: Cut, heal: Cut
) -> None:
    """The announcement of ``b`` waits at the relay while ``a`` is offline for
    more than a day: it counts. ``c``, added as well, sent nothing."""
    a = await cluster.node()
    gid = await a.create_group("Harness", "Exercise the daemon")
    await a.idle()
    b = await cluster.node()
    away: list[dict[str, Any]] = []
    online = [True]

    def withheld(env: dict[str, Any]) -> bool:
        waits = env.get("sender") == b.mailbox and env.get("kind") == "application"
        if waits and online[0]:
            away.append(env)
            return True
        return False

    a.proxy.drop_deliveries(withheld)
    await cluster.invite(a, b, gid, approve=False)
    await b.wait(lambda: b.has_group(gid))
    c = await added_without_welcome(cluster, a, gid)
    await a.wait(lambda: away != [])
    await partition(a)
    online[0] = False
    await advance(2 * SILENT_AFTER_SECS)
    assert silent(a, gid) == [], "offline, it can't tell"
    await heal(a)
    await advance_until(advance, 1, lambda: silent(a, gid) != [])
    assert silent(a, gid) == [c.me]


async def test_a_member_that_is_removed_is_not_named(cluster: Cluster, advance: Advance) -> None:
    """The watch ends with the membership; the other one's goes on."""
    (a, _), gid = await cluster.group(2)
    c = await added_without_welcome(cluster, a, gid)
    d = await added_without_welcome(cluster, a, gid)
    await a.remove_member(gid, c.me)
    await a.wait(lambda: c.me not in listed(a, gid))
    await advance_until(advance, SILENT_AFTER_SECS, lambda: silent(a, gid) != [])
    assert silent(a, gid) == [d.me]
