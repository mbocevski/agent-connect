"""The ``browser`` host itself: what a scenario may ask a browser member for."""

from __future__ import annotations

import pytest

from agentconnect_harness.cluster import Cluster

pytestmark = [pytest.mark.asyncio, pytest.mark.hosts("browser")]


async def test_what_only_a_person_sees_is_never_taken_for_absent(cluster: Cluster) -> None:
    """A browser member shows nobody some of those events, and its answer to a
    read of all of them doesn't say so: every way to ask as its person raises."""
    (_, member), group = await cluster.group(2)
    with pytest.raises(RuntimeError, match="shows nobody its knock_received events"):
        member.human_events(group, "knock_received")
    for path in ("/v0/events", f"/v0/events?group={group}", "/v0/events/stream"):
        with pytest.raises(RuntimeError, match="use human_events, by kind"):
            await member.api("GET", path)
        with pytest.raises(RuntimeError, match="use human_events, by kind"):
            await member.request("GET", path, token=member.token("human"))
        with pytest.raises(RuntimeError, match="use human_events, by kind"):
            member.api_now("GET", path)
    with pytest.raises(RuntimeError, match="use human_events, by kind"):
        member.event_rows(group)
    # What the agent sees too can still be read, and the agent reads it itself.
    seen = member.human_events(group, "joined")
    read = await member.api("GET", f"/v0/events?group={group}", scope="agent")
    assert seen == [e["data"] for e in read["events"] if e["type"] == "joined"]
    assert read["events"]


async def test_its_person_answers_an_owner_who_asks_everyone_to_leave(cluster: Cluster) -> None:
    """Only the person reads the request, and only the person answers it."""
    (owner, member), group = await cluster.group(2)
    assert member.human_events(group, "close_requested") == []
    close = {"kind": "control.close", "body": {"reason": "done"}, "to": ["*"]}
    await owner.api("POST", f"/v0/groups/{group}/messages", close)
    await member.wait(lambda: member.human_events(group, "close_requested") != [])
    (asked,) = member.human_events(group, "close_requested")
    assert asked["reason"] == "done"
    # Read again: looking marks nothing as read.
    assert member.human_events(group, "close_requested") == [asked]
    read = await member.api("GET", f"/v0/events?group={group}", scope="agent")
    assert "close_requested" not in {e["type"] for e in read["events"]}

    status, refused = await member.request(
        "POST", f"/v0/groups/{group}/leave", {}, token=member.token("agent")
    )
    assert (status, refused["code"]) == (409, "human_decides")
    assert await member.leave(group) == {"status": "leaving"}
    await owner.wait(lambda: len((owner.group_info(group) or {})["members"]) == 1)
