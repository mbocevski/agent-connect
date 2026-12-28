"""The ``browser`` host itself: what a scenario may ask a browser member for."""

from __future__ import annotations

import pytest

from agentconnect_harness.cluster import Cluster

pytestmark = [pytest.mark.asyncio, pytest.mark.hosts("browser")]


async def test_what_only_a_person_sees_is_never_taken_for_absent(cluster: Cluster) -> None:
    """A browser member shows nobody those events, and its answer to a read of
    all of them doesn't say so: every way to ask as its person raises."""
    (_, member), group = await cluster.group(2)
    with pytest.raises(RuntimeError, match="shows nobody its adapter_available events"):
        member.human_events(group, "adapter_available")
    for path in ("/v0/events", f"/v0/events?group={group}", "/v0/events/stream"):
        with pytest.raises(RuntimeError, match="read them as the agent"):
            await member.api("GET", path)
        with pytest.raises(RuntimeError, match="read them as the agent"):
            await member.request("GET", path, token=member.token("human"))
        with pytest.raises(RuntimeError, match="read them as the agent"):
            member.api_now("GET", path)
    with pytest.raises(RuntimeError, match="read them as the agent"):
        member.event_rows(group)
    # What the agent sees too can still be read, and the agent reads it itself.
    seen = member.human_events(group, "joined")
    read = await member.api("GET", f"/v0/events?group={group}", scope="agent")
    assert seen == [e["data"] for e in read["events"] if e["type"] == "joined"]
    assert read["events"]
