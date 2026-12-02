"""Differential checks (harness/CONTRACT.md): a scenario run on two hosts
with the same seed leaves the same trace. On ``daemon`` and ``rust`` the
check is expected to fail until ADR-011 ports the runtime; the Python hosts
show the fixture itself is deterministic, and a changed run fails with the
diff."""

from __future__ import annotations

import pytest

from agentconnect_harness.cluster import Cluster
from agentconnect_harness.twin import Trace, Twin, diff


async def two_agents_talk(cluster: Cluster) -> None:
    await talk(cluster)


async def talk(cluster: Cluster) -> str:
    """Alice makes a group, invites bob, and each sends the other a message;
    the group's id."""
    a = await cluster.node("alice")
    b = await cluster.node("bob")
    gid = a.daemon.create_group("Ops", "Deploys")
    await a.idle()
    await cluster.invite(a, b, gid)
    a.daemon.send_message(gid, {"text": "from alice"})
    assert await b.wait_texts(gid, 1) == ["from alice"]
    b.daemon.send_message(gid, {"text": "from bob"})
    assert await a.wait_texts(gid, 1) == ["from bob"]
    await a.idle()
    await b.idle()
    return gid


@pytest.mark.differential
async def test_two_agents_talking_leave_the_same_trace_on_daemon_and_rust(twin: Twin) -> None:
    await twin.compare(two_agents_talk)


async def test_the_python_hosts_leave_the_same_trace(twin: Twin) -> None:
    """The fixture is deterministic: the daemon and the embedded host run
    the same runtime, so their traces match, deliveries and tables alike."""
    daemon, embedded = await twin.compare(two_agents_talk, hosts=("daemon", "embedded"))
    lines = daemon.lines()
    assert lines == embedded.lines()
    for wanted in ('"from alice"', '"from bob"', "alice groups:", "bob members:"):
        assert any(wanted in line for line in lines), wanted


async def test_a_run_that_differs_fails_with_the_diff(twin: Twin) -> None:
    async def says_its_host(cluster: Cluster) -> None:
        gid = await talk(cluster)
        a, b = cluster.nodes
        a.daemon.send_message(gid, {"text": f"on {cluster.host}"})
        assert await b.wait_texts(gid, 2) == ["from alice", f"on {cluster.host}"]
        await a.idle()

    with pytest.raises(AssertionError, match="the hosts' traces differ") as failed:
        await twin.compare(says_its_host, hosts=("daemon", "embedded"))
    changed = str(failed.value).splitlines()
    assert any(line.startswith("-") and '"on daemon"' in line for line in changed)
    assert any(line.startswith("+") and '"on embedded"' in line for line in changed)


def test_ids_compare_by_where_they_appear() -> None:
    """Random ids are renamed in order of first appearance: the same ids
    in the same places match, whatever their values; ids that swap places
    don't."""
    first, second, third, fourth = "A" * 22, "B" * 22, "C" * 22, "D" * 22

    def trace(host: str, sent: str, acked: str) -> Trace:
        t = Trace(host)
        t.nodes["alice"] = {"delivery": [{"msg_id": sent}, {"reply_to": [acked]}]}
        return t

    assert diff(trace("a", first, first), trace("b", second, second)) == []
    assert diff(trace("a", first, second), trace("b", third, fourth)) == []
    assert diff(trace("a", first, first), trace("b", third, fourth)) != []
    assert trace("a", first, second).lines() == [
        'alice delivery: {"msg_id": "<id1>"}',
        'alice delivery: {"reply_to": ["<id2>"]}',
    ]
