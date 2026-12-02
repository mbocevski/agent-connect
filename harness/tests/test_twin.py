"""Differential checks (harness/CONTRACT.md): a scenario run on two hosts
with the same seed leaves the same trace. On ``daemon`` and ``rust`` the
check is expected to fail until ADR-011 ports the runtime; the Python hosts
show the fixture itself is deterministic, and a changed run fails with the
diff."""

from __future__ import annotations

import json

import pytest

from agentconnect_harness.cluster import WAIT, Cluster
from agentconnect_harness.twin import Trace, Twin, _cell, diff


async def two_agents_talk(cluster: Cluster) -> None:
    await talk(cluster)


async def talk(cluster: Cluster) -> str:
    """Alice makes a group, invites bob, and each sends the other a message;
    the group's id. Each step waits for the one before to land: rows of
    steps that overlap land in either order."""
    a = await cluster.node("alice")
    b = await cluster.node("bob")
    gid = a.daemon.create_group("Ops", "Deploys")
    await a.idle()
    await cluster.invite(a, b, gid)
    # Bob announces his capabilities as he joins.
    await a.adapter.wait_for(
        lambda: any(d.kind == "control.capabilities" for d in a.adapter.deliveries), WAIT
    )
    await b.idle()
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


def trace(host: str, group: str, sent: str, replied: str) -> Trace:
    """A node that sent ``sent`` in ``group``, and got a reply to it."""
    t = Trace(host)
    t.nodes["alice"] = {
        "delivery": [{"group_id": group, "msg_id": replied, "reply_to": [sent]}],
        "tables": {"outbox": [{"payload": json.dumps({"msg_id": sent}), "group_id": group}]},
    }
    return t


def test_random_ids_compare_by_where_they_appear() -> None:
    """Message, event and request ids are renamed in order of first
    appearance, JSON text included: the same ids in the same places match,
    whatever their values; ids that swap places don't."""
    group, one, two, three, four = (c * 22 for c in "GABCD")
    assert diff(trace("a", group, one, two), trace("b", group, three, four)) == []
    assert diff(trace("a", group, one, two), trace("b", group, three, three)) != []
    assert trace("a", group, one, two).lines() == [
        f'alice delivery: {{"group_id": "{group}", "msg_id": "<id1>", "reply_to": ["<id2>"]}}',
        f'alice outbox: {{"group_id": "{group}", "payload": "{{\\"msg_id\\": \\"<id2>\\"}}"}}',
    ]


def test_seeded_ids_are_compared_as_they_are() -> None:
    """A group id (or identity, instance, mailbox or invite id) comes from
    the seed: a port that derives it differently fails, though the random
    ids line up."""
    one, two = "A" * 22, "B" * 22
    assert diff(trace("a", "G" * 22, one, two), trace("b", "H" * 22, one, two)) != []


def test_byte_columns_compare_by_length() -> None:
    assert _cell(b"\x00" * 48) == "<blob 48 bytes>"
    assert _cell(bytearray(3)) == "<blob 3 bytes>"
    assert _cell("text") == "text"
    assert _cell(7) == 7
