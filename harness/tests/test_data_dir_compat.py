"""The runtime under test opens a data directory the Python runtime made and
carries on from it (ADR-011, "no data migration"; harness/CONTRACT.md).

Alice's data directory is made by the Python runtime (``daemon``): her
identity, a group with bob, messages both ways. She stops, and the runtime
under test (each host) opens the same directory: the same identity and
instance, the same group at the same epoch, nothing delivered again, and the
group still works both ways."""

from __future__ import annotations

from agentconnect_harness.cluster import Cluster


async def test_the_runtime_under_test_carries_on_from_a_python_data_directory(
    cluster: Cluster,
) -> None:
    a = await cluster.node("alice", host="daemon")
    b = await cluster.node("bob", host="daemon")
    gid = a.daemon.create_group("Ops", "Deploys")
    await a.idle()
    await cluster.invite(a, b, gid)
    a.daemon.send_message(gid, {"text": "before, from alice"})
    b.daemon.send_message(gid, {"text": "before, from bob"})
    assert await a.wait_texts(gid, 1) == ["before, from bob"]
    assert await b.wait_texts(gid, 1) == ["before, from alice"]
    await a.idle()
    me, instance, epoch = a.me, a.daemon.instance.instance_id_hex, a.epoch(gid)
    members = sorted(m["identity"] for m in a.daemon.group_info(gid)["members"])
    await a.stop()

    again = await cluster.node("alice", data_dir=a.config.data_dir)
    assert (again.me, again.daemon.instance.instance_id_hex) == (me, instance)
    assert again.epoch(gid) == epoch
    assert sorted(m["identity"] for m in again.daemon.group_info(gid)["members"]) == members
    b.daemon.send_message(gid, {"text": "after, from bob"})
    assert await again.wait_texts(gid, 1) == ["after, from bob"]
    again.daemon.send_message(gid, {"text": "after, from alice"})
    assert await b.wait_texts(gid, 2) == ["before, from alice", "after, from alice"]
    # Nothing from before the reopening is delivered again.
    await again.idle()
    assert again.adapter.texts(gid) == ["after, from bob"]
