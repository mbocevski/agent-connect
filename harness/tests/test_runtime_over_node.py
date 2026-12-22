"""The runtime over the Rust node (agentconnect.runtime.node) with a host's
own adapters: what the node's peers send reaches them over a real relay."""

from __future__ import annotations

from dataclasses import replace
from typing import cast

import pytest

from agentconnect.adapter import Adapter, RecordingAdapter
from agentconnect.identity import Seeded
from agentconnect.runtime import Options
from agentconnect.runtime.node import Runtime
from agentconnect_harness.cluster import Cluster, Node
from agentconnect_harness.rust_node import Receiving

pytestmark = [pytest.mark.rust_wired, pytest.mark.hosts("rust")]


def over_node(cluster: Cluster, peer: Node, default: str, *recording: RecordingAdapter) -> Runtime:
    config = replace(
        peer.config, data_dir=cluster.tmp / "own", display_name="own", default_adapter=default
    )
    options = Options(testing=Seeded(cluster.rng.getrandbits(63)))
    adapters = [cast("Adapter", Receiving(a)) for a in recording]
    return Runtime(config, adapters=adapters, clock=cluster.clock, options=options, serve_api=False)


async def joined(peer: Node, runtime: Runtime) -> str:
    gid = await peer.create_group("Trip", "Plan the offsite")
    invite = await peer.create_invite(gid)
    await runtime.agent.accept_invite(invite["url"])
    me = (await runtime.agent.status())["identity"]
    await peer.wait(lambda: me in str(peer.group_info(gid)))
    await peer.send(gid, {"text": "hi"})
    return gid


async def test_a_message_and_its_events_reach_the_hosts_adapter(cluster: Cluster) -> None:
    peer = await cluster.node("peer", host="daemon")
    own = RecordingAdapter("own")
    async with over_node(cluster, peer, "own", own) as runtime:
        gid = await joined(peer, runtime)
        await own.wait_for(lambda: own.texts(gid) == ["hi"])
        await own.wait_for(lambda: any(e.group_id == gid for e in own.events))
    (delivery,) = own.deliveries
    assert delivery.sender.identity == peer.me


async def test_the_default_adapter_is_the_one_that_gets_the_message(cluster: Cluster) -> None:
    """The node can't be told a host's own adapter name, so the default is
    the first it registers, whatever the host's order."""
    peer = await cluster.node("peer", host="daemon")
    other, own = RecordingAdapter("other"), RecordingAdapter("own")
    async with over_node(cluster, peer, "own", other, own) as runtime:
        gid = await joined(peer, runtime)
        await own.wait_for(lambda: own.texts(gid) == ["hi"])
    assert other.deliveries == []
