"""The runtime over the Rust node (agentconnect.runtime.node) with a host's
own adapters: what the node's peers send reaches them over a real relay."""

from __future__ import annotations

from dataclasses import replace

import pytest

from agentconnect.adapter import RecordingAdapter
from agentconnect.identity import Seeded
from agentconnect.runtime import Options
from agentconnect.runtime.node import Runtime
from agentconnect_harness.cluster import Cluster, Node
from agentconnect_harness.hosted_node import HostedNode

# A host in this process.
pytestmark = pytest.mark.hosts("rust")


def over_node(
    cluster: Cluster, peer: HostedNode, default: str, *recording: RecordingAdapter
) -> Runtime:
    config = replace(
        peer.config, data_dir=cluster.tmp / "own", display_name="own", default_adapter=default
    )
    options = Options(testing=Seeded(cluster.rng.getrandbits(63)))
    return Runtime(
        config, adapters=recording, clock=cluster.clock, options=options, serve_api=False
    )


async def joined(peer: Node, runtime: Runtime) -> str:
    gid = await peer.create_group("Trip", "Plan the offsite")
    invite = await peer.create_invite(gid)
    await runtime.agent.accept_invite(invite["url"])
    me = (await runtime.agent.status())["identity"]
    await peer.wait(lambda: me in str(peer.group_info(gid)))
    await peer.send(gid, {"text": "hi"})
    return gid


async def test_a_message_and_its_events_reach_the_hosts_adapter(cluster: Cluster) -> None:
    peer = await cluster.hosted("peer", host="daemon")
    own = RecordingAdapter("own")
    async with over_node(cluster, peer, "own", own) as runtime:
        gid = await joined(peer, runtime)
        await own.wait_for(lambda: own.texts(gid) == ["hi"])
        await own.wait_for(lambda: any(e.group_id == gid for e in own.events))
    (delivery,) = own.deliveries
    assert delivery.sender.identity == peer.me
