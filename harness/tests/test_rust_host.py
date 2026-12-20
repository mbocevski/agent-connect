"""The ``rust`` host's node (harness/CONTRACT.md): it starts on the cluster's
seed and clock, serves its local API on its socket, and its clock moves
when the cluster's does."""

from __future__ import annotations

from typing import cast

import pytest

from agentconnect_harness.cluster import Cluster
from agentconnect_harness.rust_node import ApiCallError, RustNode

pytestmark = [pytest.mark.rust_wired, pytest.mark.hosts("rust")]


async def test_the_rust_node_runs_on_the_clusters_clock(cluster: Cluster) -> None:
    node = cast("RustNode", await cluster.node("a"))
    start = int(cluster.clock.now().timestamp())
    status = await node.status()
    assert status["identity"] == node.me
    assert status["offline"]["last_online_at"] == start
    await cluster.advance(30)
    assert (await node.status())["offline"]["last_online_at"] == start + 30


async def test_the_rust_nodes_api_takes_only_its_tokens(cluster: Cluster) -> None:
    node = cast("RustNode", await cluster.node("a"))
    agent = await node.api("GET", "/v0/groups", scope="agent")
    assert agent == {"groups": []}
    # A token of the right shape that isn't one of the node's.
    wrong = node.token("agent")[::-1]
    status, refused = await node.request("GET", "/v0/status", token=wrong)
    assert (status, refused["code"]) == (401, "auth_failed")
    with pytest.raises(ApiCallError) as refusal:
        await node.api("GET", "/v0/nowhere")
    assert refusal.value.status == 404
