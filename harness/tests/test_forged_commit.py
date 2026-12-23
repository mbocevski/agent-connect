"""A member with a changed runtime sends the group a commit that its role
doesn't allow, over the real relay (SPEC 9.2). The core's tests hold the
rule itself; this holds that a node acts on the refusal."""

from __future__ import annotations

import json

import pytest

from agentconnect.relay import unb64
from agentconnect.runtime.engine import canonical
from agentconnect_harness.cluster import Cluster, core_of, send_as

pytestmark = pytest.mark.rust_wired


async def test_members_refuse_a_commit_that_makes_its_sender_the_owner(cluster: Cluster) -> None:
    """The relay orders the commit, since it can't read it. Every other
    member refuses it, tells its human and stays where it was, out of sync
    with a relay that is a commit ahead; the sender is alone on its fork."""
    (a, b, m), gid = await cluster.group(3)
    await m.stop()
    core, raw = core_of(m), unb64(gid)
    before = {n.name: (n.epoch(gid), n.state(gid)) for n in (a, b)}
    assert set(before.values()) == {
        (core.epoch(raw), bytes(core._state_fingerprint_for_testing(raw)).hex())
    }
    policy = {**json.loads(core.policy(raw)), "owner": core.identity}
    # Its own core merges the commit as it builds it.
    out = core._commit_unchecked_for_testing(raw, [], [], canonical(policy), core.meta(raw))
    await send_as(cluster, m, gid, out["commit"], kind="commit", epoch=out["epoch"])

    for honest in (a, b):
        await honest.adapter.wait_for(
            lambda n=honest: bool(n.adapter.of_type("unauthorized_commit"))
        )
        (alert,) = honest.human_events(gid, "unauthorized_commit")
        assert alert["detail"] == "unauthorized commit: committer may not change this policy"
        await honest.wait(lambda n=honest: (n.group_info(gid) or {})["out_of_sync"])
        info = honest.group_info(gid)
        assert info is not None
        assert info["out_of_sync_reason"] == "commit_rejected"
        assert info["policy"]["owner"] == a.me
        assert (honest.epoch(gid), honest.state(gid)) == before[honest.name]
    # The two still share one view, and the sender's is another.
    assert a.state(gid) == b.state(gid)
    assert core.epoch(raw) == a.epoch(gid) + 1
    assert bytes(core._state_fingerprint_for_testing(raw)).hex() != a.state(gid)
