"""Owner succession on the real relay (ADR-008, docs/groups.md), on both
hosts: admins vote a lost owner out, a quorum replaces it in one commit, and
what voids a vote (the owner's commits, a withdrawal, a returned owner) or
makes no commit (a short or split quorum, a forged vote) does."""

from __future__ import annotations

import asyncio
import base64
import json
from collections.abc import Awaitable, Callable
from typing import Any

import pytest

import agentconnect_core as ac
from agentconnect.keystore import FileKeystore
from agentconnect_harness.cluster import (
    WAIT,
    Cluster,
    Node,
    advance_until,
    converged,
    core_of,
    send_as,
)
from agentconnect_harness.limits import VOTE_KIND, VOTE_LIFETIME_SECS, VOTES_PER_MINUTE
from agentconnect_harness.proxy import RelayProxy
from agentconnect_harness.rust_node import ApiCallError

Cut = Callable[[Node], Awaitable[None]]
Advance = Callable[[float], Awaitable[None]]
Proxy = Callable[[Node], RelayProxy]

UPDATE_AFTER_SECS = 24 * 3600  # SPEC 3.1

# An admin whose succession commit was refused tries again later: refused
# this often, another admin's timer is the one that commits it.
EVERY = 99


def raw(gid: str) -> bytes:
    return base64.urlsafe_b64decode(gid + "=" * (-len(gid) % 4))


def held(node: Node, gid: str) -> dict[str, Any]:
    """The group as ``node`` holds it: it must hold it."""
    info = node.group_info(gid)
    assert info is not None
    return info


def policy(node: Node, gid: str) -> dict[str, Any]:
    return dict(held(node, gid)["policy"])


def canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def human(node: Node, gid: str, kind: str) -> list[dict[str, Any]]:
    """The human's events of ``kind`` in the group (the agent sees none of these)."""
    return node.human_events(gid, kind)


async def refused(node: Node, gid: str) -> None:
    """Wait until ``node`` has the relay's refusal of its commit
    (``fail_next``), before the clock moves. A rust node waits for the
    relay's answer on the test clock: moving the clock past that wait while
    the commit is in flight ends it as no reply, and the node sends the same
    frame again, past the one-shot refusal (``harness/CONTRACT.md``)."""
    await node.wait(
        lambda: any(e.get("reason") == "not_member" for e in human(node, gid, "relay_misbehaviour"))
    )


def agent(node: Node, kind: str) -> list[dict[str, Any]]:
    return [e.data for e in node.adapter.unique_events() if e.type == kind]


def now(cluster: Cluster) -> int:
    """The cluster's time, every node's, in unix seconds."""
    return cluster.clock.unix_millis() // 1000


def kept(node: Node, gid: str) -> list[tuple[str, str]]:
    """The votes ``node`` keeps, as ``(voter, new_owner)``."""
    return sorted((v["voter"], v["new_owner"]) for v in node.succession(gid)["votes"])


def stored_votes(node: Node, gid: str) -> dict[str, bytes]:
    """The signed votes in the stopped ``node``'s store, by voter: what a
    member with a changed runtime has to forge with."""
    data_dir = node.data_dir
    db_key = FileKeystore(data_dir / "keys").get("db_key")
    assert db_key is not None
    store = ac.Database(str(data_dir / "daemon.sqlite3"), db_key)
    rows = store.query("SELECT voter, vote FROM succession_votes WHERE group_id = ?", (gid,))
    store.close()
    return {str(voter): bytes(vote) for voter, vote in rows}


def identity_of(node: Node) -> ac.Identity:
    """The stopped ``node``'s identity, read from its keys."""
    data_dir = node.data_dir
    secret = FileKeystore(data_dir / "keys").get("identity")
    assert secret is not None
    return ac.Identity.from_secret_bytes(secret)


async def votes_of(node: Node, gid: str) -> dict[str, bytes]:
    """:func:`stored_votes` of a running node: a node holds its files alone,
    so it is stopped for the read and started again."""
    await node.stop()
    votes = stored_votes(node, gid)
    await asyncio.wait_for(node.proxy.wait_no_sessions(), WAIT)
    await node.start()
    return votes


async def forced(
    cluster: Cluster, node: Node, gid: str, votes: list[bytes], new_owner: str
) -> None:
    """The stopped ``node`` sends a succession commit with ``votes``, past
    its core's checks: it removes the owner and installs ``new_owner``."""
    core = core_of(node)
    before = json.loads(core.policy(raw(gid)))
    after = before | {
        "owner": new_owner,
        "succession_round": before["succession_round"] + 1,
    }
    # As a valid one does (SPEC 9.1): the votes alone decide.
    after.pop("vote_seq", None)
    leaves = [m["leaf_index"] for m in core.members(raw(gid)) if m["identity"] == before["owner"]]
    assert leaves
    out = core._succession_commit_unchecked_for_testing(raw(gid), votes, leaves, canonical(after))
    await send_as(cluster, node, gid, out["commit"], kind="commit", epoch=out["epoch"])


async def succession_group(cluster: Cluster, quorum: int = 2) -> tuple[list[Node], str]:
    """The owner o and three admins a, b and c, with succession on at
    ``quorum``."""
    nodes, gid = await cluster.group(4)
    o = nodes[0]
    for x in nodes[1:]:
        assert await o.set_role(gid, x.me, "admin") == "committing"
        await converged(nodes, gid)
    assert await o.change_policy(gid, {"succession": {"quorum": quorum}}) == "committing"
    await converged(nodes, gid)
    assert policy(o, gid)["succession"] == {"quorum": quorum}
    return nodes, gid


async def taken_over(nodes: list[Node], gid: str, by: Node) -> None:
    """Wait until every one of ``nodes`` has ``by`` as the owner. The commit
    is queued a moment after the vote or the timer that starts it, and until
    then the nodes agree too, on the old owner."""
    for x in nodes:
        await x.wait(lambda x=x: policy(x, gid)["owner"] == by.me)
    await converged(nodes, gid)


async def test_two_admins_replace_a_lost_owner(cluster: Cluster, partition: Cut, heal: Cut) -> None:
    (o, a, b, c), gid = await succession_group(cluster)
    await partition(o)  # the lost device
    await a.succession_vote(gid, c.me)
    await c.wait(lambda: kept(c, gid) == [(a.me, c.me)])
    # b has a's vote, so its own completes the quorum: b's daemon commits at once.
    await b.wait(lambda: kept(b, gid) == [(a.me, c.me)])
    await b.succession_vote(gid, c.me, old_owner=o.me)
    await taken_over([a, b, c], gid, c)
    for x in (a, b, c):
        p = policy(x, gid)
        assert (p["owner"], p["admins"]) == (c.me, [a.me, b.me, c.me])
        assert "vote_seq" not in p
        assert o.me not in {m["identity"] for m in held(x, gid)["members"]}
        (succeeded,) = human(x, gid, "owner_succeeded")
        assert (succeeded["old_owner"], succeeded["new_owner"]) == (o.me, c.me)
        assert succeeded["voters"] == sorted([a.me, b.me])
        # The agent sees the membership that results, never a vote.
        assert agent(x, "succession_vote") == agent(x, "owner_succeeded") == []
        assert kept(x, gid) == []
    assert {d["voter"] for d in human(c, gid, "succession_vote")} == {a.me, b.me}
    await heal(o)
    await o.wait(lambda: held(o, gid)["status"] != "active")


async def test_other_commits_keep_votes_and_the_owners_end_them(cluster: Cluster) -> None:
    (o, a, b, c), gid = await succession_group(cluster)
    await a.succession_vote(gid, c.me)
    await c.wait(lambda: kept(c, gid) == [(a.me, c.me)])
    # An admin renews its leaf by itself, up to an hour after a time that it
    # missed (SPEC 3.1). Its commit leaves the round alone. The day passes for
    # b only: two that commit at once have to try again, a while later.
    epoch = c.epoch(gid)

    async def b_alone(seconds: float) -> None:
        b.advance_alone(seconds)

    await b_alone(UPDATE_AFTER_SECS)
    await advance_until(b_alone, 600, lambda: c.epoch(gid) > epoch)
    # The relay has the commit; b may not be done with it. Its row waits 30 s of
    # b's clock for the frames ahead of the relay's answer, then runs again only
    # as that clock moves: in steps too short to end the wait at once.
    await advance_until(b_alone, 1, lambda: not b.outbox_queued)
    await converged([o, a, b, c], gid)
    assert c.epoch(gid) == epoch + 1
    assert kept(c, gid) == [(a.me, c.me)]
    # The owner's commit ends the round: the vote is void. After a day its
    # message begins with one (SPEC 3.1).
    o.advance_alone(UPDATE_AFTER_SECS)
    await o.post(gid, text="o renews its leaf")
    await converged([o, a, b, c], gid)
    assert c.epoch(gid) == epoch + 2
    assert kept(c, gid) == []
    # The next round takes votes again: from a, whose clock agrees with c's.
    await a.succession_vote(gid, c.me)
    await c.wait(lambda: kept(c, gid) == [(a.me, c.me)])
    await converged([o, a, b, c], gid)
    assert policy(c, gid)["owner"] == o.me


async def test_the_owners_present_commit_voids_votes(cluster: Cluster) -> None:
    (o, a, b, c), gid = await succession_group(cluster)
    await a.succession_vote(gid, c.me)
    await c.wait(lambda: kept(c, gid) == [(a.me, c.me)])
    assert await o.succession_present(gid) == "committing"
    await converged([o, a, b, c], gid)
    assert kept(c, gid) == []
    assert policy(c, gid)["succession_round"] == 2  # on (1), then the present commit
    # The voter's human hears of it, and nobody else does.
    void = {"old_owner": o.me, "new_owner": c.me}
    await a.wait(lambda: human(a, gid, "succession_vote_void") == [void])
    assert agent(a, "succession_vote_void") == []
    for x in (o, b, c):
        assert human(x, gid, "succession_vote_void") == []


async def test_a_withdrawn_vote_is_void_and_a_commit_carrying_it_is_rejected(
    cluster: Cluster,
) -> None:
    (o, a, b, c), gid = await succession_group(cluster)
    await a.succession_vote(gid, c.me)
    await c.wait(lambda: kept(c, gid) == [(a.me, c.me)])
    await b.wait(lambda: kept(b, gid) == [(a.me, c.me)])
    withdrawn = (await votes_of(b, gid))[a.me]
    assert await a.succession_withdraw(gid) == "committing"
    await converged([o, a, b, c], gid)
    assert policy(c, gid)["vote_seq"] == {a.me: 1}
    assert kept(c, gid) == []
    assert human(a, gid, "succession_vote_void") == []
    # b's vote alone is no quorum, so nothing commits.
    await b.succession_vote(gid, c.me)
    await c.wait(lambda: kept(c, gid) == [(b.me, c.me)])
    assert policy(c, gid)["owner"] == o.me
    # b forces a commit with the withdrawn vote: every member rejects it.
    b_me = b.me
    await b.stop()
    votes = [withdrawn, stored_votes(b, gid)[b_me]]
    await forced(cluster, b, gid, votes, c.me)
    for honest in (o, a, c):
        await honest.wait(lambda h=honest: bool(agent(h, "unauthorized_commit")))
        assert policy(honest, gid)["owner"] == o.me


async def test_a_forged_vote_in_a_commit_is_rejected_by_every_member(
    cluster: Cluster,
) -> None:
    (o, a, b, c), gid = await succession_group(cluster)
    await a.succession_vote(gid, c.me)
    await c.wait(lambda: kept(c, gid) == [(a.me, c.me)])
    await b.wait(lambda: kept(b, gid) == [(a.me, c.me)])
    await b.stop()
    real = json.loads(stored_votes(b, gid)[a.me])
    # c's vote, signed by nobody: a's signature over a's own vote.
    votes = [canonical(real), canonical(real | {"voter": c.me})]
    await forced(cluster, b, gid, votes, c.me)
    for honest in (o, a, c):
        await honest.wait(lambda h=honest: bool(agent(h, "unauthorized_commit")))
        assert policy(honest, gid)["owner"] == o.me


async def test_a_short_or_split_quorum_commits_nothing(cluster: Cluster, advance: Advance) -> None:
    (o, a, b, c), gid = await succession_group(cluster)
    await a.succession_vote(gid, c.me)
    await b.succession_vote(gid, a.me)  # a split vote: one each
    await c.wait(lambda: kept(c, gid) == sorted([(a.me, c.me), (b.me, a.me)]))
    await advance(200)
    await converged([o, a, b, c], gid)
    assert policy(c, gid)["owner"] == o.me
    assert c.succession(gid)["commit_due"] is None


async def test_old_votes_dont_apply_after_ownership_returns(cluster: Cluster) -> None:
    (o, a, b, c), gid = await succession_group(cluster)
    await b.succession_vote(gid, c.me)
    await c.wait(lambda: kept(c, gid) == [(b.me, c.me)])
    # Ownership goes to a and comes back to o: two owner commits.
    assert await o.transfer_ownership(gid, a.me) == "committing"
    await converged([o, a, b, c], gid)
    assert await a.transfer_ownership(gid, o.me) == "committing"
    await converged([o, a, b, c], gid)
    assert policy(c, gid)["owner"] == o.me
    assert kept(c, gid) == []
    # A vote now and b's old one: no quorum, nothing commits.
    await a.succession_vote(gid, c.me)
    await c.wait(lambda: kept(c, gid) == [(a.me, c.me)])
    await converged([o, a, b, c], gid)
    assert policy(c, gid)["owner"] == o.me


async def test_votes_survive_a_restart_and_another_admin_commits_after_its_delay(
    cluster: Cluster, malicious_relay: Proxy, advance: Advance, partition: Cut
) -> None:
    (o, a, b, c), gid = await succession_group(cluster)
    await partition(o)
    await a.succession_vote(gid, c.me)
    await c.wait(lambda: kept(c, gid) == [(a.me, c.me)])
    await c.restart()
    assert kept(c, gid) == [(a.me, c.me)]
    # b's vote completes the quorum, but its own commit fails: the others
    # see the quorum and one of them commits after its 30 to 120 seconds.
    malicious_relay(b).fail_next("send", "not_member", kind="commit", times=EVERY)
    await b.succession_vote(gid, c.me)
    await refused(b, gid)
    await c.wait(lambda: c.succession(gid)["commit_due"] is not None)
    due = c.succession(gid)["commit_due"]
    assert 30 <= due - now(cluster) <= 120
    # One move to the due time, then no more: c's commit is sent and
    # confirmed with the clock still (harness/CONTRACT.md).
    await advance(due - now(cluster))
    await taken_over([a, b, c], gid, c)


async def test_a_vote_for_another_candidate_waits_out_the_delay(
    cluster: Cluster, malicious_relay: Proxy, advance: Advance, partition: Cut
) -> None:
    (o, a, b, c), gid = await succession_group(cluster)
    await partition(o)
    # a and b vote o -> c, and b's own commit fails: c sees the quorum and
    # waits out its delay, the old owner's window to show presence. a waits
    # out a delay of its own, often the shorter one: its commit must not get
    # ahead of c's.
    malicious_relay(a).fail_next("send", "not_member", kind="commit", times=EVERY)
    await a.succession_vote(gid, c.me)
    await b.wait(lambda: kept(b, gid) == [(a.me, c.me)])
    malicious_relay(b).fail_next("send", "not_member", kind="commit", times=EVERY)
    await b.succession_vote(gid, c.me)
    await refused(b, gid)
    await c.wait(lambda: c.succession(gid)["commit_due"] is not None)
    due = c.succession(gid)["commit_due"]
    # c's human votes o -> a: its vote completes no quorum, so it doesn't
    # cut the delay short for the succession it didn't vote for.
    commits = sent_commits(malicious_relay(c))
    await c.succession_vote(gid, a.me)
    await c.idle()
    assert commits == []
    assert c.succession(gid)["commit_due"] == due
    assert policy(c, gid)["owner"] == o.me
    # After the delay the quorum others reached commits as before.
    # One move to the due time, then no more: c's commit is sent and
    # confirmed with the clock still (harness/CONTRACT.md).
    await advance(due - now(cluster))
    await taken_over([a, b, c], gid, c)
    assert len(commits) == 1


async def refused_alone(
    cluster: Cluster, malicious_relay: Proxy, partition: Cut, times: int = 1
) -> tuple[list[Node], str]:
    """The owner and the new owner are away. a votes and goes away too; b's
    vote completes the quorum, and the relay refuses b's commit."""
    nodes, gid = await succession_group(cluster)
    o, a, b, c = nodes
    await partition(o)
    await partition(c)
    await a.succession_vote(gid, c.me)
    await b.wait(lambda: kept(b, gid) == [(a.me, c.me)])
    await partition(a)
    malicious_relay(b).fail_next("send", "not_member", kind="commit", times=times)
    await b.succession_vote(gid, c.me)
    await b.wait(lambda: bool(human(b, gid, "commit_failed")))
    await b.wait(lambda: b.succession(gid)["commit_due"] is not None)
    return nodes, gid


async def test_a_refused_succession_is_committed_again_after_a_delay(
    cluster: Cluster, malicious_relay: Proxy, partition: Cut, advance: Advance
) -> None:
    """No other admin is there to commit it: b does, after its own delay."""
    (o, _, b, c), gid = await refused_alone(cluster, malicious_relay, partition)
    due = b.succession(gid)["commit_due"]
    assert 30 <= due - now(cluster) <= 120
    assert policy(b, gid)["owner"] == o.me
    await advance(due - now(cluster))
    await b.wait(lambda: policy(b, gid)["owner"] == c.me)
    assert [d["code"] for d in human(b, gid, "commit_failed")] == ["not_member"]


async def test_a_new_vote_commits_a_refused_succession_at_once(
    cluster: Cluster, malicious_relay: Proxy, partition: Cut
) -> None:
    (_, _, b, c), gid = await refused_alone(cluster, malicious_relay, partition)
    await b.succession_vote(gid, c.me)
    await b.wait(lambda: policy(b, gid)["owner"] == c.me)


async def test_a_succession_refused_again_waits_longer_and_is_told_once(
    cluster: Cluster, malicious_relay: Proxy, partition: Cut, advance: Advance
) -> None:
    (_, _, b, c), gid = await refused_alone(cluster, malicious_relay, partition, times=3)
    first = b.succession(gid)["commit_due"]
    delay = first - now(cluster)
    for factor in (2, 4):
        due = b.succession(gid)["commit_due"]
        await advance(due - now(cluster))
        await b.wait(lambda due=due: (b.succession(gid)["commit_due"] or due) > due)
        assert b.succession(gid)["commit_due"] - now(cluster) == delay * factor
    assert len(human(b, gid, "commit_failed")) == 1
    await advance(b.succession(gid)["commit_due"] - now(cluster))
    await b.wait(lambda: policy(b, gid)["owner"] == c.me)


async def test_a_retry_ends_quietly_when_another_admin_committed_first(
    cluster: Cluster, malicious_relay: Proxy, partition: Cut, heal: Cut, advance: Advance
) -> None:
    """a is back and commits the succession while b waits to try again."""
    (_, a, b, c), gid = await refused_alone(cluster, malicious_relay, partition, times=9)
    await heal(a)
    await a.wait(lambda: a.succession(gid)["commit_due"] is not None)
    # One move to the due time: another would cut short a's wait for its
    # own commit's answer.
    await advance(a.succession(gid)["commit_due"] - now(cluster))
    await a.wait(lambda: policy(a, gid)["owner"] == c.me)
    await b.wait(lambda: policy(b, gid)["owner"] == c.me)
    await a.idle()  # the same for the next move
    await advance(600)
    await converged([a, b], gid)
    assert b.succession(gid)["commit_due"] is None
    assert len(human(b, gid, "commit_failed")) == 1
    assert len(human(b, gid, "owner_succeeded")) == 1


def sent_commits(proxy: RelayProxy) -> list[str]:
    """The ``msg_id`` of each commit the node sends from now on."""
    sent: list[str] = []

    def record(frame: dict[str, Any]) -> list[dict[str, Any]]:
        env = frame.get("env") or {}
        if frame.get("t") == "send" and env.get("kind") == "commit":
            sent.append(str(env["msg_id"]))
        return [frame]

    proxy.client_filters.append(record)
    return sent


async def five_with_succession(cluster: Cluster) -> tuple[list[Node], str]:
    """The owner and four admins, with succession on at quorum 2: room for
    two candidates at the quorum at once."""
    nodes, gid = await cluster.group(5)
    o = nodes[0]
    for x in nodes[1:]:
        assert await o.set_role(gid, x.me, "admin") == "committing"
        await converged(nodes, gid)
    assert await o.change_policy(gid, {"succession": {"quorum": 2}}) == "committing"
    await converged(nodes, gid)
    return nodes, gid


async def test_an_own_vote_commits_the_pair_it_completes_not_the_first(
    cluster: Cluster, malicious_relay: Proxy, advance: Advance, partition: Cut
) -> None:
    (o, a, b, c, d), gid = await five_with_succession(cluster)
    await partition(o)
    # a and b reach the quorum for o -> d; b's own commit fails, so that
    # pair waits out its delay everywhere.
    await a.succession_vote(gid, d.me)
    await b.wait(lambda: kept(b, gid) == [(a.me, d.me)])
    malicious_relay(b).fail_next("send", "not_member", kind="commit", times=EVERY)
    await b.succession_vote(gid, d.me)
    await c.wait(lambda: kept(c, gid) == sorted([(a.me, d.me), (b.me, d.me)]))
    await advance(1)  # o -> d is the first pair at the quorum
    # d and then c vote o -> a: c's own vote completes that pair, and c
    # commits it at once, with its votes, not the first pair's.
    await d.succession_vote(gid, a.me)
    await c.wait(lambda: (d.me, a.me) in kept(c, gid))
    await c.succession_vote(gid, a.me)
    await taken_over([a, b, c, d], gid, a)
    for x in (a, b, c, d):
        (succeeded,) = human(x, gid, "owner_succeeded")
        assert succeeded["voters"] == sorted([c.me, d.me])


async def test_a_pair_that_reaches_the_quorum_late_waits_its_own_delay(
    cluster: Cluster, malicious_relay: Proxy, advance: Advance, partition: Cut
) -> None:
    (o, a, b, c, d), gid = await five_with_succession(cluster)
    await partition(o)
    # a and b reach the quorum for o -> d, and b's commit fails: c's delay
    # for that pair starts. Every commit of the other admins fails, their
    # later tries too, so only c's timer commits in this round.
    await a.succession_vote(gid, d.me)
    await b.wait(lambda: kept(b, gid) == [(a.me, d.me)])
    for x in (a, b, d):
        malicious_relay(x).fail_next("send", "not_member", kind="commit", times=EVERY)
    await b.succession_vote(gid, d.me)
    await refused(b, gid)
    await c.wait(lambda: c.succession(gid)["commit_due"] is not None)
    due = c.succession(gid)["commit_due"]
    await advance(due - now(cluster) - 10)
    # Ten seconds before it, o -> d loses its quorum (a votes again) and
    # o -> c reaches one (d and a).
    await d.succession_vote(gid, c.me)
    await a.wait(lambda: (d.me, c.me) in kept(a, gid))
    await a.succession_vote(gid, c.me)  # completes o -> c at a: its commit fails
    await refused(a, gid)
    await c.wait(lambda: kept(c, gid) == sorted([(a.me, c.me), (b.me, d.me), (d.me, c.me)]))
    # The new pair's delay starts now: o -> d's due time passes and
    # nothing commits, the old owner's whole window kept.
    await advance(20)
    assert policy(c, gid)["owner"] == o.me
    # A rust node's woken timer runs on its own runtime: wait for its step.
    await c.wait(lambda: c.succession(gid)["commit_due"] > due)
    # One move to the new pair's due time, then no more: c's commit is sent
    # and confirmed with the clock still (harness/CONTRACT.md).
    await advance(c.succession(gid)["commit_due"] - now(cluster))
    await taken_over([a, b, c, d], gid, c)


async def test_a_stolen_owner_wins_by_removing_a_voter_first(cluster: Cluster) -> None:
    """The limit ADR-008 accepts: whoever holds the owner's identity can act
    first. Here it removes a voting admin, and its commit ends the round:
    the vote is void, and one more vote is no quorum."""
    (o, a, b, c), gid = await succession_group(cluster)
    await a.succession_vote(gid, c.me)
    await c.wait(lambda: kept(c, gid) == [(a.me, c.me)])
    await o.remove_member(gid, a.me)
    await converged([o, b, c], gid)
    assert kept(c, gid) == []
    await b.succession_vote(gid, c.me)
    await c.wait(lambda: kept(c, gid) == [(b.me, c.me)])
    await converged([o, b, c], gid)
    assert policy(c, gid)["owner"] == o.me


def audit(node: Node) -> list[tuple[str, str]]:
    return [
        (r["decision"], r["reason"]) for r in node.audit() if r["kind"] == "control.succession_vote"
    ]


async def request(
    node: Node, method: str, path: str, body: Any = None, *, scope: str = "human"
) -> dict[str, Any]:
    """Call the node's local API with the scope's token, as a client does; a
    refusal raises :class:`ApiCallError`."""
    return await node.api(method, path, body, scope=scope)


async def test_the_human_api_votes_withdraws_and_shows_votes(cluster: Cluster) -> None:
    (o, a, b, c), gid = await succession_group(cluster)
    path = f"/v0/groups/{gid}/succession"
    with pytest.raises(ApiCallError) as refused:
        await request(
            a, scope="agent", method="POST", path=f"{path}/vote", body={"new_owner": c.me}
        )
    assert refused.value.code == "human_only"
    out = await request(a, "POST", f"{path}/vote", {"new_owner": c.me})
    assert (out["old_owner"], out["new_owner"]) == (o.me, c.me)
    assert "until you withdraw it" in out["notice"]
    status = await request(a, "GET", path)
    assert status["succession"] == {"quorum": 2}
    assert [v["voter"] for v in status["votes"]] == [a.me]
    with pytest.raises(ApiCallError) as e:
        await request(a, "POST", f"{path}/vote", {"new_owner": o.me})
    assert e.value.code == "not_permitted"
    for bad in ({"new_owner": c.me, "x": 1}, {"new_owner": c.me, "old_owner": 1}):
        with pytest.raises(ApiCallError) as e:
            await request(a, "POST", f"{path}/vote", bad)
        assert e.value.code == "bad_request"
    with pytest.raises(ApiCallError) as e:
        await request(a, "POST", f"{path}/vote", {"new_owner": b.me, "old_owner": c.me})
    assert e.value.code == "not_permitted"
    with pytest.raises(ApiCallError) as e:
        await request(a, "POST", f"{path}/present")
    assert e.value.code == "not_permitted"
    assert await request(a, "POST", f"{path}/withdraw") == {"status": "committing"}
    await converged([o, a, b, c], gid)
    assert kept(c, gid) == []
    with pytest.raises(ApiCallError) as e:
        await request(o, "POST", f"{path}/withdraw")
    assert e.value.code == "not_permitted"
    with pytest.raises(ApiCallError) as e:
        await request(o, "POST", f"{path}/vote", {"new_owner": c.me})
    assert e.value.code == "not_permitted"
    assert await request(o, "POST", f"{path}/present") == {"status": "committing"}
    await converged([o, a, b, c], gid)
    # Off, nothing about succession goes.
    assert await o.change_policy(gid, {"succession": None}) == "committing"
    await converged([o, a, b, c], gid)
    assert "succession" not in policy(o, gid)
    for route in ("vote", "withdraw"):
        body = {"new_owner": c.me} if route == "vote" else None
        with pytest.raises(ApiCallError) as e:
            await request(a, "POST", f"{path}/{route}", body)
        assert e.value.code == "not_permitted"


async def test_a_vote_that_fails_a_check_is_dropped_with_an_audit_row(
    cluster: Cluster, advance: Advance
) -> None:
    (_, a, b, c), gid = await succession_group(cluster)
    await a.succession_vote(gid, c.me)
    await c.wait(lambda: kept(c, gid) == [(a.me, c.me)])
    await b.wait(lambda: kept(b, gid) == [(a.me, c.me)])
    real = json.loads((await votes_of(b, gid))[a.me])

    def send(body: dict[str, Any]) -> None:
        b.queue_inner(gid, VOTE_KIND, body, origin="human")

    send({"vote": real})  # a's vote, sent by b
    send({"note": "no vote"})
    send({"vote": real | {"voter": b.me}})  # b's name over a's signature
    await c.wait(lambda: len(audit(c)) >= 4)
    drops = sorted(reason for decision, reason in audit(c) if decision == "drop")
    assert drops == ["succession:malformed", "succession:signature", "succession:voter"]
    assert ("succession_vote", f"for={c.me}") in audit(c)
    for _ in range(VOTES_PER_MINUTE):
        send({"note": "flood"})
    await c.wait(lambda: ("drop", "succession:rate_limited") in audit(c))
    assert kept(c, gid) == [(a.me, c.me)]
    # A minute later b's window is clear again.
    malformed = audit(c).count(("drop", "succession:malformed"))
    await advance(61)
    send({"note": "later"})
    await c.wait(lambda: audit(c).count(("drop", "succession:malformed")) > malformed)


async def test_a_new_group_never_starts_with_succession(cluster: Cluster) -> None:
    """Its owner turns succession on by a commit, which starts a round."""
    (a, _), _ = await cluster.group(2)
    with pytest.raises(ApiCallError, match="after the group is created") as e:
        await a.create_group("Fleet", "Devices", {"succession": {"quorum": 2}})
    assert e.value.code == "bad_request"


async def test_an_older_vote_delivered_late_doesnt_replace_a_newer_one(
    cluster: Cluster, advance: Advance
) -> None:
    """A relay that holds a's first vote back and delivers it after the
    second can't make it stand: the vote a member keeps is the voter's
    latest, by its round, counter and time, not the last one delivered."""
    (_, a, b, c), gid = await succession_group(cluster, quorum=3)
    await a.succession_vote(gid, c.me)
    await c.wait(lambda: kept(c, gid) == [(a.me, c.me)])
    first = json.loads((await votes_of(a, gid))[a.me])
    await advance(1)
    await a.succession_vote(gid, b.me)
    await c.wait(lambda: kept(c, gid) == [(a.me, b.me)])
    # The first vote, arriving again from a, as a relay delivering it late would.
    a.queue_inner(gid, VOTE_KIND, {"vote": first}, origin="human")
    await c.wait(lambda: ("drop", "succession:stale") in audit(c))
    await b.wait(lambda: ("drop", "succession:stale") in audit(b))
    assert kept(c, gid) == kept(b, gid) == [(a.me, b.me)]


async def test_two_votes_in_one_second_keep_the_second_everywhere(cluster: Cluster) -> None:
    """The human changes its vote within the second: the second vote is
    signed as later than the first, so no member can be made to keep the
    first by the order they arrive in."""
    (_, a, b, c), gid = await succession_group(cluster, quorum=3)
    await a.succession_vote(gid, c.me)
    await b.wait(lambda: kept(b, gid) == [(a.me, c.me)])
    first = json.loads((await votes_of(b, gid))[a.me])
    await a.succession_vote(gid, b.me)
    await b.wait(lambda: kept(b, gid) == [(a.me, b.me)])
    second = json.loads((await votes_of(b, gid))[a.me])
    assert second["issued_at"] > first["issued_at"]
    await c.wait(lambda: kept(c, gid) == [(a.me, b.me)])


async def test_two_instances_votes_in_one_second_keep_the_same_one_everywhere(
    cluster: Cluster,
) -> None:
    """Two votes of one identity alike in round, counter and time (two of
    its instances voting in the same second): every member keeps the one
    with the greater canonical bytes, whichever arrives first."""
    (_, a, b, c), gid = await succession_group(cluster, quorum=3)
    await a.stop()
    gid_raw, policy_raw = raw(gid), core_of(a).policy(raw(gid))
    signed = sorted(
        (
            json.loads(
                identity_of(a).sign_succession_vote(
                    policy_raw,
                    gid_raw,
                    new,
                    issued_at=now(cluster),
                    lifetime_secs=VOTE_LIFETIME_SECS,
                )
            )
            for new in (b.me, c.me)
        ),
        key=canonical,
    )
    low, high = signed
    await asyncio.wait_for(a.proxy.wait_no_sessions(), WAIT)
    await a.start()

    def send(vote: dict[str, Any]) -> None:
        a.queue_inner(gid, VOTE_KIND, {"vote": vote}, origin="human")

    send(low)
    await c.wait(lambda: kept(c, gid) == [(a.me, low["new_owner"])])
    send(high)
    send(low)
    for x in (b, c):
        await x.wait(lambda x=x: audit(x).count(("drop", "succession:stale")) == 1)
        assert kept(x, gid) == [(a.me, high["new_owner"])]
