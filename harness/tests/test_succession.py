"""Owner succession on the real relay (ADR-008, docs/groups.md), on both
hosts: admins vote a lost owner out, a quorum replaces it in one commit, and
what voids a vote (the owner's commits, a withdrawal, a returned owner) or
makes no commit (a short or split quorum, a forged vote) does."""

from __future__ import annotations

import asyncio
import base64
import json
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

import pytest

from agentconnect.apiclient import ApiClient, ApiClientError
from agentconnect.runtime.engine import DaemonError, new_msg_id
from agentconnect.runtime.succession import KIND, LIFETIME_SECS, VOTES_PER_MINUTE
from agentconnect_harness.cluster import Node, converged, serve_api
from agentconnect_harness.proxy import RelayProxy

GroupFixture = Callable[..., Awaitable[tuple[list[Node], str]]]
Cut = Callable[[Node], Awaitable[None]]
Advance = Callable[[float], Awaitable[None]]
Proxy = Callable[[Node], RelayProxy]


def raw(gid: str) -> bytes:
    return base64.urlsafe_b64decode(gid + "=" * (-len(gid) % 4))


def policy(node: Node, gid: str) -> dict[str, Any]:
    return dict(json.loads(node.daemon.client.policy(raw(gid))))


def canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def human(node: Node, kind: str) -> list[dict[str, Any]]:
    """The human's events of ``kind`` (the agent sees none of these)."""
    return [e["data"] for e in node.daemon.store.events() if e["type"] == kind]


def agent(node: Node, kind: str) -> list[dict[str, Any]]:
    return [e.data for e in node.adapter.unique_events() if e.type == kind]


def kept(node: Node, gid: str) -> list[tuple[str, str]]:
    """The votes ``node`` keeps, as ``(voter, new_owner)``."""
    return sorted((v["voter"], v["new_owner"]) for v in node.daemon.succession.status(gid)["votes"])


def vote_bytes(node: Node, gid: str, voter: str) -> bytes:
    row = next(v for v in node.daemon.store.succession_votes(gid) if v["voter"] == voter)
    return bytes(row["vote"])


async def succession_group(group: GroupFixture, quorum: int = 2) -> tuple[list[Node], str]:
    """The owner and three admins, with succession on at ``quorum``."""
    nodes, gid = await group(4)
    o = nodes[0]
    for x in nodes[1:]:
        assert o.daemon.set_role(gid, x.me, "admin") == "committing"
        await converged(nodes, gid)
    assert o.daemon.change_policy(gid, {"succession": {"quorum": quorum}}) == "committing"
    await converged(nodes, gid)
    assert policy(o, gid)["succession"] == {"quorum": quorum}
    return nodes, gid


async def test_two_admins_replace_a_lost_owner(
    group: GroupFixture, partition: Cut, heal: Cut
) -> None:
    (o, a, b, c), gid = await succession_group(group)
    await partition(o)  # the lost device
    a.daemon.succession.vote(gid, c.me)
    await c.wait(lambda: kept(c, gid) == [(a.me, c.me)])
    # b has a's vote, so its own completes the quorum: b's daemon commits at once.
    await b.wait(lambda: kept(b, gid) == [(a.me, c.me)])
    b.daemon.succession.vote(gid, c.me, old_owner=o.me)
    await converged([a, b, c], gid)
    for x in (a, b, c):
        p = policy(x, gid)
        assert (p["owner"], p["admins"]) == (c.me, [a.me, b.me, c.me])
        assert "vote_seq" not in p
        assert o.me not in {m["identity"] for m in x.daemon.group_info(gid)["members"]}
        (succeeded,) = human(x, "owner_succeeded")
        assert (succeeded["old_owner"], succeeded["new_owner"]) == (o.me, c.me)
        assert succeeded["voters"] == sorted([a.me, b.me])
        # The agent sees the membership that results, never a vote.
        assert agent(x, "succession_vote") == agent(x, "owner_succeeded") == []
        assert kept(x, gid) == []
    assert {d["voter"] for d in human(c, "succession_vote")} == {a.me, b.me}
    await heal(o)
    await o.wait(lambda: o.daemon.group_info(gid)["status"] != "active")


async def test_other_commits_keep_votes_and_the_owners_end_them(group: GroupFixture) -> None:
    (o, a, b, c), gid = await succession_group(group)
    a.daemon.succession.vote(gid, c.me)
    await c.wait(lambda: kept(c, gid) == [(a.me, c.me)])
    # Another admin's commit leaves the round alone.
    b.daemon._enqueue("commit", gid, {"intent": {"type": "update"}})
    await converged([o, a, b, c], gid)
    assert kept(c, gid) == [(a.me, c.me)]
    # The owner's commit ends the round: the vote is void.
    o.daemon._enqueue("commit", gid, {"intent": {"type": "update"}})
    await converged([o, a, b, c], gid)
    assert kept(c, gid) == []
    b.daemon.succession.vote(gid, c.me)
    await c.wait(lambda: kept(c, gid) == [(b.me, c.me)])
    await converged([o, a, b, c], gid)
    assert policy(c, gid)["owner"] == o.me


async def test_the_owners_present_commit_voids_votes(group: GroupFixture) -> None:
    (o, a, b, c), gid = await succession_group(group)
    a.daemon.succession.vote(gid, c.me)
    await c.wait(lambda: kept(c, gid) == [(a.me, c.me)])
    assert o.daemon.succession.present(gid) == "committing"
    await converged([o, a, b, c], gid)
    assert kept(c, gid) == []
    assert policy(c, gid)["succession_round"] == 2  # on (1), then the present commit


async def test_a_withdrawn_vote_is_void_and_a_commit_carrying_it_is_rejected(
    group: GroupFixture,
) -> None:
    (o, a, b, c), gid = await succession_group(group)
    a.daemon.succession.vote(gid, c.me)
    await c.wait(lambda: kept(c, gid) == [(a.me, c.me)])
    withdrawn = vote_bytes(c, gid, a.me)
    assert a.daemon.succession.withdraw(gid) == "committing"
    await converged([o, a, b, c], gid)
    assert policy(c, gid)["vote_seq"] == {a.me: 1}
    assert kept(c, gid) == []
    # b's vote alone is no quorum, so nothing commits.
    b.daemon.succession.vote(gid, c.me)
    await c.wait(lambda: kept(c, gid) == [(b.me, c.me)])
    assert policy(c, gid)["owner"] == o.me
    # b forces a commit with the withdrawn vote: every member rejects it.
    succeeded = canonical(policy(b, gid) | {"owner": c.me, "succession_round": 2})
    o_leaves = [m["leaf_index"] for m in b.daemon.client.members(raw(gid)) if m["identity"] == o.me]
    b.unchecked_succession(gid, [withdrawn, vote_bytes(b, gid, b.me)], o_leaves, succeeded)
    for honest in (o, a, c):
        await honest.wait(lambda h=honest: bool(agent(h, "unauthorized_commit")))
        assert policy(honest, gid)["owner"] == o.me


async def test_a_forged_vote_in_a_commit_is_rejected_by_every_member(
    group: GroupFixture,
) -> None:
    (o, a, b, c), gid = await succession_group(group)
    a.daemon.succession.vote(gid, c.me)
    await c.wait(lambda: kept(c, gid) == [(a.me, c.me)])
    await b.wait(lambda: kept(b, gid) == [(a.me, c.me)])
    real = json.loads(vote_bytes(b, gid, a.me))
    # c's vote, signed by nobody: a's signature over a's own vote.
    forged = real | {"voter": c.me}
    p = policy(b, gid)
    o_leaves = [m["leaf_index"] for m in b.daemon.client.members(raw(gid)) if m["identity"] == o.me]
    succeeded = canonical(p | {"owner": c.me, "succession_round": p["succession_round"] + 1})
    b.unchecked_succession(gid, [canonical(real), canonical(forged)], o_leaves, succeeded)
    for honest in (o, a, c):
        await honest.wait(lambda h=honest: bool(agent(h, "unauthorized_commit")))
        assert policy(honest, gid)["owner"] == o.me


async def test_a_short_or_split_quorum_commits_nothing(
    group: GroupFixture, advance: Advance
) -> None:
    (o, a, b, c), gid = await succession_group(group)
    a.daemon.succession.vote(gid, c.me)
    b.daemon.succession.vote(gid, a.me)  # a split vote: one each
    await c.wait(lambda: kept(c, gid) == sorted([(a.me, c.me), (b.me, a.me)]))
    await advance(200)
    await converged([o, a, b, c], gid)
    assert policy(c, gid)["owner"] == o.me
    assert c.daemon.succession.status(gid)["commit_due"] is None


async def test_old_votes_dont_apply_after_ownership_returns(group: GroupFixture) -> None:
    (o, a, b, c), gid = await succession_group(group)
    b.daemon.succession.vote(gid, c.me)
    await c.wait(lambda: kept(c, gid) == [(b.me, c.me)])
    # Ownership goes to a and comes back to o: two owner commits.
    assert o.daemon.transfer_ownership(gid, a.me) == "committing"
    await converged([o, a, b, c], gid)
    assert a.daemon.transfer_ownership(gid, o.me) == "committing"
    await converged([o, a, b, c], gid)
    assert policy(c, gid)["owner"] == o.me
    assert kept(c, gid) == []
    # A vote now and b's old one: no quorum, nothing commits.
    a.daemon.succession.vote(gid, c.me)
    await c.wait(lambda: kept(c, gid) == [(a.me, c.me)])
    await converged([o, a, b, c], gid)
    assert policy(c, gid)["owner"] == o.me


async def test_votes_survive_a_restart_and_another_admin_commits_after_its_delay(
    group: GroupFixture, malicious_relay: Proxy, advance: Advance, partition: Cut
) -> None:
    (o, a, b, c), gid = await succession_group(group)
    await partition(o)
    a.daemon.succession.vote(gid, c.me)
    await c.wait(lambda: kept(c, gid) == [(a.me, c.me)])
    await c.restart()
    assert kept(c, gid) == [(a.me, c.me)]
    # b's vote completes the quorum, but its own commit fails: the others
    # see the quorum and one of them commits after its 30 to 120 seconds.
    malicious_relay(b).fail_next("send", "not_member", kind="commit")
    b.daemon.succession.vote(gid, c.me)
    # b queued its commit: neither its timer nor another look queues another.
    queued = len(b.daemon.store.outbox())
    b.daemon.succession._on_quorum_change(gid, own=(o.me, c.me))
    assert b.daemon.succession.check(gid) is None
    assert len(b.daemon.store.outbox()) == queued
    await c.wait(lambda: c.daemon.succession.status(gid)["commit_due"] is not None)
    due = c.daemon.succession.status(gid)["commit_due"]
    assert 30 <= due - c.daemon.now() <= 120
    for _ in range(5):
        if policy(c, gid)["owner"] == c.me:
            break
        await advance(30)
    await converged([a, b, c], gid)
    assert policy(a, gid)["owner"] == c.me


async def test_a_vote_for_another_candidate_waits_out_the_delay(
    group: GroupFixture, malicious_relay: Proxy, advance: Advance, partition: Cut
) -> None:
    (o, a, b, c), gid = await succession_group(group)
    await partition(o)
    # a and b vote o -> c, and b's own commit fails: c sees the quorum and
    # waits out its delay, the old owner's window to show presence.
    a.daemon.succession.vote(gid, c.me)
    await b.wait(lambda: kept(b, gid) == [(a.me, c.me)])
    malicious_relay(b).fail_next("send", "not_member", kind="commit")
    b.daemon.succession.vote(gid, c.me)
    await c.wait(lambda: c.daemon.succession.status(gid)["commit_due"] is not None)
    due = c.daemon.succession.status(gid)["commit_due"]
    # c's human votes o -> a: its vote completes no quorum, so it doesn't
    # cut the delay short for the succession it didn't vote for.
    c.daemon.succession.vote(gid, a.me)
    assert c.daemon.store.kv_get(f"succession/queued/{gid}") is None
    assert c.daemon.succession.status(gid)["commit_due"] == due
    assert policy(c, gid)["owner"] == o.me
    # After the delay the quorum others reached commits as before.
    for _ in range(5):
        if policy(c, gid)["owner"] == c.me:
            break
        await advance(30)
    await converged([a, b, c], gid)
    assert policy(a, gid)["owner"] == c.me


async def five_with_succession(group: GroupFixture) -> tuple[list[Node], str]:
    """The owner and four admins, with succession on at quorum 2: room for
    two candidates at the quorum at once."""
    nodes, gid = await group(5)
    o = nodes[0]
    for x in nodes[1:]:
        assert o.daemon.set_role(gid, x.me, "admin") == "committing"
        await converged(nodes, gid)
    assert o.daemon.change_policy(gid, {"succession": {"quorum": 2}}) == "committing"
    await converged(nodes, gid)
    return nodes, gid


async def test_an_own_vote_commits_the_pair_it_completes_not_the_first(
    group: GroupFixture, malicious_relay: Proxy, advance: Advance, partition: Cut
) -> None:
    (o, a, b, c, d), gid = await five_with_succession(group)
    await partition(o)
    # a and b reach the quorum for o -> d; b's own commit fails, so that
    # pair waits out its delay everywhere.
    a.daemon.succession.vote(gid, d.me)
    await b.wait(lambda: kept(b, gid) == [(a.me, d.me)])
    malicious_relay(b).fail_next("send", "not_member", kind="commit")
    b.daemon.succession.vote(gid, d.me)
    await c.wait(lambda: kept(c, gid) == sorted([(a.me, d.me), (b.me, d.me)]))
    await advance(1)  # o -> d is the first pair at the quorum
    # d and then c vote o -> a: c's own vote completes that pair, and c
    # commits it at once, with its votes, not the first pair's.
    d.daemon.succession.vote(gid, a.me)
    await c.wait(lambda: (d.me, a.me) in kept(c, gid))
    c.daemon.succession.vote(gid, a.me)
    await converged([a, b, c, d], gid)
    for x in (a, b, c, d):
        assert policy(x, gid)["owner"] == a.me
        (succeeded,) = human(x, "owner_succeeded")
        assert succeeded["voters"] == sorted([c.me, d.me])


async def test_a_pair_that_reaches_the_quorum_late_waits_its_own_delay(
    group: GroupFixture, malicious_relay: Proxy, advance: Advance, partition: Cut
) -> None:
    (o, a, b, c, d), gid = await five_with_succession(group)
    await partition(o)
    # a and b reach the quorum for o -> d, and b's commit fails: c's delay
    # for that pair starts. The next commit of every other admin fails too,
    # so only c's timer commits in this round.
    a.daemon.succession.vote(gid, d.me)
    await b.wait(lambda: kept(b, gid) == [(a.me, d.me)])
    for x in (a, b, d):
        malicious_relay(x).fail_next("send", "not_member", kind="commit")
    b.daemon.succession.vote(gid, d.me)
    await c.wait(lambda: c.daemon.succession.status(gid)["commit_due"] is not None)
    due = c.daemon.succession.status(gid)["commit_due"]
    await advance(due - c.daemon.now() - 10)
    # Ten seconds before it, o -> d loses its quorum (a votes again) and
    # o -> c reaches one (d and a).
    d.daemon.succession.vote(gid, c.me)
    await a.wait(lambda: (d.me, c.me) in kept(a, gid))
    a.daemon.succession.vote(gid, c.me)
    await c.wait(lambda: kept(c, gid) == sorted([(a.me, c.me), (b.me, d.me), (d.me, c.me)]))
    # The new pair's delay starts now: o -> d's due time passes and
    # nothing commits, the old owner's whole window kept.
    await advance(20)
    assert policy(c, gid)["owner"] == o.me
    assert c.daemon.succession.status(gid)["commit_due"] > due
    for _ in range(6):
        if policy(c, gid)["owner"] == c.me:
            break
        await advance(30)
    await converged([a, b, c, d], gid)
    assert policy(b, gid)["owner"] == c.me


async def quorum_waiting_at_c(
    group: GroupFixture, malicious_relay: Proxy, partition: Cut
) -> tuple[list[Node], str]:
    """a and b reach the quorum for o -> c, and b's own commit fails: c waits
    out its delay for that pair."""
    (o, a, b, c), gid = await succession_group(group)
    await partition(o)
    a.daemon.succession.vote(gid, c.me)
    await b.wait(lambda: kept(b, gid) == [(a.me, c.me)])
    malicious_relay(b).fail_next("send", "not_member", kind="commit")
    b.daemon.succession.vote(gid, c.me)
    await c.wait(lambda: c.daemon.succession.status(gid)["commit_due"] is not None)
    return [o, a, b, c], gid


async def commits_after_its_delay(nodes: list[Node], gid: str, advance: Advance) -> None:
    _, a, b, c = nodes
    for _ in range(6):
        if policy(c, gid)["owner"] == c.me:
            break
        await advance(30)
    await converged([a, b, c], gid)
    assert policy(a, gid)["owner"] == c.me


@pytest.mark.parametrize("pair", [False, True], ids=["pairless", "pair_without_quorum"])
async def test_a_queued_commit_with_nothing_to_commit_frees_the_round(
    group: GroupFixture, malicious_relay: Proxy, advance: Advance, partition: Cut, pair: bool
) -> None:
    nodes, gid = await quorum_waiting_at_c(group, malicious_relay, partition)
    o, a, _, c = nodes
    # A commit queued for this round that builds nothing: one an older
    # daemon queued without a pair, or one for a pair that lost its quorum.
    round_ = int(policy(c, gid).get("succession_round", 0))
    intent: dict[str, Any] = {"type": "succession"}
    if pair:
        intent |= {"old_owner": o.me, "new_owner": a.me}
    queued = f"succession/queued/{gid}"
    c.daemon.store.kv_set(queued, json.dumps({"round": round_}))
    c.daemon._enqueue("commit", gid, {"intent": intent})
    # It commits nothing, and its round's marker goes: the pair at the
    # quorum still commits, after its own delay.
    await c.wait(lambda: c.daemon.store.kv_get(queued) is None)
    assert policy(c, gid)["owner"] == o.me
    await commits_after_its_delay(nodes, gid, advance)


async def test_a_due_row_an_older_daemon_kept_reads_as_none(
    group: GroupFixture, malicious_relay: Proxy, advance: Advance, partition: Cut
) -> None:
    nodes, gid = await quorum_waiting_at_c(group, malicious_relay, partition)
    c = nodes[3]
    # One due time for the whole group, as an older daemon kept it: read as
    # no row, so the timer starts the pair's delay again, and it commits.
    round_ = int(policy(c, gid).get("succession_round", 0))
    row = {"round": round_, "due": c.daemon.now() + 60}
    c.daemon.store.kv_set(f"succession/due/{gid}", json.dumps(row))
    assert c.daemon.succession.status(gid)["commit_due"] is None
    assert c.daemon.succession.check(gid) is not None
    assert c.daemon.succession.status(gid)["commit_due"] is not None
    await commits_after_its_delay(nodes, gid, advance)


async def test_one_groups_failing_timer_doesnt_stop_the_pass(
    group: GroupFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    (o, *_), _ = await succession_group(group)

    def broken(group_id: str) -> float | None:
        raise KeyError(group_id)

    monkeypatch.setattr(o.daemon.succession, "check", broken)
    # The pass logs the group and goes on: it doesn't raise.
    await o.daemon.groups.step()


async def test_a_stolen_owner_wins_by_removing_a_voter_first(group: GroupFixture) -> None:
    """The limit ADR-008 accepts: whoever holds the owner's identity can act
    first. Here it removes a voting admin, and its commit ends the round:
    the vote is void, and one more vote is no quorum."""
    (o, a, b, c), gid = await succession_group(group)
    a.daemon.succession.vote(gid, c.me)
    await c.wait(lambda: kept(c, gid) == [(a.me, c.me)])
    o.daemon.remove_member(gid, a.me)
    await converged([o, b, c], gid)
    assert kept(c, gid) == []
    b.daemon.succession.vote(gid, c.me)
    await c.wait(lambda: kept(c, gid) == [(b.me, c.me)])
    await converged([o, b, c], gid)
    assert policy(c, gid)["owner"] == o.me


def audit(node: Node) -> list[tuple[str, str]]:
    return [
        (r["decision"], r["reason"])
        for r in node.daemon.store.audit(limit=1000)
        if r["kind"] == "control.succession_vote"
    ]


async def test_the_human_api_votes_withdraws_and_shows_votes(
    group: GroupFixture, sockdir: Path
) -> None:
    (o, a, b, c), gid = await succession_group(group)
    servers = [await serve_api(x, sockdir) for x in (o, a)]
    try:
        human = ApiClient(a.daemon.config, human=True).request
        agent_token = ApiClient(a.daemon.config).request
        path = f"/v0/groups/{gid}/succession"
        with pytest.raises(ApiClientError) as refused:
            await asyncio.to_thread(agent_token, "POST", f"{path}/vote", {"new_owner": c.me})
        assert refused.value.code == "human_only"
        out = await asyncio.to_thread(human, "POST", f"{path}/vote", {"new_owner": c.me})
        assert (out["old_owner"], out["new_owner"]) == (o.me, c.me)
        assert "until you withdraw it" in out["notice"]
        status = await asyncio.to_thread(human, "GET", path)
        assert status["succession"] == {"quorum": 2}
        assert [v["voter"] for v in status["votes"]] == [a.me]
        with pytest.raises(ApiClientError) as e:
            await asyncio.to_thread(human, "POST", f"{path}/vote", {"new_owner": o.me})
        assert e.value.code == "not_permitted"
        for bad in ({"new_owner": c.me, "x": 1}, {"new_owner": c.me, "old_owner": 1}):
            with pytest.raises(ApiClientError) as e:
                await asyncio.to_thread(human, "POST", f"{path}/vote", bad)
            assert e.value.code == "bad_request"
        with pytest.raises(ApiClientError) as e:
            await asyncio.to_thread(
                human, "POST", f"{path}/vote", {"new_owner": b.me, "old_owner": c.me}
            )
        assert e.value.code == "not_permitted"
        with pytest.raises(ApiClientError) as e:
            await asyncio.to_thread(human, "POST", f"{path}/present")
        assert e.value.code == "not_permitted"
        assert await asyncio.to_thread(human, "POST", f"{path}/withdraw") == {
            "status": "committing"
        }
        await converged([o, a, b, c], gid)
        assert kept(c, gid) == []
        owner = ApiClient(o.daemon.config, human=True).request
        with pytest.raises(ApiClientError) as e:
            await asyncio.to_thread(owner, "POST", f"{path}/withdraw")
        assert e.value.code == "not_permitted"
        with pytest.raises(ApiClientError) as e:
            await asyncio.to_thread(owner, "POST", f"{path}/vote", {"new_owner": c.me})
        assert e.value.code == "not_permitted"
        assert await asyncio.to_thread(owner, "POST", f"{path}/present") == {"status": "committing"}
        await converged([o, a, b, c], gid)
        # Off, nothing about succession goes.
        assert o.daemon.change_policy(gid, {"succession": None}) == "committing"
        await converged([o, a, b, c], gid)
        assert "succession" not in policy(o, gid)
        for route in ("vote", "withdraw"):
            body = {"new_owner": c.me} if route == "vote" else None
            with pytest.raises(ApiClientError) as e:
                await asyncio.to_thread(human, "POST", f"{path}/{route}", body)
            assert e.value.code == "not_permitted"
    finally:
        for server in servers:
            await server.stop()


async def test_a_vote_that_fails_a_check_is_dropped_with_an_audit_row(
    group: GroupFixture, advance: Advance
) -> None:
    (_, a, b, c), gid = await succession_group(group)
    a.daemon.succession.vote(gid, c.me)
    await c.wait(lambda: kept(c, gid) == [(a.me, c.me)])
    await b.wait(lambda: kept(b, gid) == [(a.me, c.me)])
    real = json.loads(vote_bytes(b, gid, a.me))

    def send(body: dict[str, Any]) -> None:
        inner = b.daemon.inner(KIND, body, ["*"], origin="human")
        b.daemon._enqueue("app", gid, {"inner": inner, "msg_id": new_msg_id()})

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


async def test_a_new_group_never_starts_with_succession(group: GroupFixture) -> None:
    """Its owner turns succession on by a commit, which starts a round."""
    (a, _), _ = await group(2)
    with pytest.raises(DaemonError, match="after the group is created") as e:
        a.daemon.create_group("Fleet", "Devices", {"succession": {"quorum": 2}})
    assert e.value.code == "bad_request"


async def test_an_older_vote_delivered_late_doesnt_replace_a_newer_one(
    group: GroupFixture, advance: Advance
) -> None:
    """A relay that holds a's first vote back and delivers it after the
    second can't make it stand: the vote a member keeps is the voter's
    latest, by its round, counter and time, not the last one delivered."""
    (_, a, b, c), gid = await succession_group(group, quorum=3)
    a.daemon.succession.vote(gid, c.me)
    await c.wait(lambda: kept(c, gid) == [(a.me, c.me)])
    first = json.loads(vote_bytes(c, gid, a.me))
    await advance(1)
    a.daemon.succession.vote(gid, b.me)
    await c.wait(lambda: kept(c, gid) == [(a.me, b.me)])
    # The first vote, arriving again from a, as a relay delivering it late would.
    inner = a.daemon.inner(KIND, {"vote": first}, ["*"], origin="human")
    a.daemon._enqueue("app", gid, {"inner": inner, "msg_id": new_msg_id()})
    await c.wait(lambda: ("drop", "succession:stale") in audit(c))
    await b.wait(lambda: ("drop", "succession:stale") in audit(b))
    assert kept(c, gid) == kept(b, gid) == [(a.me, b.me)]


async def test_two_votes_in_one_second_keep_the_second_everywhere(group: GroupFixture) -> None:
    """The human changes its vote within the second: the second vote is
    signed as later than the first, so no member can be made to keep the
    first by the order they arrive in."""
    (_, a, b, c), gid = await succession_group(group, quorum=3)
    a.daemon.succession.vote(gid, c.me)
    first = json.loads(vote_bytes(a, gid, a.me))
    a.daemon.succession.vote(gid, b.me)
    second = json.loads(vote_bytes(a, gid, a.me))
    assert second["issued_at"] > first["issued_at"]
    await c.wait(lambda: kept(c, gid) == [(a.me, b.me)])
    await b.wait(lambda: kept(b, gid) == [(a.me, b.me)])


async def test_two_instances_votes_in_one_second_keep_the_same_one_everywhere(
    group: GroupFixture,
) -> None:
    """Two votes of one identity alike in round, counter and time (two of
    its instances voting in the same second): every member keeps the one
    with the greater canonical bytes, whichever arrives first."""
    (_, a, b, c), gid = await succession_group(group, quorum=3)
    gid_raw, now = raw(gid), a.daemon.now()
    policy_raw = a.daemon.client.policy(gid_raw)
    signed = sorted(
        (
            json.loads(
                a.daemon.identity.sign_succession_vote(
                    policy_raw, gid_raw, new, issued_at=now, lifetime_secs=LIFETIME_SECS
                )
            )
            for new in (b.me, c.me)
        ),
        key=canonical,
    )
    low, high = signed

    def send(vote: dict[str, Any]) -> None:
        inner = a.daemon.inner(KIND, {"vote": vote}, ["*"], origin="human")
        a.daemon._enqueue("app", gid, {"inner": inner, "msg_id": new_msg_id()})

    send(low)
    await c.wait(lambda: kept(c, gid) == [(a.me, low["new_owner"])])
    send(high)
    send(low)
    for x in (b, c):
        await x.wait(lambda x=x: audit(x).count(("drop", "succession:stale")) == 1)
        assert kept(x, gid) == [(a.me, high["new_owner"])]
