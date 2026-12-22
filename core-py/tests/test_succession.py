"""Owner succession through the bindings (ADR-008): admins sign votes with
their identity keys, an admin commits them, and every member converges on
the new owner; the owner's present commit and an admin's withdrawal void
votes."""

from __future__ import annotations

import json
import random
from typing import Any

import pytest

import agentconnect_core as ac

NOW = 1_800_000_000
NAME = "Fleet"
PURPOSE = "Our devices"


def canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def grow(owner: ac.Client, gid: bytes, members: list[ac.Client], joiner: ac.Client) -> None:
    """``joiner`` joins through the owner; every member processes the commit."""
    invite = owner.create_invite("relay.example", 3600)
    link = ac.parse_invite_url(invite.url)
    request = joiner.create_join_request(link, "joiner")
    out = owner.add_member(
        gid, owner.verify_join_request(request, invite, joiner.mailbox_id), invite
    )
    meta = {
        "invite_id": invite.invite_id_b64,
        "group_name": NAME,
        "inviter_name": "o",
        "purpose": PURPOSE,
        "expires_at": invite.expires_at,
        "max_uses": 1,
        "uses_left": 1,
        "status": "open",
        "protocol": 0,
    }
    apply(owner, gid, out, members)
    assert joiner.join(link, json.dumps(meta).encode(), out["welcome"], known=[]) == gid
    members.append(joiner)


def member(rng: random.Random) -> tuple[ac.Identity, ac.Client]:
    """An identity and one client of it, at the fixed time."""
    identity = ac.Identity._generate_for_testing(rng.getrandbits(64))
    client = ac.Client._seeded_for_testing(
        None,
        identity._create_instance_for_testing(seed=rng.getrandbits(64)).to_secret_bytes(),
        rng.getrandbits(64),
    )
    client._set_time_for_testing(NOW)
    return identity, client


def apply(by: ac.Client, gid: bytes, out: dict[str, Any], members: list[ac.Client]) -> None:
    by.confirm_pending_commit(gid, out["msg_id"])
    for m in members:
        if m is not by:
            assert m.process(gid, out["commit"])["type"] in {"commit", "removed"}


def group(rng: random.Random) -> tuple[bytes, list[tuple[ac.Identity, ac.Client]]]:
    """An owner and three admins, with succession on at quorum 2."""
    people = [member(rng) for _ in range(4)]
    owner = people[0][1]
    gid = owner.create_group(NAME, PURPOSE)
    clients = [owner]
    for _, c in people[1:]:
        grow(owner, gid, clients, c)
    policy = json.loads(owner.policy(gid))
    policy |= {"admins": [c.identity for _, c in people[1:]], "succession": {"quorum": 2}}
    apply(owner, gid, owner.set_policy(gid, canonical(policy)), clients)
    return gid, people


def vote(people: list[tuple[ac.Identity, ac.Client]], gid: bytes, voter: int, new: int) -> bytes:
    identity, client = people[voter]
    return identity.sign_succession_vote(
        client.policy(gid),
        gid,
        people[new][1].identity,
        issued_at=NOW,
        lifetime_secs=3600,
    )


def test_two_admins_replace_the_owner(rng: random.Random) -> None:
    gid, people = group(rng)
    clients = [c for _, c in people]
    votes = [vote(people, gid, 1, 3), vote(people, gid, 2, 3)]
    out = clients[1].succession_commit(gid, votes)
    apply(clients[1], gid, out, clients)
    for c in clients[1:]:
        policy = json.loads(c.policy(gid))
        assert policy["owner"] == clients[3].identity
        assert policy["succession_round"] == 2
        assert "vote_seq" not in policy
    assert clients[0].identity not in {m["identity"] for m in clients[1].members(gid)}


def test_the_present_commit_and_a_withdrawal_void_votes(rng: random.Random) -> None:
    gid, people = group(rng)
    clients = [c for _, c in people]
    votes = [vote(people, gid, 1, 3), vote(people, gid, 2, 3)]
    apply(clients[0], gid, clients[0].present(gid), clients)
    with pytest.raises(ac.AgentConnectError, match="stale round"):
        clients[1].succession_commit(gid, votes)

    votes = [vote(people, gid, 1, 3), vote(people, gid, 2, 3)]
    apply(clients[2], gid, clients[2].withdraw_votes(gid), clients)
    assert json.loads(clients[1].policy(gid))["vote_seq"] == {clients[2].identity: 1}
    with pytest.raises(ac.AgentConnectError, match="stale seq"):
        clients[1].succession_commit(gid, votes)
    with pytest.raises(ac.AgentConnectError, match="only an admin withdraws"):
        clients[0].withdraw_votes(gid)
    with pytest.raises(ac.AgentConnectError, match="only the owner"):
        clients[1].present(gid)
