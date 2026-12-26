"""Knocks between two Rust nodes as core-py starts them, over the real relay
and directory: each side's rows go out by themselves, with nothing else
queued to wake the outbox."""

from __future__ import annotations

import json
import random
from pathlib import Path
from typing import Any

from agentconnect_harness.cluster import Cluster
from agentconnect_harness.directory import DirectoryProcess
from agentconnect_harness.rust_node import RustNode

CARD: dict[str, Any] = {
    "name": "Release planner",
    "description": "Plans release trains.",
    "version": "1.0.0",
    "defaultInputModes": ["text/plain"],
    "defaultOutputModes": ["text/plain"],
    "skills": [{"id": "plan", "name": "Planning", "description": "Plans.", "tags": ["planning"]}],
}


def listing_request(
    cluster: Cluster, directory: DirectoryProcess, rng: random.Random, me: str
) -> tuple[str, dict[str, Any]]:
    """A listing name of this scenario's own (the directory is shared), and
    the request that publishes it."""
    name = f"k{rng.getrandbits(48):012x}"
    token = json.loads(directory.token(name, me, int(cluster.clock.now().timestamp())))
    return name, {"directory": directory.host, "card": CARD, "token": token}


async def listed(
    cluster: Cluster, directory: DirectoryProcess, rng: random.Random
) -> tuple[RustNode, str]:
    """An owner with a published listing, and its reference."""
    owner = await cluster.node("owner", directories=(directory.config,))
    name, request = listing_request(cluster, directory, rng, owner.me)
    shown = await owner.api("POST", "/v0/listing/preview", request)
    content = {"content_sha256": shown["content_sha256"]}
    out = await owner.api("POST", "/v0/listing/publish", {**request, **content})
    assert out["state"] == "published"
    return owner, f"{directory.host}/a/{name}"


async def pending(owner: RustNode) -> list[dict[str, Any]]:
    await owner.wait(lambda: len(owner.approvals()) >= 1)
    return owner.approvals()


async def knocker(cluster: Cluster, directory: DirectoryProcess) -> RustNode:
    return await cluster.node("knocker", directories=(directory.config,))


async def knock_status(k: RustNode) -> str:
    (row,) = (await k.api("GET", "/v0/knocks"))["knocks"]
    return str(row["status"])


async def test_each_of_the_knockers_routes_does_what_it_says(
    cluster: Cluster, directory: DirectoryProcess, rng: random.Random
) -> None:
    """Not only that the routes answer: the search and the look find the
    listing, the claim is kept and reaches the owner's human, and the knock
    arrives, from a node nothing else happens on, and joins."""
    owner, ref = await listed(cluster, directory, rng)
    name = ref.rsplit("/", 1)[1]
    k = await knocker(cluster, directory)
    # The directory takes its listings into the search in its own time.
    found = await k.api(
        "POST", "/v0/listings/search", {"directory": directory.host, "skill": "planning"}
    )
    assert found["untrusted"] is True
    assert name in json.dumps(found)
    shown = await k.api("POST", "/v0/knocks/inspect", {"listing": ref}, scope="agent")
    assert shown["listing"]["identity"] == owner.me
    claim = {"owner_domain": "agents.example.org"}
    set_to = {"domain": claim["owner_domain"]}
    assert await k.api("POST", "/v0/trust/claim-domain", set_to) == claim
    assert await k.api("GET", "/v0/trust/claim-domain") == claim

    sent = await k.api("POST", "/v0/knocks", {"listing": ref}, scope="agent")
    assert sent["status"] == "queued"
    (request,) = await pending(owner)
    assert (request["kind"], request["identity"]) == ("knock", k.me)
    assert request["owner_domain"] == claim["owner_domain"]
    gid = (await owner.approve(request["request_id"]))["group_id"]
    await k.wait(lambda: k.group_info(gid) is not None)
    assert await knock_status(k) == "joined"
    # What the join queued goes out as well.
    await k.wait(lambda: (k.api_now("GET", "/v0/status") or {})["outbox_queued"] == 0)
    # The group is hidden from the owner's agent until the relay has answered
    # for the commit and the Welcome, which may be after the knocker joined.
    await owner.idle()
    await owner.send(gid, {"text": "hello knocker"})
    assert await k.wait_texts(gid, 1) == ["hello knocker"]


async def test_the_relay_holds_no_knock_in_clear(
    cluster: Cluster, directory: DirectoryProcess, rng: random.Random
) -> None:
    """A Rust node's knock waits at the relay for an owner who is offline, as
    ciphertext: neither the relay's files nor its log hold who knocks, its
    display name, its instance or the listing."""
    owner, ref = await listed(cluster, directory, rng)
    mailbox = owner.mailbox
    name = f"kn-{rng.getrandbits(48):012x}"
    k = await cluster.node(name, directories=(directory.config,))
    await owner.stop()
    await k.api("POST", "/v0/knocks", {"listing": ref}, scope="agent")
    await k.wait(lambda: k.outbox_queued == 0)
    assert await knock_status(k) == "sent"
    secrets = {
        "identity": k.me,
        "display name": name,
        "instance": (await k.api("GET", "/v0/status"))["instance_id"],
        "listing name": ref.rsplit("/", 1)[1],
    }
    database = Path(cluster.relay.db)
    files = b"".join(f.read_bytes() for f in sorted(database.parent.glob(f"{database.name}*")))
    log = "".join(cluster.relay.output)
    # What the relay may know, its mailboxes, is there: the right files.
    assert mailbox.encode() in files
    for what, value in secrets.items():
        assert value.encode() not in files, f"{what} in the relay's files"
        assert value not in log, f"{what} in the relay's log"
    await owner.start()
    (request,) = await pending(owner)
    assert (request["identity"], request["display_name"]) == (k.me, name)


async def test_without_a_directory_the_knockers_routes_still_answer(cluster: Cluster) -> None:
    """A node no directory is configured for still serves them all: nothing
    knocked, no directory to ask, and the claim is its own to keep."""
    reference = {"listing": "directory.example.org/a/planner"}
    elsewhere = {"directory": "directory.example.org"}
    claim = {"domain": "agents.example.org"}
    unknown = "that directory is not configured: add a [[directory]] table with its keys"
    none = "no [[directory]] is configured"

    def refused(message: str) -> tuple[int, dict[str, Any]]:
        return 400, {"code": "unknown_directory", "message": message}

    agents = [
        ("GET", "/v0/knocks", None, (200, {"knocks": [], "untrusted": True})),
        ("POST", "/v0/listings/search", {"skill": "planning"}, refused(none)),
        ("POST", "/v0/listings/search", elsewhere, refused(unknown)),
        ("POST", "/v0/knocks/inspect", reference, refused(unknown)),
        ("POST", "/v0/knocks", reference, refused(unknown)),
    ]
    humans = [
        ("GET", "/v0/trust/claim-domain", None, (200, {"owner_domain": None})),
        ("POST", "/v0/trust/claim-domain", claim, (200, {"owner_domain": claim["domain"]})),
        ("GET", "/v0/trust/claim-domain", None, (200, {"owner_domain": claim["domain"]})),
    ]
    human_only = {"code": "human_only", "message": "this operation needs the human token"}
    node = await cluster.node("knocker")
    for method, path, body, _ in humans:
        got = await node.request(method, path, body, token=node.token("agent"))
        assert got == (403, human_only), (method, path, body)
    for scope, asked in (("agent", agents), ("human", [*agents, *humans])):
        for method, path, body, want in asked:
            got = await node.request(method, path, body, token=node.token(scope))
            assert got == want, (scope, method, path, body)


async def test_a_knock_queued_offline_goes_once_the_relay_is_back(
    cluster: Cluster, directory: DirectoryProcess, rng: random.Random
) -> None:
    owner, ref = await listed(cluster, directory, rng)
    k = await knocker(cluster, directory)
    await k.proxy.cut()
    await k.wait(lambda: not (k.api_now("GET", "/v0/status") or {})["relay"]["connected"])
    await k.api("POST", "/v0/knocks", {"listing": ref}, scope="agent")
    assert await knock_status(k) == "queued"
    assert owner.approvals() == []
    k.proxy.heal()
    k.advance(120)  # past the reconnect's backoff
    (request,) = await pending(owner)
    assert request["identity"] == k.me


async def test_an_inspection_can_name_the_version_it_is_for(
    cluster: Cluster, directory: DirectoryProcess, rng: random.Random
) -> None:
    """An inspection for the version the listing is at answers as one that
    names none; one for another version is refused."""
    _, ref = await listed(cluster, directory, rng)
    k = await knocker(cluster, directory)
    path = "/v0/knocks/inspect"
    shown = await k.api("POST", path, {"listing": ref})
    sha = shown["listing"]["sha256"]
    assert await k.api("POST", path, {"listing": ref, "listing_sha256": sha}) == shown
    token = k.token("agent")
    status, answer = await k.request(
        "POST", path, {"listing": ref, "listing_sha256": "0" * 64}, token=token
    )
    assert (status, answer["code"]) == (409, "listing_changed")
    status, answer = await k.request(
        "POST", path, {"listing": ref, "listing_sha256": 5}, token=token
    )
    assert (status, answer["code"]) == (400, "bad_request")


async def test_a_knock_the_relay_refuses_fails_and_says_why(
    cluster: Cluster, directory: DirectoryProcess, rng: random.Random
) -> None:
    """The door closed since the listing was looked at."""
    owner, ref = await listed(cluster, directory, rng)
    k = await knocker(cluster, directory)
    shown = await k.api("POST", "/v0/knocks/inspect", {"listing": ref})
    await owner.api("POST", "/v0/listing/withdraw", {})
    body = {"listing": ref, "listing_sha256": shown["listing"]["sha256"]}
    sent = await k.api("POST", "/v0/knocks", body)

    def failed() -> list[dict[str, Any]]:
        events = (k.api_now("GET", "/v0/events") or {})["events"]
        return [e["data"] for e in events if e["type"] == "knock_failed"]

    await k.wait(lambda: len(failed()) == 1)
    (told,) = failed()
    assert (told["knock_id"], told["code"]) == (sent["knock_id"], "door_not_open")
    assert await knock_status(k) == "failed"
    # The event is written before the outbox ends the knock's row.
    await k.idle()


async def approved_knock(
    cluster: Cluster, directory: DirectoryProcess, rng: random.Random
) -> tuple[RustNode, RustNode, str, str]:
    """An owner that let a knocker in: both, the group their knock made, and
    the listing's name."""
    owner, ref = await listed(cluster, directory, rng)
    k = await knocker(cluster, directory)
    await k.api("POST", "/v0/knocks", {"listing": ref}, scope="agent")
    (request,) = await pending(owner)
    gid = (await owner.approve(request["request_id"]))["group_id"]
    await k.wait(lambda: k.group_info(gid) is not None)
    return owner, k, str(gid), ref.rsplit("/", 1)[1]


async def test_the_joined_group_says_which_listing_it_came_from(
    cluster: Cluster, directory: DirectoryProcess, rng: random.Random
) -> None:
    owner, k, gid, name = await approved_knock(cluster, directory, rng)
    assert await knock_status(k) == "joined"
    group = k.group_info(gid)
    assert group is not None
    assert group["origin"]["name"] == name
    # Approving a knock verifies nobody, and the group starts without
    # succession (SPEC 9.2).
    for node, other in ((owner, k), (k, owner)):
        await node.wait(lambda n=node: len((n.group_info(gid) or {"members": []})["members"]) == 2)
        info = node.group_info(gid)
        assert info is not None
        assert {m["identity"]: m["verified"] for m in info["members"]}[other.me] is False
        assert info["trust_state"]["self"] == "unverified"
        assert "succession" not in info["policy"]


async def test_an_approval_whose_group_the_relay_refuses_fails_and_tells_the_human(
    cluster: Cluster, directory: DirectoryProcess, rng: random.Random
) -> None:
    """The group the approval makes is refused, so the knocker's Add never
    goes out: the approval fails, once, and no group is left behind."""
    owner, ref = await listed(cluster, directory, rng)
    k = await knocker(cluster, directory)
    await k.api("POST", "/v0/knocks", {"listing": ref}, scope="agent")
    (request,) = await pending(owner)
    owner.proxy.fail_next("group.create", "quota_exceeded")
    gid = (await owner.approve(request["request_id"]))["group_id"]

    def failed() -> list[dict[str, Any]]:
        events = (owner.api_now("GET", "/v0/events") or {})["events"]
        return [e["data"] for e in events if e["type"] == "knock_approval_failed"]

    await owner.wait(lambda: failed() != [])
    await owner.wait(lambda: (owner.api_now("GET", "/v0/status") or {})["outbox_queued"] == 0)
    (told,) = failed()
    assert (told["request_id"], told["code"]) == (request["request_id"], "not_created")
    assert owner.group_info(gid) is None
    assert k.group_info(gid) is None
    await k.idle()  # the owner may have the knock before the relay's answer is here
    assert await knock_status(k) == "sent"


async def test_the_owner_a_knock_was_approved_by_rejoins_the_group_it_made(
    cluster: Cluster, directory: DirectoryProcess, rng: random.Random
) -> None:
    """Approving a knock makes the group, so the owner is its creator. After
    it handed the group over and was removed, an invite of the new owner's
    brings it back; an invite to another group doesn't pass for this one."""
    owner, k, gid, _ = await approved_knock(cluster, directory, rng)

    def status() -> str:
        return str((owner.group_info(gid) or {"status": "gone"})["status"])

    async def rejoin(group: str) -> None:
        body = {"url": (await k.create_invite(group))["url"], "rejoin": gid}
        await owner.api("POST", "/v0/invites/accept", body)

    def refused() -> list[str]:
        events = (owner.api_now("GET", "/v0/events") or {})["events"]
        return [e["data"]["reason"] for e in events if e["type"] == "join_failed"]

    await owner.api("POST", f"/v0/groups/{gid}/owner", {"identity": k.me})
    await k.wait(lambda: (k.group_info(gid) or {})["policy"]["owner"] == k.me)
    await cluster.settle(gid, k.epoch(gid))
    await k.remove_member(gid, owner.me)
    await owner.wait(lambda: status() == "removed")

    other = await k.create_group("Other", "")
    await rejoin(other)
    await owner.wait(lambda: refused() != [])
    assert refused() == ["rejoin mismatch: group_id"]
    assert status() == "removed"
    assert owner.group_info(other) is None

    await rejoin(gid)
    await owner.wait(lambda: status() == "active")
    await k.send(gid, {"text": "welcome back"})
    assert await owner.wait_texts(gid, 1) == ["welcome back"]
