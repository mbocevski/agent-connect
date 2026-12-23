"""Knocks between a Python daemon and a Rust node as core-py starts it, over
the real relay and directory: each side's rows go out by themselves, with
nothing else queued to wake the outbox. The full scenarios are in
``test_knocks.py``."""

from __future__ import annotations

import json
import random
from pathlib import Path
from typing import Any, cast

import pytest

from agentconnect_harness.cluster import Cluster, Node
from agentconnect_harness.directory import DirectoryProcess
from agentconnect_harness.rust_node import RustNode

pytestmark = [pytest.mark.rust_wired, pytest.mark.hosts("rust")]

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
) -> tuple[Node, str]:
    """A Python owner with a published listing, and its reference."""
    owner = await cluster.node("owner", host="daemon", directories=(directory.config,))
    name, request = listing_request(cluster, directory, rng, owner.me)
    shown = await owner.daemon.listings.preview(request)
    content = {"content_sha256": shown["content_sha256"]}
    out = await owner.daemon.listings.publish({**request, **content})
    assert out["state"] == "published"
    return owner, f"{directory.host}/a/{name}"


async def pending(owner: Node) -> list[dict[str, Any]]:
    await owner.wait(lambda: len(owner.daemon.knocks.approvals()) >= 1)
    return owner.daemon.knocks.approvals()


async def rust_knocker(cluster: Cluster, directory: DirectoryProcess) -> RustNode:
    return cast("RustNode", await cluster.node("knocker", directories=(directory.config,)))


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
    k = await rust_knocker(cluster, directory)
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
    gid = owner.daemon.approve(request["request_id"])["group_id"]
    await k.wait(lambda: k.group_info(gid) is not None)
    assert await knock_status(k) == "joined"
    # What the join queued goes out as well.
    await k.wait(lambda: (k.api_now("GET", "/v0/status") or {})["outbox_queued"] == 0)
    owner.daemon.send_message(gid, {"text": "hello knocker"})
    assert await k.wait_texts(gid, 1) == ["hello knocker"]


async def test_the_relay_holds_no_knock_in_clear(
    cluster: Cluster, directory: DirectoryProcess, rng: random.Random
) -> None:
    """A Rust node's knock waits at the relay for an owner who is offline, as
    ciphertext: neither the relay's files nor its log hold who knocks, its
    display name, its instance or the listing."""
    owner, ref = await listed(cluster, directory, rng)
    name = f"kn-{rng.getrandbits(48):012x}"
    k = cast("RustNode", await cluster.node(name, directories=(directory.config,)))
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
    assert owner.daemon.mailbox.encode() in files
    for what, value in secrets.items():
        assert value.encode() not in files, f"{what} in the relay's files"
        assert value not in log, f"{what} in the relay's log"
    await owner.start()
    (request,) = await pending(owner)
    assert (request["identity"], request["display_name"]) == (k.me, name)


async def test_without_a_directory_the_knockers_routes_answer_as_pythons(cluster: Cluster) -> None:
    """A node no directory is configured for still serves them all: nothing
    knocked, no directory to ask, and the claim is its own to keep."""
    reference = {"listing": "directory.example.org/a/planner"}
    asked: list[tuple[str, str, dict[str, Any] | None]] = [
        ("GET", "/v0/knocks", None),
        ("POST", "/v0/listings/search", {"skill": "planning"}),
        ("POST", "/v0/listings/search", {"directory": "directory.example.org"}),
        ("POST", "/v0/knocks/inspect", reference),
        ("POST", "/v0/knocks", reference),
        ("GET", "/v0/trust/claim-domain", None),
        ("POST", "/v0/trust/claim-domain", {"domain": "agents.example.org"}),
        ("GET", "/v0/trust/claim-domain", None),
    ]
    python = await cluster.node("python", host="daemon", serve_api=True)
    rust = await cluster.node("rust")
    for scope in ("agent", "human"):
        for method, path, body in asked:
            want = await python.request(method, path, body, token=python.token(scope))
            got = await rust.request(method, path, body, token=rust.token(scope))
            assert got == want, (scope, method, path, body)
            assert got[0] != 501


async def test_a_knock_queued_offline_goes_once_the_relay_is_back(
    cluster: Cluster, directory: DirectoryProcess, rng: random.Random
) -> None:
    owner, ref = await listed(cluster, directory, rng)
    k = await rust_knocker(cluster, directory)
    await k.proxy.cut()
    await k.wait(lambda: not (k.api_now("GET", "/v0/status") or {})["relay"]["connected"])
    await k.api("POST", "/v0/knocks", {"listing": ref}, scope="agent")
    assert await knock_status(k) == "queued"
    assert owner.daemon.knocks.approvals() == []
    k.proxy.heal()
    k.advance(120)  # past the reconnect's backoff
    (request,) = await pending(owner)
    assert request["identity"] == k.me


async def test_a_knock_the_relay_refuses_fails_and_says_why(
    cluster: Cluster, directory: DirectoryProcess, rng: random.Random
) -> None:
    """As on a Python knocker (``test_knocks.py``): the door closed since
    the listing was looked at."""
    owner, ref = await listed(cluster, directory, rng)
    k = await rust_knocker(cluster, directory)
    shown = await k.api("POST", "/v0/knocks/inspect", {"listing": ref})
    await owner.runtime.agent.withdraw_listing()
    body = {"listing": ref, "listing_sha256": shown["listing"]["sha256"]}
    sent = await k.api("POST", "/v0/knocks", body)

    def failed() -> list[dict[str, Any]]:
        events = (k.api_now("GET", "/v0/events") or {})["events"]
        return [e["data"] for e in events if e["type"] == "knock_failed"]

    await k.wait(lambda: len(failed()) == 1)
    (told,) = failed()
    assert (told["knock_id"], told["code"]) == (sent["knock_id"], "door_not_open")
    assert await knock_status(k) == "failed"
    assert (await k.status())["outbox_queued"] == 0


async def approved_knock(
    cluster: Cluster, directory: DirectoryProcess, rng: random.Random
) -> tuple[RustNode, Node, str, str]:
    """A Rust owner that let a Python knocker in: both, the group their knock
    made, and the listing's name."""
    owner = cast("RustNode", await cluster.node("owner", directories=(directory.config,)))
    name, request = listing_request(cluster, directory, rng, owner.me)
    shown = await owner.api("POST", "/v0/listing/preview", request)
    out = await owner.api(
        "POST", "/v0/listing/publish", {**request, "content_sha256": shown["content_sha256"]}
    )
    assert out["state"] == "published"
    k = await cluster.node("knocker", host="daemon", directories=(directory.config,))
    sent = await k.runtime.agent.knock(f"{directory.host}/a/{name}")

    def waiting() -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = (owner.api_now("GET", "/v0/approvals") or {})["approvals"]
        return rows

    await owner.wait(lambda: len(waiting()) == 1)
    approved = await owner.api("POST", f"/v0/approvals/{waiting()[0]['request_id']}/approve", {})
    await k.wait(lambda: [x["status"] for x in k.daemon.knocks.knocks()] == ["joined"])
    assert sent["status"] == "queued"
    return owner, k, str(approved["group_id"]), name


async def test_a_rust_owners_approval_reaches_the_knocker(
    cluster: Cluster, directory: DirectoryProcess, rng: random.Random
) -> None:
    _, k, gid, name = await approved_knock(cluster, directory, rng)
    assert k.daemon.group_info(gid)["origin"]["name"] == name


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
    k.daemon.send_message(gid, {"text": "welcome back"})
    assert await owner.wait_texts(gid, 1) == ["welcome back"]
