"""docs/leaked-key.md, run from start to finish with the commands it names, on a
real relay and directory: the identity's key has leaked, so a new one takes its
place. Also what becomes of the messages that wait for the old one."""

from __future__ import annotations

import asyncio
import json
import random
from pathlib import Path
from typing import Any

import httpx

import agentconnect_core as ac
from agentconnect_harness.cli import run_cli
from agentconnect_harness.cluster import Cluster, Node, converged, status, verify
from agentconnect_harness.directory import DirectoryProcess

CARD: dict[str, Any] = {
    "name": "Release planner",
    "description": "Plans release trains.",
    "version": "1.0.0",
    "defaultInputModes": ["text/plain"],
    "defaultOutputModes": ["text/plain"],
    "skills": [{"id": "plan", "name": "Planning", "description": "Plans.", "tags": ["planning"]}],
}


def _events(node: Node) -> list[str]:
    """The types of the events the node's human can read."""
    page = node.api_now("GET", "/v0/events?after=0") or {"events": []}
    return [e["type"] for e in page["events"]]


class Human:
    """The person at ``node``: `agentconnect` commands against its daemon."""

    def __init__(self, node: Node) -> None:
        self.node = node

    def config(self) -> Path:
        n = self.node
        path = n.data_dir.parent / f"{n.data_dir.name}-cli.toml"
        directories = "".join(
            f'[[directory]]\nhost = "{d["host"]}"\nkeys = {json.dumps(d["keys"])}\n'
            f'url = "{d["url"]}"\n'
            for d in n.tables.get("directory", [])
        )
        path.write_text(
            f'[relay]\nurl = "{n.proxy.url}"\n'
            f'[daemon]\ndata_dir = "{n.data_dir}"\nkeystore = "file"\n'
            f'[api]\nsocket = "{n.socket}"\n{directories}',
            encoding="utf-8",
        )
        return path

    async def run(self, *args: str) -> tuple[int, Any]:
        argv = [*args, "--json", "--config", str(self.config())]
        result = await asyncio.to_thread(run_cli, argv)
        lines = result.stdout.strip().splitlines()
        return result.exit_code, json.loads(lines[-1]) if lines else result.output

    async def __call__(self, *args: str) -> Any:
        code, out = await self.run(*args)
        assert code == 0, (args, out)
        return out


async def joins(inviter: Human, joiner: Human, gid: str) -> None:
    """`invite create`, `accept` and `approvals approve`."""
    made = await inviter("invite", "create", "--group", gid)
    await joiner("accept", made["url"], "--yes", "--wait", "0")
    await inviter.node.wait(lambda: bool(inviter.node.approvals()))
    (request,) = inviter.node.approvals()
    assert request["identity"] == joiner.node.me
    await inviter("approvals", "approve", request["request_id"], "--yes")
    await joiner.node.wait(lambda: status(joiner.node, gid) == "active")


def publishing(directory: DirectoryProcess, token: bytes, tmp: Path) -> list[str]:
    """`listing publish` with the operator's ``token``."""
    (tmp / "token.json").write_bytes(token)
    (tmp / "card.json").write_text(json.dumps(CARD), encoding="utf-8")
    return [
        "listing", "publish", "--directory", directory.host, "--yes",
        "--card", str(tmp / "card.json"), "--token", str(tmp / "token.json"),
    ]  # fmt: skip


async def test_the_guide_replaces_an_identity_whose_key_has_leaked(  # noqa: PLR0915
    cluster: Cluster, directory: DirectoryProcess, rng: random.Random, tmp_path: Path
) -> None:
    old = Human(await cluster.node("old", auto_approve=False, directories=(directory.config,)))
    contact = Human(await cluster.node("contact", auto_approve=False))
    name = f"leak{rng.getrandbits(48):012x}"
    now = int(cluster.clock.now().timestamp())
    token = directory.token(name, old.node.me, now)
    assert (await old(*publishing(directory, token, tmp_path)))["state"] == "published"
    owned = (await old("group", "create", "--purpose", "Trip"))["group_id"]
    await joins(old, contact, owned)
    theirs = (await contact("group", "create", "--purpose", "Trip"))["group_id"]
    await joins(contact, old, theirs)
    thief = Human(
        await cluster.node("thief", identity_of=old.node, directories=(directory.config,))
    )

    # The contact blocks the old identity. The groups with it stay for now.
    blocked = await contact("trust", "block", old.node.me)
    assert sorted(blocked["groups"]) == sorted([owned, theirs])

    # The listing goes first, and an open invite.
    invite = await old("invite", "create", "--group", owned)
    await old("listing", "withdraw", "--yes")
    await old("invite", "revoke", invite["invite_id"])
    async with httpx.AsyncClient(base_url=directory.url) as http:
        assert (await http.get(f"/a/{name}")).status_code == 410
        # The token still counts, for whoever has the key: the directory only
        # refuses numbers up to the withdrawal's, and each try has a higher one.
        cluster.clock.advance(1)
        tries = [await thief.run(*publishing(directory, token, tmp_path)) for _ in range(3)]
        assert tries[-1][1].get("state") == "published", tries
        assert (await http.get(f"/a/{name}")).status_code == 200
        keys = [directory.key.public_key]
        checked = ac.verify_listing_token(token, directory.host, keys, now)
        revoked = directory.key.revoke_token(checked["token_id"], now, "key compromised")
        assert (await http.post("/v0/revocations", content=revoked)).status_code < 300
        assert (await http.get(f"/a/{name}")).status_code == 410
        code, refused = await thief.run(*publishing(directory, token, tmp_path))
        assert code != 0, refused

    # The groups: ownership to a member, who removes the old identity.
    await old("group", "transfer", owned, contact.node.me, "--no-keep-admin", "--yes")
    await converged([old.node, contact.node], owned)
    for gid in (owned, theirs):
        await contact("remove", gid, old.node.me, "--yes")
        await old.node.wait(lambda gid=gid: status(old.node, gid) == "removed")

    # The new identity, in the same groups and under the same name.
    new = Human(await cluster.node("new", auto_approve=False, directories=(directory.config,)))
    assert new.node.me != old.node.me
    for gid in (owned, theirs):
        await joins(contact, new, gid)
        await converged([contact.node, new.node], gid)
        shown = await contact("groups", "show", gid)
        (member,) = [m for m in shown["members"] if m["identity"] == new.node.me]
        assert member["verified"] is False
        assert old.node.me not in json.dumps(shown["members"])
    await contact("group", "transfer", owned, new.node.me, "--no-keep-admin", "--yes")
    await converged([contact.node, new.node], owned)
    await verify(contact.node, new.node, owned)
    fresh = directory.token(name, new.node.me, now + 1)
    assert (await new(*publishing(directory, fresh, tmp_path)))["state"] == "published"
    async with httpx.AsyncClient(base_url=directory.url) as http:
        page = (await http.get(f"/a/{name}")).text
    assert "The key or owner domain changed on" in page

    # Whoever has the old key can still ask to join, and waits for a person.
    link = await contact("invite", "create", "--group", theirs)
    await thief.node.accept_invite(link["url"])
    await contact.node.wait(lambda: bool(contact.node.approvals()))
    (request,) = contact.node.approvals()
    assert request["identity"] == old.node.me
    assert thief.node.group_info(theirs) is None


async def test_what_waits_for_an_identity_that_is_replaced_stays_with_it(
    cluster: Cluster,
) -> None:
    """Sent before the removal: the old identity's device still reads it when it
    comes back. Sent after: it doesn't. The new identity reads what is sent
    once it is in, and nothing from before."""
    a = await cluster.node("a")
    gid = await a.create_group("Trip")
    await a.idle()
    old = await cluster.node("old")
    await cluster.invite(a, old, gid)
    identity = old.me
    await old.stop()
    await a.send(gid, {"text": "before the removal"})
    await a.idle()
    epoch = a.epoch(gid)
    await a.remove_member(gid, identity)
    await a.wait(lambda: a.epoch(gid) == epoch + 1)
    await a.idle()
    new = await cluster.node("new")
    link = await a.create_invite(gid)
    await new.accept_invite(link["url"])
    await cluster.admitted(a, new, gid)
    await converged([a, new], gid)
    await a.send(gid, {"text": "after the removal"})
    assert await new.wait_texts(gid, 1) == ["after the removal"]
    await old.start()
    await old.wait(lambda: status(old, gid) == "removed")
    assert await old.wait_texts(gid, 1) == ["before the removal"]
    await old.idle()
    assert old.adapter.texts(gid) == ["before the removal"]
    assert new.adapter.texts(gid) == ["after the removal"]


async def test_a_contact_takes_back_what_it_let_the_old_identity_do(cluster: Cluster) -> None:
    """The guide's commands for a contact that pinned the old identity and let
    it introduce others: from then on nobody gets in on its word."""
    contact = Human(await cluster.node("contact", auto_approve=False, separate_user=True))
    old = await cluster.node("old")
    carol = await cluster.node("carol")
    pair = (await contact("group", "create", "--purpose", "Pair"))["group_id"]
    ops = (await contact("group", "create", "--purpose", "Ops"))["group_id"]
    await contact("trust", "pin", old.me, "--yes")
    await contact(
        "trust", "rule", "add", "introductions", "intros",
        "--from", old.me, "--unverified-introducer", "--yes",
    )  # fmt: skip
    link = await contact("invite", "create", "--group", pair, "--pinned-only")
    await old.accept_invite(link["url"])
    await old.wait(lambda: status(old, pair) == "active")
    await converged([contact.node, old], pair)
    await old.introduce(pair, carol.me)
    # The contact holds the introduction before carol asks: a join that arrives
    # before the introduction it relies on waits for the person.
    await contact.node.wait(lambda: "introduction_received" in _events(contact.node))
    link = await contact("invite", "create", "--group", ops, "--pinned-only", "--or-introduced")
    await carol.accept_invite(link["url"])
    await carol.wait(lambda: status(carol, ops) == "active")
    await converged([contact.node, carol], ops)
    assert contact.node.approvals() == []

    await contact("trust", "unpin", old.me, "--yes")
    assert "intros" in [r["name"] for r in (await contact("trust", "rule", "list"))["rules"]]
    await contact("trust", "rule", "remove", "intros", "--yes")
    made = (await contact("trust", "connections"))["connections"]
    assert {(c["group_id"], c["identity"]) for c in made} == {(pair, old.me), (ops, carol.me)}
    await contact("trust", "revoke", "--introduced-by", old.me, "--yes")
    await carol.wait(lambda: status(carol, ops) == "removed")
    await contact("trust", "revoke", pair, old.me, "--yes")
    await old.wait(lambda: status(old, pair) == "removed")

    # The next request of the old identity waits for the person.
    link = await contact("invite", "create", "--group", ops, "--pinned-only")
    await old.accept_invite(link["url"])
    await contact.node.wait(lambda: bool(contact.node.approvals()))
    (request,) = contact.node.approvals()
    assert request["identity"] == old.me
    assert old.group_info(ops) is None
