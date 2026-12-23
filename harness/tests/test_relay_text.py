"""A relay's own words stay out of what a node tells (SPEC 8.4, 12).

The relay is untrusted, and it words its refusals itself: a ``code`` and a
``detail``. A node acts on the codes SPEC 8.4 lists, and passes on no other
text of the relay's: not to the agent (events, the API, MCP), nor to the
human's terminal. What the relay refused is told as the relay's refusal,
never as one of the node's own.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator, Awaitable, Callable
from typing import Any

import pytest
import pytest_asyncio

from agentconnect.relay import RELAY_CODES
from agentconnect_harness.cli import CliResult, run_cli
from agentconnect_harness.cluster import Cluster, Node
from agentconnect_harness.proxy import RefusingRest, RelayProxy
from agentconnect_harness.rust_node import ApiCallError

pytestmark = pytest.mark.rust_wired

GroupFixture = Callable[..., Awaitable[tuple[list[Node], str]]]
Proxy = Callable[[Node], RelayProxy]

# In every text the relay words, so that a test can look for it anywhere.
WORD = "marzipan"
CODES = {
    "sentence": f"{WORD}: a sentence for the agent",
    "escapes": f"\x1b[2J\x1b]0;{WORD}\x07\u202e",
    "own-code": "human_only",
    "long": WORD * 20_000,
}
DETAIL = f"\x1b[2J{WORD} in the detail"
BAD_GATEWAY = 502

hostile = pytest.mark.parametrize("code", CODES.values(), ids=CODES)


@pytest_asyncio.fixture
async def refusing(cluster: Cluster) -> AsyncIterator[RefusingRest]:
    """The REST side of the nodes made from now on: it refuses it all."""
    rest = RefusingRest()
    await rest.start()
    cluster.rest_url = rest.url
    yield rest
    await rest.stop()


def cli(node: Node, *args: str) -> CliResult:
    """``agentconnect ...`` as the human, against the node's local API."""
    config = node.data_dir.parent / f"{node.name}-cli.toml"
    config.write_text(
        f'[daemon]\ndata_dir = "{node.data_dir}"\n[api]\nsocket = "{node.socket}"\n',
        encoding="utf-8",
    )
    return run_cli([*args, "--config", str(config)])


def assert_no_words(told: Any) -> None:
    text = told if isinstance(told, str) else json.dumps(told, ensure_ascii=False)
    assert WORD not in text
    assert "human_only" not in text
    assert not [c for c in text if c != "\n" and not c.isprintable()]


@hostile
async def test_a_refused_send_is_told_without_the_relays_words(
    group: GroupFixture, malicious_relay: Proxy, code: str
) -> None:
    (_, b), gid = await group(2)
    malicious_relay(b).fail_next("send", code, kind="application", detail=DETAIL)
    await b.send(gid, {"text": "refused"})
    await b.wait(lambda: bool(b.adapter.of_type("send_failed")))
    (failed,) = b.adapter.of_type("send_failed")
    assert failed.data["code"] == "other"
    assert_no_words([e.data for e in b.adapter.events])


@hostile
async def test_a_refused_commit_is_told_without_the_relays_words(
    group: GroupFixture, malicious_relay: Proxy, code: str
) -> None:
    (a, _), gid = await group(2)
    malicious_relay(a).fail_next("send", code, kind="commit", detail=DETAIL)
    await a.change_policy(gid, {"max_members": 5})
    await a.wait(lambda: bool(a.human_events(gid, "commit_failed")))
    (failed,) = a.human_events(gid, "commit_failed")
    assert failed["code"] == "other"
    assert_no_words(failed)


@hostile
async def test_a_refused_group_is_told_without_the_relays_words(
    cluster: Cluster, malicious_relay: Proxy, code: str
) -> None:
    a = await cluster.node("a")
    malicious_relay(a).fail_next("group.create", code, detail=DETAIL)
    gid = await a.create_group("Refused")
    await a.wait(lambda: bool(a.adapter.of_type("out_of_sync")))
    (told,) = a.adapter.of_type("out_of_sync")
    assert (told.group_id, told.data["code"]) == (gid, "other")
    assert_no_words(told.data)


@pytest.mark.hosts("daemon", "rust")
@hostile
async def test_a_refused_invite_is_answered_as_the_relays_refusal(
    cluster: Cluster, refusing: RefusingRest, code: str
) -> None:
    refusing.answer = {"code": code, "detail": DETAIL}
    a = await cluster.node("a", serve_api=True)
    gid = await a.create_group("Refused")
    with pytest.raises(ApiCallError) as e:
        await a.api("POST", f"/v0/groups/{gid}/invites", {})
    assert (e.value.status, e.value.body["code"]) == (BAD_GATEWAY, "relay")
    assert_no_words(e.value.body)


@pytest.mark.hosts("daemon", "rust")
@pytest.mark.parametrize("code", ["forbidden", "not_permitted", "auth_failed", "rate_limited"])
async def test_a_code_the_node_uses_too_is_still_the_relays(
    cluster: Cluster, refusing: RefusingRest, code: str
) -> None:
    refusing.answer = {"code": code, "detail": DETAIL}
    a = await cluster.node("a", serve_api=True)
    gid = await a.create_group("Refused")
    with pytest.raises(ApiCallError) as e:
        await a.api("POST", f"/v0/groups/{gid}/invites", {})
    assert (e.value.status, e.value.body["code"]) == (BAD_GATEWAY, "relay")
    result = await asyncio.to_thread(cli, a, "invite", "create", "--group", gid)
    assert result.exit_code == 1
    assert "relay" in result.stderr


@pytest.mark.hosts("daemon", "rust")
@hostile
async def test_looking_at_an_invite_shows_none_of_the_relays_words(
    cluster: Cluster, refusing: RefusingRest, code: str
) -> None:
    link, cluster.rest_url = cluster.rest_url, None
    a = await cluster.node("a")
    invite = await a.create_invite(await a.create_group("Open"))
    cluster.rest_url = link
    refusing.answer = {"code": code, "detail": DETAIL}
    b = await cluster.node("b", serve_api=True)
    for path in ("/v0/invites/inspect", "/v0/invites/accept"):
        with pytest.raises(ApiCallError) as e:
            await b.api("POST", path, {"url": invite["url"]}, scope="agent")
        # Not `invite_not_open`: the CLI explains that one as a sign that
        # someone else used the link.
        assert (e.value.status, e.value.body["code"]) == (BAD_GATEWAY, "relay")
        assert_no_words(e.value.body)


@pytest.mark.hosts("daemon", "rust")
@hostile
async def test_the_terminal_gets_none_of_the_relays_words(
    cluster: Cluster, refusing: RefusingRest, code: str
) -> None:
    refusing.answer = {"code": code, "detail": DETAIL}
    a = await cluster.node("a", serve_api=True)
    gid = await a.create_group("Refused")
    result = await asyncio.to_thread(cli, a, "invite", "create", "--group", gid)
    assert result.exit_code == 1
    assert "relay" in result.stderr
    assert_no_words(result.stdout + result.stderr)


# The MCP server runs a node of its own: the cluster's host doesn't matter.
@pytest.mark.hosts("daemon")
@hostile
async def test_a_tool_answers_a_refusal_as_the_relays(
    cluster: Cluster, refusing: RefusingRest, code: str
) -> None:
    refusing.answer = {"code": code, "detail": DETAIL}
    alice = await cluster.mcp("alice")
    made = await alice.client.ok("agentconnect_create_group", {"purpose": "Refused"})
    result = await alice.client.call("agentconnect_invite", {"group": made["group_id"]})
    assert result.is_error
    assert result.data["error"]["code"] == "relay"
    assert "hint" not in result.data["error"]
    assert_no_words(result.text)


@pytest.mark.hosts("daemon", "rust")
@pytest.mark.parametrize("code", sorted(RELAY_CODES))
async def test_no_refusal_of_the_relays_is_explained_as_the_nodes(
    cluster: Cluster, refusing: RefusingRest, code: str
) -> None:
    # The CLI explains some codes (`auth_failed`: a wrong token;
    # `invite_not_open`: someone else may have used the link). Of what the
    # relay answers, only `invite_not_open` says that, of an invite looked at.
    refusing.answer = {"code": code, "detail": DETAIL}
    a = await cluster.node("a", serve_api=True)
    gid = await a.create_group("Refused")
    made = await asyncio.to_thread(cli, a, "invite", "create", "--group", gid, "--json")
    told = json.loads(made.stdout)["error"]
    assert (told["code"], made.exit_code) == ("relay", 1)
    assert told["message"] == f"the relay didn't register the invite ({code})"


@pytest.mark.hosts("daemon", "rust")
async def test_an_invites_metadata_cant_drive_the_terminal(
    cluster: Cluster, refusing: RefusingRest
) -> None:
    # The metadata of an invite is whatever the relay answers, in any field.
    link, cluster.rest_url = cluster.rest_url, None
    a = await cluster.node("a")
    invite = await a.create_invite(await a.create_group("Open"))
    cluster.rest_url = link
    b = await cluster.node("b", serve_api=True)
    refusing.status = 200
    meta = {
        "invite_id": invite["invite_id"],
        "group_name": "Open",
        "inviter_name": "a",
        "purpose": "",
        "expires_at": invite["expires_at"],
        "max_uses": 1,
        "uses_left": 1,
        "member_count": 1,
        "status": "open",
        "protocol": 0,
    }
    refusing.answer = meta
    result = await asyncio.to_thread(cli, b, "accept", invite["url"])
    assert "Members" in result.output
    # One field that isn't an invite's, and the human is shown none of them.
    for field in meta:
        refusing.answer = {**meta, field: CODES["escapes"]}
        result = await asyncio.to_thread(cli, b, "accept", invite["url"])
        assert (result.exit_code, result.stdout) == (1, ""), field
        assert result.stderr == "the relay's answer can't be read\n", field


@pytest.mark.parametrize("lost", ["application", "commit"])
async def test_a_queue_overflow_marker_carries_no_words_of_the_relays(
    group: GroupFixture, malicious_relay: Proxy, lost: str
) -> None:
    (_, b), gid = await group(2)
    await malicious_relay(b).inject(
        {
            "t": "queue_overflow",
            "group_id": gid,
            "lost": lost,
            "msg_id": CODES["sentence"],
            "epoch": {"note": CODES["escapes"]},
        }
    )
    kind = "application_gap" if lost == "application" else "out_of_sync"
    await b.wait(lambda: bool(b.adapter.of_type(kind)))
    (told,) = b.adapter.of_type(kind)
    assert (told.data["msg_id"], told.data["epoch"]) == (None, None)
    assert_no_words(told.data)
