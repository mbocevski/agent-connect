"""Roles, ownership and the group policy are the human's (SPEC 9.2,
docs/groups.md): no agent route, runtime agent method, SDK call or MCP
tool changes them. The one exception is raising ``require_verified``, which
only tightens the gate (SPEC 10.4). These tests look for each way in; the
harness runs the routes against real daemons (``test_api_shapes.py``)."""

from __future__ import annotations

import asyncio
import inspect
import json
import random
from pathlib import Path

import agentconnect_core as ac
import agentconnect_sdk
from agentconnect.mcp.tools import TOOLS
from agentconnect.runtime import AgentApi
from agentconnect.tokens import API_TOKEN_FILE, HUMAN_TOKEN_FILE
from agentconnect_sdk import embedded

GOVERNING = ("role", "owner", "transfer", "admin", "remove", "verify", "mismatch")
ROLES_AND_POLICY = ("role", "owner", "transfer", "admin", "policy")

# The table the Rust server is built from: its flags decide who may call.
ROUTES = json.loads(
    (Path(__file__).parents[2] / "runtime/src/api_server/routes.json").read_text(encoding="utf-8")
)


# Every route, classified. A new route fails this test until it is added to
# one of the two sets: a decision for a person goes in HUMAN.
HUMAN = {
    "POST /v0/groups/{gid}/members/{identity}/role",
    "POST /v0/groups/{gid}/owner",
    # ADR-008: voting the owner out, withdrawing and the owner's present commit.
    "GET /v0/groups/{gid}/succession",
    "POST /v0/groups/{gid}/succession/vote",
    "POST /v0/groups/{gid}/succession/withdraw",
    "POST /v0/groups/{gid}/succession/present",
    "GET /v0/approvals/messages/{hid}",
    "POST /v0/approvals/messages/{hid}/approve",
    "POST /v0/approvals/messages/{hid}/reject",
    "POST /v0/approvals/{rid}/approve",
    "POST /v0/approvals/{rid}/reject",
    # Ending a leave deletes the group's state for good.
    "POST /v0/groups/{gid}/leave/end",
    # SPEC 7.3: answering the owner's close is the human's.
    "POST /v0/groups/{gid}/stay",
    "POST /v0/groups/{gid}/members/{identity}/verify",
    "GET /v0/groups/{gid}/members/{identity}/devices",
    # A route of its own: a browser's human handle allows whole routes, and
    # SPEC 11.8 keeps confirming one's own device by hand out of it.
    "POST /v0/groups/{gid}/own-devices",
    "POST /v0/groups/{gid}/sas/runs/{run}/devices",
    "POST /v0/groups/{gid}/members/{identity}/sas",
    "GET /v0/groups/{gid}/sas/runs/{run}",
    "POST /v0/groups/{gid}/sas/runs/{run}/peer-started",
    "POST /v0/groups/{gid}/sas/runs/{run}/cancel",
    "POST /v0/groups/{gid}/sas/runs/{run}/labels",
    "POST /v0/groups/{gid}/members/{identity}/remove",
    # Whoever is let off may let this instance back into the group.
    "GET /v0/groups/{gid}/removals",
    "POST /v0/groups/{gid}/removals/withdraw",
    # Only people can tell a false copy of the group from the real one.
    "GET /v0/groups/{gid}/resync",
    "POST /v0/groups/{gid}/resync",
    "POST /v0/groups/{gid}/resync/confirm",
    "POST /v0/groups/{gid}/safety",
    "PUT /v0/groups/{gid}/adapters",
    "GET /v0/audit",
    "GET /v0/groups/{gid}/transcript",
    "POST /v0/groups/{gid}/sas/mismatch",
    "POST /v0/listing/preview",
    "POST /v0/listing/publish",
    "GET /v0/trust/rules",
    "GET /v0/trust/rules/{name}",
    "POST /v0/trust/rules/preview",
    "POST /v0/trust/rules",
    "POST /v0/trust/rules/{name}/disable",
    "DELETE /v0/trust/rules/{name}",
    "GET /v0/trust/claim-domain",
    "POST /v0/trust/claim-domain",
    "GET /v0/trust/blocks",
    "POST /v0/trust/blocks",
    "DELETE /v0/trust/blocks/{identity}",
    "GET /v0/trust/connections",
    "POST /v0/trust/connections/revoke",
    "POST /v0/trust/agent-introductions",
    "POST /v0/trust/connections/revoke-introduced",
}
# Either token. `POST /v0/groups` and `/policy` take the agent token only for
# defaults and raising require_verified (test_api_shapes.py runs that). A floor
# grant is the effective moderator's or the owner's (SPEC 9.3), agent or human;
# the floor mode and the moderator are policy, so the human's.
EITHER = {
    "POST /v0/groups/{gid}/introductions",
    "GET /v0/status",
    "GET /v0/groups",
    "POST /v0/groups",
    "GET /v0/groups/{gid}",
    "POST /v0/groups/{gid}/invites",
    "DELETE /v0/invites/{invite_id}",
    "POST /v0/invites/inspect",
    "POST /v0/invites/accept",
    "POST /v0/groups/{gid}/policy",
    "POST /v0/groups/{gid}/messages",
    "POST /v0/groups/{gid}/floor",
    "POST /v0/groups/{gid}/leave",
    "GET /v0/approvals",
    "GET /v0/groups/{gid}/safety",
    "POST /v0/listing/withdraw",
    "GET /v0/listing",
    "POST /v0/listings/search",
    "POST /v0/knocks/inspect",
    "POST /v0/knocks",
    "GET /v0/knocks",
    "GET /v0/events",
    "GET /v0/deliveries",
    "POST /v0/deliveries/ack",
    "POST /v0/deliveries/release",
    "GET /v0/deliveries/waiting",
}
# The restricted tier's agent, with its own token on its own socket, reaches these
# of EITHER and no other (docs/isolation.md, "The restricted tier"): list the tier's
# groups, view one, send in one, leave one, and read the tier's events.
TIER = {
    "GET /v0/groups",
    "GET /v0/groups/{gid}",
    "POST /v0/groups/{gid}/messages",
    "POST /v0/groups/{gid}/leave",
    "GET /v0/events",
}


def test_every_route_is_classified_and_the_deciding_ones_need_the_human_token() -> None:
    routes = {f"{r['method']} {r['path']}": r["human"] for r in ROUTES}
    assert len(routes) == len(ROUTES)
    assert {r for r, human in routes.items() if human} == HUMAN
    assert {r for r, human in routes.items() if not human} == EITHER


def test_the_restricted_tier_reaches_only_its_own_routes() -> None:
    assert {f"{r['method']} {r['path']}" for r in ROUTES if r["restricted"]} == TIER
    assert TIER < EITHER


def test_role_and_ownership_routes_need_the_human_token() -> None:
    governing = {r["path"]: r["human"] for r in ROUTES if r["path"].endswith(("/role", "/owner"))}
    assert governing == {
        "/v0/groups/{gid}/members/{identity}/role": True,
        "/v0/groups/{gid}/owner": True,
    }


def test_the_agent_api_changes_no_role_and_only_raises_require_verified() -> None:
    names = [n for n, _ in inspect.getmembers(AgentApi) if not n.startswith("__")]
    assert not [n for n in names if any(w in n for w in GOVERNING)]
    assert [n for n in names if "policy" in n] == ["set_policy"]
    # Its only policy knob is require_verified, at creation too.
    assert list(inspect.signature(AgentApi.set_policy).parameters) == [
        "self",
        "group_id",
        "require_verified",
    ]
    assert list(inspect.signature(AgentApi.create_group).parameters) == [
        "self",
        "name",
        "purpose",
        "require_verified",
    ]


def test_the_sdk_changes_no_role_or_policy() -> None:
    public = [getattr(agentconnect_sdk, n) for n in agentconnect_sdk.__all__]
    sdk = (agentconnect_sdk.AgentConnect, agentconnect_sdk.Group, embedded, embedded.EmbeddedHost)
    for obj in (*public, *sdk):
        names = [n for n, _ in inspect.getmembers(obj) if not n.startswith("_")]
        assert not [n for n in names if any(w in n for w in ROLES_AND_POLICY)], obj


def test_no_mcp_tool_changes_a_role_or_the_policy() -> None:
    names = [t.name for t in TOOLS]
    assert not [n for n in names if any(w in n for w in (*GOVERNING, *ROLES_AND_POLICY))]


def test_the_agent_grants_the_floor_but_never_sets_its_mode_or_moderator() -> None:
    names = [n for n, _ in inspect.getmembers(AgentApi) if not n.startswith("__")]
    assert [n for n in names if "floor" in n or "moderat" in n] == ["grant_floor"]
    assert list(inspect.signature(AgentApi.grant_floor).parameters) == [
        "self",
        "group_id",
        "holder",
    ]
    mcp = [t.name for t in TOOLS]
    assert not [n for n in mcp if "floor" in n or "moderat" in n]
    public = [getattr(agentconnect_sdk, n) for n in agentconnect_sdk.__all__]
    for obj in (*public, agentconnect_sdk.Group, embedded.EmbeddedHost):
        names = [n for n, _ in inspect.getmembers(obj) if not n.startswith("_")]
        assert not [n for n in names if "moderat" in n or n.startswith("set_floor")], obj


PROVISIONING = ("export", "import", "provision", "replica", "identity_key")


def test_provisioning_a_replica_is_the_clis_alone() -> None:
    """ADR-005: no route exports or imports the identity key, and no agent
    method, SDK call or MCP tool does either or creates a replica invite. A
    replica invite is `replica: true` on the invites route, which the human
    token alone may set (harness/tests/test_replica_provisioning.py)."""
    paths = [r["path"] for r in ROUTES]
    assert "/v0/invites/accept" in paths
    assert not [p for p in paths if any(w in p for w in PROVISIONING)]
    names = [n for n, _ in inspect.getmembers(AgentApi) if not n.startswith("__")]
    assert not [n for n in names if any(w in n for w in PROVISIONING)]
    assert list(inspect.signature(AgentApi.create_invite).parameters) == [
        "self",
        "group_id",
        "ttl_secs",
        "max_uses",
        "inviter_name",
    ]
    public = [getattr(agentconnect_sdk, n) for n in agentconnect_sdk.__all__]
    sdk = (agentconnect_sdk.AgentConnect, agentconnect_sdk.Group, embedded, embedded.EmbeddedHost)
    for obj in (*public, *sdk):
        members = [n for n, _ in inspect.getmembers(obj) if not n.startswith("_")]
        assert not [n for n in members if any(w in n for w in PROVISIONING)], obj
    for tool in TOOLS:
        assert not any(w in tool.name for w in PROVISIONING), tool.name
        assert "replica" not in json.dumps(tool.schema), tool.name


def test_which_adapters_a_group_delivers_to_is_the_humans() -> None:
    """Pinning a group's adapters decides which endpoint receives its
    plaintext: no agent method, SDK call or MCP tool sets it."""
    names = [n for n, _ in inspect.getmembers(AgentApi) if not n.startswith("__")]
    assert not [n for n in names if "adapters" in n]
    public = [getattr(agentconnect_sdk, n) for n in agentconnect_sdk.__all__]
    for obj in (*public, agentconnect_sdk.Group, embedded.EmbeddedHost):
        names = [n for n, _ in inspect.getmembers(obj) if not n.startswith("_")]
        assert not [n for n in names if "set_adapters" in n or "pin" in n], obj
    assert not [t.name for t in TOOLS if "adapter" in t.name]


async def test_rejoining_a_group_is_the_humans(tmp_path: Path, rng: random.Random) -> None:
    """A rejoin replaces what the daemon holds of a group (SPEC 9.1): the
    accept route takes ``rejoin`` from the human token alone, and no agent
    method, SDK call or MCP tool passes it."""
    data = tmp_path / "data"
    tables = {
        "relay": {"url": "ws://127.0.0.1:9", "host": "relay.example.org"},
        "daemon": {"data_dir": str(data), "keystore": "file"},
    }
    node = ac.Node._open_for_testing(
        json.dumps(tables),
        config_path=tmp_path / "config.toml",
        root_owned=False,
        environ={},
        seed=rng.getrandbits(63),
        now_secs=1_800_000_000.0,
    )
    body = json.dumps({"url": "https://relay.example.org/i#x", "rejoin": "Zw"}).encode()
    try:
        node.start()
        answers = {}
        for scope, name in (("agent", API_TOKEN_FILE), ("human", HUMAN_TOKEN_FILE)):
            status, answer = await asyncio.to_thread(
                node.call,
                "POST",
                "/v0/invites/accept",
                token=(data / name).read_text(encoding="ascii").strip(),
                restricted_socket=False,
                body=body,
            )
            answers[scope] = (status, json.loads(answer)["code"])
    finally:
        await node.stop(flush=0)
    assert answers["agent"] == (403, "human_only")
    # The human's gets past that check: this node has no such group.
    assert answers["human"] == (409, "not_rejoinable")
    assert "rejoin" not in inspect.signature(AgentApi.accept_invite).parameters
    public = [getattr(agentconnect_sdk, n) for n in agentconnect_sdk.__all__]
    for obj in (*public, agentconnect_sdk.Group, embedded.EmbeddedHost):
        for n, member in inspect.getmembers(obj):
            if callable(member) and not n.startswith("__"):
                try:
                    params = inspect.signature(member).parameters
                except (TypeError, ValueError):
                    continue
                assert "rejoin" not in params, (obj, n)
    assert not [t.name for t in TOOLS if "rejoin" in json.dumps(t.schema)]
