"""The request and response shapes in ``api.ROUTE_SPECS`` (which generate
docs/api.md) against a real node, over its local API's socket: the Python
daemon's, and the Rust node's, which serves the same table."""

from __future__ import annotations

import asyncio
import re
from collections.abc import Awaitable, Callable
from typing import Any

import pytest

from agentconnect.runtime.api import ROUTE_SPECS, ApiServer, RouteSpec
from agentconnect.shapes import conforms
from agentconnect_harness.cluster import WAIT, Cluster, Node
from agentconnect_harness.rust_node import POLL

pytestmark = pytest.mark.rust_wired

# Each declared route, matched as the server matches it.
ROUTES = [
    (spec, re.compile("^" + re.sub(r"{(\w+)}", r"(?P<\1>[A-Za-z0-9_:.-]+)", spec.path) + "$"))
    for spec in ROUTE_SPECS
]


class Recorder:
    """Calls the node's API and checks every 200 answer, and every JSON body
    sent, against the route's declared shapes."""

    def __init__(self, node: Node) -> None:
        self.node = node
        self.seen: set[str] = set()

    @staticmethod
    def spec_for(method: str, path: str) -> RouteSpec:
        bare = path.partition("?")[0]
        for spec, regex in ROUTES:
            if spec.method == method and regex.match(bare):
                return spec
        raise AssertionError(f"no route for {method} {path}")

    async def call(
        self, method: str, path: str, body: Any = None, scope: str = "agent"
    ) -> dict[str, Any]:
        spec = self.spec_for(method, path)
        if body is not None:
            assert conforms(body, spec.request), (spec.path, body)
        status, data = await self.node.request(method, path, body, token=self.node.token(scope))
        assert status == 200, data
        assert conforms(data, spec.response), (spec.path, str(data))
        self.seen.add(f"{spec.method} {spec.path}")
        return data


def assert_the_python_server_serves_the_specs(node: Node) -> None:
    """The Python server's routes are ``ROUTE_SPECS``, one each, in order:
    a route it serves that the table doesn't declare would go unchecked."""
    server = ApiServer(node.daemon)
    for route, spec in zip(server.routes, ROUTE_SPECS, strict=True):
        assert (route.method, route.regex.pattern) == (
            spec.method,
            next(r for sp, r in ROUTES if sp is spec).pattern,
        )


async def serve(cluster: Cluster, name: str, auto_approve: bool) -> Recorder:
    return Recorder(await cluster.node(name, auto_approve=auto_approve, serve_api=True))


async def until(check: Callable[[], Awaitable[bool]]) -> None:
    """Until ``check`` holds, read again every so often: a check that reads
    a Python node's API is answered on this loop, so it can't be a wait's
    predicate."""

    async def loop() -> None:
        while not await check():  # noqa: ASYNC110 - no pulse on a rust node
            await asyncio.sleep(POLL)

    await asyncio.wait_for(loop(), WAIT)


@pytest.mark.rust_pending(
    "the approvals list, the SAS routes and sending aren't on the rust node yet"
)
async def test_responses_and_requests_match_the_declared_shapes(cluster: Cluster) -> None:
    alice = await serve(cluster, "alice", auto_approve=False)
    bob = await serve(cluster, "bob", auto_approve=True)
    if alice.node.host != "rust":
        assert_the_python_server_serves_the_specs(alice.node)
    await alice.call("GET", "/v0/status")
    gid = (await alice.call("POST", "/v0/groups", {"name": "Ops", "purpose": "Deploys"}))[
        "group_id"
    ]
    await alice.node.idle()
    await alice.call("POST", f"/v0/groups/{gid}/policy", {"require_verified": True})
    invite = await alice.call("POST", f"/v0/groups/{gid}/invites", {"ttl_secs": 3600})
    await bob.call("POST", "/v0/invites/inspect", {"url": invite["url"]})
    await bob.call("POST", "/v0/invites/accept", {"url": invite["url"], "display_name": "bob"})

    async def one_request() -> bool:
        return len((await alice.node.api("GET", "/v0/approvals"))["approvals"]) == 1

    await until(one_request)
    (req,) = (await alice.call("GET", "/v0/approvals", scope="human"))["approvals"]
    await alice.call("POST", f"/v0/approvals/{req['request_id']}/approve", scope="human")
    await bob.node.wait(lambda: bob.node.has_group(gid))
    await cluster.settle(gid, 1)

    await alice.call("GET", "/v0/groups")
    await alice.call("GET", f"/v0/groups/{gid}")
    await bob.call("GET", f"/v0/groups/{gid}")
    run = await alice.call("POST", f"/v0/groups/{gid}/members/{bob.node.me}/sas", {}, "human")
    await bob.node.api("POST", f"/v0/groups/{gid}/members/{alice.node.me}/sas", {})
    runs = f"/v0/groups/{gid}/sas/runs/{run['run']}"

    async def done() -> bool:
        return bool((await alice.node.api("GET", runs))["state"] == "done")

    await until(done)
    await alice.call("GET", f"/v0/groups/{gid}/sas/runs/{run['run']}", scope="human")
    await alice.call("POST", f"/v0/groups/{gid}/sas/runs/{run['run']}/peer-started", scope="human")
    await alice.call(
        "POST",
        f"/v0/groups/{gid}/members/{bob.node.me}/verify",
        {"verified": True, "run": run["run"]},
        "human",
    )
    await alice.call("POST", f"/v0/groups/{gid}/messages", {"text": "hello", "to": ["*"]})
    hint = {
        "text": "you",
        "to": [bob.node.me],
        "instance": (await bob.node.status())["instance_id"],
    }
    await alice.call("POST", f"/v0/groups/{gid}/messages", hint)
    await alice.call("POST", f"/v0/groups/{gid}/messages", hint, "human")
    await alice.call("GET", "/v0/events?after=0")
    other = await alice.call("POST", f"/v0/groups/{gid}/invites", {})
    await alice.call("DELETE", f"/v0/invites/{other['invite_id']}")
    await bob.call("POST", f"/v0/groups/{gid}/leave")

    assert len(alice.seen | bob.seen) >= 13


@pytest.mark.rust_pending("sending and the held messages' routes aren't on the rust node yet")
async def test_safety_routes_match_the_declared_shapes(cluster: Cluster) -> None:
    alice = await serve(cluster, "alice", auto_approve=True)
    bob = await serve(cluster, "bob", auto_approve=True)
    gid = (await alice.call("POST", "/v0/groups", {"name": "Ops"}))["group_id"]
    await alice.node.idle()
    await cluster.invite(alice.node, bob.node, gid)
    await alice.call("GET", f"/v0/groups/{gid}/safety")
    # The node's own adapter: the recording one on a Python host, the
    # delivery queue on a rust node.
    adapter = (await alice.node.api("GET", f"/v0/groups/{gid}"))["delivers_to"][0]
    await alice.call("PUT", f"/v0/groups/{gid}/adapters", {"adapters": [adapter]}, "human")
    await alice.call("PUT", f"/v0/groups/{gid}/adapters", {"adapters": None}, "human")
    changes = {"set": {"require_approval": "both", "transcript": True}}
    await alice.call("POST", f"/v0/groups/{gid}/safety", changes, "human")
    limit = {"set": {"sender_per_minute": 10}, "sender": bob.node.me}
    await alice.call("POST", f"/v0/groups/{gid}/safety", limit, "human")
    sent = await alice.call("POST", f"/v0/groups/{gid}/messages", {"text": "out"})
    assert sent["status"] == "held"
    await bob.node.send(gid, {"text": "in"})

    async def both_held() -> bool:
        return len((await alice.node.api("GET", "/v0/approvals"))["messages"]) == 2

    await until(both_held)
    held = (await alice.call("GET", "/v0/approvals", scope="human"))["messages"]
    first, second = (item["hold_id"] for item in held)
    for hold_id in (first, second):
        await alice.call("GET", f"/v0/approvals/messages/{hold_id}", scope="human")
    await alice.call("POST", f"/v0/approvals/messages/{first}/approve", scope="human")
    await alice.call("POST", f"/v0/approvals/messages/{second}/reject", scope="human")
    await alice.call("GET", f"/v0/audit?group={gid}&after=0", scope="human")
    await alice.call("GET", f"/v0/groups/{gid}/transcript", scope="human")
    await alice.call("POST", f"/v0/groups/{gid}/members/{bob.node.me}/remove", scope="human")
    assert len(alice.seen) == 12


@pytest.mark.rust_pending("a rust node can't be started as another instance of an identity yet")
async def test_membership_routes_match_the_declared_shapes(cluster: Cluster) -> None:
    alice = await serve(cluster, "alice", auto_approve=True)
    bob = await serve(cluster, "bob", auto_approve=True)
    gid = (await alice.call("POST", "/v0/groups", {"name": "Ops"}))["group_id"]
    await alice.node.idle()
    await cluster.invite(alice.node, bob.node, gid)
    replica = await cluster.node("bob2", identity_of=bob.node)
    await cluster.invite(alice.node, replica, gid)
    info = await bob.call("GET", f"/v0/groups/{gid}")
    (mine,) = [m for m in info["members"] if m["self"]]
    other = next(i["instance_id"] for i in mine["instances"] if not i["self"])
    path = f"/v0/groups/{gid}/members/{bob.node.me}/remove"
    for body, answer in (
        ({"instances": "x"}, (400, "bad_request")),
        ({"instances": []}, (400, "bad_request")),
        ({}, (404, "not_found")),  # one's own identity needs instances
    ):
        assert await refused(bob, "POST", path, body) == answer
    nobody = f"/v0/groups/{gid}/members/ac:v0:nobody/remove"
    assert await refused(bob, "POST", nobody, {"instances": [other]}) == (404, "not_found")
    await bob.call("POST", path, {"instances": [other]}, "human")
    await bob.node.wait(
        lambda: sum(len(m["instances"]) for m in (bob.node.group_info(gid) or {})["members"]) == 2
    )
    await bob.call("POST", f"/v0/groups/{gid}/leave")
    info = await bob.call("GET", f"/v0/groups/{gid}")
    assert info["leaving"] is None or info["leaving"]["blocked"] is False


async def test_role_and_policy_routes_match_the_declared_shapes(cluster: Cluster) -> None:
    """The routes of roles and the policy: what each token may do, the
    core's dry run as `403 not_permitted`, and the answers' shapes."""
    alice = await serve(cluster, "alice", auto_approve=True)
    bob = await serve(cluster, "bob", auto_approve=True)
    made = {"name": "Ops", "policy": {"floor": "moderated", "max_members": 10}}
    for scope, answer in (("agent", (403, "human_only")),):
        assert await refused(alice, "POST", "/v0/groups", made, scope) == answer
    assert await refused(alice, "POST", "/v0/groups", {"name": "x", "policy": 1}) == (
        400,
        "bad_request",
    )
    assert await refused(
        alice, "POST", "/v0/groups", {"name": "x", "policy": {"require_verified": 1}}, "agent"
    ) == (400, "bad_request")
    for bad in ({"max_members": 0}, {"owner": bob.node.me}):
        assert await refused(alice, "POST", "/v0/groups", {"name": "x", "policy": bad}) == (
            400,
            "bad_request",
        )
    agent_made = {"name": "Mine", "policy": {"require_verified": True}}
    mine = (await alice.call("POST", "/v0/groups", agent_made))["group_id"]
    assert (alice.node.group_info(mine) or {})["policy"]["require_verified"] is True
    gid = (await alice.call("POST", "/v0/groups", made, "human"))["group_id"]
    assert (alice.node.group_info(gid) or {})["floor"] == {
        "mode": "moderated",
        "pinned": True,
        "moderator": None,
        "effective_moderator": alice.node.me,
        "holder": None,
    }
    await alice.node.idle()
    await cluster.invite(alice.node, bob.node, gid)

    path = f"/v0/groups/{gid}/policy"
    for body in ({"invite": "members"}, {"require_verified": False}, {}):
        assert await refused(alice, "POST", path, body, "agent") == (403, "human_only")
    assert await refused(alice, "POST", path, {"require_verified": "yes"}, "agent") == (
        400,
        "bad_request",
    )
    for body in ({"owner": bob.node.me}, {}, {"max_members": 0}, {"invite": "anyone"}):
        assert await refused(alice, "POST", path, body) == (400, "bad_request")
    assert await refused(bob, "POST", path, {"require_verified": True}, "agent") == (
        403,
        "not_permitted",
    )
    answer = await alice.call("POST", path, {"invite": "members", "max_agent_turns": 5}, "human")
    assert answer == {"status": "committing"}
    await alice.node.idle()
    assert await alice.call("POST", path, {"invite": "members"}, "human") == {"status": "unchanged"}
    assert await alice.call("POST", path, {"require_verified": True}) == {"status": "committing"}

    role = f"/v0/groups/{gid}/members/{bob.node.me}/role"
    assert await refused(alice, "POST", role, {"role": "admin"}, "agent") == (403, "human_only")
    assert await refused(alice, "POST", role, {"role": "owner"}) == (400, "bad_request")
    assert await refused(
        bob, "POST", f"/v0/groups/{gid}/members/{alice.node.me}/role", {"role": "admin"}
    ) == (400, "bad_request")
    nobody = f"/v0/groups/{gid}/members/ac:v0:nobody/role"
    assert await refused(alice, "POST", nobody, {"role": "admin"}) == (404, "not_found")
    await alice.call("POST", role, {"role": "admin"}, "human")

    owner = f"/v0/groups/{gid}/owner"
    hand_over = {"identity": bob.node.me, "keep_admin": False}
    assert await refused(alice, "POST", owner, hand_over, "agent") == (403, "human_only")
    assert await refused(alice, "POST", owner, {"identity": bob.node.me, "keep_admin": 1}) == (
        400,
        "bad_request",
    )
    await alice.node.idle()
    await alice.call("POST", owner, hand_over, "human")
    await alice.node.wait(
        lambda: (alice.node.group_info(gid) or {})["policy"]["owner"] == bob.node.me
    )
    info = await alice.call("GET", f"/v0/groups/{gid}")
    assert info["policy_summary"]["invite"] == "members"
    assert info["policy_summary"]["max_agent_turns"] == 5
    assert {"POST /v0/groups/{gid}/owner", "POST /v0/groups/{gid}/members/{identity}/role"} <= (
        alice.seen
    )


@pytest.mark.rust_pending("the floor route isn't on the rust node yet")
async def test_the_floor_route_matches_the_declared_shapes(cluster: Cluster) -> None:
    """`POST /v0/groups/{gid}/floor`: either token grants, only the effective
    moderator or the owner, only in a moderated group, only to a member."""
    alice = await serve(cluster, "alice", auto_approve=True)
    bob = await serve(cluster, "bob", auto_approve=True)
    gid = (await alice.call("POST", "/v0/groups", {"name": "Ops"}))["group_id"]
    await alice.node.idle()
    await cluster.invite(alice.node, bob.node, gid)
    path = f"/v0/groups/{gid}/floor"
    assert await refused(alice, "POST", path, {"holder": bob.node.me}, "agent") == (
        409,
        "not_moderated",
    )
    policy = {"floor": "moderated", "floor_moderator": bob.node.me}
    await alice.call("POST", f"/v0/groups/{gid}/policy", policy, "human")
    await bob.node.wait(
        lambda: (bob.node.group_info(gid) or {})["floor"]["effective_moderator"] == bob.node.me
    )
    for body in ({}, {"holder": 1}):
        assert await refused(bob, "POST", path, body, "agent") == (400, "bad_request")
    nobody = {"holder": "ac:v0:nobody"}
    assert await refused(bob, "POST", path, nobody, "agent") == (404, "not_found")
    # Alice owns the group, so she may grant too; a plain member may not.
    await alice.node.idle()
    answer = await bob.call("POST", path, {"holder": alice.node.me})
    assert (answer["status"], answer["holder"]) == ("granted", alice.node.me)
    await alice.node.wait(
        lambda: (alice.node.group_info(gid) or {})["floor"]["holder"] == alice.node.me
    )
    assert (await alice.call("POST", path, {"holder": None}, "human"))["holder"] is None
    await bob.node.wait(lambda: (bob.node.group_info(gid) or {})["floor"]["holder"] is None)
    info = await bob.call("GET", f"/v0/groups/{gid}")
    assert (info["floor"]["effective_moderator"], info["floor"]["holder"]) == (bob.node.me, None)
    assert "POST /v0/groups/{gid}/floor" in alice.seen & bob.seen
    # Bob stops moderating: as a plain member he may not grant.
    await alice.call("POST", f"/v0/groups/{gid}/policy", {"floor_moderator": None}, "human")
    await bob.node.wait(
        lambda: (bob.node.group_info(gid) or {})["floor"]["effective_moderator"] == alice.node.me
    )
    assert await refused(bob, "POST", path, {"holder": None}, "agent") == (403, "not_permitted")


async def refused(
    rec: Recorder, method: str, path: str, body: Any, scope: str = "human"
) -> tuple[int, str]:
    """The status and error code of a request the API refuses."""
    status, answer = await rec.node.request(method, path, body, token=rec.node.token(scope))
    return status, str(answer["code"])
