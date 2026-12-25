"""What an agent can call, and with whose token: every public method of the SDK
and of the embedded runtime's agent API, and every MCP tool, with the routes it
uses. Each is called here, and the requests it makes are compared with the
table, so an entry can't be wrong. A new method or tool fails until it has one.

None of them may reach a route that is the human's
(``test_human_only_routes.py`` classifies the routes). What a restricted tier's
agent can use follows from the routes its token reaches."""

from __future__ import annotations

import inspect
import json
from collections.abc import Awaitable, Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import httpx
import pytest

import agentconnect_sdk
from agentconnect.clock import FakeClock
from agentconnect.config import Config
from agentconnect.mcp.backend import AttachBackend
from agentconnect.mcp.session import Session
from agentconnect.mcp.tools import TOOLS, call
from agentconnect.runtime import AgentApi
from agentconnect.tokens import API_TOKEN_FILE, HUMAN_TOKEN_FILE
from agentconnect_sdk import AgentConnect, Group, Message, TaskState, embedded, parse_payload

ROUTES = json.loads(
    (Path(__file__).parents[2] / "runtime/src/api_server/routes.json").read_text(encoding="utf-8")
)

STATUS = "GET /v0/status"
GROUPS = "GET /v0/groups"
CREATE = "POST /v0/groups"
VIEW = "GET /v0/groups/{gid}"
INVITE = "POST /v0/groups/{gid}/invites"
ACCEPT = "POST /v0/invites/accept"
SEND = "POST /v0/groups/{gid}/messages"
LEAVE = "POST /v0/groups/{gid}/leave"
EVENTS = "GET /v0/events"
SEARCH = "POST /v0/listings/search"
INSPECT = "POST /v0/knocks/inspect"
KNOCK = "POST /v0/knocks"
KNOCKS = "GET /v0/knocks"
LISTING = "GET /v0/listing"

# The SDK, `AgentConnect` and `Group`.
SDK = {
    "AgentConnect.status": {STATUS},
    "AgentConnect.create_group": {CREATE},
    "AgentConnect.groups": {GROUPS},
    "AgentConnect.accept": {ACCEPT},
    "AgentConnect.stream": {EVENTS},
    "Group.info": {VIEW},
    "Group.invite": {INVITE},
    "Group.send": {SEND},
    "Group.reply": {SEND},
    "Group.reply_status": {SEND},
    "Group.reply_artifact": {SEND},
    "Group.leave": {LEAVE},
}
# Those that ask the runtime for nothing: they open or close the client, register
# a handler, or take in what the runtime delivers. `serve` receives, over `stream`
# when attached to a daemon's event stream.
SDK_LOCAL = {
    "AgentConnect.attach",
    "AgentConnect.embedded",
    "AgentConnect.hosted",
    "AgentConnect.mode",
    "AgentConnect.start",
    "AgentConnect.aclose",
    "AgentConnect.group",
    "AgentConnect.on_message",
    "AgentConnect.on_task",
    "AgentConnect.on_event",
    "AgentConnect.dispatch",
    "AgentConnect.receive",
    "AgentConnect.webhook_receiver",
    "AgentConnect.serve",
}
# What else the package exports: values the SDK hands out, errors, and what a
# webhook receiver needs. None of them holds a client or asks the runtime.
SDK_OTHER = {
    "AgentConnectError",
    "DataDirLockedError",
    "Deduper",
    "Event",
    "GroupInfo",
    "KeystoreError",
    "Message",
    "PayloadError",
    "ReplayError",
    "SchemaTooNewError",
    "SchemaTooOldError",
    "Sender",
    "SignatureError",
    "SkewError",
    "TaskState",
    "TrustState",
    "WebhookVerifier",
    "parse_payload",
    "sign",
    "verify",
}
# The runtime an embedded client carries, for a program that hosts it itself.
SDK_HOST = {
    "clock",
    "configure",
    "customised",
    "data_dir",
    "deduper",
    "operations",
    "running",
    "runtime",
    "serve",
    "start",
    "stop",
}
# What of the SDK a restricted tier's agent can use.
SDK_TIER = {
    "AgentConnect.groups",
    "AgentConnect.stream",
    "Group.info",
    "Group.send",
    "Group.reply",
    "Group.reply_status",
    "Group.reply_artifact",
    "Group.leave",
}
# The embedded runtime's agent API.
AGENT_API = {
    "status": {STATUS},
    "list_groups": {GROUPS},
    "create_group": {CREATE},
    "group_info": {VIEW},
    "create_invite": {INVITE},
    "revoke_invite": {"DELETE /v0/invites/{invite_id}"},
    "inspect_invite": {"POST /v0/invites/inspect"},
    "accept_invite": {ACCEPT},
    "set_policy": {"POST /v0/groups/{gid}/policy"},
    "grant_floor": {"POST /v0/groups/{gid}/floor"},
    "send": {SEND},
    "leave": {LEAVE},
    "approvals": {"GET /v0/approvals"},
    "safety": {"GET /v0/groups/{gid}/safety"},
    "listing_status": {LISTING},
    "withdraw_listing": {"POST /v0/listing/withdraw"},
    "directory_search": {SEARCH},
    "knock_inspect": {INSPECT},
    "knock": {KNOCK},
    "knocks": {KNOCKS},
    "events": {EVENTS},
}
# The MCP tools. The server only ever has the main agent's token.
MCP = {
    "agentconnect_create_group": {CREATE},
    "agentconnect_invite": {INVITE},
    "agentconnect_accept": {ACCEPT},
    "agentconnect_send": {SEND},
    "agentconnect_groups": {GROUPS, VIEW},
    "agentconnect_leave": {LEAVE},
    "agentconnect_events": {EVENTS},
    "agentconnect_wait": {VIEW, "GET /v0/deliveries", "POST /v0/deliveries/ack"},
    "agentconnect_directory_search": {SEARCH},
    "agentconnect_knock_inspect": {INSPECT},
    "agentconnect_knock": {KNOCK},
    "agentconnect_knocks": {KNOCKS},
    "agentconnect_listing_status": {LISTING},
}

# Arguments of the agent's routes that only the human's token may give: what a knock
# claims, a rejoin (SPEC 9.1) and a replica's invite.
HUMAN_ARGUMENTS = {"owner_domain", "rejoin", "replica"}

GID = "Z3JvdXA"
LINK = "https://relay.example.org/i/x#y"
LISTED = "directory.example.org/a/planner"
#: Every field the callers read of an answer.
ANSWER = {
    "group_id": GID,
    "groups": [],
    "events": [],
    "deliveries": [{"delivery_id": "1", "message": {"group": GID, "msg_id": "m-1"}}],
    "lease": "l",
    "url": LINK,
    "invite_id": "i",
    "expires_at": 0,
    "msg_id": "m",
    "status": "left",
    "notice": "",
}


class Recorder:
    """Stands where the runtime is: it answers every request and keeps the
    route, and that it came with the agent's token."""

    is_open = True

    def __init__(self, token: str) -> None:
        self.token = token
        self.routes: set[str] = set()

    def _keep(self, method: str, target: str, token: str) -> None:
        assert token == self.token, "not the agent's token"
        parts = target.partition("?")[0].split("/")
        (route,) = [
            f"{r['method']} {r['path']}"
            for r in ROUTES
            if r["method"] == method
            and len(names := r["path"].split("/")) == len(parts)
            and all(n == p or n.startswith("{") for n, p in zip(names, parts, strict=True))
        ]
        self.routes.add(route)

    def call(
        self, method: str, target: str, *, token: str, restricted_socket: bool, body: bytes | None
    ) -> tuple[int, str]:
        """As ``agentconnect_core.Node.call``."""
        assert not restricted_socket
        assert body is None or json.loads(body) is not None
        self._keep(method, target, token)
        return 200, json.dumps(ANSWER)

    def http(self, request: httpx.Request) -> httpx.Response:
        """As the local API's socket."""
        kind, _, token = request.headers["authorization"].partition(" ")
        assert kind == "Bearer"
        self._keep(request.method, request.url.path, token)
        if request.headers.get("accept") == "text/event-stream":
            return httpx.Response(200, headers={"content-type": "text/event-stream"})
        return httpx.Response(200, json=ANSWER)

    async def of(self, run: Awaitable[object]) -> set[str]:
        """The routes ``run`` uses."""
        self.routes = set()
        await run
        return self.routes


@pytest.fixture
def config(tmp_path: Path) -> Config:
    """A data directory with both tokens in it."""
    (tmp_path / API_TOKEN_FILE).write_text("the-agents", encoding="ascii")
    (tmp_path / HUMAN_TOKEN_FILE).write_text("the-humans", encoding="ascii")
    return Config(relay_url="", relay_host="", data_dir=tmp_path)


@pytest.fixture
def runtime() -> Recorder:
    return Recorder("the-agents")


@pytest.fixture
def agent_api(runtime: Recorder) -> Iterator[AgentApi]:
    with ThreadPoolExecutor(1) as threads:
        yield AgentApi(cast(Any, runtime), "the-agents", threads)


def public(cls: type) -> set[str]:
    return {n for n, _ in inspect.getmembers(cls) if not n.startswith("_")}


def test_every_method_and_tool_has_an_entry() -> None:
    sdk = {f"{c.__name__}.{n}" for c in (AgentConnect, Group) for n in public(c)}
    assert sdk == SDK.keys() | SDK_LOCAL
    assert not SDK.keys() & SDK_LOCAL
    # A class exported next to these two would have methods nobody listed.
    assert set(agentconnect_sdk.__all__) == {"AgentConnect", "Group"} | SDK_OTHER
    assert public(embedded.EmbeddedHost) == SDK_HOST
    assert public(AgentApi) == AGENT_API.keys()
    assert sorted(t.name for t in TOOLS) == sorted(MCP)


def test_none_of_them_uses_a_route_of_the_humans() -> None:
    human = {f"{r['method']} {r['path']}" for r in ROUTES if r["human"]}
    for surface in (SDK, AGENT_API, MCP):
        assert not {name: used & human for name, used in surface.items() if used & human}


def test_none_of_them_takes_an_argument_that_is_the_humans() -> None:
    """The routes an agent shares with the human refuse these from the agent's
    token, so nothing the agent calls offers them."""
    takes = {
        f"{cls.__name__}.{name}": set(inspect.signature(member).parameters)
        for cls in (AgentConnect, Group, AgentApi)
        for name, member in inspect.getmembers(cls, inspect.isroutine)
        if not name.startswith("_")
    } | {tool.name: set(tool.schema["properties"]) for tool in TOOLS}
    assert not {
        name: args & HUMAN_ARGUMENTS for name, args in takes.items() if args & HUMAN_ARGUMENTS
    }


def test_what_the_restricted_tiers_agent_can_use_of_the_sdk() -> None:
    tier = {f"{r['method']} {r['path']}" for r in ROUTES if r["restricted"]}
    assert {name for name, used in SDK.items() if used <= tier} == SDK_TIER


def message() -> Message:
    """A peer's message, as the runtime delivers it."""
    parsed = parse_payload(
        {
            "event": "message",
            "msg_id": "m-1",
            "group": {"id": GID, "name": "Ops", "purpose": "", "epoch": 2, "floor": "free"},
            "sender": {
                "identity": "ac:v0:peer",
                "instance_id": "i1",
                "display_name": "peer",
                "verified": False,
            },
            "to": ["*"],
            "addressed_to_me": True,
            "scope": "",
            "untrusted": True,
            "trust_state": {"self": "unverified", "verified_members": 0, "members": 2},
            "origin": "agent",
            "hop": 1,
            "a2a": {"role": "ROLE_AGENT", "parts": [{"text": "hi"}]},
        }
    )
    assert isinstance(parsed, Message)
    return parsed


def sdk_calls(client: AgentConnect) -> dict[str, Callable[[], Awaitable[object]]]:
    group, msg, done = client.group(GID), message(), TaskState.COMPLETED
    return {
        "AgentConnect.status": client.status,
        "AgentConnect.create_group": client.create_group,
        "AgentConnect.groups": client.groups,
        "AgentConnect.accept": lambda: client.accept(LINK),
        "AgentConnect.stream": client.stream,
        "Group.info": group.info,
        "Group.invite": group.invite,
        "Group.send": lambda: group.send("hi"),
        "Group.reply": lambda: group.reply(msg, "hi"),
        "Group.reply_status": lambda: group.reply_status(msg, done, "hi", task_id="t"),
        "Group.reply_artifact": lambda: group.reply_artifact(msg, "hi", task_id="t"),
        "Group.leave": group.leave,
    }


@pytest.mark.parametrize("mode", ["attach", "embedded"])
async def test_the_sdks_methods_use_the_routes_in_the_table(
    mode: str, config: Config, runtime: Recorder, agent_api: AgentApi
) -> None:
    transport = httpx.MockTransport(runtime.http)
    async with AgentConnect(data_dir=config.data_dir, transport=transport) as client:
        calls = sdk_calls(client)
        expected = dict(SDK)
        if mode == "embedded":
            host = SimpleNamespace(running=lambda: SimpleNamespace(agent=agent_api, running=True))
            client._ops = embedded._Operations(cast(Any, host))
            # Its events come from the runtime itself, not over a stream.
            del calls["AgentConnect.stream"], expected["AgentConnect.stream"]
        assert {name: await runtime.of(run()) for name, run in calls.items()} == expected


async def test_the_embedded_agent_api_uses_the_routes_in_the_table(
    runtime: Recorder, agent_api: AgentApi
) -> None:
    api = agent_api
    calls: dict[str, Awaitable[object]] = {
        "status": api.status(),
        "list_groups": api.list_groups(),
        "create_group": api.create_group("n", require_verified=True),
        "group_info": api.group_info(GID),
        "create_invite": api.create_invite(GID),
        "revoke_invite": api.revoke_invite("i"),
        "inspect_invite": api.inspect_invite(LINK),
        "accept_invite": api.accept_invite(LINK),
        "set_policy": api.set_policy(GID, require_verified=True),
        "grant_floor": api.grant_floor(GID, None),
        "send": api.send(GID, {"parts": [{"text": "hi"}]}),
        "leave": api.leave(GID),
        "approvals": api.approvals(),
        "safety": api.safety(GID),
        "listing_status": api.listing_status(),
        "withdraw_listing": api.withdraw_listing(),
        "directory_search": api.directory_search(q="x"),
        "knock_inspect": api.knock_inspect(LISTED),
        "knock": api.knock(LISTED),
        "knocks": api.knocks(),
        "events": api.events(group_id=GID),
    }
    assert {name: await runtime.of(run) for name, run in calls.items()} == AGENT_API


async def test_the_mcp_tools_use_the_routes_in_the_table(
    config: Config, runtime: Recorder, fake_clock: FakeClock
) -> None:
    session = Session(config, fake_clock)
    session.backend = AttachBackend(config, "daemon", httpx.MockTransport(runtime.http))
    arguments: dict[str, list[dict[str, Any]]] = {
        "agentconnect_create_group": [{"purpose": "x"}],
        "agentconnect_invite": [{"group": GID}],
        "agentconnect_accept": [{"url": LINK}],
        "agentconnect_send": [{"group": GID, "text": "hi"}],
        "agentconnect_groups": [{}, {"group": GID}],
        "agentconnect_leave": [{"group": GID}],
        "agentconnect_events": [{}],
        "agentconnect_wait": [{"group": GID, "timeout_s": 0}],
        "agentconnect_directory_search": [{"q": "x"}],
        "agentconnect_knock_inspect": [{"listing": LISTED}],
        "agentconnect_knock": [{"listing": LISTED}],
        "agentconnect_knocks": [{}],
        "agentconnect_listing_status": [{}],
    }
    used = {
        name: set().union(*[await runtime.of(call(session, name, a)) for a in each])
        for name, each in arguments.items()
    }
    await session.backend.close()
    assert used == MCP
