"""The local API's routes on the Rust node, through ``Node.call``.

A node opens on a fresh data directory with volatile keys and starts; the
tokens are the ones it wrote there. Its routes are checked against the
Python server's table, and each refusal for a request's shape against what
the Python handler answers for the same request."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator, Iterator
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest

import agentconnect_core as ac
from agentconnect.runtime.api import ROUTE_SPECS, ApiServer
from agentconnect.runtime.errors import ApiError

#: The Python server's handlers that aren't on the node yet: the Python
#: server serves them, and `Node.call` answers each `501 not_ported`. A
#: handler leaves this list in the change that ports it.
NOT_ON_THE_NODE = {
    "_status",
    "_list_groups",
    "_create_group",
    "_group_info",
    "_create_invite",
    "_revoke",
    "_inspect",
    "_accept",
    "_policy",
    "_role",
    "_owner",
    "_send",
    "_leave",
    "_stay",
    "_list_approvals",
    "_held_message",
    "_approve_message",
    "_reject_message",
    "_approve",
    "_reject",
    "_remove",
    "_safety",
    "_set_safety",
    "_set_adapters",
    "_audit",
    "_transcript",
    "_claimed_domain",
    "_claim_domain",
    "_listing_preview",
    "_listing_publish",
    "_listing_withdraw",
    "_listing_status",
    "_listings_search",
    "_knock_inspect",
    "_knock",
    "_knocks",
    "_events",
    "_deliveries",
    "_deliveries_ack",
    "_deliveries_release",
}

SPECS = {spec.handler: spec for spec in ROUTE_SPECS}


class Running:
    """A started node and the tokens it wrote."""

    def __init__(self, node: ac.Node, data: Path) -> None:
        self.node = node
        self.human = (data / "human-token").read_text().strip()
        self.agent = (data / "api-token").read_text().strip()
        self.restricted = (data / "restricted-token").read_text().strip()

    def call(
        self,
        handler: str,
        token: str | None,
        params: dict[str, str] | None = None,
        body: bytes | None = None,
        *,
        access: tuple[bool, bool] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        human, restricted = access or ac.Node.routes().get(handler, (False, False))
        status, data = self.node.call(
            handler,
            token=token,
            human=human,
            restricted=restricted,
            restricted_socket=False,
            human_allowed=True,
            restricted_allowed=True,
            params=params or {},
            body=body,
        )
        return status, json.loads(data)


@pytest.fixture
async def running(tmp_path: Path) -> AsyncIterator[Running]:
    data = tmp_path / "data"
    tables = {
        "relay": {"url": "ws://127.0.0.1:9", "host": "relay.test"},
        "daemon": {"data_dir": str(data)},
    }
    node = ac.Node.open(
        json.dumps(tables),
        config_path=tmp_path / "config.toml",
        root_owned=False,
        environ={},
        volatile_keys={},
    )
    node.start(rules_active=False, serves_restricted=False)
    try:
        yield Running(node, data)
    finally:
        await node.stop()


def test_the_node_routes_agree_with_the_python_table() -> None:
    """Each row lets in whom the Python server's `RouteSpec` does, and every
    handler of that table is either on the node or listed as not yet."""
    rows = ac.Node.routes()
    for handler, access in rows.items():
        spec = SPECS[handler]
        assert access == (spec.human, spec.restricted), handler
    assert set(SPECS) - set(rows) == NOT_ON_THE_NODE
    assert not NOT_ON_THE_NODE & set(rows)


def test_the_short_code_routes_are_the_humans_on_the_node() -> None:
    """SAS and verifying a member are the human's whatever the Python
    server's table says: the node's own rows say so."""
    rows = ac.Node.routes()
    for handler in rows:
        if handler.startswith("_sas_") or handler == "_verify":
            assert rows[handler] == (True, False), handler


async def test_a_human_route_answers_on_the_node(running: Running) -> None:
    assert running.call("_rules", running.human) == (200, {"rules": []})
    assert running.call("_trust_connections", running.human) == (200, {"connections": []})
    status, answer = running.call("_rule", running.human, {"name": "none"})
    assert (status, answer["code"]) == (404, "not_found")


@pytest.mark.parametrize(
    ("token", "restricted_socket", "status", "code"),
    [
        (None, False, 401, "auth_failed"),
        ("", False, 401, "auth_failed"),
        ("not-a-token", False, 401, "auth_failed"),
        ("agent", False, 403, "human_only"),
        ("restricted", False, 403, "peer_refused"),
        ("restricted", True, 403, "human_only"),
    ],
)
async def test_the_node_admits_the_token_itself(
    running: Running, token: str | None, restricted_socket: bool, status: int, code: str
) -> None:
    presented = getattr(running, token) if token in ("agent", "restricted") else token
    answered, data = running.node.call(
        "_rules",
        token=presented,
        human=True,
        restricted=False,
        restricted_socket=restricted_socket,
        human_allowed=True,
        restricted_allowed=True,
        params={},
    )
    assert (answered, json.loads(data)["code"]) == (status, code)


async def test_a_route_python_lets_in_more_callers_than_its_row_is_refused(
    running: Running, capfd: pytest.CaptureFixture[str]
) -> None:
    """The Python server's flags are checked against the row: weaker ones
    are a bug there, answered 500 and logged by the handler's name only."""
    for access in ((False, False), (True, True)):
        status, answer = running.call("_rules", running.human, access=access)
        assert (status, answer) == (500, {"code": "internal", "message": "internal error"})
    err = capfd.readouterr().err
    assert "api_access_weaker_than_the_node handler=_rules" in err
    assert running.human not in err


async def test_a_handler_not_on_the_node_is_left_to_the_python_server(running: Running) -> None:
    for handler in sorted(NOT_ON_THE_NODE)[:3]:
        status, answer = running.call(handler, running.human)
        assert (status, answer["code"]) == (501, "not_ported"), handler


@pytest.mark.parametrize(
    ("body", "status", "message"),
    [
        (b"x" * ((1 << 20) + 1), 413, "body too large"),
        (b"{", 400, "body is not JSON"),
        (b"[]", 400, "body must be a JSON object"),
        (b'{"a":' * 100 + b"1" + b"}" * 100, 400, "body is not JSON"),
    ],
)
async def test_a_body_is_bounded_on_the_node(
    running: Running, body: bytes, status: int, message: str
) -> None:
    """The Python server's limits hold on the node too: its body size, and
    the depth the node reads JSON to."""
    answered = running.call("_rule_preview", running.human, body=body)
    assert (answered[0], answered[1]["message"]) == (status, message)


#: A request each refused for its shape: the handler, its path parameters
#: and its body.
SHAPES: list[tuple[str, dict[str, str], dict[str, Any]]] = [
    ("_rule_disable", {"name": "r"}, {"other": True}),
    ("_rule_disable", {"name": "r"}, {"withdraw": 1}),
    ("_rule_disable", {"name": "r"}, {"end_connections": None}),
    ("_trust_revoke", {}, {}),
    ("_trust_revoke", {}, {"group_id": "g", "identity": 1}),
    ("_trust_revoke", {}, {"group_id": "g", "abandon": "yes"}),
    ("_trust_revoke", {}, {"group_id": "g", "all_instances": None}),
    ("_trust_revoke_introduced", {}, {"introducer": "a"}),
    ("_trust_revoke_introduced", {}, {"introducer": "a", "expect": [1]}),
    ("_trust_revoke_introduced", {}, {"introducer": "a", "expect": [], "more": 1}),
    ("_agent_introductions", {}, {"group_id": 1, "allow": True}),
    ("_agent_introductions", {}, {"group_id": "g"}),
    ("_agent_introductions", {}, {"group_id": "g", "allow": 1}),
    ("_introduce", {"gid": "g"}, {"identity": 1}),
    ("_introduce", {"gid": "g"}, {"identity": "i", "more": 1}),
    ("_introduce", {"gid": "g"}, {"identity": "i", "confirm_stale": "yes"}),
    ("_floor", {"gid": "g"}, {}),
    ("_floor", {"gid": "g"}, {"holder": 1}),
    ("_succession_vote", {"gid": "g"}, {"more": 1}),
    ("_succession_vote", {"gid": "g"}, {"new_owner": "a", "old_owner": 1}),
    ("_succession_vote", {"gid": "g"}, {}),
    ("_sas_start", {"gid": "g", "identity": "i"}, {"instance": 1}),
    ("_sas_start", {"gid": "g", "identity": "i"}, {"acknowledge": "yes"}),
    ("_sas_labels", {"gid": "g", "run": "r"}, {"self": "a"}),
    ("_sas_labels", {"gid": "g", "run": "r"}, {"self": "a", "peer": 1}),
    ("_verify", {"gid": "g", "identity": "i"}, {"verified": "yes"}),
    ("_verify", {"gid": "g", "identity": "i"}, {"epoch": 1, "run": "r"}),
    ("_verify", {"gid": "g", "identity": "i"}, {}),
    ("_verify", {"gid": "g", "identity": "i"}, {"run": 1}),
    ("_verify", {"gid": "g", "identity": "i"}, {"verified": True, "run": None}),
]


def _python_refusal(handler: str, params: dict[str, str], body: dict[str, Any]) -> ApiError:
    """What the Python handler raises for the request. Each checks its body
    before it calls the daemon, so a stand-in that answers anything serves."""
    serve = getattr(ApiServer, handler)
    with pytest.raises(ApiError) as refused:
        asyncio.run(serve(MagicMock(), params, body))
    return refused.value


@pytest.fixture
def started(tmp_path: Path) -> Iterator[Running]:
    data = tmp_path / "data"
    tables = {
        "relay": {"url": "ws://127.0.0.1:9", "host": "relay.test"},
        "daemon": {"data_dir": str(data)},
    }
    node = ac.Node.open(
        json.dumps(tables),
        config_path=tmp_path / "config.toml",
        root_owned=False,
        environ={},
        volatile_keys={},
    )
    node.start(rules_active=False, serves_restricted=False)
    yield Running(node, data)
    del node


@pytest.mark.parametrize(("handler", "params", "body"), SHAPES)
def test_a_request_is_refused_for_its_shape_as_python_refuses_it(
    started: Running, handler: str, params: dict[str, str], body: dict[str, Any]
) -> None:
    python = _python_refusal(handler, params, body)
    status, answer = started.call(handler, started.human, params, json.dumps(body).encode())
    assert (status, answer) == (python.status, {"code": python.code, "message": str(python)})


async def test_no_refusal_echoes_a_value_from_the_request(running: Running) -> None:
    secret = "pw-" + "x" * 8
    for handler, params, body in SHAPES:
        refused = {k: secret if isinstance(v, int | str) else v for k, v in body.items()}
        refused[secret] = secret
        _, answer = running.call(handler, running.human, params, json.dumps(refused).encode())
        assert secret not in json.dumps(answer), handler


async def test_a_call_from_inside_the_runtime_is_refused(running: Running) -> None:
    """Waiting on the runtime from one of its own threads would deadlock:
    the call refuses instead."""

    def call() -> object:
        return running.call("_rules", running.human)

    with pytest.raises(RuntimeError, match="Python thread"):
        ac._native._in_the_runtime_for_testing(call)
