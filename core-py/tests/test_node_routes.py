"""The local API's routes on the Rust node, through ``Node.call``.

``Node.call`` serves a request as a client on the node's socket sends it,
through the server's head parsing and the router. A node opens on a fresh
data directory with volatile keys and starts; the tokens are the ones it
wrote there. Who a route lets in is the router's table's alone."""

from __future__ import annotations

import json
import re
from collections.abc import AsyncIterator, Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from urllib.parse import quote, urlencode

import pytest

import agentconnect_core as ac

ROUTES = json.loads(
    (Path(__file__).parents[2] / "runtime/src/api_server/routes.json").read_text(encoding="utf-8")
)
SPECS = {route["handler"]: SimpleNamespace(**route) for route in ROUTES}


def target(handler: str, params: dict[str, str] | None = None) -> tuple[str, str]:
    """The method and target of ``handler``'s route: its path parameters in
    its path, the rest as its query."""
    spec = SPECS[handler]
    params = dict(params or {})
    names = re.findall(r"{(\w+)}", spec.path)
    path = spec.path.format(**{n: quote(params.pop(n), safe="") for n in names})
    return str(spec.method), str(path) + (f"?{urlencode(params)}" if params else "")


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
        restricted_socket: bool = False,
    ) -> tuple[int, dict[str, Any]]:
        method, path = target(handler, params)
        status, data = self.node.call(
            method, path, token=token, restricted_socket=restricted_socket, body=body
        )
        return status, json.loads(data)


@pytest.fixture
async def running(tmp_path: Path) -> AsyncIterator[Running]:
    data = tmp_path / "data"
    tables = {
        "relay": {"url": "ws://127.0.0.1:9", "host": "relay.test"},
        "daemon": {"data_dir": str(data), "keystore": "file"},
    }
    node = ac.Node.open(
        json.dumps(tables),
        config_path=tmp_path / "config.toml",
        root_owned=False,
        environ={},
    )
    node.start()
    try:
        yield Running(node, data)
    finally:
        await node.stop()


async def test_the_agent_token_reaches_no_human_route(running: Running) -> None:
    """Every route the router's table keeps for the human (SAS and verifying
    a member among them) refuses the agent's token through ``Node.call``:
    nothing the caller gives widens a route's access."""
    human_only = [spec for spec in SPECS.values() if spec.human]
    assert {"_sas_start", "_sas_labels", "_sas_mismatch", "_verify"} <= {
        spec.handler for spec in human_only
    }
    for spec in human_only:
        params = {name: "x" for name in re.findall(r"{(\w+)}", spec.path)}
        status, answer = running.call(spec.handler, running.agent, params)
        assert (status, answer["code"]) == (403, "human_only"), spec.handler


async def test_a_request_the_router_has_no_route_for_is_refused(running: Running) -> None:
    """A path the table doesn't have answers 404, a method its path isn't
    served with 405, and a method or target that would end the request line
    early, or a token with a control character, is malformed: the caller
    can't write a header of its own."""
    call = running.node.call
    status, data = call("GET", "/v0/nowhere", token=running.human, restricted_socket=False)
    assert (status, json.loads(data)["code"]) == (404, "not_found")
    status, data = call("DELETE", "/v0/trust/rules", token=running.human, restricted_socket=False)
    assert (status, json.loads(data)["code"]) == (405, "method_not_allowed")
    for method, path in (
        ("GET", "/v0/trust/rules\r\nAuthorization: Bearer x"),
        ("GET", "/v0/trust/rules HTTP/1.1"),
        ("GET\r\nX: y", "/v0/trust/rules"),
    ):
        status, data = call(method, path, token=running.agent, restricted_socket=False)
        assert (status, json.loads(data)["code"]) == (400, "bad_request"), path
    # A token that would end its header line early, the same.
    for token in (running.agent + "\r\nX-Other: y", running.agent + "\n", "a\tb"):
        status, data = call("GET", "/v0/trust/rules", token=token, restricted_socket=False)
        assert (status, json.loads(data)["code"]) == (400, "bad_request"), repr(token[-3:])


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
        ("human", True, 403, "peer_refused"),
    ],
)
async def test_the_node_admits_the_token_itself(
    running: Running, token: str | None, restricted_socket: bool, status: int, code: str
) -> None:
    """The router admits the token the call presents, as the gate lets the
    socket's peer present it: the human's on the main socket, the
    restricted tier's on the restricted one."""
    tokens = {"agent": running.agent, "restricted": running.restricted, "human": running.human}
    presented = tokens.get(token or "", token)
    answered, answer = running.call("_rules", presented, restricted_socket=restricted_socket)
    assert (answered, answer["code"]) == (status, code)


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


#: A request each refused for its shape: the handler, its path parameters,
#: its body and what the caller is told.
SHAPES: list[tuple[str, dict[str, str], dict[str, Any], str]] = [
    (
        "_rule_disable",
        {"name": "r"},
        {"other": True},
        "the body takes only end_connections, withdraw_listing and withdraw, booleans",
    ),
    (
        "_rule_disable",
        {"name": "r"},
        {"withdraw": 1},
        "the body takes only end_connections, withdraw_listing and withdraw, booleans",
    ),
    (
        "_rule_disable",
        {"name": "r"},
        {"end_connections": None},
        "the body takes only end_connections, withdraw_listing and withdraw, booleans",
    ),
    (
        "_trust_revoke",
        {},
        {},
        "group_id, optionally identity (strings), all_instances and abandon (booleans)",
    ),
    (
        "_trust_revoke",
        {},
        {"group_id": "g", "identity": 1},
        "group_id, optionally identity (strings), all_instances and abandon (booleans)",
    ),
    (
        "_trust_revoke",
        {},
        {"group_id": "g", "abandon": "yes"},
        "group_id, optionally identity (strings), all_instances and abandon (booleans)",
    ),
    (
        "_trust_revoke",
        {},
        {"group_id": "g", "all_instances": None},
        "group_id, optionally identity (strings), all_instances and abandon (booleans)",
    ),
    (
        "_trust_revoke_introduced",
        {},
        {"introducer": "a"},
        "the body is introducer, a string, and expect, a list of group ids",
    ),
    (
        "_trust_revoke_introduced",
        {},
        {"introducer": "a", "expect": [1]},
        "the body is introducer, a string, and expect, a list of group ids",
    ),
    (
        "_trust_revoke_introduced",
        {},
        {"introducer": "a", "expect": [], "more": 1},
        "the body is introducer, a string, and expect, a list of group ids",
    ),
    (
        "_agent_introductions",
        {},
        {"group_id": 1, "allow": True},
        "the body is group_id, a string, and allow",
    ),
    ("_agent_introductions", {}, {"group_id": "g"}, "the body is group_id, a string, and allow"),
    ("_agent_introductions", {}, {"group_id": "g", "allow": 1}, "allow is true or false"),
    ("_introduce", {"gid": "g"}, {"identity": 1}, "the body is identity, a string"),
    ("_introduce", {"gid": "g"}, {"identity": "i", "more": 1}, "the body is identity, a string"),
    (
        "_introduce",
        {"gid": "g"},
        {"identity": "i", "confirm_stale": "yes"},
        "confirm_stale is true or false",
    ),
    ("_floor", {"gid": "g"}, {}, "holder is required (an identity or null)"),
    ("_floor", {"gid": "g"}, {"holder": 1}, "holder must be an identity or null"),
    (
        "_succession_vote",
        {"gid": "g"},
        {"more": 1},
        "the body is new_owner and, optionally, old_owner",
    ),
    (
        "_succession_vote",
        {"gid": "g"},
        {"new_owner": "a", "old_owner": 1},
        "old_owner must be a string",
    ),
    ("_succession_vote", {"gid": "g"}, {}, "new_owner must be a string"),
    (
        "_sas_start",
        {"gid": "g", "identity": "i"},
        {"instance": 1},
        "instance must be an instance id",
    ),
    (
        "_sas_start",
        {"gid": "g", "identity": "i"},
        {"acknowledge": "yes"},
        "acknowledge must be a boolean",
    ),
    (
        "_sas_labels",
        {"gid": "g", "run": "r"},
        {"self": "a"},
        "self and peer are the labels the other human reads",
    ),
    (
        "_sas_labels",
        {"gid": "g", "run": "r"},
        {"self": "a", "peer": 1},
        "self and peer are the labels the other human reads",
    ),
    ("_verify", {"gid": "g", "identity": "i"}, {"verified": "yes"}, "verified must be a boolean"),
    (
        "_verify",
        {"gid": "g", "identity": "i"},
        {"epoch": 1, "run": "r"},
        "verify takes the run compared (`run`), not an epoch: compare again",
    ),
    ("_verify", {"gid": "g", "identity": "i"}, {}, "run must name the SAS run the human compared"),
    (
        "_verify",
        {"gid": "g", "identity": "i"},
        {"run": 1},
        "run must name the SAS run the human compared",
    ),
    (
        "_verify",
        {"gid": "g", "identity": "i"},
        {"verified": True, "run": None},
        "run must name the SAS run the human compared",
    ),
]


@pytest.fixture
def started(tmp_path: Path) -> Iterator[Running]:
    data = tmp_path / "data"
    tables = {
        "relay": {"url": "ws://127.0.0.1:9", "host": "relay.test"},
        "daemon": {"data_dir": str(data), "keystore": "file"},
    }
    node = ac.Node.open(
        json.dumps(tables),
        config_path=tmp_path / "config.toml",
        root_owned=False,
        environ={},
    )
    node.start()
    yield Running(node, data)
    del node


@pytest.mark.parametrize(("handler", "params", "body", "message"), SHAPES)
def test_a_request_is_refused_for_its_shape(
    started: Running, handler: str, params: dict[str, str], body: dict[str, Any], message: str
) -> None:
    status, answer = started.call(handler, started.human, params, json.dumps(body).encode())
    assert (status, answer) == (400, {"code": "bad_request", "message": message})


async def test_no_refusal_echoes_a_value_from_the_request(running: Running) -> None:
    for secret in ("pw-" + "x" * 8, "x" * 11):
        for handler, params, body, _ in SHAPES:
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


def test_the_restricted_socket_serves_its_own_tier_alone(running: Running) -> None:
    """The restricted tier's token on its own socket gets the routes the
    table opens to it and no other, whatever the request names; the main
    socket's tokens get nothing there."""
    _, made = running.call("_create_group", running.agent, body=b'{"name": "Ops"}')
    group = made["group_id"]
    opened: set[str] = set()
    for handler, spec in SPECS.items():
        names = re.findall(r"{(\w+)}", spec.path)
        params = {n: group if n == "gid" else "x" for n in names}
        body = b"{}" if spec.method != "GET" else None
        status, answer = running.call(
            handler, running.restricted, params, body, restricted_socket=True
        )
        # The human's are refused; the main agent's don't exist here.
        refused = answer.get("message") == "no such endpoint" and status == 404
        if not refused and (status, answer.get("code")) != (403, "human_only"):
            opened.add(handler)
        for token in (running.agent, running.human, None):
            status, answer = running.call(handler, token, params, body, restricted_socket=True)
            assert status in {401, 403}, (handler, status, answer)
    assert opened == {"_list_groups", "_group_info", "_send", "_leave", "_events"}


def test_the_main_agents_groups_do_not_exist_on_the_restricted_socket(running: Running) -> None:
    _, made = running.call("_create_group", running.agent, body=b'{"name": "Ops"}')
    group = {"gid": made["group_id"]}
    asked: dict[str, Any] = {"token": running.restricted, "restricted_socket": True}
    assert running.call("_list_groups", **asked) == (200, {"groups": []})
    assert running.call("_events", **asked)[1]["events"] == []
    for handler, body in (("_group_info", None), ("_send", b'{"text": "hi"}'), ("_leave", None)):
        status, answer = running.call(handler, params=group, body=body, **asked)
        assert (status, answer["code"]) == (404, "not_found"), handler


async def test_coming_back_is_switched_on_for_a_test_node_before_its_start(tmp_path: Path) -> None:
    """Between the open and the start, and again after a restart. A node that
    is in a group it made without it is refused."""
    data = tmp_path / "data"
    tables = {
        "relay": {"url": "ws://127.0.0.1:9", "host": "relay.test"},
        "daemon": {"data_dir": str(data), "keystore": "file"},
    }

    def opened() -> ac.Node:
        config = tmp_path / "config.toml"
        return ac.Node.open(json.dumps(tables), config_path=config, root_owned=False, environ={})

    for on, refused in ((True, None), (False, None), (True, "without re-sync")):
        node = opened()
        try:
            if refused is not None:
                with pytest.raises(RuntimeError, match=refused):
                    node._enable_resync_for_testing()
                continue
            if on:
                node._enable_resync_for_testing()
            node.start()
            with pytest.raises(RuntimeError, match="started already"):
                node._enable_resync_for_testing()
            running = Running(node, data)
            status, _ = running.call("_create_group", running.agent, body=b'{"name": "Ops"}')
            assert status == 200
        finally:
            await node.stop()
        if on:
            again = opened()
            again._enable_resync_for_testing()
            await again.stop()
    with pytest.raises(RuntimeError, match="stopped"):
        node._enable_resync_for_testing()
