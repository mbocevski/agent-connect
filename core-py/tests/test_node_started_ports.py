"""What `Node.start` starts: every port a route asks for is filled on a node
a Python host started, so none answers `501 not_ported`. The router's own
list of routes without a handler can't see a handler whose port is empty.

The routes are the router's table (`runtime/src/api_server/routes.json`,
compiled into it), called over the node's socket, so a new one is covered as
it is added. Nothing listens at the relay's address, and no directory is
pinned: a route that would reach either is refused before it does."""

from __future__ import annotations

import json
import random
import re
import shutil
import tempfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

import agentconnect_core as ac
from agentconnect.keystore import DataDirLock, FileKeystore
from agentconnect_harness.rust_node import socket_request

TABLE = Path(__file__).parents[2] / "runtime/src/api_server/routes.json"
NOW = 1_800_000_000


def _routes() -> list[dict[str, Any]]:
    routes: list[dict[str, Any]] = json.loads(TABLE.read_text(encoding="utf-8"))
    return routes


@pytest.fixture
def data() -> Iterator[Path]:
    """A data directory with a path short enough for its socket."""
    d = Path(tempfile.mkdtemp(prefix="ac-"))
    yield d / "data"
    shutil.rmtree(d, ignore_errors=True)


def _open(data: Path, rng: random.Random, **tables: dict[str, Any]) -> ac.Node:
    return ac.Node._open_for_testing(
        json.dumps(
            {
                "relay": {"url": "ws://127.0.0.1:9", "host": "relay.test"},
                "daemon": {"data_dir": str(data), "keystore": "file"},
                **tables,
            }
        ),
        config_path=data.parent / "config.toml",
        root_owned=False,
        environ={},
        seed=rng.getrandbits(63),
        now_secs=NOW,
    )


async def _ask(
    data: Path, method: str, path: str, body: Any = None, *, who: str = "human"
) -> tuple[int, dict[str, Any]]:
    token = (data / f"{who}-token").read_text().strip()
    return await socket_request(data / "agentconnectd.sock", method, path, body, token=token)


def _filled(shape: Any) -> Any:
    """A value of a body's shape, every field given, so that the handler
    reads past its body to the port behind it."""
    if isinstance(shape, dict):
        if "$opt" in shape:
            return _filled(shape["$opt"])
        return {name.removesuffix("?"): _filled(s) for name, s in shape.items()}
    if isinstance(shape, list):
        return [_filled(s) for s in shape]
    return {"str": "x", "int": 1, "bool": False, "object": {}}[shape]


def _required(shape: Any) -> Any:
    return {k: _filled(s) for k, s in (shape or {}).items() if not k.endswith("?")}


@pytest.mark.parametrize("fields", ["every field", "the required fields"])
async def test_no_route_of_a_started_node_finds_its_port_empty(
    data: Path, rng: random.Random, fields: str
) -> None:
    body_of = _filled if fields == "every field" else _required
    node = _open(data, rng)
    node.start(deliveries=True)
    node.serve()
    empty: dict[str, Any] = {}

    async def new_group() -> str:
        _, made = await _ask(data, "POST", "/v0/groups", {"name": "g"})
        return str(made["group_id"])

    try:
        # Making a group is what takes the time here, so one is used until a
        # call that succeeds may have left or changed it.
        gid = await new_group()
        used = False
        for route in _routes():
            path = route["path"]
            takes_group = "{gid}" in path
            if takes_group:
                if used:
                    gid, used = await new_group(), False
                path = path.replace("{gid}", gid)
            path = path.replace("{identity}", node.me)
            path = re.sub(r"\{\w+\}", "x", path)
            sent = None if route["method"] == "GET" else body_of(route["request"] or {})
            status, answer = await _ask(data, route["method"], path, sent)
            if takes_group and route["method"] != "GET" and status < 300:
                used = True
            if status == 501 or answer.get("code") == "not_ported":
                empty[f"{route['method']} {route['path']}"] = answer
    finally:
        await node.stop()
    assert empty == {}


async def test_the_knockers_routes_answer(data: Path, rng: random.Random) -> None:
    """Each of them gets as far as its port: past its body's reading."""
    node = _open(data, rng)
    node.start()
    node.serve()
    listing = {"listing": "dir.example/a/helper"}
    try:
        for who in ("human", "api"):
            status, knocks = await _ask(data, "GET", "/v0/knocks", who=who)
            assert (status, knocks) == (200, {"knocks": [], "untrusted": True})
            for path, body in (
                ("/v0/knocks", listing),
                ("/v0/knocks/inspect", listing),
                ("/v0/listings/search", {"directory": "dir.example", "q": "x"}),
            ):
                status, refused = await _ask(data, "POST", path, body, who=who)
                assert refused["code"] == "unknown_directory", (path, status, refused)
        status, claimed = await _ask(data, "GET", "/v0/trust/claim-domain")
        assert status == 200, claimed
        status, refused = await _ask(data, "GET", "/v0/trust/claim-domain", who="api")
        assert (status, refused["code"]) == (403, "human_only")
        # The restricted tier's token gets none of them here. On its own
        # socket the runtime's vectors pin what it gets, as the Python
        # runtime answered it (`testdata/runtime-api-routes-knocks.json`).
        for method, path in (
            ("GET", "/v0/knocks"),
            ("POST", "/v0/knocks"),
            ("POST", "/v0/knocks/inspect"),
            ("POST", "/v0/listings/search"),
            ("GET", "/v0/trust/claim-domain"),
            ("POST", "/v0/trust/claim-domain"),
        ):
            body = listing if method == "POST" else None
            status, refused = await _ask(data, method, path, body, who="restricted")
            assert status == 403, (method, path, status, refused)
    finally:
        await node.stop()


async def test_knocking_follows_agent_may_knock(data: Path, rng: random.Random) -> None:
    node = _open(data, rng, knock={"agent_may_knock": False})
    node.start()
    node.serve()
    body = {"listing": "dir.example/a/helper"}
    try:
        status, refused = await _ask(data, "POST", "/v0/knocks", body, who="api")
        assert (status, refused["code"]) == (403, "human_only")
        _, asked = await _ask(data, "POST", "/v0/knocks", body)
        assert asked["code"] == "unknown_directory"  # the human's goes on
    finally:
        await node.stop()


async def test_a_start_that_fails_after_the_knocker_leaves_nothing_once_stopped(
    data: Path, rng: random.Random
) -> None:
    """The listings don't start on a door they can't read. The node that
    failed isn't started again; its stop lets the directory go, and the next
    node on it starts, its knocker with it."""
    node = _open(data, rng)
    await node.stop()
    key = FileKeystore(data / "keys").get("db_key")
    assert key is not None

    def in_the_database(sql: str) -> None:
        db = ac.Database(str(data / "daemon.sqlite3"), key)
        db.execute(sql, [])
        db.close()

    in_the_database(
        "INSERT INTO doors (door_id, directory, name, secret, expires_at, created_at, state) "
        "VALUES ('d', 'dir.example', 'x', 'not bytes', 0, 0, 'open')"
    )
    node = _open(data, rng)
    with pytest.raises(RuntimeError, match="the listings didn't start"):
        node.start()
    with pytest.raises(RuntimeError, match="a node starts once"):
        node.start()
    await node.stop()
    DataDirLock(data).release()  # nothing holds it

    in_the_database("DELETE FROM doors")
    node = _open(data, rng)
    node.start()
    node.serve()
    try:
        status, _ = await _ask(data, "GET", "/v0/knocks")
        assert status == 200
    finally:
        await node.stop()
