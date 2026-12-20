"""The restricted tier's walls (ADR-007 Decision 6): a third token for a
restricted agent, its own socket, and tier groups that exist for that token
alone. A tier group is invisible to the main agent token, and the restricted
token reaches nothing else."""

from __future__ import annotations

import asyncio
import json
import os
import random
import shutil
import socket
import stat
import tempfile
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from agentconnect.adapter import RecordingAdapter
from agentconnect.clock import FakeClock
from agentconnect.config import Config
from agentconnect.identity import Seeded
from agentconnect.isolation import PeerCred, PeerGate
from agentconnect.keystore import FileKeystore
from agentconnect.runtime import ApiError, Options, Runtime
from agentconnect.runtime.agent import AgentApi
from agentconnect.runtime.api import (
    HEADER_TIMEOUT,
    MAX_AGENT_REQUESTS,
    MAX_RESTRICTED_REQUESTS,
    RESTRICTED_SOCKET,
    ROUTE_SPECS,
    ApiServer,
    Connection,
    SseStream,
)
from agentconnect.runtime.engine import DaemonError
from agentconnect.sse import SseAdapter
from agentconnect.tokens import (
    API_TOKEN_FILE,
    HUMAN_TOKEN_FILE,
    RESTRICTED_TOKEN_FILE,
    load_token,
)
from agentconnect.webhook import RESTRICTED_SECRET_FILE
from agentconnect.webhook import SECRET_FILE as WEBHOOK_SECRET_FILE

NOW = 1_800_000_000
EUID = os.geteuid()
GID = os.getgid()


class FakeTransport:
    def get_extra_info(self, name: str, default: Any = None) -> Any:
        return object() if name == "socket" else default


class Tier:
    """A runtime whose gate admits ``uid`` as the connecting peer."""

    def __init__(
        self, tmp_path: Path, rng: random.Random, adapters: list[Any] | None = None
    ) -> None:
        self.tier_uid = rng.randrange(20_000, 60_000)
        self.agent_uid = self.tier_uid + 1
        self.peer = {"uid": self.tier_uid}
        config = Config(
            relay_url="ws://127.0.0.1:1",
            relay_host="127.0.0.1:1",
            data_dir=tmp_path / "data",
            keystore="file",
        )
        self.rt = Runtime(
            config,
            adapters=adapters or [],
            clock=FakeClock(datetime.fromtimestamp(NOW, UTC)),
            keystore=FileKeystore(tmp_path / "data" / "keys"),
            options=Options(testing=Seeded(rng.getrandbits(63))),
            serve_api=False,
        )
        self.gate = PeerGate(
            enabled=True,
            runtime_uid=EUID,
            agent_uids=[self.agent_uid],
            restricted_uids=[self.tier_uid],
            gid=GID,
            credentials=lambda _s: PeerCred(self.peer["uid"], GID, 1),
        )
        self.server = ApiServer(self.rt._engine, self.gate)
        data = config.data_dir
        self.tokens = {
            scope: (data / name).read_text(encoding="ascii").strip()
            for scope, name in (
                ("agent", API_TOKEN_FILE),
                ("human", HUMAN_TOKEN_FILE),
                ("restricted", RESTRICTED_TOKEN_FILE),
            )
        }

    async def call(  # noqa: PLR0913
        self,
        scope: str,
        method: str,
        path: str,
        body: bytes = b"",
        *,
        restricted: bool = False,
        extra: dict[str, str] | None = None,
    ) -> Any:
        """A request with the token of ``scope``, from that scope's user, on
        the restricted socket or the main one; the gate admits it first."""
        uid = {"restricted": self.tier_uid, "human": EUID}.get(scope, self.agent_uid)
        self.peer["uid"] = uid
        if not self.gate.admit(FakeTransport(), restricted=restricted):
            raise ApiError(403, "peer_refused", "user refused")
        headers = {"authorization": f"Bearer {self.tokens[scope]}", **(extra or {})}
        _status, out = await self.server.handle(
            method, path, headers, body, Connection(restricted=restricted)
        )
        return out

    async def refused(self, scope: str, method: str, path: str, **kw: Any) -> tuple[int, str]:
        with pytest.raises((ApiError, DaemonError)) as e:
            await self.call(scope, method, path, **kw)
        err = e.value
        status = err.status if isinstance(err, ApiError) else 0
        return status, str(err.code)

    def tier_group(self, name: str = "tier") -> str:
        gid = self.rt._engine.create_group(name, "")
        self.rt._engine.store.update_group(gid, tier=True)
        return gid


@pytest.fixture
async def tier(tmp_path: Path, rng: random.Random) -> AsyncIterator[Tier]:
    t = Tier(tmp_path, rng)
    yield t
    await t.rt.stop(flush=0)


def test_the_restricted_token_is_created_private(tier: Tier) -> None:
    path = tier.rt._engine.config.data_dir / RESTRICTED_TOKEN_FILE
    assert path.stat().st_mode & 0o777 == 0o600
    assert len({tier.tokens["agent"], tier.tokens["human"], tier.tokens["restricted"]}) == 3


async def test_each_token_answers_only_on_its_own_socket(tier: Tier) -> None:
    gid = tier.tier_group()
    path = f"/v0/groups/{gid}"
    # The restricted token on the main socket, the others on the restricted one.
    assert await tier.refused("restricted", "GET", path) == (403, "peer_refused")
    for token in ("agent", "human"):
        assert await tier.refused(token, "GET", path, restricted=True) == (403, "peer_refused")
    assert (await tier.call("restricted", "GET", path, restricted=True))["group_id"] == gid


async def test_the_restricted_token_reaches_only_its_allowlist(tier: Tier) -> None:
    """Every route: one the tier may call answers; any other is refused
    before its handler runs. A new route fails here until it's classified."""
    allowed = {f"{s.method} {s.path}" for s in ROUTE_SPECS if s.restricted}
    assert allowed == {
        "GET /v0/groups",
        "GET /v0/groups/{gid}",
        "POST /v0/groups/{gid}/messages",
        "POST /v0/groups/{gid}/leave",
        "GET /v0/events",
    }
    gid = tier.tier_group()
    for spec in ROUTE_SPECS:
        if spec.restricted:
            continue
        path = spec.path
        for name in ("gid", "rid", "invite_id", "identity", "name", "run", "msg_id", "task_id"):
            path = path.replace("{" + name + "}", gid if name == "gid" else "x")
        status, code = await tier.refused("restricted", spec.method, path, restricted=True)
        assert (status, code) in ((403, "human_only"), (404, "not_found")), (spec.path, code)


async def test_a_tier_group_is_invisible_to_the_main_agent(tier: Tier) -> None:
    gid, own = tier.tier_group(), tier.rt._engine.create_group("own", "")
    listed = await tier.call("agent", "GET", "/v0/groups")
    assert [g["group_id"] for g in listed["groups"]] == [own]
    assert (await tier.refused("agent", "GET", f"/v0/groups/{gid}"))[1] == "not_found"
    body = b'{"text": "hello"}'
    _status, code = await tier.refused("agent", "POST", f"/v0/groups/{gid}/messages", body=body)
    assert code == "not_found"
    status = await tier.call("agent", "GET", "/v0/status")
    assert gid not in str(status)


async def test_the_restricted_token_sees_only_tier_groups(tier: Tier) -> None:
    gid, own = tier.tier_group(), tier.rt._engine.create_group("own", "")
    listed = await tier.call("restricted", "GET", "/v0/groups", restricted=True)
    assert [g["group_id"] for g in listed["groups"]] == [gid]
    _status, code = await tier.refused("restricted", "GET", f"/v0/groups/{own}", restricted=True)
    assert code == "not_found"
    sent = await tier.call(
        "restricted", "POST", f"/v0/groups/{gid}/messages", b'{"text": "hi"}', restricted=True
    )
    assert sent["status"] in ("queued", "held")
    _status, code = await tier.refused(
        "restricted", "POST", f"/v0/groups/{own}/leave", restricted=True
    )
    assert code == "not_found"


async def test_outside_the_mode_the_restricted_token_is_refused(
    tmp_path: Path, rng: random.Random
) -> None:
    t = Tier(tmp_path, rng)
    try:
        t.server.gate = PeerGate()
        headers = {"authorization": f"Bearer {t.tokens['restricted']}"}
        with pytest.raises(ApiError) as e:
            await t.server.handle("GET", "/v0/groups", headers, b"", Connection(restricted=False))
        assert (e.value.status, e.value.code) == (403, "peer_refused")
    finally:
        await t.rt.stop(flush=0)


async def _get(path: Path, token: str, target: str) -> tuple[int, Any]:
    """One HTTP/1.1 request over a Unix socket."""
    reader, writer = await asyncio.open_unix_connection(path)
    head = f"GET {target} HTTP/1.1\r\nhost: x\r\nauthorization: Bearer {token}\r\n"
    request = head + "connection: close\r\n\r\n"
    writer.write(request.encode())
    await writer.drain()
    # Bounded, so a server that never answers fails here, not at the
    # suite's timeout (or a CI job's).
    raw = await asyncio.wait_for(reader.read(), 5)
    writer.close()
    head, _, body = raw.partition(b"\r\n\r\n")
    return int(head.split()[1]), json.loads(body) if body else None


async def test_the_restricted_socket_is_served_and_published(
    tmp_path: Path, rng: random.Random
) -> None:
    """In the mode, the daemon listens on a second socket in the restricted
    directory, group-reachable by the restricted group, beside a copy of the
    restricted token; it takes that token there and no other."""
    t = Tier(tmp_path, rng)
    tier_dir = Path(tempfile.mkdtemp(prefix="ac-t-"))
    try:
        t.gate.restricted_dir, t.gate.restricted_gid = tier_dir, GID
        t.gate.data_dir = t.rt._engine.config.data_dir
        t.rt._engine.config = t.rt._engine.config.with_overrides(
            api_socket=Path(tempfile.mkdtemp(prefix="ac-m-")) / "s.sock"
        )
        data = t.rt._engine.config.data_dir
        load_token(data / RESTRICTED_SECRET_FILE)  # the restricted webhook's, if set
        # A socket left by an earlier run is replaced.
        stale = socket.socket(socket.AF_UNIX)
        stale.bind(str(tier_dir / RESTRICTED_SOCKET))
        stale.close()
        await t.server.start()
        sock = tier_dir / RESTRICTED_SOCKET
        assert stat.S_IMODE(sock.stat().st_mode) == 0o660
        copied = tier_dir / RESTRICTED_TOKEN_FILE
        assert copied.read_text(encoding="ascii").strip() == t.tokens["restricted"]
        assert stat.S_IMODE(copied.stat().st_mode) == 0o640
        secret = tier_dir / RESTRICTED_SECRET_FILE
        assert secret.read_bytes() == (data / RESTRICTED_SECRET_FILE).read_bytes()
        assert not (tier_dir / API_TOKEN_FILE).exists()
        assert not (tier_dir / WEBHOOK_SECRET_FILE).exists()
        t.peer["uid"] = t.tier_uid
        assert await _get(sock, t.tokens["restricted"], "/v0/groups") == (200, {"groups": []})
        status, _ = await _get(sock, t.tokens["agent"], "/v0/groups")
        assert status == 403
    finally:
        await t.server.stop()
        await t.rt.stop(flush=0)
        shutil.rmtree(tier_dir, ignore_errors=True)


async def test_stopping_doesnt_wait_out_an_idle_restricted_connection(
    tmp_path: Path, rng: random.Random
) -> None:
    """Both servers stop taking connections and drop the ones not yet
    served before the daemon waits for its handlers: a restricted client
    that connected and sent nothing doesn't hold shutdown for its header
    timeout, and nobody connects meanwhile."""
    if not hasattr(asyncio.Server, "close_clients"):
        pytest.skip("Python 3.13+ drops connections not yet served (Server.close_clients)")
    t = Tier(tmp_path, rng)
    tier_dir = Path(tempfile.mkdtemp(prefix="ac-t-"))
    try:
        t.gate.restricted_dir, t.gate.restricted_gid = tier_dir, GID
        t.gate.data_dir = t.rt._engine.config.data_dir
        t.rt._engine.config = t.rt._engine.config.with_overrides(
            api_socket=Path(tempfile.mkdtemp(prefix="ac-m-")) / "s.sock"
        )
        await t.server.start()
        t.peer["uid"] = t.tier_uid
        sock = tier_dir / RESTRICTED_SOCKET
        reader, writer = await asyncio.open_unix_connection(sock)
        await asyncio.sleep(0)  # let the server accept it
        await asyncio.wait_for(t.server.stop(), HEADER_TIMEOUT / 2)
        assert await asyncio.wait_for(reader.read(), 5) == b""  # closed, not answered
        assert not sock.exists()
        writer.close()
    finally:
        await t.server.stop()
        await t.rt.stop(flush=0)
        shutil.rmtree(tier_dir, ignore_errors=True)


async def test_a_file_in_the_restricted_sockets_place_is_not_replaced(
    tmp_path: Path, rng: random.Random
) -> None:
    t = Tier(tmp_path, rng)
    tier_dir = Path(tempfile.mkdtemp(prefix="ac-t-"))
    try:
        t.gate.restricted_dir, t.gate.restricted_gid = tier_dir, GID
        t.gate.data_dir = t.rt._engine.config.data_dir
        t.rt._engine.config = t.rt._engine.config.with_overrides(
            api_socket=Path(tempfile.mkdtemp(prefix="ac-m-")) / "s.sock"
        )
        (tier_dir / RESTRICTED_SOCKET).write_text("not a socket")
        with pytest.raises(FileExistsError, match="not a socket"):
            await t.server.start()
    finally:
        await t.server.stop()
        await t.rt.stop(flush=0)
        shutil.rmtree(tier_dir, ignore_errors=True)


async def test_a_tier_groups_events_leave_no_trace_for_the_main_agent(
    tmp_path: Path, rng: random.Random
) -> None:
    """The agent's events and what its adapters (the SSE feed among them) are
    told: nothing of a tier group, and the agent's sequence stays contiguous,
    so it can't count the events it doesn't see."""
    recording = RecordingAdapter()
    config = Config(
        relay_url="ws://127.0.0.1:1",
        relay_host="127.0.0.1:1",
        data_dir=tmp_path / "data",
        keystore="file",
        default_adapter=recording.name,
    )
    rt = Runtime(
        config,
        adapters=[recording],
        clock=FakeClock(datetime.fromtimestamp(NOW, UTC)),
        keystore=FileKeystore(tmp_path / "data" / "keys"),
        options=Options(testing=Seeded(rng.getrandbits(63))),
        serve_api=False,
    )
    try:
        engine = rt._engine
        own = engine.create_group("own", "")
        tier_gid = engine.create_group("tier", "")
        engine.store.update_group(tier_gid, tier=True)
        for i in range(6):
            gid = tier_gid if i % 2 else own
            await engine.emit(gid, "member_joined", cause=f"test/{i}", identity=f"ac:v0:{i}")
        seen = (await rt.agent.events(0, None))["events"]
        assert seen
        assert tier_gid not in {e["group_id"] for e in seen}
        seqs = [int(e["seq"]) for e in seen]
        assert seqs == list(range(seqs[0], seqs[0] + len(seqs)))
        assert tier_gid not in {e.group_id for e in recording.events}
        # The human sees everything.
        assert tier_gid in {e["group_id"] for e in engine.store.events()}
    finally:
        await rt.stop(flush=0)


async def test_the_main_agents_status_counts_no_held_send_of_a_tier_group(tier: Tier) -> None:
    engine = tier.rt._engine
    own = engine.create_group("own", "")
    gid = tier.tier_group()
    for n, g in enumerate((own, gid, gid)):
        engine.store.add_held(
            {
                "hold_id": f"h{n}",
                "group_id": g,
                "direction": "out",
                "sender": engine.me,
                "msg_id": f"m{n}",
                "kind": "a2a.message",
                "size": 1,
                "payload": {"inner": {}},
                "created_at": NOW,
                "expires_at": NOW + 3600,
            }
        )
    assert (await tier.rt.agent.status())["held_messages"] == 1
    assert (await AgentApi(engine, restricted=True).status())["held_messages"] == 2


async def test_the_main_agents_approvals_list_no_held_send_of_a_group_it_doesnt_see(
    tier: Tier,
) -> None:
    """The agent's approvals list holds its own held sends in the groups it
    sees only: a tier group exists for the restricted agent alone, and a
    hidden group for no agent, so neither's held sends are listed to the
    main agent, as its status doesn't count them."""
    engine = tier.rt._engine
    own = engine.create_group("own", "")
    hidden = engine.create_group("hidden", "")
    engine.store.update_group(hidden, hidden=True)
    gid = tier.tier_group()
    for n, g in enumerate((own, gid, hidden)):
        engine.store.add_held(
            {
                "hold_id": f"h{n}",
                "group_id": g,
                "direction": "out",
                "sender": engine.me,
                "msg_id": f"m{n}",
                "kind": "a2a.message",
                "size": 1,
                "payload": {"inner": {}},
                "created_at": NOW,
                "expires_at": NOW + 3600,
            }
        )
    listed = await tier.rt.agent.approvals()
    assert listed["approvals"] == []
    assert [m["hold_id"] for m in listed["messages"]] == ["h0"]
    tiers = await AgentApi(engine, restricted=True).approvals()
    assert [m["hold_id"] for m in tiers["messages"]] == ["h1"]


async def test_the_restricted_token_reads_the_tiers_events_by_its_own_sequence(
    tier: Tier,
) -> None:
    engine = tier.rt._engine
    own = engine.create_group("own", "")
    gid = tier.tier_group()
    for i in range(4):
        await engine.emit(gid if i % 2 else own, "member_joined", cause=f"t/{i}", identity="x")
    got = await tier.call("restricted", "GET", "/v0/events", restricted=True)
    assert [(e["seq"], e["group_id"]) for e in got["events"]] == [(1, gid), (2, gid)]
    assert got["gap"] is False
    mine = await tier.call("agent", "GET", "/v0/events")
    assert gid not in {e["group_id"] for e in mine["events"]}
    # The SSE feed holds the main agent's content: never the tier's to read.
    stream = {"accept": "text/event-stream"}
    assert await tier.refused("restricted", "GET", "/v0/events", restricted=True, extra=stream) == (
        409,
        "no_sse_adapter",
    )


async def test_the_restricted_token_has_its_own_request_cap(tier: Tier) -> None:
    """The tier's requests in progress count against a cap of their own,
    not the main agent's."""
    tier.tier_group()
    tier.server._restricted_requests = MAX_RESTRICTED_REQUESTS
    assert await tier.refused("restricted", "GET", "/v0/groups", restricted=True) == (
        503,
        "busy",
    )
    assert "groups" in await tier.call("agent", "GET", "/v0/groups")
    tier.server._restricted_requests = 0
    tier.server._agent_requests = MAX_AGENT_REQUESTS
    assert "groups" in await tier.call("restricted", "GET", "/v0/groups", restricted=True)


async def test_each_token_streams_its_own_feed(tmp_path: Path, rng: random.Random) -> None:
    """The SSE stream: the restricted token gets the restricted feed, for
    the tier's groups only, and the agent token the main one."""
    main, tier_hub = SseAdapter(), SseAdapter(restricted=True)
    t = Tier(tmp_path, rng, adapters=[main, tier_hub])
    try:
        for hub in (main, tier_hub):
            hub.bind_store(t.rt._engine.store)  # the daemon does it at start
        own = t.rt._engine.create_group("own", "")
        gid = t.tier_group()
        stream = {"accept": "text/event-stream"}
        got = await t.call("restricted", "GET", "/v0/events", restricted=True, extra=stream)
        assert isinstance(got, SseStream)
        assert got.hub is tier_hub
        got = await t.call("agent", "GET", "/v0/events", extra=stream)
        assert isinstance(got, SseStream)
        assert got.hub is main
        q = "/v0/events?group="
        assert await t.refused("restricted", "GET", q + own, restricted=True, extra=stream) == (
            404,
            "not_found",
        )
        assert await t.refused("agent", "GET", q + gid, extra=stream) == (404, "not_found")
        got = await t.call("restricted", "GET", q + gid, restricted=True, extra=stream)
        assert isinstance(got, SseStream)
    finally:
        await t.rt.stop(flush=0)
