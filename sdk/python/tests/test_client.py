"""The client against a fake daemon (httpx.MockTransport)."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import pytest

import agentconnect_sdk
from agentconnect_harness.routes import check_fields
from agentconnect_sdk import (
    AgentConnect,
    AgentConnectError,
    Event,
    Group,
    Message,
    SignatureError,
    TaskState,
    sign,
)
from agentconnect_sdk.client import Operations

Payload = Callable[..., dict[str, Any]]
SRC = Path(agentconnect_sdk.__file__).parent


class FakeDaemon:
    """Records requests and answers from a table of canned replies."""

    def __init__(self) -> None:
        self.requests: list[httpx.Request] = []
        self.replies: dict[tuple[str, str], tuple[int, Any]] = {}

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        sent = json.loads(request.content) if request.content else None
        check_fields(request.method, request.url.path, sent)
        status, body = self.replies.get(
            (request.method, request.url.path), (404, {"code": "not_found", "message": "no"})
        )
        if isinstance(body, bytes):
            return httpx.Response(status, content=body)
        return httpx.Response(status, json=body)

    def last_body(self) -> dict[str, Any]:
        return json.loads(self.requests[-1].content)


@pytest.fixture
def daemon() -> FakeDaemon:
    return FakeDaemon()


@pytest.fixture
def client(isolated_env: None, data_dir: Path, daemon: FakeDaemon) -> AgentConnect:
    return AgentConnect(data_dir=data_dir, transport=httpx.MockTransport(daemon))


def make_message(make_payload: Payload, **overrides: Any) -> Message:
    parsed = agentconnect_sdk.parse_payload(make_payload(**overrides))
    assert isinstance(parsed, Message)
    return parsed


async def test_requests_carry_only_the_api_token(
    client: AgentConnect, daemon: FakeDaemon, api_token: str, human_token: str
) -> None:
    daemon.replies[("POST", "/v0/groups")] = (200, {"group_id": "g1"})
    daemon.replies[("GET", "/v0/status")] = (200, {"identity": "x"})
    group = await client.create_group(purpose="plan the offsite")
    await client.status()
    assert group.id == "g1"
    assert daemon.requests[0].headers["authorization"] == f"Bearer {api_token}"
    for request in daemon.requests:
        assert human_token not in str(request.headers)
        assert human_token not in request.content.decode()


def test_the_package_never_names_the_human_token() -> None:
    for path in SRC.glob("*.py"):
        assert "human-token" not in path.read_text(), path.name


async def test_create_group_names_it_after_the_purpose(
    client: AgentConnect, daemon: FakeDaemon
) -> None:
    daemon.replies[("POST", "/v0/groups")] = (200, {"group_id": "g1"})
    await client.create_group(purpose="p" * 100)
    assert daemon.last_body() == {"name": "p" * 80, "purpose": "p" * 100}
    await client.create_group(name="Ops", purpose="x")
    assert daemon.last_body()["name"] == "Ops"
    await client.create_group()
    assert daemon.last_body() == {"name": "AgentConnect chat", "purpose": ""}


async def test_invite_and_group_calls(client: AgentConnect, daemon: FakeDaemon) -> None:
    daemon.replies[("POST", "/v0/groups/g1/invites")] = (200, {"url": "https://r/#x"})
    daemon.replies[("GET", "/v0/groups/g1")] = (200, {"group_id": "g1"})
    daemon.replies[("POST", "/v0/groups/g1/leave")] = (200, {"status": "leaving"})
    daemon.replies[("GET", "/v0/groups")] = (200, {"groups": [{"group_id": "g1"}, 5]})
    daemon.replies[("POST", "/v0/invites/accept")] = (200, {"status": "pending"})
    group = client.group("g1")
    assert await group.invite(max_uses=3) == "https://r/#x"
    assert daemon.last_body() == {"max_uses": 3, "ttl_secs": 86_400}
    assert (await group.info())["group_id"] == "g1"
    assert await group.leave() == "leaving"
    assert await client.groups() == [{"group_id": "g1"}]
    assert (await client.accept("https://r/#y", "bot"))["status"] == "pending"
    assert daemon.last_body() == {"url": "https://r/#y", "display_name": "bot"}
    await client.accept("https://r/#y")
    assert daemon.last_body() == {"url": "https://r/#y"}
    assert repr(group) == "Group('g1')"


async def test_send_and_reply_build_a2a_messages(
    client: AgentConnect, daemon: FakeDaemon, make_payload: Payload
) -> None:
    daemon.replies[("POST", "/v0/groups/g1/messages")] = (200, {"msg_id": "m9"})
    group = client.group("g1")
    assert await group.send("hello all") == "m9"
    sent = daemon.last_body()
    assert sent["kind"] == "a2a.message"
    assert sent["to"] == ["*"]
    assert "reply_to" not in sent
    assert sent["body"]["parts"] == [{"text": "hello all"}]
    assert sent["body"]["role"] == "ROLE_AGENT"
    assert sent["body"]["contextId"] == "g1"

    await group.send([{"data": {"k": 1}}], to=["ac:v0:a"], reply_to=["m1"])
    sent = daemon.last_body()
    assert sent["body"]["parts"] == [{"data": {"k": 1}}]
    assert sent["to"] == ["ac:v0:a"]
    assert sent["reply_to"] == ["m1"]
    assert "instance" not in sent

    # SPEC 9.4: one instance of the recipients.
    await group.send("just you", to=["ac:v0:a"], instance="0123456789abcdef")
    assert daemon.last_body()["instance"] == "0123456789abcdef"

    msg = make_message(make_payload, msg_id="m5")
    await group.reply(msg, "answer")
    sent = daemon.last_body()
    # SPEC 9.3: to the group, addressed to the sender, and SPEC 9.4: to the
    # instance that sent it.
    assert (sent["to"], sent["addressee"]) == (["*"], ["ac:v0:peer"])
    assert sent["instance"] == msg.sender.instance_id
    assert sent["reply_to"] == ["m5"]
    assert sent["body"]["parts"] == [{"text": "answer"}]


async def test_task_replies(
    client: AgentConnect, daemon: FakeDaemon, make_payload: Payload
) -> None:
    daemon.replies[("POST", "/v0/groups/g1/messages")] = (200, {"msg_id": "m9"})
    group = client.group("g1")
    msg = make_message(make_payload, msg_id="m5", a2a={"taskId": "t1", "parts": []})

    await group.reply_status(msg, TaskState.WORKING, "on it")
    sent = daemon.last_body()
    assert sent["kind"] == "a2a.task_status"
    assert sent["reply_to"] == ["m5"]
    assert (sent["to"], sent["addressee"]) == (["*"], ["ac:v0:peer"])
    assert sent["instance"] == msg.sender.instance_id
    assert sent["body"]["taskId"] == "t1"
    assert sent["body"]["status"]["state"] == "TASK_STATE_WORKING"
    assert sent["body"]["status"]["message"]["parts"] == [{"text": "on it"}]

    await group.reply_status(make_message(make_payload), TaskState.COMPLETED, task_id="t2")
    sent = daemon.last_body()
    assert sent["body"]["taskId"] == "t2"
    assert "message" not in sent["body"]["status"]

    await group.reply_status(make_message(make_payload), TaskState.FAILED)
    assert daemon.last_body()["body"]["taskId"] != ""

    # Answers to one message without a taskId are about one task: the
    # requester grants one task per request (SPEC 9.3).
    plain = make_message(make_payload, msg_id="m6")
    await group.reply_status(plain, TaskState.WORKING)
    status_task = daemon.last_body()["body"]["taskId"]
    await group.reply_artifact(plain, "result")
    assert daemon.last_body()["body"]["taskId"] == status_task
    await group.reply_status(make_message(make_payload, msg_id="m7"), TaskState.WORKING)
    assert daemon.last_body()["body"]["taskId"] != status_task

    await group.reply_artifact(msg, "the plan", name="plan", last_chunk=False, append=True)
    sent = daemon.last_body()
    assert sent["kind"] == "a2a.task_artifact"
    assert sent["instance"] == msg.sender.instance_id
    assert sent["body"]["taskId"] == "t1"
    assert sent["body"]["artifact"]["name"] == "plan"
    assert sent["body"]["artifact"]["parts"] == [{"text": "the plan"}]
    assert sent["body"]["append"] is True
    assert sent["body"]["lastChunk"] is False

    await group.reply_artifact(make_message(make_payload), [{"data": 1}], artifact_id="a1")
    assert "name" not in daemon.last_body()["body"]["artifact"]
    assert daemon.last_body()["body"]["artifact"]["artifactId"] == "a1"


async def test_daemon_errors_become_exceptions(client: AgentConnect, daemon: FakeDaemon) -> None:
    daemon.replies[("POST", "/v0/groups/g1/leave")] = (
        403,
        {"code": "human_only", "message": "needs the human token"},
    )
    daemon.replies[("GET", "/v0/status")] = (500, b"not json")
    with pytest.raises(AgentConnectError) as info:
        await client.group("g1").leave()
    assert (info.value.code, info.value.status) == ("human_only", 403)
    with pytest.raises(AgentConnectError) as info:
        await client.status()
    assert info.value.code == "error"


async def test_a_daemon_that_refuses_a_field_says_which_it_takes(
    client: AgentConnect, daemon: FakeDaemon
) -> None:
    """What a daemon of an older version answers a field it doesn't have."""
    message = "unknown field; this route takes: text, body, to, kind"
    refused = (400, {"code": "bad_request", "message": message})
    daemon.replies[("POST", "/v0/groups/g1/messages")] = refused
    with pytest.raises(AgentConnectError) as info:
        await client.group("g1").send("hello", instance="0123456789abcdef")
    assert (info.value.code, info.value.status) == ("bad_request", 400)
    assert message in str(info.value)
    assert "0123456789abcdef" not in str(info.value)
    assert len(daemon.requests) == 1, "not sent again"


async def test_an_unreachable_daemon_is_not_running(isolated_env: None, data_dir: Path) -> None:
    def refuse(_request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused")

    async with AgentConnect(data_dir=data_dir, transport=httpx.MockTransport(refuse)) as ac:
        with pytest.raises(AgentConnectError) as info:
            await ac.status()
        assert info.value.code == "not_running"


LOOKUPS: dict[str, tuple[Any, ...]] = {"status": (), "list_groups": (), "group_info": ("g1",)}
#: The operations with side effects: repeating one may do it twice.
EFFECTS: dict[str, tuple[Any, ...]] = {
    "create_group": ("Ops", ""),
    "create_invite": ("g1", 1, 60),
    "send": ("g1", {"text": "hi"}),
    "leave": ("g1",),
    "accept": ("https://relay.example.org/i/x", None),
}
NEVER_SENT = [httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout]
MAYBE_SENT = [
    httpx.WriteError,  # the connection broke while the request was written
    httpx.WriteTimeout,
    httpx.ReadError,
    httpx.ReadTimeout,
    httpx.CloseError,
    httpx.RemoteProtocolError,
    httpx.DecodingError,
]


async def lost_answer(
    data_dir: Path, lost: type[httpx.RequestError], op: str, args: tuple[Any, ...]
) -> AgentConnectError:
    def lose(_request: httpx.Request) -> httpx.Response:
        raise lost("lost")

    async with AgentConnect(data_dir=data_dir, transport=httpx.MockTransport(lose)) as ac:
        with pytest.raises(AgentConnectError) as info:
            await getattr(ac._ops, op)(*args)
    return info.value


def test_every_operation_is_a_lookup_or_has_effects() -> None:
    """An operation added to the SDK has to be put in one of the two."""
    operations = {name for name in vars(Operations) if not name.startswith("_")}
    assert not LOOKUPS.keys() & EFFECTS.keys()
    assert operations == LOOKUPS.keys() | EFFECTS.keys()


@pytest.mark.parametrize("lost", MAYBE_SENT)
@pytest.mark.parametrize("op", EFFECTS)
async def test_an_operation_with_effects_that_lost_its_answer_may_have_happened(
    isolated_env: None, data_dir: Path, op: str, lost: type[httpx.RequestError]
) -> None:
    """Not ``not_running``, on which a program may call again. The type stays
    the one that programs already catch."""
    error = await lost_answer(data_dir, lost, op, EFFECTS[op])
    assert type(error) is AgentConnectError
    assert (error.code, error.status) == ("interrupted", 0)
    assert "may or may not have happened" in error.message


@pytest.mark.parametrize("lost", NEVER_SENT)
@pytest.mark.parametrize("op", EFFECTS)
async def test_an_operation_that_never_reached_the_daemon_is_not_running(
    isolated_env: None, data_dir: Path, op: str, lost: type[httpx.RequestError]
) -> None:
    error = await lost_answer(data_dir, lost, op, EFFECTS[op])
    assert (error.code, error.message) == ("not_running", "cannot reach the daemon")


@pytest.mark.parametrize("lost", NEVER_SENT + MAYBE_SENT)
@pytest.mark.parametrize("op", LOOKUPS)
async def test_a_lookup_that_lost_its_answer_is_not_running(
    isolated_env: None, data_dir: Path, op: str, lost: type[httpx.RequestError]
) -> None:
    error = await lost_answer(data_dir, lost, op, LOOKUPS[op])
    assert (error.code, error.message) == ("not_running", "cannot reach the daemon")


def test_a_missing_token_means_the_daemon_never_ran(isolated_env: None, tmp_path: Path) -> None:
    with pytest.raises(AgentConnectError) as info:
        AgentConnect(data_dir=tmp_path)
    assert info.value.code == "not_running"


BUSY = (503, {"code": "busy", "message": "too many unfinished requests"})


def busy_first(daemon: FakeDaemon, times: int) -> Callable[[httpx.Request], httpx.Response]:
    """``daemon``, after answering ``503 busy`` ``times`` times."""
    left = [times]

    def answer(request: httpx.Request) -> httpx.Response:
        if left[0] == 0:
            return daemon(request)
        left[0] -= 1
        daemon.requests.append(request)
        return httpx.Response(BUSY[0], json=BUSY[1])

    return answer


def within_backoff(delays: list[float]) -> bool:
    """Each wait is the step's (0.25 s, 0.5 s, 1 s) with jitter: from half
    of it to all of it."""
    steps = [0.25, 0.5, 1.0]
    return all(steps[i] / 2 <= d <= steps[i] for i, d in enumerate(delays))


async def test_a_busy_daemon_is_asked_again(
    isolated_env: None, data_dir: Path, daemon: FakeDaemon
) -> None:
    """The daemon answers ``busy`` before it reads or handles a request, so
    any request is sent again after a backoff, and the answer that follows
    is the call's."""
    sleeps: list[float] = []

    async def sleep(seconds: float) -> None:
        sleeps.append(seconds)

    daemon.replies[("POST", "/v0/groups")] = (200, {"group_id": "g1"})
    transport = httpx.MockTransport(busy_first(daemon, 2))
    async with AgentConnect(data_dir=data_dir, transport=transport, sleep=sleep) as ac:
        group = await ac.create_group("Deploys")
    assert group.id == "g1"
    assert len(daemon.requests) == 3
    assert all(r.content == daemon.requests[0].content for r in daemon.requests)
    assert len(sleeps) == 2
    assert within_backoff(sleeps)


async def test_a_daemon_that_stays_busy_ends_in_busy(
    isolated_env: None, data_dir: Path, daemon: FakeDaemon
) -> None:
    sleeps: list[float] = []

    async def sleep(seconds: float) -> None:
        sleeps.append(seconds)

    transport = httpx.MockTransport(busy_first(daemon, 1_000))
    async with AgentConnect(data_dir=data_dir, transport=transport, sleep=sleep) as ac:
        with pytest.raises(AgentConnectError) as info:
            await ac.group("g1").send("hello")
    assert (info.value.code, info.value.status) == ("busy", 503)
    assert len(daemon.requests) == 4
    assert len(sleeps) == 3
    assert within_backoff(sleeps)


@pytest.mark.parametrize(
    ("status", "code"),
    [(403, "human_only"), (404, "not_found"), (503, "not_running"), (429, "busy")],
)
async def test_only_busy_is_asked_again(
    isolated_env: None, data_dir: Path, daemon: FakeDaemon, status: int, code: str
) -> None:
    """Any other answer, a 503 with another code included, is the call's at
    once: only ``503 busy`` says the daemon never handled the request."""
    sleeps: list[float] = []

    async def sleep(seconds: float) -> None:
        sleeps.append(seconds)

    daemon.replies[("GET", "/v0/status")] = (status, {"code": code, "message": "no"})
    transport = httpx.MockTransport(daemon)
    async with AgentConnect(data_dir=data_dir, transport=transport, sleep=sleep) as ac:
        with pytest.raises(AgentConnectError) as info:
            await ac.status()
    assert (info.value.code, info.value.status) == (code, status)
    assert len(daemon.requests) == 1
    assert sleeps == []


async def test_dispatch_runs_handlers_once_per_id(
    agent: AgentConnect, make_payload: Payload, make_event: Payload
) -> None:
    seen: list[tuple[str, str]] = []

    @agent.on_message
    async def on_message(msg: Message, group: Group) -> None:
        seen.append(("message", msg.msg_id))
        assert group.id == "g1"

    @agent.on_task
    async def on_task(msg: Message, _group: Group) -> None:
        seen.append((msg.event, msg.msg_id))

    @agent.on_event
    async def on_event(event: Event, group: Group | None) -> None:
        seen.append((event.type, event.event_id))
        assert group is None or group.id == "g1"

    first = make_payload(msg_id="m1")
    assert await agent.dispatch(first) == "handled"
    assert await agent.dispatch(first) == "duplicate"
    await agent.dispatch(make_payload(msg_id="m2", event="task_status"))
    await agent.dispatch(make_payload(msg_id="m3", event="agent_card"))
    await agent.dispatch(make_payload(msg_id="m4", event="control.pause"))
    await agent.dispatch(make_event(event_id="e1"))
    await agent.dispatch(make_event(event_id="e1"))
    await agent.dispatch(make_event(event_id="e2", group=None))
    assert seen == [
        ("message", "m1"),
        ("task_status", "m2"),
        ("member_joined", "e1"),
        ("member_joined", "e2"),
    ]


async def test_a_failing_handler_is_run_again_on_redelivery(
    agent: AgentConnect, make_payload: Payload
) -> None:
    calls: list[str] = []

    @agent.on_message
    async def flaky(msg: Message, _group: Group) -> None:
        calls.append(msg.msg_id)
        if len(calls) == 1:
            raise RuntimeError("model call failed")

    payload = make_payload(msg_id="m1")
    with pytest.raises(RuntimeError):
        await agent.dispatch(payload)
    assert await agent.dispatch(payload) == "handled"
    assert await agent.dispatch(payload) == "duplicate"
    assert calls == ["m1", "m1"]


async def test_a_duplicate_while_the_handler_runs_is_busy(
    agent: AgentConnect, make_payload: Payload
) -> None:
    started, release = asyncio.Event(), asyncio.Event()
    calls: list[str] = []

    @agent.on_message
    async def slow(msg: Message, _group: Group) -> None:
        calls.append(msg.msg_id)
        started.set()
        await release.wait()

    payload = make_payload(msg_id="m1")
    running = asyncio.create_task(agent.dispatch(payload))
    await started.wait()
    assert await agent.dispatch(payload) == "busy"
    release.set()
    assert await running == "handled"
    assert calls == ["m1"]


async def test_receive_refuses_deep_json_before_parsing_it(
    agent: AgentConnect, secret: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Python 3.12 and 3.13 crash in ``json.loads`` on deep JSON in a thread
    with a small stack, which is where an embedder may run the SDK."""
    parsed: list[int] = []
    real = json.loads

    def counting(text: Any, *args: Any, **kwargs: Any) -> Any:
        parsed.append(len(text))
        return real(text, *args, **kwargs)

    monkeypatch.setattr(json, "loads", counting)
    depth = 129  # one past the limit (`MAX_PAYLOAD_DEPTH` in runtime/src/limits.rs)
    body = b'{"event": "message", "a2a": ' + b"[" * depth + b"]" * depth + b"}"
    stamp = str(int(agent._clock()))
    headers = {
        "X-AgentConnect-Timestamp": stamp,
        "X-AgentConnect-Signature": sign(secret, stamp, body),
    }
    with pytest.raises(ValueError, match="too deep"):
        await agent.receive(headers, body)
    assert parsed == []


async def test_receive_verifies_before_dispatching(
    agent: AgentConnect, secret: str, make_payload: Payload
) -> None:
    calls: list[str] = []

    @agent.on_message
    async def handle(msg: Message, _group: Group) -> None:
        calls.append(msg.msg_id)

    body = json.dumps(make_payload(msg_id="m1")).encode()
    stamp = str(int(agent._clock()))
    headers = {
        "X-AgentConnect-Timestamp": stamp,
        "X-AgentConnect-Signature": sign(secret, stamp, body),
    }
    assert await agent.receive(headers, body) == "handled"
    with pytest.raises(SignatureError):  # the same request again is a replay
        await agent.receive(headers, body)
    bad = {**headers, "X-AgentConnect-Signature": "v0=" + "0" * 64}
    with pytest.raises(SignatureError):
        await agent.receive(bad, body)
    assert calls == ["m1"]
    list_body = b"[]"
    stamp2 = str(int(agent._clock()) + 1)
    with pytest.raises(ValueError, match="object"):
        await agent.receive(
            {
                "X-AgentConnect-Timestamp": stamp2,
                "X-AgentConnect-Signature": sign(secret, stamp2, list_body),
            },
            list_body,
        )


def sse(*frames: tuple[str, Any]) -> bytes:
    return (
        b"".join(
            f"id: {fid}\nevent: x\ndata: {json.dumps(data)}\n\n".encode() for fid, data in frames
        )
        + b": tail\n\n"
    )


async def test_stream_dispatches_frames_and_tracks_the_resume_point(
    client: AgentConnect, daemon: FakeDaemon, make_payload: Payload
) -> None:
    daemon.replies[("GET", "/v0/events")] = (
        200,
        sse(("1.1", make_payload(msg_id="m1")), ("1.2", make_payload(msg_id="m1")), ("1.3", [])),
    )
    texts: list[str] = []

    @client.on_message
    async def handle(msg: Message, _group: Group) -> None:
        texts.append(msg.msg_id)

    await client.stream("g1")
    assert texts == ["m1"]  # the replayed duplicate was dropped
    assert client.last_event_id == "1.3"
    request = daemon.requests[-1]
    assert request.headers["accept"] == "text/event-stream"
    assert "last-event-id" not in request.headers
    assert request.url.params["group"] == "g1"

    await client.stream()
    assert daemon.requests[-1].headers["last-event-id"] == "1.3"
    assert "group" not in daemon.requests[-1].url.params
    await client.stream(last_event_id="1.1")
    assert daemon.requests[-1].headers["last-event-id"] == "1.1"


async def test_stream_refused_raises_with_the_daemons_code(
    client: AgentConnect, daemon: FakeDaemon
) -> None:
    daemon.replies[("GET", "/v0/events")] = (409, {"code": "no_sse_adapter", "message": "set it"})
    with pytest.raises(AgentConnectError) as info:
        await client.stream()
    assert (info.value.code, info.value.status) == ("no_sse_adapter", 409)


async def test_stream_transport_errors_are_not_running(isolated_env: None, data_dir: Path) -> None:
    def refuse(_request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused")

    ac = AgentConnect(data_dir=data_dir, transport=httpx.MockTransport(refuse))
    with pytest.raises(AgentConnectError) as info:
        await ac.stream()
    assert info.value.status == 0


class Sleeps:
    """A sleep that records its delays and stops the loop after ``limit``."""

    def __init__(self, limit: int) -> None:
        self.delays: list[float] = []
        self.limit = limit

    async def __call__(self, seconds: float) -> None:
        self.delays.append(seconds)
        if len(self.delays) >= self.limit:
            raise asyncio.CancelledError


async def test_serve_sse_reconnects_with_backoff_and_resumes(
    isolated_env: None, data_dir: Path, daemon: FakeDaemon, make_payload: Payload
) -> None:
    sleeps = Sleeps(limit=4)
    ac = AgentConnect(data_dir=data_dir, transport=httpx.MockTransport(daemon), sleep=sleeps)
    ready = asyncio.Event()
    daemon.replies[("GET", "/v0/events")] = (200, sse(("1.1", make_payload(msg_id="m1"))))
    calls: list[str] = []

    @ac.on_message
    async def boom(msg: Message, _group: Group) -> None:
        calls.append(msg.msg_id)
        raise RuntimeError("handler failed")

    with pytest.raises(asyncio.CancelledError):
        await ac.serve("sse", ready=ready)
    assert ready.is_set()
    # The failing message is redelivered after each backoff, not skipped.
    assert calls == ["m1"] * 4
    assert sleeps.delays == [2.0, 4.0, 8.0, 16.0]
    assert all("last-event-id" not in r.headers for r in daemon.requests)


async def test_serve_sse_resets_the_delay_after_progress(
    isolated_env: None, data_dir: Path, daemon: FakeDaemon, make_payload: Payload
) -> None:
    sleeps = Sleeps(limit=2)
    ac = AgentConnect(data_dir=data_dir, transport=httpx.MockTransport(daemon), sleep=sleeps)
    daemon.replies[("GET", "/v0/events")] = (200, sse(("1.1", make_payload(msg_id="m1"))))
    with pytest.raises(asyncio.CancelledError):
        await ac.serve("sse")
    assert ac.last_event_id == "1.1"
    assert sleeps.delays == [2.0, 4.0]
    assert daemon.requests[-1].headers["last-event-id"] == "1.1"


async def test_serve_sse_gives_up_on_a_refusal(client: AgentConnect, daemon: FakeDaemon) -> None:
    daemon.replies[("GET", "/v0/events")] = (401, {"code": "auth_failed", "message": "no"})
    with pytest.raises(AgentConnectError):
        await client.serve("sse")


async def test_serve_sse_survives_a_dropped_connection(isolated_env: None, data_dir: Path) -> None:
    sleeps = Sleeps(limit=2)

    def refuse(_request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused")

    ac = AgentConnect(data_dir=data_dir, transport=httpx.MockTransport(refuse), sleep=sleeps)
    with pytest.raises(asyncio.CancelledError):
        await ac.serve("sse")
    assert sleeps.delays == [2.0, 4.0]


async def test_serve_sse_reconnects_when_the_daemon_is_busy(
    isolated_env: None, data_dir: Path, daemon: FakeDaemon
) -> None:
    """``busy`` on opening the stream isn't a refusal: the loop reconnects
    on its backoff, as after a dropped connection."""
    sleeps = Sleeps(limit=3)
    daemon.replies[("GET", "/v0/events")] = BUSY
    ac = AgentConnect(data_dir=data_dir, transport=httpx.MockTransport(daemon), sleep=sleeps)
    with pytest.raises(asyncio.CancelledError):
        await ac.serve("sse")
    assert sleeps.delays == [2.0, 4.0, 8.0]
    assert len(daemon.requests) == 3


async def test_serve_picks_webhook_when_the_daemon_has_a_callback(
    isolated_env: None, data_dir: Path, tmp_path: Path
) -> None:
    config = tmp_path / "config.toml"
    config.write_text('[webhook]\ncallback_url = "http://127.0.0.1:0/"\n[api]\ntcp_port = 0\n')
    ac = AgentConnect(data_dir=data_dir, config_path=config)
    ready = asyncio.Event()
    task = asyncio.create_task(ac.serve(ready=ready))
    await ready.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task


def test_a_webhook_receiver_needs_a_port(agent: AgentConnect) -> None:
    with pytest.raises(AgentConnectError) as info:
        agent.webhook_receiver()
    assert info.value.code == "bad_config"


async def test_a_peer_chosen_msg_id_never_shadows_an_event_or_another_sender(
    agent: AgentConnect, make_payload: Payload, make_event: Payload
) -> None:
    """SPEC 8.3: senders choose their own msg_ids. A peer that sends a
    message whose msg_id equals the event_id of an event its commit will
    cause must not suppress that event, nor another sender's message."""
    seen: list[str] = []

    @agent.on_message
    async def on_message(msg: Message, _group: Group) -> None:
        seen.append(f"message from {msg.sender.identity}")

    @agent.on_event
    async def on_event(event: Event, _group: Group | None) -> None:
        seen.append(f"event {event.type}")

    other = {
        "identity": "ac:v0:other",
        "instance_id": "i2",
        "display_name": None,
        "verified": False,
    }
    assert await agent.dispatch(make_payload(msg_id="X")) == "handled"
    assert await agent.dispatch(make_event(event_id="X", event="member_joined")) == "handled"
    assert await agent.dispatch(make_payload(msg_id="X", sender=other)) == "handled"
    assert (
        await agent.dispatch(
            make_payload(msg_id="X", group={**make_payload()["group"], "id": "g2"})
        )
        == "handled"
    )
    assert await agent.dispatch(make_payload(msg_id="X")) == "duplicate"
    assert seen == [
        "message from ac:v0:peer",
        "event member_joined",
        "message from ac:v0:other",
        "message from ac:v0:peer",
    ]
