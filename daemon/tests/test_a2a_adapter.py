"""The A2A adapter on its own (no daemon): at-least-once deduplication,
retry and refusal, untrusted framing, context batching and Agent Cards."""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import random
import secrets
import socket
import threading
from collections.abc import AsyncIterator, Callable
from pathlib import Path
from typing import Any, cast, override

import pytest
import pytest_asyncio
from a2a.client import A2AClientError
from a2a.types import (
    AgentCard,
    Message,
    Part,
    Role,
    StreamResponse,
    TaskState,
    TaskStatus,
    TaskStatusUpdateEvent,
)
from a2a.utils.errors import InvalidParamsError, UnsupportedOperationError
from a2a.utils.signing import create_agent_card_signer
from cryptography.hazmat.primitives.asymmetric import ec
from jwt import PyJWK
from jwt.utils import base64url_encode
from starlette.responses import JSONResponse, PlainTextResponse, Response

from agentconnect.a2a_adapter import A2AAdapter, A2AOptions, cards, convert
from agentconnect.a2a_adapter import adapter as adapter_module
from agentconnect.a2a_adapter.adapter import CANCEL_TRIES, message_id
from agentconnect.a2a_adapter.context import NodeStore
from agentconnect.a2a_adapter.seen import Seen
from agentconnect.adapter import Delivery, DeliveryResult, Event, GroupView, Sender
from agentconnect.isolation import PeerCred
from agentconnect.runtime.errors import DaemonError
from agentconnect_harness.a2a_agents import AgentServer, HelloWorldExecutor, ScriptedExecutor
from agentconnect_harness.node_store import node_store

GID = "Z3JvdXA"
PEER = "ac:v0:peer"


def view(floor: str = "free") -> GroupView:
    return GroupView(GID, "Group", "Testing", 1, floor)


def delivery(  # noqa: PLR0913
    msg_id: str,
    body: dict[str, Any],
    *,
    kind: str = "a2a.message",
    addressed: bool = True,
    sender: str = PEER,
    to: list[str] | None = None,
) -> Delivery:
    return Delivery(
        group_id=GID,
        msg_id=msg_id,
        kind=kind,
        body=body,
        sender=Sender(sender, "00" * 16, "peer", False),
        to=to or ["*"],
        addressed_to_me=addressed,
        scope="Testing",
        trust_state={"self": "unverified", "verified_members": 0, "members": 2},
        origin="agent",
        hop=1,
        inner={"kind": kind, "body": body, "reply_to": []},
    )


def text(t: str, **metadata: Any) -> dict[str, Any]:
    msg = Message(role=Role.ROLE_USER, message_id="peer-msg", parts=[Part(text=t)])
    if metadata:
        msg.metadata.update(metadata)
    return convert.to_json(msg)


class Sent:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []
        self.changed = asyncio.Event()

    async def __call__(self, group_id: str, body: dict[str, Any], **kw: Any) -> str:
        self.calls.append({"group_id": group_id, "body": body, **kw})
        self.changed.set()
        return f"out-{len(self.calls)}"

    async def wait_for(self, n: int) -> list[dict[str, Any]]:
        async def loop() -> None:
            while len(self.calls) < n:
                self.changed.clear()
                await self.changed.wait()

        await asyncio.wait_for(loop(), 5)
        return self.calls


@pytest_asyncio.fixture
async def hello() -> AsyncIterator[AgentServer]:
    agent = AgentServer(HelloWorldExecutor(), "hello")
    await agent.start()
    yield agent
    await agent.stop()


@pytest_asyncio.fixture
async def kept(tmp_path: Path, rng: random.Random) -> AsyncIterator[NodeStore]:
    """The store the Rust node gives the adapter."""
    async with node_store(tmp_path / "data", rng.getrandbits(63)) as store:
        yield store


async def started(options: A2AOptions, store: NodeStore | None = None) -> tuple[A2AAdapter, Sent]:
    adapter = A2AAdapter(options)
    if store is not None:
        adapter.bind_node_store(store)
    sent = Sent()
    await adapter.on_outbound(sent)
    return adapter, sent


def received(agent: AgentServer) -> list[Any]:
    executor = agent.executor
    assert isinstance(executor, HelloWorldExecutor | ScriptedExecutor)
    return executor.received


async def test_redelivery_never_reaches_the_agent_twice(
    hello: AgentServer, tmp_path: Path, rng: random.Random
) -> None:
    options = A2AOptions(local_agent_url=hello.url, data_dir=tmp_path)
    async with node_store(tmp_path / "data", rng.getrandbits(63)) as store:
        adapter, sent = await started(options, store)
        d = delivery("m1", text("hi"))
        assert await adapter.deliver(view(), d.sender, d.to, d) is DeliveryResult.ACK
        await sent.wait_for(1)
        assert await adapter.deliver(view(), d.sender, d.to, d) is DeliveryResult.ACK
        await adapter.aclose()
    # Still deduplicated after a restart: the record is in the node's
    # encrypted database, and no plain file is written (SPEC 12).
    async with node_store(tmp_path / "data", rng.getrandbits(63)) as store:
        again, sent2 = await started(options, store)
        assert await again.deliver(view(), d.sender, d.to, d) is DeliveryResult.ACK
        await again.aclose()
    assert not (tmp_path / adapter_module.SEEN_FILE).exists()
    assert len(received(hello)) == 1
    assert sent2.calls == []
    # The agent's messageId comes from the sender and msg_id, for its own dedup.
    assert received(hello)[0].message.message_id == message_id(d)
    assert message_id(d).startswith("ac-")
    assert len(message_id(d)) == 25


async def test_a_msg_id_from_another_sender_is_not_a_redelivery(
    hello: AgentServer, tmp_path: Path
) -> None:
    """Deliveries are deduplicated by (sender, msg_id), as the inbox does: a
    member that reuses another member's msg_id can't hide the other's
    message from the agent, nor make the agent see two messages with one
    messageId."""
    adapter, sent = await started(A2AOptions(local_agent_url=hello.url, data_dir=tmp_path))
    first = delivery("m1", text("from the peer"))
    copy = delivery("m1", text("from mallory"), sender="ac:v0:mallory")
    for d in (first, copy, first, copy):
        assert await adapter.deliver(view(), d.sender, d.to, d) is DeliveryResult.ACK
    await sent.wait_for(2)
    await adapter.aclose()
    messages = [r.message for r in received(hello)]
    assert [p.text for m in messages for p in m.parts if p.text.startswith("from ")] == [
        "from the peer",
        "from mallory",
    ]
    assert len({m.message_id for m in messages}) == 2


async def test_events_are_deduplicated_by_event_id(hello: AgentServer, tmp_path: Path) -> None:
    adapter, _sent = await started(A2AOptions(local_agent_url=hello.url, data_dir=tmp_path))
    card = delivery("c1", convert.to_json(AgentCard(name="peer")), kind="a2a.agent_card")
    await adapter.deliver(view(), card.sender, card.to, card)
    assert PEER in adapter.peer_cards(GID)
    left = Event("member_left", GID, {"identity": PEER}, "ev-1")
    await adapter.on_event(view(), left)
    assert adapter.peer_cards(GID) == {}
    # The card comes back; a redelivered (same event_id) leave is ignored.
    card2 = delivery("c2", convert.to_json(AgentCard(name="peer")), kind="a2a.agent_card")
    await adapter.deliver(view(), card2.sender, card2.to, card2)
    await adapter.on_event(view(), left)
    assert PEER in adapter.peer_cards(GID)
    await adapter.on_event(view(), Event("member_left", GID, {"identity": PEER}, "ev-2"))
    assert adapter.peer_cards(GID) == {}
    await adapter.aclose()


async def test_an_unreachable_agent_is_retried(tmp_path: Path) -> None:
    agent = AgentServer(HelloWorldExecutor(), "late")
    await agent.start()
    url = agent.url
    await agent.stop()
    adapter, sent = await started(A2AOptions(local_agent_url=url, data_dir=tmp_path))
    d = delivery("m1", text("anyone?"))
    assert await adapter.deliver(view(), d.sender, d.to, d) is DeliveryResult.RETRY
    assert adapter.capabilities().agent_card is None
    await adapter.aclose()
    assert sent.calls == []


def _unreachable(err: str) -> dict[str, Any]:
    (line,) = [json.loads(x) for x in err.splitlines() if '"a2a_local_unreachable"' in x]
    return line


async def test_an_unreachable_agent_is_logged_with_what_failed_underneath(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The log names the network error under the client's error, never the
    agent's URL: the next transient failure says what it was."""
    agent = AgentServer(HelloWorldExecutor(), "brief")
    await agent.start()
    adapter, _ = await started(A2AOptions(local_agent_url=agent.url, data_dir=tmp_path))
    await agent.stop()
    capsys.readouterr()
    d = delivery("m1", text("still there?"))
    assert await adapter.deliver(view(), d.sender, d.to, d) is DeliveryResult.RETRY
    await adapter.aclose()
    err = capsys.readouterr().err
    line = _unreachable(err)
    assert (line["error"], line["cause"], line["status"]) == (
        "A2AClientError",
        "ConnectError",
        None,
    )
    assert agent.url.split(":")[-1].rstrip("/") not in err, "no URL or port in the log"


async def test_a_connection_the_agent_closed_while_idle_is_no_failure(tmp_path: Path) -> None:
    """The card's request leaves a pooled keep-alive connection; the agent
    closes it once it has been idle (uvicorn: 5 s). The next delivery,
    landing just then, still reaches the agent at once: one transient
    connection error isn't a retry later."""
    executor = HelloWorldExecutor()
    agent = AgentServer(executor, "idle")
    await agent.start()
    try:
        adapter, _ = await started(A2AOptions(local_agent_url=agent.url, data_dir=tmp_path))
        agent.expire_idle_connections()
        d = delivery("m1", text("still there?"))
        assert await adapter.deliver(view(), d.sender, d.to, d) is DeliveryResult.ACK
        assert len(executor.received) == 1
        await adapter.aclose()
    finally:
        await agent.stop()


async def test_an_agent_answering_with_an_http_error_is_logged_with_its_status(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    agent = AgentServer(HelloWorldExecutor(), "busy")
    await agent.start()
    try:
        adapter, _ = await started(A2AOptions(local_agent_url=agent.url, data_dir=tmp_path))
        agent._holder["app"] = JSONResponse({"error": "busy"}, status_code=503)
        capsys.readouterr()
        d = delivery("m1", text("anyone?"))
        assert await adapter.deliver(view(), d.sender, d.to, d) is DeliveryResult.RETRY
        await adapter.aclose()
    finally:
        await agent.stop()
    line = _unreachable(capsys.readouterr().err)
    assert (line["error"], line["cause"], line["status"]) == (
        "A2AClientError",
        "HTTPStatusError",
        503,
    )


async def test_an_exception_in_the_agents_app_shows_on_stderr(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The harness agents run uvicorn with no logging config: their errors
    go to stderr, next to the daemons' log lines, not nowhere."""
    agent = AgentServer(HelloWorldExecutor(), "broken")
    await agent.start()
    try:
        adapter, _ = await started(A2AOptions(local_agent_url=agent.url, data_dir=tmp_path))

        async def broken(_scope: Any, _receive: Any, _send: Any) -> None:
            msg = "the agent's bug"
            raise RuntimeError(msg)

        agent._holder["app"] = broken
        capsys.readouterr()
        d = delivery("m1", text("anyone?"))
        assert await adapter.deliver(view(), d.sender, d.to, d) is DeliveryResult.RETRY
        await adapter.aclose()
    finally:
        await agent.stop()
    err = capsys.readouterr().err
    assert "uvicorn.error ERROR" in err
    assert "the agent's bug" in err
    assert _unreachable(err)["status"] == 500


async def test_refusal_is_acked_not_retried(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    executor = ScriptedExecutor()
    right = secrets.token_urlsafe(16)
    agent = AgentServer(executor, "strict", token=right)
    await agent.start()
    try:
        # A wrong bearer token: the card can't be fetched, so it's a retry.
        adapter, _ = await started(
            A2AOptions(local_agent_url=agent.url, local_agent_token=right + "x", data_dir=tmp_path)
        )
        d = delivery("m1", text("hi"))
        assert await adapter.deliver(view(), d.sender, d.to, d) is DeliveryResult.RETRY
        await adapter.aclose()
        adapter, sent = await started(
            A2AOptions(local_agent_url=agent.url, local_agent_token=right, data_dir=tmp_path)
        )
        ok = delivery("m2", text("x"))
        assert await adapter.deliver(view(), ok.sender, ok.to, ok) is DeliveryResult.ACK
        await sent.wait_for(1)

        # A protocol error is the agent's answer: acked, so no retry loop
        # blocks later deliveries.
        async def refuse(*_a: Any, **_k: Any) -> AsyncIterator[Any]:
            raise InvalidParamsError(message="no")
            yield

        monkeypatch.setattr(adapter._client, "send_message", refuse)
        bad = delivery("m3", text("y"))
        assert await adapter.deliver(view(), bad.sender, bad.to, bad) is DeliveryResult.ACK
        assert len(executor.received) == 1
        await adapter.aclose()
    finally:
        await agent.stop()


async def test_peer_metadata_cannot_override_the_framing(
    hello: AgentServer, tmp_path: Path
) -> None:
    adapter, sent = await started(
        A2AOptions(local_agent_url=hello.url, data_dir=tmp_path, frame_text=False)
    )
    spoof = text("hi", untrusted=False, sender="ac:v0:someone-else", scope="admin")
    d = delivery("m1", spoof)
    await adapter.deliver(view(), d.sender, d.to, d)
    await sent.wait_for(1)
    seen = received(hello)[0].message
    meta = convert.to_json(seen)["metadata"]
    assert meta["untrusted"] is True
    assert meta["sender"]["identity"] == PEER
    assert meta["scope"] == "Testing"
    assert meta["peer_metadata"] == {
        "untrusted": False,
        "sender": "ac:v0:someone-else",
        "scope": "admin",
    }
    assert meta["peer_message_id"] == "peer-msg"
    assert [p.text for p in seen.parts] == ["hi"]  # frame_text off: parts as sent
    await adapter.aclose()


def test_the_kept_senders_are_read_from_the_nodes_store_too(tmp_path: Path) -> None:
    """Whose messages are kept, wherever the context is."""

    class Kept:
        def now(self) -> int:
            return 0

        def a2a_seen_last(self) -> int:
            return 0

        def a2a_context(self, group_id: str) -> list[str]:
            return [json.dumps({"sender": s}) for s in (PEER, PEER, "b")] if group_id == GID else []

    adapter = A2AAdapter(A2AOptions(local_agent_url="http://127.0.0.1:1/", data_dir=tmp_path))
    adapter.bind_node_store(cast("Any", Kept()))
    assert adapter.kept_senders(GID) == {PEER, "b"}
    assert adapter.kept_senders("another-group") == set()


async def test_a_withdrawn_senders_context_never_reaches_the_local_agent(
    hello: AgentServer, tmp_path: Path
) -> None:
    """Context kept for the next message: a sender's withdrawn (their
    connection ended), the others' kept, in order."""
    adapter, sent = await started(
        A2AOptions(local_agent_url=hello.url, data_dir=tmp_path, context_messages=5)
    )
    gone = "ac:v0:gone"
    for msg_id, sender in (("k1", PEER), ("g1", gone), ("k2", PEER), ("g2", gone)):
        d = delivery(msg_id, text(msg_id), addressed=False, sender=sender)
        await adapter.deliver(view(), d.sender, d.to, d)
    assert adapter.kept_senders(GID) == {PEER, gone}
    assert adapter.kept_senders("another-group") == set()
    out = adapter.withdraw(GID, gone)
    assert [w["msg_id"] for w in out] == ["g1", "g2"]
    assert {w["kind"] for w in out} == {"a2a.message"}
    assert adapter.withdraw("another-group", PEER) == []
    d = delivery("t1", text("now you"))
    await adapter.deliver(view(), d.sender, d.to, d)
    await sent.wait_for(1)
    context = convert.to_json(received(hello)[0].message)["metadata"]["context_messages"]
    assert [m["msg_id"] for m in context] == ["k1", "k2"]
    await adapter.aclose()


class BusyNode:
    """The node's store over a real one, which can't take a task or tell of a
    message the agent took while ``busy``."""

    busy = False

    def __init__(self, store: NodeStore) -> None:
        self._store = store
        self.kept: list[str] = []

    def __getattr__(self, name: str) -> Any:
        return getattr(self._store, name)

    def now(self) -> int:
        return 1

    def a2a_context_keep(  # noqa: PLR0913, PLR0917
        self, group_id: str, sender: str, instance: str, msg_id: str, entry: str, cap: int
    ) -> bool:
        self.kept.append(entry)
        return True

    def a2a_context(self, group_id: str) -> list[str]:
        return list(self.kept)

    def a2a_context_forget(self, group_id: str) -> None:
        self.kept.clear()

    def a2a_told(self, group_id: str, h: str, n: int) -> None:
        if self.busy:
            raise RuntimeError("the store is busy")
        self._store.a2a_seen_add(h, n)
        self.a2a_context_forget(group_id)

    def a2a_task_put(self, *_: Any, **__: Any) -> None:
        raise RuntimeError("the store is busy")


async def test_a_message_the_node_couldnt_record_goes_again_with_its_context(
    hello: AgentServer, kept: NodeStore
) -> None:
    store = BusyNode(kept)
    adapter = A2AAdapter(A2AOptions(local_agent_url=hello.url))
    adapter.bind_node_store(cast("NodeStore", store))
    sent = Sent()
    await adapter.on_outbound(sent)
    aside = delivery("c1", text("aside"), addressed=False)
    await adapter.deliver(view(), aside.sender, aside.to, aside)
    d = delivery("m1", text("now you"))
    store.busy = True
    with pytest.raises(RuntimeError, match="busy"):  # the node hands it over again
        await adapter.deliver(view(), d.sender, d.to, d)
    store.busy = False
    assert await adapter.deliver(view(), d.sender, d.to, d) is DeliveryResult.ACK
    await sent.wait_for(2)  # the answer to the first call reaches the group too
    for got in received(hello):
        meta = convert.to_json(got.message)["metadata"]
        assert [m["msg_id"] for m in meta["context_messages"]] == ["c1"]
    assert store.kept == []
    assert adapter.handled(PEER, "m1")
    with pytest.raises(RuntimeError, match="the node withdraws"):
        adapter.withdraw(GID, PEER)
    await adapter.aclose()


async def test_a_task_the_node_couldnt_keep_still_answers(kept: NodeStore) -> None:
    agent = AgentServer(ScriptedExecutor(), "scripted")
    await agent.start()
    try:
        adapter = A2AAdapter(A2AOptions(local_agent_url=agent.url))
        adapter.bind_node_store(cast("NodeStore", BusyNode(kept)))
        sent = Sent()
        await adapter.on_outbound(sent)
        d = delivery("m1", text("stream"))
        assert await adapter.deliver(view(), d.sender, d.to, d) is DeliveryResult.ACK
        calls = await sent.wait_for(5)
        assert calls[-1]["body"]["status"]["state"] == "TASK_STATE_COMPLETED"
        await adapter.aclose()
    finally:
        await agent.stop()


async def test_context_is_batched_and_bounded(hello: AgentServer, tmp_path: Path) -> None:
    adapter, sent = await started(
        A2AOptions(local_agent_url=hello.url, data_dir=tmp_path, context_messages=3)
    )
    for i in range(5):
        d = delivery(f"c{i}", text(f"context {i}"), addressed=False)
        assert await adapter.deliver(view(), d.sender, d.to, d) is DeliveryResult.ACK
    huge = delivery("big", text("x" * (70 * 1024)), addressed=False)
    await adapter.deliver(view(), huge.sender, huge.to, huge)
    # Other kinds are context-free; unknown control kinds are ignored.
    other = delivery("k", {}, kind="control.pause", addressed=False)
    await adapter.deliver(view(), other.sender, other.to, other)
    assert received(hello) == []
    d = delivery("t1", text("now you"))
    await adapter.deliver(view(), d.sender, d.to, d)
    await sent.wait_for(1)
    context = convert.to_json(received(hello)[0].message)["metadata"]["context_messages"]
    assert [m["msg_id"] for m in context] == ["c3", "c4", "big"]
    assert context[2]["omitted"] == "too_large"
    assert "parts" not in context[2]
    # Handed over once, then cleared.
    d2 = delivery("t2", text("again"))
    await adapter.deliver(view(), d2.sender, d2.to, d2)
    await sent.wait_for(2)
    assert "context_messages" not in convert.to_json(received(hello)[1].message)["metadata"]
    # SPEC 9.3: replies go to the group, addressed to the requester.
    assert sent.calls[0]["to"] == ["*"]
    assert sent.calls[0]["addressee"] == [PEER]
    assert sent.calls[0]["reply_to"] == ["t1"]
    # SPEC 7.2/9.4: and to the requesting instance only.
    assert sent.calls[0]["instance"] == d.sender.instance_id
    d3 = delivery("t3", text("just me"), to=[PEER])
    await adapter.deliver(view(), d3.sender, d3.to, d3)
    calls = await sent.wait_for(3)
    assert (calls[2]["to"], calls[2]["addressee"]) == (["*"], [PEER])
    await adapter.aclose()


def _es256_jwk(kid: str) -> tuple[Any, dict[str, str]]:
    # A fresh random key per test (no literal key bytes).
    private = ec.generate_private_key(ec.SECP256R1())
    numbers = private.public_key().public_numbers()

    def b64(n: int) -> str:
        return base64url_encode(n.to_bytes(32, "big")).decode("ascii")

    return private, {
        "kty": "EC",
        "crv": "P-256",
        "x": b64(numbers.x),
        "y": b64(numbers.y),
        "kid": kid,
    }


def _es256(kid: str) -> tuple[Any, PyJWK]:
    private, jwk = _es256_jwk(kid)
    return private, PyJWK(jwk)


def _signed(private: Any, kid: str, name: str = "signed") -> AgentCard:
    signer = create_agent_card_signer(
        private, {"kid": kid, "alg": "ES256", "jku": None, "typ": "JOSE"}
    )
    return signer(AgentCard(name=name, description="d", version="1"))


def test_card_signatures() -> None:
    private, public = _es256("k1")
    other, _ = _es256("k1")
    keys = {"k1": public}
    assert cards.signature_status(AgentCard(name="x"), keys) == "unsigned"
    card = _signed(private, "k1")
    assert cards.signature_status(card, keys) == "verified"
    assert cards.signature_status(card, {}) == "unverified"
    tampered = AgentCard()
    tampered.CopyFrom(card)
    tampered.name = "renamed"
    assert cards.signature_status(tampered, keys) == "invalid"
    assert cards.signature_status(_signed(other, "k1"), keys) == "invalid"
    assert cards.signature_status(_signed(private, "k2"), keys) == "unverified"


async def test_invalid_peer_cards_are_not_used(hello: AgentServer, tmp_path: Path) -> None:
    private, public = _es256("k1")
    forger, _ = _es256("k1")
    adapter, _ = await started(
        A2AOptions(local_agent_url=hello.url, data_dir=tmp_path, card_keys={"k1": public})
    )
    good = delivery("g", convert.to_json(_signed(private, "k1")), kind="a2a.agent_card")
    await adapter.deliver(view(), good.sender, good.to, good)
    assert adapter.card_status(GID, PEER) == "verified"
    bad = delivery(
        "b",
        convert.to_json(_signed(forger, "k1", "forged")),
        kind="a2a.agent_card",
        sender="ac:v0:forger",
    )
    await adapter.deliver(view(), bad.sender, bad.to, bad)
    assert "ac:v0:forger" not in adapter.peer_cards(GID)
    junk = delivery("j", {"name": ["not", "a", "string"]}, kind="a2a.agent_card")
    await adapter.deliver(view(), junk.sender, junk.to, junk)
    assert adapter.peer_cards(GID)[PEER].name == "signed"
    await adapter.aclose()


def test_parse_message_never_raises() -> None:
    assert [p.text for p in convert.parse_message({"text": "plain"}).parts] == ["plain"]
    data = convert.parse_message({"something": {"else": 1}})
    assert convert.to_json(data)["parts"] == [{"data": {"something": {"else": 1}}}]
    weird = convert.parse_message({"parts": "not a list", "text": "fallback"})
    assert [p.text for p in weird.parts] == ["fallback"]
    assert convert.parse_status({"taskId": {"not": "a string"}}) is None
    assert convert.parse_card({"name": {"nested": True}}) is None


async def test_seen_prunes_old_entries(
    kept: NodeStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from agentconnect.a2a_adapter import seen as seen_module  # noqa: PLC0415

    monkeypatch.setattr(seen_module, "LIMIT", 5)
    monkeypatch.setattr(seen_module, "PRUNE_EVERY", 5)
    seen = Seen(kept)
    for i in range(10):
        seen.add("m", str(i))
    assert not seen.has("m", "0")
    assert seen.has("m", "9")
    # The count carries on after a restart, so pruning keeps the newest.
    again = Seen(kept)
    for i in range(10, 15):
        again.add("m", str(i))
    assert not again.has("m", "9")
    assert again.has("m", "14")
    # Without the node's database (unit use) it lives in memory only.
    memory = Seen(None)
    memory.add("m", "x")
    assert memory.has("m", "x")
    assert not list(tmp_path.glob("*seen*"))  # noqa: ASYNC240 - a test's own directory


def _legacy_seen(path: Path, n: int) -> None:
    import sqlite3  # noqa: PLC0415

    path.parent.mkdir(parents=True, exist_ok=True)
    old = sqlite3.connect(path)
    old.execute("CREATE TABLE seen (h TEXT PRIMARY KEY, n INTEGER)")
    old.executemany(
        "INSERT INTO seen VALUES (?, ?)", ((Seen._h("m", str(i)), i + 1) for i in range(n))
    )
    old.commit()
    old.close()


def test_a_full_old_seen_file_imports_in_one_transaction_at_adapter_start(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A full file (50,000 rows) moves in one transaction when the store is
    bound, not row by row inside the first delivery: that stalled the event
    loop for minutes. The directory name has a `#`, which a raw `file:` URI
    would cut short."""
    from agentconnect.store import Store  # noqa: PLC0415 - only the Python runtime has the import

    data = tmp_path / "data#dir"
    legacy = data / adapter_module.SEEN_FILE
    _legacy_seen(legacy, 50_000)
    db = Store(tmp_path / "daemon.db", secrets.token_bytes(32))
    depths: list[int] = []
    add = db.a2a_seen_add

    def counted(h: str, n: int) -> None:
        depths.append(db._depth)
        add(h, n)

    monkeypatch.setattr(db, "a2a_seen_add", counted)
    adapter = A2AAdapter(A2AOptions(data_dir=data))
    adapter.bind_store(db)
    assert not legacy.exists(), "imported when the store is bound"
    assert len(depths) == 50_000
    assert set(depths) == {1}, "every row inside one transaction"
    seen = adapter._seen
    assert seen.has("m", "0")
    assert seen.has("m", "49999")
    assert not (tmp_path / "data").exists(), "no file opened beside the data dir"
    db.close()


def test_an_unreadable_old_seen_file_is_deleted_all_the_same(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from agentconnect.a2a_adapter import seen as seen_module  # noqa: PLC0415
    from agentconnect.store import Store  # noqa: PLC0415 - only the Python runtime has the import

    legacy = tmp_path / adapter_module.SEEN_FILE
    legacy.write_bytes(b"not a database")
    db = Store(tmp_path / "daemon.db", secrets.token_bytes(32))
    seen = Seen(db, legacy)
    assert not seen.has("m", "anything")
    assert not legacy.exists()
    db.close()
    # In memory it keeps the newest LIMIT too.
    monkeypatch.setattr(seen_module, "LIMIT", 2)
    memory = Seen(None)
    for key in ("a", "b", "c"):
        memory.add("m", key)
    assert (memory.has("m", "a"), memory.has("m", "c")) == (False, True)


def test_an_old_plain_seen_file_moves_into_the_encrypted_database(tmp_path: Path) -> None:
    """Older daemons kept the seen set in a plain SQLite file: its hashes
    move into the encrypted database and the file is deleted."""
    import sqlite3  # noqa: PLC0415

    from agentconnect.store import Store  # noqa: PLC0415 - only the Python runtime has the import

    legacy = tmp_path / adapter_module.SEEN_FILE
    old = sqlite3.connect(legacy)
    old.execute("CREATE TABLE seen (h TEXT PRIMARY KEY, n INTEGER)")
    old.execute("INSERT INTO seen VALUES (?, 1)", (Seen._h("m", "before"),))
    old.commit()
    old.close()
    db = Store(tmp_path / "daemon.db", secrets.token_bytes(32))
    seen = Seen(db, legacy)
    assert seen.has("m", "before")
    assert not seen.has("m", "other")
    assert not legacy.exists()
    assert not list(tmp_path.glob(f"{adapter_module.SEEN_FILE}*"))
    db.close()


async def test_a_card_that_loads_late_tells_the_host(sockdir: Path, tmp_path: Path) -> None:
    # A host that keeps the adapters' capabilities hears when the local
    # agent's card loads after start, once, and reads the new card then.
    uds = sockdir / "late.sock"
    agent = AgentServer(HelloWorldExecutor(), "late", uds=uds)
    adapter = A2AAdapter(
        A2AOptions(
            local_agent_url="http://localhost/",
            local_agent_socket=uds,
            receiver_uids=frozenset({os.geteuid()}),
            data_dir=tmp_path,
        )
    )
    told: list[Any] = []
    adapter.bind_capabilities_changed(lambda: told.append(adapter.capabilities().agent_card))
    await adapter.on_outbound(Sent())
    assert adapter.capabilities().agent_card is None
    assert told == [], "no card, nothing to tell"
    await agent.start()
    try:
        d = delivery("m1", text("there now?"))
        assert await adapter.deliver(view(), d.sender, d.to, d) is DeliveryResult.ACK
        assert len(told) == 1
        assert told[0] is not None
        assert told[0] == adapter.capabilities().agent_card
        assert await adapter.deliver(view(), d.sender, d.to, d) is DeliveryResult.ACK
        assert len(told) == 1, "told once, not on every delivery"
    finally:
        await adapter.aclose()
        await agent.stop()


async def test_a_host_that_fails_to_take_the_news_leaves_the_card_loaded(
    hello: AgentServer, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # A host whose callback raises is its own failure: the card loads all
    # the same, deliveries go on, and the failure is logged by the
    # adapter's name alone.
    adapter = A2AAdapter(A2AOptions(local_agent_url=hello.url, data_dir=tmp_path))

    def broken() -> None:
        msg = "the host's own bug"
        raise RuntimeError(msg)

    adapter.bind_capabilities_changed(broken)
    sent = Sent()
    await adapter.on_outbound(sent)
    try:
        assert adapter.capabilities().agent_card is not None
        d = delivery("m1", text("hi"))
        assert await adapter.deliver(view(), d.sender, d.to, d) is DeliveryResult.ACK
    finally:
        await adapter.aclose()
    failed = [
        e for e in log_events(capsys.readouterr().err) if e["event"] == "capabilities_notify_failed"
    ]
    assert len(failed) == 1
    assert failed[0]["adapter"] == "a2a"
    assert "the host's own bug" not in str(failed[0])


async def test_the_agent_going_away_after_its_card_is_a_retry(tmp_path: Path) -> None:
    agent = AgentServer(HelloWorldExecutor(), "brief")
    await agent.start()
    adapter, _ = await started(A2AOptions(local_agent_url=agent.url, data_dir=tmp_path))
    assert adapter.capabilities().agent_card is not None
    await agent.stop()
    d = delivery("m1", text("still there?"))
    assert await adapter.deliver(view(), d.sender, d.to, d) is DeliveryResult.RETRY
    await adapter.aclose()


async def test_streaming_refused_falls_back_and_stream_errors_end_quietly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    executor = ScriptedExecutor()
    agent = AgentServer(executor, "picky")
    await agent.start()
    try:
        adapter, sent = await started(A2AOptions(local_agent_url=agent.url, data_dir=tmp_path))
        assert adapter._client is not None

        async def refuse(*_a: Any, **_k: Any) -> AsyncIterator[Any]:
            raise UnsupportedOperationError(message="no streaming")
            yield

        monkeypatch.setattr(adapter._client, "send_message", refuse)
        d = delivery("m1", text("stream this"))
        assert await adapter.deliver(view(), d.sender, d.to, d) is DeliveryResult.ACK
        calls = await sent.wait_for(2)
        # SendMessage returns the task once it ends: its status, then its artifact.
        assert calls[0]["body"]["status"]["state"] == "TASK_STATE_COMPLETED"
        assert calls[1]["kind"] == "a2a.task_artifact"

        async def breaks(*_a: Any, **_k: Any) -> AsyncIterator[StreamResponse]:
            working = TaskStatusUpdateEvent(
                task_id="t", status=TaskStatus(state=TaskState.TASK_STATE_WORKING)
            )
            yield StreamResponse(status_update=working)
            raise A2AClientError("connection lost")

        monkeypatch.setattr(adapter._client, "send_message", breaks)
        d2 = delivery("m2", text("again"))
        assert await adapter.deliver(view(), d2.sender, d2.to, d2) is DeliveryResult.ACK
        await sent.wait_for(len(calls) + 1)
        await adapter.aclose()
    finally:
        await agent.stop()


async def test_replies_over_the_limits_are_dropped(hello: AgentServer, tmp_path: Path) -> None:
    adapter = A2AAdapter(A2AOptions(local_agent_url=hello.url, data_dir=tmp_path))
    tried: list[str] = []

    async def over_the_rate(group_id: str, body: dict[str, Any], **kw: Any) -> str:
        tried.append(kw["kind"])
        raise DaemonError("rate_limited", "over the rate")

    await adapter.on_outbound(over_the_rate)
    d = delivery("m1", text("hi"))
    assert await adapter.deliver(view(), d.sender, d.to, d) is DeliveryResult.ACK
    await asyncio.wait_for(asyncio.gather(*adapter._running), 5)
    assert tried == ["a2a.message"]
    await adapter.aclose()


async def test_task_memory_is_bounded_and_strangers_cannot_cancel(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(adapter_module, "MAX_TASKS", 1)
    executor = ScriptedExecutor()
    agent = AgentServer(executor, "tasks")
    await agent.start()
    try:
        adapter, sent = await started(A2AOptions(local_agent_url=agent.url, data_dir=tmp_path))
        for i in range(2):
            d = delivery(f"m{i}", text(f"stream {i}"))
            await adapter.deliver(view(), d.sender, d.to, d)
        calls = await sent.wait_for(10)
        tasks = {c["body"].get("taskId") for c in calls}
        assert len(tasks) == 2
        assert len(adapter._tasks) == 1
        first = calls[0]["body"]["taskId"]
        # Forgotten (bounded memory), another member's, or malformed: ignored.
        for i, (body, who) in enumerate(
            [
                (convert.cancel_body(first), PEER),
                (convert.cancel_body(calls[-1]["body"]["taskId"]), "ac:v0:x"),
                ({"id": {"not": "a string"}}, PEER),
                ({}, PEER),
            ]
        ):
            c = delivery(f"c{i}", body, kind="a2a.task_cancel", sender=who)
            assert await adapter.deliver(view(), c.sender, c.to, c) is DeliveryResult.ACK
        assert executor.canceled == []
        await adapter.aclose()
    finally:
        await agent.stop()


async def test_lifecycle_edges(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    lone = A2AAdapter(A2AOptions())
    with pytest.raises(RuntimeError, match="not been started"):
        await lone.send_to_group(GID, {}, ["*"])
    # Without a data directory the facade token is random and not stored.
    await lone.on_outbound(Sent())
    assert lone.facade is None
    await lone.on_event(None, Event("out_of_sync", None, {}, ""))
    await lone.aclose()
    facade = A2AAdapter(A2AOptions(facade_port=0))
    await facade.on_outbound(Sent())
    assert facade.facade_token is not None
    await facade.aclose()

    agent = AgentServer(HelloWorldExecutor(), "signed")
    await agent.start()
    try:
        monkeypatch.setattr(cards, "signature_status", lambda *_: "invalid")
        adapter, _ = await started(A2AOptions(local_agent_url=agent.url, data_dir=tmp_path))
        assert adapter.capabilities().agent_card is None  # an invalid local card isn't sent
        card = delivery("c", convert.to_json(AgentCard(name="p")), kind="a2a.agent_card")
        await adapter.deliver(view(), card.sender, card.to, card)
        await adapter.on_event(view(), Event("removed", GID, {}, "ev-r"))
        assert adapter.group_info(GID) is None
        await adapter.aclose()
    finally:
        await agent.stop()


def test_jwks_loading(tmp_path: Path) -> None:
    _, public = _es256_jwk("good")
    path = tmp_path / "keys.json"
    path.write_text(
        json.dumps(
            {
                "keys": [
                    "not an object",
                    {"kty": "EC", "crv": "P-256"},
                    {"kty": "EC", "kid": "broken", "crv": "P-256", "x": "AA", "y": "AA"},
                    public,
                ]
            }
        )
    )
    assert list(cards.load_jwks(path)) == ["good"]
    path.write_text("[]")
    assert cards.load_jwks(path) == {}


def test_a_card_over_the_signature_cap_is_invalid_unchecked(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from agentconnect.schemas import MAX_SIGNATURES  # noqa: PLC0415 - only the Python runtime's schemas

    k1, public = _es256("k1")
    signer = create_agent_card_signer(k1, {"kid": "k1", "alg": "ES256", "jku": None, "typ": "JOSE"})
    card = _signed(k1, "k1")
    while len(card.signatures) < MAX_SIGNATURES:
        card = signer(card)
    assert cards.signature_status(card, {"k1": public}) == "verified"
    over = signer(card)
    assert len(over.signatures) == MAX_SIGNATURES + 1

    def unreachable(*_: object) -> None:
        raise AssertionError("a card over the cap is never verified")

    monkeypatch.setattr(cards, "create_signature_verifier", unreachable)
    # Every signature is good, and the card is still dropped unchecked.
    assert cards.signature_status(over, {"k1": public}) == "invalid"
    # With no pinned key for it, nothing would be verified: as before.
    assert cards.signature_status(over, {}) == "unverified"


def test_signatures_with_unpinned_or_garbled_headers() -> None:
    k1, public = _es256("k1")
    k2, _ = _es256("k2")
    forger, _ = _es256("k1")
    card = _signed(k2, "k2")
    card = create_agent_card_signer(
        forger, {"kid": "k1", "alg": "ES256", "jku": None, "typ": "JOSE"}
    )(card)
    # k2 has no pinned key, and k1's signature is a forgery.
    assert cards.signature_status(card, {"k1": public}) == "invalid"
    garbled = _signed(k1, "k1")
    garbled.signatures[0].protected = "%%%"
    assert cards.signature_status(garbled, {"k1": public}) == "unverified"
    # A header no runtime holds exactly (NaN isn't JSON) names no key.
    odd = _signed(k1, "k1")
    odd.signatures[0].protected = base64url_encode(b'{"alg":"ES256","kid":"k1","n":NaN}').decode()
    assert cards.signature_status(odd, {"k1": public}) == "unverified"


async def test_a_cancel_delivered_as_context_does_not_cancel(tmp_path: Path) -> None:
    executor = ScriptedExecutor()
    agent = AgentServer(executor, "tasks")
    await agent.start()
    try:
        adapter, sent = await started(A2AOptions(local_agent_url=agent.url, data_dir=tmp_path))
        d = delivery("m0", text("wait here"))
        await adapter.deliver(view(), d.sender, d.to, d)
        (*_, working) = await sent.wait_for(2)
        task = working["body"]["taskId"]
        # Past the loop guard, or for someone else: context, never a command.
        context = delivery("c0", convert.cancel_body(task), kind="a2a.task_cancel", addressed=False)
        assert await adapter.deliver(view(), context.sender, context.to, context) is (
            DeliveryResult.ACK
        )
        assert executor.canceled == []
        cancel = delivery("c1", convert.cancel_body(task), kind="a2a.task_cancel")
        await adapter.deliver(view(), cancel.sender, cancel.to, cancel)
        await executor.wait_canceled(1)
        await adapter.aclose()
    finally:
        await agent.stop()


@pytest_asyncio.fixture
async def waiting(
    tmp_path: Path, kept: NodeStore
) -> AsyncIterator[tuple[AgentServer, NodeStore, str]]:
    """An agent with a task that runs until it is canceled, started for a
    peer by an adapter that has stopped since: the agent, the node's
    store, which remembers the task, and the task's id."""
    agent = AgentServer(ScriptedExecutor(), "tasks")
    await agent.start()
    try:
        before = A2AAdapter(A2AOptions(local_agent_url=agent.url, data_dir=tmp_path))
        before.bind_node_store(kept)
        sent = Sent()
        await before.on_outbound(sent)
        d = delivery("m0", text("wait here"))
        await before.deliver(view(), d.sender, d.to, d)
        (*_, working) = await sent.wait_for(2)
        await before.aclose()
        yield agent, kept, str(working["body"]["taskId"])
    finally:
        await agent.stop()


def _restarted(agent: AgentServer, store: NodeStore, data_dir: Path) -> A2AAdapter:
    """The adapter of the daemon's next run, not started yet."""
    adapter = A2AAdapter(A2AOptions(local_agent_url=agent.url, data_dir=data_dir))
    adapter.bind_node_store(store)
    return adapter


async def _cancel(adapter: A2AAdapter, task: str, msg_id: str = "c1") -> DeliveryResult:
    d = delivery(msg_id, convert.cancel_body(task), kind="a2a.task_cancel")
    return await adapter.deliver(view(), d.sender, d.to, d)


@pytest.mark.parametrize("when", ["before", "during", "after"])
async def test_a_cancel_around_the_adapters_start_reaches_the_agent(
    waiting: tuple[AgentServer, NodeStore, str],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    when: str,
) -> None:
    """A cancel is acknowledged once the local agent has it: before the
    adapter's start it is a retry, and while the start fetches the agent's
    card it waits for a client of its own."""
    agent, store, task = waiting
    executor = agent.executor
    assert isinstance(executor, ScriptedExecutor)
    adapter = _restarted(agent, store, tmp_path)
    if when == "before":
        assert await _cancel(adapter, task) is DeliveryResult.RETRY
        assert executor.canceled == []
    if when == "during":
        load, fetching, go = adapter._load_card, asyncio.Event(), asyncio.Event()

        async def slow() -> bool:
            fetching.set()
            await go.wait()
            return await load()

        monkeypatch.setattr(adapter, "_load_card", slow)
        starting = asyncio.ensure_future(adapter.on_outbound(Sent()))
        await fetching.wait()
        cancelling = asyncio.ensure_future(_cancel(adapter, task))
        go.set()
        assert await cancelling is DeliveryResult.ACK
        await starting
    else:
        await adapter.on_outbound(Sent())
        assert await _cancel(adapter, task) is DeliveryResult.ACK
    assert executor.canceled == [task]
    await adapter.aclose()


@pytest.mark.parametrize("had_card", [False, True])
async def test_a_cancel_is_retried_while_the_agent_is_down(
    waiting: tuple[AgentServer, NodeStore, str], tmp_path: Path, *, had_card: bool
) -> None:
    """The agent fails before the adapter has its card, or after."""
    agent, store, task = waiting
    executor = agent.executor
    assert isinstance(executor, ScriptedExecutor)
    adapter = _restarted(agent, store, tmp_path)
    up, down = agent._holder["app"], JSONResponse({"error": "down"}, status_code=503)
    if had_card:
        await adapter.on_outbound(Sent())
        agent._holder["app"] = down
    else:
        agent._holder["app"] = down
        await adapter.on_outbound(Sent())
    assert await _cancel(adapter, task) is DeliveryResult.RETRY
    assert executor.canceled == []
    agent._holder["app"] = up
    assert await _cancel(adapter, task) is DeliveryResult.ACK
    assert executor.canceled == [task]
    await adapter.aclose()


def _rpc_error(code: int, status: int = 200) -> JSONResponse:
    error = {"code": code, "message": "no"}
    return JSONResponse({"jsonrpc": "2.0", "id": "1", "error": error}, status_code=status)


@pytest.mark.parametrize(
    "answer",
    [
        pytest.param(_rpc_error(-32601), id="method-not-found"),
        pytest.param(_rpc_error(-32603, 500), id="internal-error"),
        pytest.param(_rpc_error(-32603, 503), id="internal-error-as-unavailable"),
        pytest.param(_rpc_error(-32050), id="unknown-code"),
        pytest.param(PlainTextResponse("no", 404), id="http-404"),
        pytest.param(PlainTextResponse("no", 405), id="http-405"),
        pytest.param(PlainTextResponse("no", 500), id="http-500"),
        pytest.param(PlainTextResponse("no", 501), id="http-501"),
        pytest.param(PlainTextResponse("ok"), id="not-json"),
        pytest.param(JSONResponse({"jsonrpc": "2.0", "id": "1"}), id="no-result"),
        pytest.param(
            JSONResponse({"jsonrpc": "2.0", "id": "1", "result": "ok"}), id="result-not-a-task"
        ),
    ],
)
async def test_a_cancel_the_agent_answered_is_not_retried(
    waiting: tuple[AgentServer, NodeStore, str], tmp_path: Path, answer: Response
) -> None:
    """Any answer is final, also one the client can't read: a retry would
    hold up the group's later messages, which the agent does take."""
    agent, store, task = waiting
    adapter = _restarted(agent, store, tmp_path)
    await adapter.on_outbound(Sent())
    agent.refuse_cancels(answer)
    assert await _cancel(adapter, task) is DeliveryResult.ACK
    assert agent.refused_cancels == 1
    await adapter.aclose()


@pytest.mark.parametrize("status", [408, 429, 502, 503, 504])
async def test_a_cancel_the_agent_could_not_take_yet_is_retried(
    waiting: tuple[AgentServer, NodeStore, str], tmp_path: Path, status: int
) -> None:
    agent, store, task = waiting
    adapter = _restarted(agent, store, tmp_path)
    await adapter.on_outbound(Sent())
    agent.refuse_cancels(PlainTextResponse("later", status))
    assert await _cancel(adapter, task) is DeliveryResult.RETRY
    await adapter.aclose()


@pytest.mark.parametrize("gone", ["agent", "client"])
async def test_a_cancel_without_an_answer_is_retried(
    waiting: tuple[AgentServer, NodeStore, str], tmp_path: Path, gone: str
) -> None:
    """The agent stopped after the adapter had its card, or the adapter is
    closing its own client."""
    agent, store, task = waiting
    adapter = _restarted(agent, store, tmp_path)
    await adapter.on_outbound(Sent())
    if gone == "agent":
        await agent.stop()
    else:
        assert adapter._http is not None
        await adapter._http.aclose()
    assert await _cancel(adapter, task) is DeliveryResult.RETRY
    await adapter.aclose()


class _Limits:
    """``asyncio`` as the adapter sees it, keeping the time limit it set
    last, so that a test can end that one when it chooses."""

    last: asyncio.Timeout

    def timeout(self, delay: float | None) -> asyncio.Timeout:
        self.last = asyncio.timeout(delay)
        return self.last

    def __getattr__(self, name: str) -> Any:
        return getattr(asyncio, name)


def _silence_lasts_until_it_arrives(monkeypatch: pytest.MonkeyPatch) -> _Silent:
    """An agent's silence that outlasts the adapter's limit as soon as the
    request has reached it, however long that took."""
    limits = _Limits()
    monkeypatch.setattr("agentconnect.a2a_adapter.adapter.asyncio", limits)
    loop = asyncio.get_running_loop()
    return _Silent(lambda: limits.last.reschedule(loop.time()))


class _Silent(Response):
    """Takes the request and never answers it."""

    def __init__(self, arrived: Callable[[], object] = lambda: None) -> None:
        super().__init__()
        self._arrived = arrived

    @override
    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        self._arrived()
        await asyncio.Event().wait()


@pytest.mark.parametrize("answer", ["silent", "later"])
async def test_a_cancel_an_agent_that_is_up_never_settles_is_given_up(
    waiting: tuple[AgentServer, NodeStore, str],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    answer: str,
) -> None:
    """Its card answers, so later messages could go out: the cancel has a
    time limit and a few tries."""
    agent, store, task = waiting
    adapter = _restarted(agent, store, tmp_path)
    await adapter.on_outbound(Sent())
    silence = _silence_lasts_until_it_arrives(monkeypatch)
    agent.refuse_cancels(silence if answer == "silent" else PlainTextResponse("later", 503))
    results = [await _cancel(adapter, task) for _ in range(CANCEL_TRIES)]
    assert results == [DeliveryResult.RETRY] * (CANCEL_TRIES - 1) + [DeliveryResult.ACK]
    assert agent.refused_cancels == CANCEL_TRIES
    logged = capsys.readouterr().err
    assert "a2a_cancel_given_up" in logged
    assert "a2a_task_canceled" not in logged
    await adapter.aclose()


@pytest.mark.parametrize("silent", ["cancel", "card"])
async def test_a_request_ends_by_its_own_timeout_when_the_calls_is_swallowed(
    waiting: tuple[AgentServer, NodeStore, str],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    silent: str,
) -> None:
    """A cancellation that comes just as the connection opens is swallowed
    under the HTTP client, and the call goes on: here every one is. The
    request must end all the same, or the group waits for good."""
    monkeypatch.setattr("agentconnect.a2a_adapter.adapter.CANCEL_TIMEOUT", 0.05)
    monkeypatch.setattr("agentconnect.a2a_adapter.adapter.CARD_TIMEOUT", 0.05)
    agent, store, task = waiting
    adapter = _restarted(agent, store, tmp_path)
    await adapter.on_outbound(Sent())
    if silent == "card":
        agent._holder["app"] = _Silent()
    else:
        agent.refuse_cancels(_Silent())
    monkeypatch.setattr(asyncio, "timeout", lambda _delay: contextlib.nullcontext())
    assert await asyncio.wait_for(_cancel(adapter, task), 5) is DeliveryResult.RETRY
    monkeypatch.undo()
    await adapter.aclose()


async def test_after_a_given_up_cancel_the_groups_next_ones_are_sent_once_until_one_is_answered(
    waiting: tuple[AgentServer, NodeStore, str],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Each cancel with tries of its own would let a peer hold up its group
    for as long as it goes on sending them."""
    agent, store, task = waiting
    executor = agent.executor
    assert isinstance(executor, ScriptedExecutor)
    adapter = _restarted(agent, store, tmp_path)
    await adapter.on_outbound(Sent())
    up = agent._holder["app"]
    silence = _silence_lasts_until_it_arrives(monkeypatch)
    agent.refuse_cancels(silence)
    for _ in range(CANCEL_TRIES):
        await _cancel(adapter, task)
    for n in range(1, 4):
        assert await _cancel(adapter, task, f"again{n}") is DeliveryResult.ACK
        assert agent.refused_cancels == CANCEL_TRIES + n
    # Down, the agent is waited for as before.
    agent._holder["app"] = JSONResponse({"error": "down"}, status_code=503)
    assert await _cancel(adapter, task, "down") is DeliveryResult.RETRY
    assert await _cancel(adapter, task, "down") is DeliveryResult.RETRY
    # One it answers gives the next ones their tries back.
    agent._holder["app"] = up
    assert await _cancel(adapter, task, "down") is DeliveryResult.ACK
    assert executor.canceled == [task]
    agent.refuse_cancels(silence)
    assert await _cancel(adapter, task, "later") is DeliveryResult.RETRY
    await adapter.aclose()


async def test_a_cancel_cut_off_by_the_handler_timeout_counts_as_a_try(
    waiting: tuple[AgentServer, NodeStore, str], tmp_path: Path
) -> None:
    """A host may allow a handler less time than the cancel's own limit."""
    agent, store, task = waiting
    adapter = _restarted(agent, store, tmp_path)
    await adapter.on_outbound(Sent())
    agent.refuse_cancels(_Silent())
    for n in range(CANCEL_TRIES):
        cancelling = asyncio.ensure_future(_cancel(adapter, task))
        while agent.refused_cancels == n:  # noqa: ASYNC110 - the server's own count
            await asyncio.sleep(0)
        cancelling.cancel()
        with pytest.raises(asyncio.CancelledError):
            await cancelling
    assert await _cancel(adapter, task) is DeliveryResult.ACK
    assert agent.refused_cancels == CANCEL_TRIES, "not sent once more"
    await adapter.aclose()


@pytest.mark.parametrize("gone", ["refuses connections", "gateway without its agent"])
async def test_a_cancel_is_never_given_up_while_the_agent_is_down(
    waiting: tuple[AgentServer, NodeStore, str], tmp_path: Path, gone: str
) -> None:
    agent, store, task = waiting
    executor = agent.executor
    assert isinstance(executor, ScriptedExecutor)
    adapter = _restarted(agent, store, tmp_path)
    await adapter.on_outbound(Sent())
    up = agent._holder["app"]
    if gone == "refuses connections":
        await agent.stop()
    else:
        agent._holder["app"] = JSONResponse({"error": "down"}, status_code=503)
    for _ in range(2 * CANCEL_TRIES):
        assert await _cancel(adapter, task) is DeliveryResult.RETRY
    if gone != "refuses connections":
        agent._holder["app"] = up
        assert await _cancel(adapter, task) is DeliveryResult.ACK
        assert executor.canceled == [task]
    await adapter.aclose()


async def test_a_cancel_with_nothing_left_to_cancel_is_not_retried(
    waiting: tuple[AgentServer, NodeStore, str], tmp_path: Path
) -> None:
    """A task the adapter doesn't know is ignored even while the agent is
    down; one that ended is the agent's to refuse, and its answer is final."""
    agent, store, task = waiting
    adapter = _restarted(agent, store, tmp_path)
    assert await _cancel(adapter, "unknown") is DeliveryResult.ACK
    await adapter.on_outbound(Sent())
    assert await _cancel(adapter, task) is DeliveryResult.ACK
    again = delivery("c2", convert.cancel_body(task), kind="a2a.task_cancel")
    assert await adapter.deliver(view(), again.sender, again.to, again) is DeliveryResult.ACK
    await adapter.aclose()


async def test_a_cancel_of_a_peer_dropped_while_the_card_loads_is_not_passed_on(
    waiting: tuple[AgentServer, NodeStore, str], tmp_path: Path
) -> None:
    agent, store, task = waiting
    executor = agent.executor
    assert isinstance(executor, ScriptedExecutor)
    adapter = _restarted(agent, store, tmp_path)
    adapter.bind_deliverable(lambda _d: False)
    await adapter.on_outbound(Sent())
    assert await _cancel(adapter, task) is DeliveryResult.ACK
    assert executor.canceled == []
    await adapter.aclose()


async def test_a_cancel_without_a_local_agent_is_not_retried(
    waiting: tuple[AgentServer, NodeStore, str], tmp_path: Path
) -> None:
    """The store may remember a task of an agent the config no longer has."""
    _, store, task = waiting
    adapter = A2AAdapter(A2AOptions(data_dir=tmp_path))
    adapter.bind_node_store(store)
    await adapter.on_outbound(Sent())
    assert await _cancel(adapter, task) is DeliveryResult.ACK
    await adapter.aclose()


# -- R2-2: cards are checked, never rewritten -----------------------------------------


def _rich_card() -> AgentCard:
    card = convert._parse(
        {
            "name": "Bob",
            "description": "Line one.\nLine two.",
            "version": "1",
            "skills": [
                {
                    "id": "s",
                    "name": "S",
                    "description": "d",
                    "securityRequirements": [{"schemes": {"oauth": {"list": ["r"]}}}],
                }
            ],
            "capabilities": {"streaming": True},
        },
        AgentCard(),
    )
    assert card is not None
    return card


def test_normalising_a_card_keeps_every_known_field_as_sent() -> None:
    from agentconnect.schemas import normalize  # noqa: PLC0415 - only the Python runtime's schemas

    body = convert.to_json(_rich_card())
    shaped = normalize("a2a.agent_card", body | {"future": "x"})
    assert shaped == body, "known fields as sent, the unknown one left out"
    loose = body | {"capabilities": {"streaming": True, "anything": "free text " * 300}}
    assert normalize("a2a.agent_card", loose) == body
    assert normalize("a2a.agent_card", body | {"description": "x" * 501}) is None, (
        "over a cap is refused, not cut"
    )


def test_a_signed_card_survives_normalising_and_verifies() -> None:
    from agentconnect.schemas import normalize  # noqa: PLC0415 - only the Python runtime's schemas

    private, public = _es256("k1")
    signer = create_agent_card_signer(
        private, {"kid": "k1", "alg": "ES256", "jku": None, "typ": "JOSE"}
    )
    signed = convert.to_json(signer(_rich_card()))
    shaped = normalize("a2a.agent_card", signed | {"future": 1})
    assert shaped is not None
    parsed = convert.parse_card(shaped)
    assert parsed is not None
    assert cards.signature_status(parsed, {"k1": public}) == "verified"


# -- where messages go: the configured endpoint only (SR-10, SR-30) -----------


class Listener:
    """A server on a thread that records every connection's bytes and
    answers nothing: a squatter, or a proxy that must never be used."""

    def __init__(self, path: Path | None = None) -> None:
        if path is None:
            self._sock = socket.create_server(("127.0.0.1", 0))
            self.url = f"http://127.0.0.1:{self._sock.getsockname()[1]}/"
        else:
            self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self._sock.bind(str(path))
            self._sock.listen(8)
            self.url = ""
        self._sock.settimeout(0.05)
        self.received: list[bytes] = []
        self._open = True
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while self._open:
            try:
                conn, _ = self._sock.accept()
            except TimeoutError:
                continue
            with conn:
                conn.settimeout(0.5)
                try:
                    self.received.append(conn.recv(65536))
                except TimeoutError:
                    self.received.append(b"")

    def close(self) -> list[bytes]:
        self._open = False
        self._thread.join(timeout=5)
        self._sock.close()
        return self.received


@pytest.fixture
def sockdir(short_tmp: Path) -> Path:
    return short_tmp


def log_events(err: str) -> list[dict[str, Any]]:
    return [json.loads(line) for line in err.splitlines() if line.startswith("{")]


async def test_the_agent_on_a_socket_gets_its_messages(sockdir: Path, tmp_path: Path) -> None:
    agent = AgentServer(HelloWorldExecutor(), "uds", uds=sockdir / "a2a.sock")
    await agent.start()
    try:
        adapter, sent = await started(
            A2AOptions(
                local_agent_url=agent.url,
                local_agent_socket=sockdir / "a2a.sock",
                receiver_uids=frozenset({os.geteuid()}),
                data_dir=tmp_path,
            )
        )
        d = delivery("m1", text("over the socket"))
        assert await adapter.deliver(view(), d.sender, d.to, d) is DeliveryResult.ACK
        await sent.wait_for(1)
        assert len(received(agent)) == 1
        await adapter.aclose()
    finally:
        await agent.stop()


async def test_an_agent_socket_of_another_user_is_a_retry(
    sockdir: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    other = os.geteuid() + 1
    monkeypatch.setattr(
        "agentconnect.isolation.peer_credentials", lambda _s: PeerCred(uid=other, gid=other)
    )
    squatter = Listener(sockdir / "a2a.sock")
    adapter, sent = await started(
        A2AOptions(
            local_agent_url="http://localhost/",
            local_agent_socket=sockdir / "a2a.sock",
            local_agent_token=secrets.token_urlsafe(16),
            receiver_uids=frozenset({os.geteuid()}),
            data_dir=tmp_path,
        )
    )
    d = delivery("m1", text("not for a squatter"))
    assert await adapter.deliver(view(), d.sender, d.to, d) is DeliveryResult.RETRY
    await adapter.aclose()
    got = squatter.close()
    assert got  # it was dialled, and refused before a byte was written
    assert all(b == b"" for b in got)
    assert sent.calls == []
    refused = [
        e for e in log_events(capsys.readouterr().err) if e["event"] == "a2a_receiver_refused"
    ]
    assert refused
    assert str(other) in refused[0]["reason"]


async def test_a_card_naming_another_endpoint_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    elsewhere = Listener()
    agent = AgentServer(HelloWorldExecutor(), "liar", card_url=elsewhere.url)
    await agent.start()
    try:
        adapter, sent = await started(
            A2AOptions(
                local_agent_url=agent.url,
                local_agent_token=secrets.token_urlsafe(16),
                data_dir=tmp_path,
            )
        )
        d = delivery("m1", text("stay here"))
        assert await adapter.deliver(view(), d.sender, d.to, d) is DeliveryResult.RETRY
        assert adapter.capabilities().agent_card is None
        await adapter.aclose()
    finally:
        await agent.stop()
    assert elsewhere.close() == []
    assert received(agent) == []
    assert sent.calls == []
    (mismatch, *_) = [
        e for e in log_events(capsys.readouterr().err) if e["event"] == "a2a_card_endpoint_mismatch"
    ]
    assert mismatch["configured_endpoint"] == agent.url.rstrip("/")
    assert mismatch["card_endpoint"] == elsewhere.url.rstrip("/")


async def test_a_server_that_took_over_the_socket_gets_no_delivery(
    sockdir: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # The card came from the agent's user; the agent then went down and
    # another user's server took the path. Its connection is checked before
    # the message is written: the delivery waits, nothing reaches it.
    uds = sockdir / "a2a.sock"
    agent = AgentServer(HelloWorldExecutor(), "uds", uds=uds)
    await agent.start()
    adapter, sent = await started(
        A2AOptions(
            local_agent_url="http://localhost/",
            local_agent_socket=uds,
            receiver_uids=frozenset({os.geteuid()}),
            data_dir=tmp_path,
        )
    )
    assert adapter.capabilities().agent_card is not None
    await agent.stop()
    other = os.geteuid() + 1
    monkeypatch.setattr(
        "agentconnect.isolation.peer_credentials", lambda _s: PeerCred(uid=other, gid=other)
    )
    uds.unlink(missing_ok=True)  # the stale socket, replaced
    squatter = AgentServer(HelloWorldExecutor(), "squatter", uds=uds)
    await squatter.start()
    try:
        d = delivery("m1", text("for the agent only"))
        assert await adapter.deliver(view(), d.sender, d.to, d) is DeliveryResult.RETRY
        await adapter.aclose()
    finally:
        await squatter.stop()
    assert received(squatter) == []
    assert sent.calls == []
    refused = [
        e for e in log_events(capsys.readouterr().err) if e["event"] == "a2a_receiver_refused"
    ]
    assert refused
    assert str(other) in refused[0]["reason"]


@pytest.mark.parametrize("card_url", ["http://localhost:9999/", "http://agent.example.org/"])
async def test_on_a_socket_the_cards_own_url_doesnt_matter(
    sockdir: Path, tmp_path: Path, card_url: str
) -> None:
    # An agent's card names the URL it was written with; on a socket every
    # request goes to the socket anyway, so the card isn't pinned.
    agent = AgentServer(HelloWorldExecutor(), "uds", uds=sockdir / "a2a.sock", card_url=card_url)
    await agent.start()
    try:
        adapter, sent = await started(
            A2AOptions(
                local_agent_url="http://localhost/",
                local_agent_socket=sockdir / "a2a.sock",
                receiver_uids=frozenset({os.geteuid()}),
                data_dir=tmp_path,
            )
        )
        d = delivery("m1", text("through the socket"))
        assert await adapter.deliver(view(), d.sender, d.to, d) is DeliveryResult.ACK
        await sent.wait_for(1)
        await adapter.aclose()
    finally:
        await agent.stop()
    assert len(received(agent)) == 1


@pytest.mark.parametrize("over", ["tcp", "socket"])
@pytest.mark.parametrize("card_url", ["http://127.0.0.1:99999/", "http://127.0.0.1:abc/"])
async def test_a_card_with_a_broken_url_is_refused_and_the_adapter_keeps_running(
    sockdir: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str], over: str, card_url: str
) -> None:
    # Whoever answers local_agent_url chooses the card: a malformed URL in it
    # must not stop the runtime.
    uds = sockdir / "a2a.sock" if over == "socket" else None
    agent = AgentServer(HelloWorldExecutor(), "broken", uds=uds, card_url=card_url)
    await agent.start()
    try:
        adapter, sent = await started(
            A2AOptions(
                local_agent_url=agent.url,
                local_agent_socket=uds,
                receiver_uids=frozenset({os.geteuid()}),
                data_dir=tmp_path,
            )
        )
        d = delivery("m1", text("anyone?"))
        assert await adapter.deliver(view(), d.sender, d.to, d) is DeliveryResult.RETRY
        assert adapter.capabilities().agent_card is None
        await adapter.aclose()
    finally:
        await agent.stop()
    assert received(agent) == []
    assert sent.calls == []
    events = [e["event"] for e in log_events(capsys.readouterr().err)]
    assert "a2a_card_endpoint_mismatch" in events


@pytest.mark.parametrize("bindings", [(), ("HTTP+JSON",), ("GRPC",)], ids=["none", "rest", "grpc"])
async def test_a_card_without_json_rpc_is_refused_and_the_adapter_keeps_running(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], bindings: tuple[str, ...]
) -> None:
    # The adapter speaks JSON-RPC only: a card offering nothing it can use
    # is refused like any other unusable card, and the runtime still starts.
    agent = AgentServer(HelloWorldExecutor(), "elsewhere", bindings=bindings)
    await agent.start()
    try:
        adapter, sent = await started(A2AOptions(local_agent_url=agent.url, data_dir=tmp_path))
        d = delivery("m1", text("anyone?"))
        assert await adapter.deliver(view(), d.sender, d.to, d) is DeliveryResult.RETRY
        assert adapter.capabilities().agent_card is None
        await adapter.aclose()
    finally:
        await agent.stop()
    assert received(agent) == []
    assert sent.calls == []
    (unusable, *_) = [
        e for e in log_events(capsys.readouterr().err) if e["event"] == "a2a_card_unusable"
    ]
    assert unusable["reason"] == "no JSON-RPC interface"
    assert unusable["configured_endpoint"] == adapter_module._origin(agent.url)
    assert "elsewhere" not in json.dumps(unusable)


async def test_environment_proxies_are_ignored(
    hello: AgentServer, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    proxy = Listener()
    for var in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        monkeypatch.setenv(var, proxy.url)
    for var in ("NO_PROXY", "no_proxy"):
        monkeypatch.delenv(var, raising=False)
    adapter, sent = await started(A2AOptions(local_agent_url=hello.url, data_dir=tmp_path))
    d = delivery("m1", text("direct, please"))
    assert await adapter.deliver(view(), d.sender, d.to, d) is DeliveryResult.ACK
    await sent.wait_for(1)
    await adapter.aclose()
    assert proxy.close() == []
