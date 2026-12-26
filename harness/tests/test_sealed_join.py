"""What the relay can read of a join by link (SPEC §6.1): everything the joiner
and the inviter send, from the invite's lookup to the first messages: the
frames, the connections' own requests and the HTTP calls, each with its path,
headers and body. It is searched for the joiner's name and identity key. A link
without ``j=1`` is the control: its request shows both, so the search finds what
is there."""

from __future__ import annotations

import contextlib
import json
from base64 import b64encode, urlsafe_b64encode
from collections.abc import Awaitable, Callable, Iterator
from typing import Any
from urllib.parse import quote, unquote

import pytest

from agentconnect_harness.cluster import Cluster, Node, advance_until
from agentconnect_harness.proxy import RestProxy
from agentconnect_harness.wire import b64, unb64

pytestmark = pytest.mark.hosts("rust")

Advance = Callable[[float], Awaitable[None]]
Frame = dict[str, Any]
NAME = "Quill of the north desk"


def _texts(value: Any) -> Iterator[bytes]:
    """Every string in ``value``, also inside base64url and the JSON in it."""
    if isinstance(value, dict):
        yield from _texts([*value.keys(), *value.values()])
    elif isinstance(value, list):
        for item in value:
            yield from _texts(item)
    elif isinstance(value, str) and value:
        yield value.encode()
        yield unquote(value).encode()
        with contextlib.suppress(ValueError):
            whole = json.loads(value)
            if isinstance(whole, dict):
                yield from _texts(whole)
        with contextlib.suppress(ValueError):
            raw = unb64(value)
            yield raw
            inner = json.loads(raw)
            if isinstance(inner, dict):
                yield from _texts(inner)


def _shows(value: Any, secret: bytes) -> bool:
    """Whether ``value`` shows ``secret``: as it is, as hex, or as base64 of
    either alphabet at any offset."""
    needles = [secret, secret.hex().encode(), secret.hex().upper().encode()]
    for skip in range(3):
        part = secret[skip:][: (len(secret) - skip) // 3 * 3]
        needles += [b64encode(part), urlsafe_b64encode(part)]
    return any(needle in text for text in _texts(value) for needle in needles)


def _record(node: Node, lose_joins: int = 0) -> list[Frame]:
    """Every frame the node sends from now on. The relay never gets, or
    answers, the first ``lose_joins`` join requests."""
    sent: list[Frame] = []
    lost = 0

    def watch(frame: Frame) -> list[Frame]:
        nonlocal lost
        sent.append(frame)
        if frame.get("t") == "join" and lost < lose_joins:
            lost += 1
            return []
        return [frame]

    node.proxy.client_filters.append(watch)
    return sent


def _joins(sent: list[Frame]) -> list[Frame]:
    return [f for f in sent if f.get("t") == "join"]


def _secrets(node: Node) -> dict[str, bytes]:
    return {"name": NAME.encode(), "identity": unb64(node.me.removeprefix("ac:v0:"))}


@pytest.mark.parametrize("seals", [True, False], ids=["sealed", "readable"])
async def test_what_a_whole_join_shows_the_relay(
    cluster: Cluster, advance: Advance, seals: bool
) -> None:
    rest = RestProxy(cluster.relay.port)
    await rest.start()
    cluster.rest_url = rest.url
    a = await cluster.node("a")
    b = await cluster.node("b")
    gid = await a.create_group("Ops")
    await a.idle()
    url = (await a.create_invite(gid))["url"]
    assert "&j=1&" in url
    from_a, from_b = _record(a), _record(b, lose_joins=2)
    await b.accept_invite(url if seals else url.replace("&j=1", ""), NAME)
    # Sent again after a restart and after a new connection: the same bytes.
    await b.wait(lambda: len(_joins(from_b)) == 1)
    await b.restart()
    await b.wait(lambda: len(_joins(from_b)) == 2)
    await b.proxy.cut()
    b.proxy.heal()
    await advance_until(advance, 1, lambda: b.has_group(gid))
    joins = _joins(from_b)
    assert len(joins) >= 3
    assert all(j["env"] == joins[0]["env"] for j in joins)
    await cluster.settle(gid, a.epoch(gid))
    for sender, receiver in ((a, b), (b, a)):
        msg_id = await sender.send(gid, {"text": "hello"})
        await receiver.wait(
            lambda r=receiver, m=msg_id: any(d.msg_id == m for d in r.adapter.deliveries)
        )
    await a.idle()
    await b.idle()
    kinds = {f["env"]["kind"] for f in from_a + from_b if "env" in f}
    assert {"join_request", "commit", "welcome_wrapped", "application"} <= kinds
    assert NAME in json.dumps(a.group_info(gid), ensure_ascii=False)
    # The invite made, looked up and used up, and every connection of both.
    calls = {(r["method"], r["path"].rpartition("/")[0]) for r in rest.requests}
    assert {("POST", "/v0"), ("GET", "/v0/invites")} <= calls
    assert len(b.proxy.handshakes) >= 3
    sent = from_a + from_b + rest.requests + a.proxy.handshakes + b.proxy.handshakes
    for what, secret in _secrets(b).items():
        shown = [f for f in sent if _shows(f, secret)]
        assert shown == ([] if seals else joins), what
    # The search reads a call's path, headers and body, in each encoding.
    secret = _secrets(b)["identity"]
    plain = b64encode(b"x" + secret).decode()
    for text in (b64(secret), plain, secret.hex(), secret.hex().upper()):
        for shows in ({"path": f"/v0?x={quote(text, safe='')}"}, {"headers": [text]}):
            assert _shows({**rest.requests[0], **shows}, secret)
        assert _shows({**rest.requests[0], "body": json.dumps({"x": [text]})}, secret)
    await rest.stop()


@pytest.mark.parametrize("code", ["bad_request", "invite_not_open", "internal"])
async def test_a_refusal_never_brings_the_readable_form(cluster: Cluster, code: str) -> None:
    a = await cluster.node("a")
    b = await cluster.node("b")
    gid = await a.create_group("Ops")
    await a.idle()
    sent = _record(b)
    b.proxy.fail_next("join", code, detail="send it readable, without j")
    await b.accept_invite((await a.create_invite(gid))["url"], NAME)
    await b.wait(lambda: bool(_joins(sent)))
    await b.restart()
    await b.idle()
    joins = _joins(sent)
    assert joins
    for what, secret in _secrets(b).items():
        assert not [f for f in sent if _shows(f, secret)], what
