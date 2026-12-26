"""What the relay can read of a join by link (SPEC §6.1): everything the joiner
and the inviter send, from the request to the first messages, searched for the
joiner's name and identity key. A link without ``j=1`` is the control: its
request shows both, so the search finds what is there."""

from __future__ import annotations

import contextlib
import json
from collections.abc import Awaitable, Callable, Iterator
from typing import Any

import pytest

from agentconnect_harness.cluster import Cluster, Node, advance_until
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
        with contextlib.suppress(ValueError):
            raw = unb64(value)
            yield raw
            inner = json.loads(raw)
            if isinstance(inner, dict):
                yield from _texts(inner)


def _shows(value: Any, secret: bytes) -> bool:
    """Whether ``value`` shows ``secret``: as it is, or as base64url at any
    offset."""
    parts = [secret[skip:] for skip in range(3)]
    needles = [secret, *(b64(p[: len(p) // 3 * 3]).encode() for p in parts)]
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
    for what, secret in _secrets(b).items():
        shown = [f for f in from_a + from_b if _shows(f, secret)]
        assert shown == ([] if seals else joins), what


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
