"""The relay link: which relays are reached without a proxy, and how it treats a
challenge or a silence it can't use."""

from __future__ import annotations

import asyncio
import json
import random
from typing import Any, cast

import pytest

import agentconnect_core as ac
from agentconnect import relay
from agentconnect.clock import FakeClock
from agentconnect.relay import NotConnectedError, RelayLink, b64, on_loopback


@pytest.mark.parametrize(
    "url",
    [
        "ws://localhost:8080",
        "http://127.0.0.1",
        "ws://127.8.9.10:1",
        "http://[::1]:8080/v0",
        # IPv4-mapped loopback, on every interpreter (CPython 3.12.3 says
        # no by itself).
        "wss://[::ffff:127.0.0.1]",
        "ws://[::ffff:7f08:90a]:1",
    ],
)
def test_this_host_is_reached_directly(url: str) -> None:
    assert on_loopback(url)


@pytest.mark.parametrize(
    "url",
    [
        "wss://relay.example.org",
        "ws://localhost.example.org",
        "ws://192.0.2.7:8080",
        "ws://[2001:db8::1]",
        "ws://[::ffff:192.0.2.7]",
        "ws://[::127.0.0.1]",  # IPv4-compatible, not mapped: not this host
        "ws://[::1",  # not a URL
        "relay.example.org",  # no host to read
        "",
    ],
)
def test_anything_else_keeps_the_proxy_from_the_environment(url: str) -> None:
    assert not on_loopback(url)


async def ignore(_frame: dict[str, Any]) -> None:
    return


def link(rng: random.Random) -> RelayLink:
    identity = ac.Identity._generate_for_testing(rng.getrandbits(64))
    instance = identity._create_instance_for_testing(seed=rng.getrandbits(64))
    return RelayLink("ws://127.0.0.1:1", "relay.test", instance, FakeClock(), ignore)


class Socket:
    """Hands out the frames it was given and records what is sent."""

    def __init__(self, *frames: object) -> None:
        self.frames = [json.dumps(f) for f in frames]
        self.sent: list[str] = []

    async def recv(self) -> str:
        return self.frames.pop(0)

    async def send(self, data: str) -> None:
        self.sent.append(data)


@pytest.mark.parametrize(
    ("challenge", "why"),
    [
        (["challenge"], "expected a challenge"),
        ({"t": "ready"}, "expected a challenge"),
        ({"t": "challenge"}, "without a nonce"),
        ({"t": "challenge", "nonce": 7}, "without a nonce"),
        ({"t": "challenge", "nonce": "é"}, "not base64url"),
        ({"t": "challenge", "nonce": b64(bytes(16))}, "not 32 bytes"),
    ],
)
async def test_a_challenge_it_cant_use_is_never_signed(
    rng: random.Random, challenge: object, why: str
) -> None:
    socket = Socket(challenge)
    with pytest.raises(ValueError, match=why):
        await link(rng)._authenticate(cast("Any", socket))
    assert socket.sent == []


async def test_a_request_the_relay_never_answers_reads_as_not_connected(
    rng: random.Random, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The caller resends after reconnecting, so the wait must leave no trace."""
    waiting = link(rng)
    socket = Socket()
    waiting._ws = cast("Any", socket)
    monkeypatch.setattr(relay, "REQUEST_TIMEOUT", 0)
    sent: list[bool] = []
    with pytest.raises(NotConnectedError, match="no reply from relay"):
        await asyncio.wait_for(
            waiting.request({"t": "send", "msg_id": "m1"}, "m1", on_sent=lambda: sent.append(True)),
            5,
        )
    assert (len(socket.sent), sent, waiting._pending) == (1, [True], {})
