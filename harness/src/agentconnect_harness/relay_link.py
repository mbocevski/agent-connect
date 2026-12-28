"""One frame to the relay over a connection of the test's own, for what a
node's local API doesn't offer: a frame from a mailbox that no node runs, or
one that a well-behaved node wouldn't send."""

from __future__ import annotations

import base64
import json
from typing import Any

from websockets.asyncio.client import connect

import agentconnect_core as ac
from agentconnect_harness.relay import RelayProcess
from agentconnect_harness.waits import limit_running

# Real seconds the relay may take to connect and answer.
ANSWER_WITHIN = 10.0


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


async def relay_request(
    relay: RelayProcess, instance: ac.Instance, frame: dict[str, Any]
) -> dict[str, Any]:
    """Send ``frame`` as ``instance`` (SPEC 8.2) and return the relay's
    ``accepted`` or ``error`` for its ``msg_id``. What the relay delivers to
    the mailbox meanwhile is left unacknowledged, so it stays queued there."""
    msg_id = (frame.get("env") or frame)["msg_id"]
    async with (
        limit_running(ANSWER_WITHIN),
        connect(f"{relay.ws_url}/v0/ws", compression=None, proxy=None) as ws,
    ):
        nonce = json.loads(await ws.recv())["nonce"]
        sig = instance.sign_relay_challenge(
            base64.urlsafe_b64decode(nonce + "=" * (-len(nonce) % 4)), relay.host
        )
        auth = {"t": "auth", "sig_key": _b64(instance.public_key), "sig": _b64(sig)}
        await ws.send(json.dumps(auth))
        ready = json.loads(await ws.recv())
        if ready.get("t") != "ready":
            msg = f"the relay refused the connection: {ready.get('code')}"
            raise ConnectionError(msg)
        await ws.send(json.dumps(frame))
        while True:
            answer = json.loads(await ws.recv())
            if answer.get("t") in ("accepted", "error") and answer.get("msg_id") == msg_id:
                return answer
