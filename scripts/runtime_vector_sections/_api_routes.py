"""What the Python's local API answers a route's requests, for the files of
the route groups bound on the Rust node (``runtime-api-routes-*.json``,
replayed by ``runtime/tests/api_routes_vectors.rs``). A helper of their
sections, not a section: its name starts with ``_``.

One run opens the real Python runtime on a copy of the data-directory
fixture (``testdata/data-dir``), with its seed, a fake clock at ``START``
and no relay, writes the setup's rows, then asks the runtime's
``ApiServer`` each case in order, on one store: the route, admission, the
body and the handler, as ``_request`` answers them past the reading of the
request. The tokens are the runtime's own and the vectors keep their kinds
only (``none``, ``other``, ``agent``, ``human``, ``restricted``); the
separate-OS-user gate's verdicts are a stand-in's, set per case.

A case's ``kind``:

- ``same``: the Rust node answers the same status and the same bytes of
  JSON.
- ``rust_differs``: a deliberate difference, the Rust answer in ``rust``
  (an integer past an ``i64``, which the Python takes and its store can't
  bind: a 500 there, a 400 on the node).
- ``not_ported``: the Python serves it, the node doesn't yet (a seam, or
  the event stream): it answers ``501 not_ported``, and the case turns
  ``same`` with the port that serves it.

A case's ``drawn`` names the answer's keys whose values are fresh random
draws (a message's ``msg_id``), which no two runs share: the recorded
answer holds ``DRAWN`` there (an answer without them, a refusal, is kept
whole), and the replay puts it in the node's answer at the same keys, once
it has checked each is a 16-byte id in base64url.

``matrix`` gives a route its admission cases, which every bound route has:
no token, another, the agent's, the human's (also from a user the gate
refuses it from), and the restricted tier's on its socket (also from a user
the gate refuses it from), on the main socket, and the agent's on the
restricted socket.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import secrets
import shutil
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from agentconnect.clock import FakeClock
from agentconnect.config import Config
from agentconnect.deliveries import DeliveryQueue
from agentconnect.identity import Seeded
from agentconnect.isolation import PeerGate
from agentconnect.keystore import FileKeystore
from agentconnect.runtime import Runtime
from agentconnect.runtime.api import ApiServer, Connection, DeliveryPoll
from agentconnect.runtime.engine import Options
from agentconnect.runtime.errors import error_reply
from agentconnect.tokens import (
    API_TOKEN_FILE,
    HUMAN_TOKEN_FILE,
    RESTRICTED_TOKEN_FILE,
    load_token,
)

START = 1_735_689_600
RELAY_URL = "ws://127.0.0.1:1"
RELAY_HOST = "127.0.0.1:1"

SAME = "same"
RUST_DIFFERS = "rust_differs"
NOT_PORTED = "not_ported"
DRAWN = "<drawn>"


def case(  # noqa: PLR0913 - a request's every part, named
    name: str,
    method: str,
    target: str,
    who: str = "agent",
    *,
    socket: str = "main",
    human_allowed: bool = True,
    restricted_allowed: bool = True,
    body: str = "",
    accept: str = "",
    kind: str = SAME,
    rust: dict[str, Any] | None = None,
    drawn: tuple[str, ...] = (),
) -> dict[str, Any]:
    """A request: its route's method and target, the kind of token it
    presents (``who``), the socket it comes on and the gate's verdicts, its body and
    its ``Accept``."""
    out: dict[str, Any] = {
        "name": name,
        "method": method,
        "target": target,
        "who": who,
        "socket": socket,
        "human_allowed": human_allowed,
        "restricted_allowed": restricted_allowed,
        "body": body,
        "accept": accept,
        "kind": kind,
    }
    if rust is not None:
        out["rust"] = rust
    if drawn:
        out["drawn"] = list(drawn)
    return out


def matrix(name: str, method: str, target: str, body: str = "") -> list[dict[str, Any]]:
    """The admission cases every bound route has, each with ``body``: one a
    route refuses past admission keeps a route that would reach for the
    relay from doing so."""
    return [
        case(f"{name}/no_token", method, target, "none", body=body),
        case(f"{name}/other_token", method, target, "other", body=body),
        case(f"{name}/agent", method, target, "agent", body=body),
        case(f"{name}/human", method, target, "human", body=body),
        case(f"{name}/human_refused", method, target, "human", human_allowed=False, body=body),
        case(f"{name}/restricted", method, target, "restricted", socket="restricted", body=body),
        case(
            f"{name}/restricted_refused",
            method,
            target,
            "restricted",
            socket="restricted",
            restricted_allowed=False,
            body=body,
        ),
        case(f"{name}/restricted_on_main", method, target, "restricted", body=body),
        case(
            f"{name}/agent_on_restricted", method, target, "agent", socket="restricted", body=body
        ),
    ]


class _Gate:
    """The separate-OS-user gate's verdicts, as a case sets them."""

    def __init__(self) -> None:
        self.human = True
        self.restricted = True

    def human_allowed(self) -> bool:
        return self.human

    def restricted_allowed(self) -> bool:
        return self.restricted

    @staticmethod
    def peer_uid() -> int | None:
        return None


async def _answer(server: ApiServer, c: dict[str, Any], tokens: dict[str, str]) -> tuple[int, Any]:
    """What ``_request`` answers, past reading the request."""
    headers = {}
    if c["who"] != "none":
        headers["authorization"] = f"Bearer {tokens[c['who']]}"
    if c["accept"]:
        headers["accept"] = c["accept"]
    conn = Connection(restricted=c["socket"] == "restricted")
    try:
        route, args = server._route(c["method"], c["target"], headers, conn)
        status, payload = await server._run(route, args, c["body"].encode())
        if isinstance(payload, DeliveryPoll):
            # A long poll, as the server runs it: its client stays (a reader
            # never fed), and no case waits.
            payload = await payload.run(asyncio.StreamReader())
        return status, payload
    except ValueError:
        return 400, {"code": "bad_request", "message": "malformed request"}
    except Exception as e:
        reply = error_reply(e)
        if reply is None:
            return 500, {"code": "internal", "message": "internal error"}
        status, code, message = reply
        return status, {"code": code, "message": message}
    finally:
        server._agent_requests = server._human_requests = server._restricted_requests = 0


class _Adapter:
    """An adapter of the runtime's, by its name only: no route here hands it
    anything."""

    def __init__(self, name: str, restricted: bool) -> None:
        self.name, self.restricted = name, restricted


async def _run(  # noqa: PLR0913 - the file's every setting, named
    root: Path,
    setup: list[list[Any]],
    cases: list[dict[str, Any]],
    adapters: list[tuple[str, bool]],
    *,
    rules_active: bool,
    delivery_queue: bool,
) -> list[str]:
    seed = json.loads((root / "testdata" / "data-dir.json").read_text())["seed"]
    with tempfile.TemporaryDirectory() as tmp:
        data = Path(tmp) / "data"
        shutil.copytree(root / "testdata" / "data-dir", data)
        keystore = FileKeystore(Path(tmp) / "keys")
        keystore.put("db_key", hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest())
        config = Config(
            relay_url=RELAY_URL,
            relay_host=RELAY_HOST,
            data_dir=data,
            keystore="file",
            api_socket=Path(tmp) / "s.sock",
        )
        clock = FakeClock(datetime.fromtimestamp(START, UTC))
        named: list[Any] = [_Adapter(n, r) for n, r in adapters]
        queue = DeliveryQueue(clock) if delivery_queue else None
        if queue is not None:
            named.append(queue)
        rt = Runtime(
            config,
            adapters=named,
            clock=clock,
            keystore=keystore,
            options=Options(testing=Seeded(seed)),
            serve_api=False,
        )
        engine = rt._engine
        if queue is not None:
            # As the runtime's start binds it; this runtime isn't started.
            queue.bind_store(engine.store)
        if rules_active:
            # Standing rules count, as the separate-OS-user mode's start-up
            # check finds them with a config file root owns.
            engine.rules.gate = PeerGate(enabled=True, config_locked=True)
        with engine.store.tx():
            for q, params in setup:
                engine.store._db.execute(q, params)
        gate = _Gate()
        server = ApiServer(engine, gate, rt.agent)  # ty: ignore[invalid-argument-type]
        tokens = {
            "agent": load_token(data / API_TOKEN_FILE),
            "human": load_token(data / HUMAN_TOKEN_FILE),
            "restricted": load_token(data / RESTRICTED_TOKEN_FILE),
            # A token of this run only, none of the three.
            "other": secrets.token_urlsafe(32),
        }
        for c in cases:
            gate.human, gate.restricted = c["human_allowed"], c["restricted_allowed"]
            status, payload = await _answer(server, c, tokens)
            for key in c.get("drawn", []):
                if isinstance(payload, dict) and isinstance(payload.get(key), str):
                    payload[key] = DRAWN
            c["answer"] = {"status": status, "body": json.dumps(payload)}
        await rt.stop(flush=0)
        return list(config.adapter_names)


def record(  # noqa: PLR0913 - the file's every setting, named
    root: Path,
    about: str,
    setup: list[list[Any]],
    cases: list[dict[str, Any]],
    adapters: list[tuple[str, bool]] | None = None,
    *,
    rules_active: bool = False,
    delivery_queue: bool = False,
) -> dict[str, Any]:
    """The file: the runtime's adapters (each name, and whether it is a
    restricted tier's endpoint) and the config's, whether standing rules
    count, whether the delivery queue is an adapter (``mcp``, the
    deliveries routes'), the setup's rows, then each case with what the
    Python answered."""
    names = [c["name"] for c in cases]
    if len(set(names)) != len(names):
        raise RuntimeError("two cases share a name")
    adapters = adapters or []
    config_adapters = asyncio.run(
        _run(
            root,
            setup,
            cases,
            adapters,
            rules_active=rules_active,
            delivery_queue=delivery_queue,
        )
    )
    return {
        "about": about,
        "start": START,
        "relay_url": RELAY_URL,
        "relay_host": RELAY_HOST,
        "adapters": [{"name": n, "restricted": r} for n, r in adapters],
        "config_adapters": config_adapters,
        "rules_active": rules_active,
        "delivery_queue": delivery_queue,
        "setup": setup,
        "cases": cases,
    }
