"""The ``browser`` host's node: the runtime as WebAssembly in a Node process of
its own (``runtime-wasm/tests/member.mjs``), as a browser member runs it but on
a storage without OPFS (harness/CONTRACT.md).

The process serves the node's routes on a Unix socket and answers them through
the handles a browser application has, so what
:class:`~agentconnect_harness.rust_node.RustNode` does over the local API works
here too, as far as a browser member may do it.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import secrets
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, override

import agentconnect.runtime  # noqa: F401 - before the adapters' module: they import each other
from agentconnect_harness.binaries import REPO
from agentconnect_harness.rust_node import OK, RustNode, _wait, delivery_of
from agentconnect_harness.waits import limited

#: The directory of runtime-wasm's bindings for Node, built with the
#: ``testing`` feature: ``scripts/wasm.sh`` builds them and sets it.
BINDINGS = "AC_WASM_TEST_BINDINGS"

DRIVER = REPO / "runtime-wasm" / "tests" / "member.mjs"

#: What a take from the delivery queue waits, on the node's clock: it ends
#: with a message, a stop, or a scenario that moves the clock so far.
TAKE_WAIT = 60

NOT_ALL = "a browser member doesn't show its person all events: use human_events, by kind"

#: The most events one read gives.
PAGE = 200


def bindings() -> Path | None:
    """Where the bindings are, if they were built."""
    given = os.environ.get(BINDINGS)
    return None if given is None else Path(given)


@dataclass
class BrowserNode(RustNode):
    """A browser member, in a cluster. ``tables`` holds only the settings it
    has."""

    host: str = "browser"
    _tokens: dict[str, str] = field(
        default_factory=lambda: {s: secrets.token_urlsafe() for s in ("agent", "human")},
        repr=False,
    )
    _process: asyncio.subprocess.Process | None = field(default=None, repr=False)
    _up: bool = False
    _asked: int = 0
    _identity: str = ""
    # The kinds a browser member shows its person, of those only a person sees.
    _persons_events: frozenset[str] = frozenset()

    @override
    async def start(self, *, offline: bool = False) -> None:
        """Open the member, or open the stopped one again on the keys and the
        databases it left: its process lives until :meth:`close`."""
        seed = str(self.seed + self.starts)
        if self._process is None:
            await self._spawn(seed)
        else:
            await self._ask("start", seed=seed, now=self._now())
        self._up = True
        self.starts += 1
        self._identity = str((await self.status())["identity"])
        self._recording = asyncio.ensure_future(self._take())
        if not offline:
            await self.connected()

    def _now(self) -> float:
        """The time the member opens at, in Unix ms."""
        return (self.clock.now().timestamp() + self.ahead) * 1000

    async def _spawn(self, seed: str) -> None:
        where = bindings()
        if where is None:
            msg = f"{BINDINGS} isn't set: run `just wasm`"
            raise RuntimeError(msg)
        self._process = await asyncio.create_subprocess_exec(
            "node",
            str(DRIVER),
            str(where),
            str(self.socket),
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
        )
        await self._tell(
            {
                "name": self.name,
                "settings": self.tables,
                "seed": seed,
                "now": self._now(),
                "relay": self.proxy.url.replace("ws://", "http://", 1),
                "rest": self.rest_url,
                **self._tokens,
            }
        )
        ready = await self._answered(0)
        self._human_events = frozenset(ready["human_events"])
        self._persons_events = frozenset(ready["browser_events"])

    async def _tell(self, line: dict[str, Any]) -> None:
        assert self._process is not None  # noqa: S101 - its callers started it
        assert self._process.stdin is not None  # noqa: S101
        self._process.stdin.write(json.dumps(line).encode() + b"\n")
        await self._process.stdin.drain()

    async def _answered(self, asked: int) -> dict[str, Any]:
        assert self._process is not None  # noqa: S101
        assert self._process.stdout is not None  # noqa: S101
        line = await limited(self._process.stdout.readline(), _wait())
        answer = json.loads(line) if line else {"error": "its process ended"}
        if (answer.get("id"), answer.get("ok")) != (asked, True):
            msg = f"browser member {self.name}: {answer.get('error', answer)}"
            raise RuntimeError(msg)
        return answer

    async def _ask(self, act: str, **fields: Any) -> None:
        self._asked += 1
        asked = self._asked
        await self._tell({"id": asked, "do": act, **fields})
        await self._answered(asked)

    @override
    async def stop(self) -> None:
        if not self._up:
            return
        self._up = False
        recording, self._recording = self._recording, None
        try:
            await self._ask("stop")
            if recording is not None:
                # Its call ends with the node. Waited for, not cancelled: an
                # ack that went through is still to be recorded.
                await limited(recording, _wait())
        finally:
            if recording is not None:
                recording.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await recording

    async def close(self) -> None:
        """Stop, and end the process, with what it stored."""
        try:
            await self.stop()
        finally:
            if self._process is not None:
                process, self._process = self._process, None
                if process.returncode is None:
                    process.kill()
                await process.wait()
            shutil.rmtree(self._sockdir, ignore_errors=True)

    @override
    def _running(self) -> bool:
        return self._up

    async def _take(self) -> None:
        """Take what the node queues for its agent, record it and ack it, over
        the agent's handle, until the node stops."""
        while self._running():
            path = f"/v0/deliveries?timeout={TAKE_WAIT}"
            status, batch = await self.request("GET", path, token=self.token("agent"))
            if status != OK:
                if self._running():
                    msg = f"the delivery queue answered {status}: {batch}"
                    raise RuntimeError(msg)
                return
            taken = batch["deliveries"]
            if not taken:
                continue
            ack = {"lease": batch["lease"], "ids": [d["delivery_id"] for d in taken]}
            status, answer = await self.request(
                "POST", "/v0/deliveries/ack", ack, token=self.token("agent")
            )
            if status != OK and self._running():
                msg = f"the ack of deliveries answered {status}: {answer}"
                raise RuntimeError(msg)
            # Recorded once acked: a node that stopped meanwhile refuses the
            # ack, keeps the messages and hands them over after its next start.
            gone = set(ack["ids"]) if status != OK else set(answer["refused"])
            self.adapter.deliveries += [
                delivery_of(d["message"]) for d in taken if d["delivery_id"] not in gone
            ]
            self.adapter._poke()

    @override
    def advance(self, seconds: float) -> None:
        """Move the node's clock, as the cluster moves its own."""
        if self._up:
            self.api_now("POST", f"/_test/advance/{seconds}")

    @override
    def advance_between_hand_overs(self, seconds: float) -> bool:
        """The same at once: a page can't be asked what it hands over."""
        self.advance(seconds)
        return True

    @override
    def token(self, scope: str = "human") -> str:
        return self._tokens[scope]

    @override
    def state(self, group_id: str) -> str:
        answer = self.api_now("GET", f"/_test/state/{group_id}")
        if answer is None:
            msg = f"the core holds no group {group_id}"
            raise LookupError(msg)
        return str(answer["state"])

    @override
    def human_events(self, group_id: str, kind: str) -> list[dict[str, Any]]:
        """Of a kind only a person sees, through the person's handle, and of
        any other the agent's. A browser member shows its person some kinds
        only: the rest must not look as if none was there."""
        if kind not in self._human_events:
            rows = self._event_rows(group_id, "agent")
        elif kind in self._persons_events:
            rows = [e for e in self._persons_rows() if e["group_id"] == group_id]
        else:
            msg = f"a browser member shows nobody its {kind} events"
            raise RuntimeError(msg)
        return [dict(e["data"]) for e in rows if e["type"] == kind]

    def _persons_rows(self) -> list[dict[str, Any]]:
        """The person's events of every group. Always from the first: what a
        later read goes on from is marked read, and retention may take it."""
        page = super().api_now("GET", "/v0/events?after=0")
        if page is None:
            msg = "the member has no list of the person's events"
            raise RuntimeError(msg)
        rows = list(page["events"])
        if len(rows) >= PAGE:
            msg = "more of the person's events than one read gives"
            raise RuntimeError(msg)
        return rows

    @override
    def event_rows(self, group_id: str) -> list[dict[str, Any]]:
        raise RuntimeError(NOT_ALL)

    @override
    async def request(
        self, method: str, path: str, body: Any = None, *, token: str | None
    ) -> tuple[int, dict[str, Any]]:
        self._refuse_events(path, token)
        return await super().request(method, path, body, token=token)

    @override
    def api_now(self, method: str, path: str, *, scope: str = "human") -> dict[str, Any] | None:
        self._refuse_events(path, self.token(scope))
        return super().api_now(method, path, scope=scope)

    def _refuse_events(self, path: str, token: str | None) -> None:
        """A read of the events as the person: its answer would leave out the
        kinds that a browser shows nobody, and say nothing about it."""
        if path.startswith("/v0/events") and token == self.token("human"):
            raise RuntimeError(NOT_ALL)

    @property
    @override
    def me(self) -> str:
        return self._identity
