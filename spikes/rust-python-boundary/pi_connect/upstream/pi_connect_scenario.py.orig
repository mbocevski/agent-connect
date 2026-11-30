"""pi-connect's use of the embedded AgentConnect SDK, as a scenario for ADR-011 spike A.

Self-contained: standard library only, no pi-connect or agentconnect import. The spike
gives it a runtime (the `Runtime` protocol below: the calls pi-connect makes) and gets
back the three handlers pi-connect registers and the background work it runs. Every
await, every call back into the runtime from inside a handler, and every background
loop mirrors `daemon/src/pi_connect/` (fleet.py, link.py, spawn.py) at v0.1.0; the file
and function each piece comes from is named in its docstring.

    python pi_connect_scenario.py    # runs against the in-memory FakeRuntime for 10 s

See README.md next to it for the expectations: ordering, retries, what must never
happen, and the load figures (`LOAD` below).
"""

from __future__ import annotations

import asyncio
import contextlib
import random
import time
from dataclasses import dataclass, field
from typing import Any, Protocol

# -- the load to drive (README "Load"); typical and peak ----------------------------

LOAD: dict[str, dict[str, Any]] = {
    "typical": {
        "machines_per_person": 4,  # 2 devices (laptop, phone) + 2 hosts
        "groups_per_device": 4,  # fleet + its own host group + one per other host
        "groups_per_host": 2,  # fleet + its own host group
        "members_per_host_group": 3,  # the host + 2 devices
        "sessions_per_host": 4,
        "watched_sessions": 1,
    },
    "peak": {
        "machines_per_person": 10,
        "groups_per_device": 11,
        "groups_per_host": 3,  # + the old fleet during a move (ADR-005), or a pairing
        "members_per_host_group": 5,
        "sessions_per_host": 20,
        "watched_sessions": 3,
    },
    "rates": {
        "host_batch_secs": 5.0,  # one batched message per host group, at most (link.py)
        "host_heartbeat_secs": 120.0,  # the session list again, even if unchanged
        "stream_secs": 0.25,  # task artifacts per watched session, at most 4/s
        "watch_renew_secs": 60.0,  # a device renews each watch
        "relay_check_secs": 5.0,  # the daemon polls the runtime's relay status
    },
    "sizes_bytes": {
        "batch_max": 192 * 1024,  # MESSAGE_BUDGET: entries + questions in one message
        "history_page_max": 160 * 1024,  # one catch-up page
        "entry_text_max": 192 * 1024,  # one journal entry's text (registry.py MAX_TEXT)
        "stream_artifact_typical": 2 * 1024,  # a draft or tool-progress update
        "command_typical": 512,  # a prompt, an answer, a watch renewal
    },
}


# -- what pi-connect calls on the runtime --------------------------------------------


class Runtime(Protocol):
    """The embedded SDK calls pi-connect makes (node.py, fleet.py). Group-scoped calls
    take the group id; `human_*` are the human-token operations (node.py `human()`)."""

    async def send(self, group: str, parts: list[dict[str, Any]]) -> None: ...
    async def reply_artifact(self, group: str, request: Any, parts: list[dict[str, Any]]) -> None: ...
    async def reply_status(self, group: str, request: Any, state: str) -> None: ...
    async def status(self) -> dict[str, Any]: ...
    async def human_group(self, group: str) -> dict[str, Any]: ...
    async def human_send(self, group: str, body: dict[str, Any]) -> str: ...
    async def human_join_requests(self, group: str) -> list[dict[str, Any]]: ...
    async def human_approve(self, request_id: str) -> None: ...
    async def human_set_role(self, group: str, identity: str, role: str) -> None: ...
    async def human_accept(self, link: str) -> None: ...
    async def human_create_group(self, name: str) -> str: ...
    async def human_leave(self, group: str) -> None: ...
    async def aclose(self) -> None: ...


@dataclass
class Message:
    """What a handler receives: the sender's identity and the decoded parts."""

    sender: str
    parts: list[dict[str, Any]]
    request: Any = None  # set for task messages (a device's watch request)


# -- pi-connect, reduced to its handlers and loops -----------------------------------


@dataclass
class PiConnect:
    """One machine's pi-connectd: `on_message`, `on_task` and `on_event` are registered
    with the runtime; `start()` starts the background loops, `close()` stops them."""

    rt: Runtime
    me: str
    fleet: str
    host_group: str
    hosts: dict[str, str] = field(default_factory=dict)  # host group -> host identity
    load: dict[str, Any] = field(default_factory=lambda: LOAD["typical"])
    _tasks: list[asyncio.Task[Any]] = field(default_factory=list)
    _outbox: list[dict[str, Any]] = field(default_factory=list)
    _spawned: dict[str, dict[str, Any]] = field(default_factory=dict)
    _watches: dict[str, float] = field(default_factory=dict)  # session -> renewed at
    _seen: set[tuple[str, int]] = field(default_factory=set)
    stats: dict[str, int] = field(default_factory=lambda: {"handled": 0, "sent": 0})

    # handlers -----------------------------------------------------------------------

    async def on_message(self, msg: Message, group: str) -> None:
        """fleet.py `_on_message`: by group, three different shapes of work."""
        self.stats["handled"] += 1
        if group == self.host_group:
            await self._from_device(msg)
        elif group == self.fleet:
            await self._in_fleet(group, msg)
        elif group in self.hosts:
            if msg.sender != self.hosts[group]:
                return  # session news comes only from the host itself
            for p in msg.parts:
                self._apply(group, p)
                if p.get("t") == "history" and p.get("more"):
                    # Calls back into the runtime from inside the handler (fleet.py
                    # `_next_page`): the next catch-up page, sent as the human.
                    await self.rt.human_send(group, {"t": "catchup", "session": p["session"]})

    async def on_task(self, msg: Message, group: str) -> None:
        """fleet.py `_on_task`: live updates of a watched session. Synchronous apply only,
        and only from the host of that group."""
        if self.hosts.get(group) != msg.sender:
            return
        for p in msg.parts:
            self._apply(group, p)

    async def on_event(self, event: dict[str, Any], group: str) -> None:
        """fleet.py `_on_event`: membership changes; several runtime calls in a row."""
        kind = event.get("type")
        if kind == "pending_approval":
            # `_approve_expected`: list the join requests, approve the expected ones.
            for req in await self.rt.human_join_requests(group):
                await self.rt.human_approve(req["request_id"])
        elif kind in ("member_joined", "role_changed"):
            # `_owner_duties`: read the group, promote devices, maybe hand ownership over.
            info = await self.rt.human_group(group)
            for m in info.get("members", []):
                if m.get("device") and m.get("role") == "member":
                    await self.rt.human_set_role(group, m["identity"], "admin")
            if kind == "member_joined" and group == self.fleet:
                await self.rt.send(self.fleet, [{"t": "member", "name": self.me}])
        elif kind in ("member_removed", "member_left") and group == self.fleet:
            # `forget`: leave the gone member's host group, if this device was in it.
            for g, host in list(self.hosts.items()):
                if host == event.get("identity"):
                    del self.hosts[g]
                    await self.rt.human_leave(g)

    # what the handlers do -------------------------------------------------------------

    async def _from_device(self, msg: Message) -> None:
        """fleet.py `_from_device`, on a host: commands for its sessions."""
        for p in msg.parts:
            t = p.get("t")
            if t in ("new_session", "resume"):
                # `_once`: start Pi in tmux, once per request id even if delivered twice.
                # Awaits a subprocess (spawn.py): usually under a second, not bounded.
                rid = str(p.get("id"))
                if rid not in self._spawned:
                    await asyncio.sleep(random.uniform(0.05, 0.8))  # tmux new-window
                    self._spawned[rid] = {"t": "spawned", "id": rid, "ok": True}
                self._outbox.append(self._spawned[rid])
            elif t == "watch":
                self._watches[str(p.get("session"))] = time.monotonic()
            elif t == "catchup":
                self._outbox.append({"t": "history", "session": p.get("session"), "entries": []})
            else:
                # prompt, answer, abort, model, rename, compact: forwarded to the local Pi
                # over a Unix socket (registry.py `command`): a short write, no await on
                # the runtime.
                await asyncio.sleep(0)
        # Answers go through the outbox, never sent from here: a handler that raised would
        # get the request delivered again (fleet.py `_from_device`).

    async def _in_fleet(self, group: str, msg: Message) -> None:
        """fleet.py `_in_fleet`: every message starts with a runtime read (the sender's
        role), and a move starts long work in the background, not in the handler."""
        info = await self.rt.human_group(group)
        roles = {m["identity"]: m.get("role") for m in info.get("members", [])}
        for p in msg.parts:
            if p.get("t") == "invite" and roles.get(msg.sender) in ("admin", "owner"):
                await self.rt.human_accept(str(p.get("link")))  # joins a host's group
            elif p.get("t") == "move" and roles.get(msg.sender) in ("admin", "owner"):
                self._spawn(self._follow_move(p))  # waits days for a join: never inline

    async def _follow_move(self, p: dict[str, Any]) -> None:
        """fleet.py `_finish_move`: accept, wait to be in, make a new group, invite."""
        await self.rt.human_accept(str(p.get("link")))
        await asyncio.sleep(0.5)  # in reality: until joined, bounded by a week
        await self.rt.human_create_group(f"pi@{self.me}")

    def _apply(self, group: str, p: dict[str, Any]) -> None:
        """link.py `HostView.apply`: dedupe by seq, in memory, no await."""
        for e in p.get("entries", []):
            self._seen.add((group, int(e.get("seq", 0))))

    # background loops -------------------------------------------------------------------

    def start(self) -> None:
        self._spawn(self._flush_loop())
        self._spawn(self._stream_loop())
        self._spawn(self._relay_watch())

    def _spawn(self, coro: Any) -> None:
        self._tasks.append(asyncio.ensure_future(coro))

    async def _flush_loop(self) -> None:
        """link.py `HostSide.run`: at most one message per host group per 5 s, batching
        entries, questions and answers within MESSAGE_BUDGET; a failed send is retried
        next round, never lost."""
        while True:
            await asyncio.sleep(LOAD["rates"]["host_batch_secs"])
            batch, self._outbox = self._outbox, []
            batch.append({"t": "sessions", "sessions": self.load["sessions_per_host"]})
            try:
                await self.rt.send(self.host_group, batch)
                self.stats["sent"] += 1
            except Exception:  # noqa: BLE001 - the host retries; nothing raises out
                self._outbox = batch + self._outbox

    async def _stream_loop(self) -> None:
        """link.py `Streamer`: for each watched session, task artifacts at most every
        250 ms; a watch not renewed for 90 s lapses and its task is completed."""
        while True:
            await asyncio.sleep(LOAD["rates"]["stream_secs"])
            now = time.monotonic()
            for session, renewed in list(self._watches.items()):
                if now - renewed > 90:
                    del self._watches[session]
                    await self.rt.reply_status(self.host_group, session, "completed")
                    continue
                await self.rt.reply_artifact(
                    self.host_group, session, [{"t": "draft", "session": session, "text": "…"}]
                )

    async def _relay_watch(self) -> None:
        """fleet.py `_watch_relay`: polls the runtime's status every 5 s."""
        while True:
            await self.rt.status()
            await asyncio.sleep(LOAD["rates"]["relay_check_secs"])

    async def close(self) -> None:
        """fleet.py `Machine.close`: cancel the background work and wait for it, then
        close the runtime. Never called from inside a handler."""
        for t in self._tasks:
            t.cancel()
        for t in self._tasks:
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await t
        await self.rt.aclose()


# -- an in-memory runtime, to run the scenario on its own ---------------------------


class FakeRuntime:
    """Answers every call after a small delay, like a local API round trip."""

    def __init__(self) -> None:
        self.calls: dict[str, int] = {}

    async def _call(self, name: str) -> None:
        self.calls[name] = self.calls.get(name, 0) + 1
        await asyncio.sleep(random.uniform(0.0005, 0.005))

    async def send(self, group: str, parts: list[dict[str, Any]]) -> None:
        await self._call("send")

    async def reply_artifact(self, group: str, request: Any, parts: list[dict[str, Any]]) -> None:
        await self._call("reply_artifact")

    async def reply_status(self, group: str, request: Any, state: str) -> None:
        await self._call("reply_status")

    async def status(self) -> dict[str, Any]:
        await self._call("status")
        return {"relay": {"connected": True}}

    async def human_group(self, group: str) -> dict[str, Any]:
        await self._call("human_group")
        return {"members": [{"identity": "dev-1", "role": "admin", "device": True}]}

    async def human_send(self, group: str, body: dict[str, Any]) -> str:
        await self._call("human_send")
        return "msg"

    async def human_join_requests(self, group: str) -> list[dict[str, Any]]:
        await self._call("human_join_requests")
        return [{"request_id": "r1"}]

    async def human_approve(self, request_id: str) -> None:
        await self._call("human_approve")

    async def human_set_role(self, group: str, identity: str, role: str) -> None:
        await self._call("human_set_role")

    async def human_accept(self, link: str) -> None:
        await self._call("human_accept")

    async def human_create_group(self, name: str) -> str:
        await self._call("human_create_group")
        return "g-new"

    async def human_leave(self, group: str) -> None:
        await self._call("human_leave")

    async def aclose(self) -> None:
        await self._call("aclose")


async def drive(pc: PiConnect, secs: float) -> None:
    """Deliver traffic like a typical fleet for `secs`: device commands to this host,
    fleet chatter, host news from other hosts, watch renewals, membership events."""
    pc.start()
    pc._watches["s1"] = time.monotonic()
    end = time.monotonic() + secs
    n = 0
    while time.monotonic() < end:
        n += 1
        await pc.on_message(Message("dev-1", [{"t": "prompt", "session": "s1", "text": "go"}]), pc.host_group)
        if n % 20 == 0:
            await pc.on_message(Message("dev-1", [{"t": "new_session", "id": f"r{n}"}]), pc.host_group)
        if n % 10 == 0:
            await pc.on_message(Message("dev-1", [{"t": "member", "name": "laptop"}]), pc.fleet)
        for g, host in pc.hosts.items():
            await pc.on_message(Message(host, [{"t": "entries", "entries": [{"seq": n}]}]), g)
            await pc.on_task(Message(host, [{"t": "draft", "text": "…"}]), g)
        if n % 50 == 0:
            await pc.on_event({"type": "member_joined"}, pc.fleet)
        await asyncio.sleep(0.05)
    await pc.close()


if __name__ == "__main__":
    rt = FakeRuntime()
    pc = PiConnect(rt, "devbox", "fleet", "pi@devbox", hosts={"pi@other": "host-2"})
    asyncio.run(drive(pc, 10.0))
    print("handled", pc.stats["handled"], "batches", pc.stats["sent"], "calls", rt.calls)
