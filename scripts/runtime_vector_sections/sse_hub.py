"""Vectors of the runtime-sse-hub.json file: the SSE adapter
(``agentconnect.sse.SseAdapter``, the hub behind ``GET /v0/events`` as an
event stream) over the runtime's store, one step after another, as the
node's hub (``runtime/src/sse.rs``) must keep it.

One run opens the Python runtime on a copy of the data-directory fixture
with a fake clock at ``START`` and binds two hubs to its store: the main
one (``sse``, the ``agent`` feed) and the restricted tier's
(``restricted-sse``, a feed of its own). Its steps, in order:

- deliveries, while no subscriber listens to their group and while one does;
- events, with a group and without;
- the same message or event handed over again;
- subscriptions: live, resumed after an id, resumed with a malformed id, and
  resumed from before the purged items, which gets the gap item first;
- a subscriber too slow for its queue, dropped;
- the clock moving past the retention;
- a sender's items withdrawn, all of them or only some instances'.

Each step keeps what it returned, both feeds' rows and purge marks after it,
and what each subscription holds unread; a read item keeps its event-stream
frame. A subscription is named by the
step that made it (``S1`` for the first). ``subscriber_queue`` is the
subscriber queue's size this run uses (``SUBSCRIBER_QUEUE``), small so a
few items overflow it.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import shutil
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from agentconnect import sse
from agentconnect.adapter import Delivery, Event, GroupView
from agentconnect.clock import FakeClock
from agentconnect.config import Config
from agentconnect.identity import Seeded
from agentconnect.keystore import FileKeystore
from agentconnect.runtime import Runtime
from agentconnect.runtime.engine import Options

FILE = "runtime-sse-hub.json"
START = 1_735_689_600
RETENTION = 600  # seconds the feed keeps an item in this run
SUBSCRIBER_QUEUE = 4  # the subscriber queue's size in this run
G1, G2 = "fIdXQ_h9VnIUKzSKeIp6xw", "AAAAAAAAAAAAAAAAAAAAAA"
NON_ASCII = {3, 7, 11}  # the messages whose text has non-ASCII
FEED_QUERIES = {
    "feed": "SELECT seq, key, group_id, payload, at FROM feed ORDER BY seq",
    "feed_restricted": "SELECT seq, key, group_id, payload, at FROM feed_restricted ORDER BY seq",
}


def who(label: str) -> str:
    digest = hashlib.sha256(f"agentconnect/test/sse/{label}".encode()).digest()
    return "ac:v0:" + hashlib.sha256(digest).hexdigest()[:43]


A, B = who("a"), who("b")


def view(group: str) -> dict[str, Any]:
    return {
        "group_id": group,
        "name": "a group",
        "purpose": "p",
        "epoch": 3,
        "floor": "open",
        "floor_holder": None,
    }


def delivery(n: int, group: str, sender: str, instance: str) -> dict[str, Any]:
    # Some texts with non-ASCII and a line separator: a frame escapes them,
    # so its JSON stays on one data: line.
    text = f"text {n}" + (" \u00e9\u2028" if n in NON_ASCII else "")
    body = {"messageId": f"m{n}", "parts": [{"text": text}]}
    inner: dict[str, Any] = {"kind": "a2a.message", "body": body}
    if n % 3 == 0:
        inner["reply_to"] = [f"m{n - 1}"]
    return {
        "group_id": group,
        "msg_id": f"msg-{n}",
        "kind": "a2a.message",
        "body": body,
        "sender": {
            "identity": sender,
            "instance_id": instance,
            "display_name": "A" if sender == A else None,
            "verified": n % 2 == 0,
            "trust": "verified" if n % 2 == 0 else "unverified",
            "anchor": None,
        },
        "to": ["*"],
        "addressed_to_me": n % 2 == 1,
        "scope": f'group "a group" {n}',
        "trust_state": {"verified": n % 2 == 0},
        "origin": "agent",
        "hop": n % 4,
        "inner": inner,
        "untrusted": True,
        "frame_text": True,
        "tier": None,
    }


def event(n: int, group: str | None) -> dict[str, Any]:
    return {
        "type": "member_joined" if n % 2 else "epoch_changed",
        "group_id": group,
        "data": {"n": n, "who": A},
        "event_id": f"ev-{n}",
    }


def _steps() -> list[dict[str, Any]]:
    d, e = delivery, event
    main, tier = "main", "restricted"
    return [
        # Nobody listens: a message waits; an event is kept all the same.
        {"op": "deliver", "hub": main, "view": view(G1), "delivery": d(1, G1, A, "a1")},
        {"op": "event", "hub": main, "view": view(G1), "event": e(1, G1)},
        {"op": "subscribe", "hub": main, "group": None, "last_event_id": None},
        {"op": "deliver", "hub": main, "view": view(G1), "delivery": d(1, G1, A, "a1")},
        {"op": "deliver", "hub": main, "view": view(G2), "delivery": d(2, G2, B, "b1")},
        {"op": "event", "hub": main, "view": None, "event": e(2, None)},
        # Handed over again after a crash: in the feed once.
        {"op": "deliver", "hub": main, "view": view(G1), "delivery": d(1, G1, A, "a1")},
        {"op": "event", "hub": main, "view": view(G1), "event": e(1, G1)},
        {"op": "read", "sub": "S1"},
        # A group's subscriber, and resumes after an id, from nothing, and
        # with ids that aren't one.
        {"op": "subscribe", "hub": main, "group": G2, "last_event_id": "0"},
        {"op": "subscribe", "hub": main, "group": None, "last_event_id": "2"},
        {"op": "subscribe", "hub": main, "group": None, "last_event_id": "x1"},
        {"op": "subscribe", "hub": main, "group": None, "last_event_id": "\u0661"},
        {"op": "deliver", "hub": main, "view": view(G1), "delivery": d(3, G1, A, "a2")},
        {"op": "deliver", "hub": main, "view": view(G2), "delivery": d(4, G2, A, "a1")},
        {"op": "read", "sub": "S2"},
        {"op": "read", "sub": "S3"},
        {"op": "unsubscribe", "sub": "S4"},
        {"op": "unsubscribe", "sub": "S5"},
        # The withdraw takes the sender's items from the feed and from what
        # subscribers haven't read: only instance a2's, then all of A's.
        {"op": "deliver", "hub": main, "view": view(G1), "delivery": d(5, G1, A, "a1")},
        {"op": "deliver", "hub": main, "view": view(G1), "delivery": d(6, G1, A, "a2")},
        {"op": "withdraw", "hub": main, "group": G1, "identity": A, "instances": ["a2"]},
        {"op": "read", "sub": "S1"},
        {"op": "deliver", "hub": main, "view": view(G1), "delivery": d(7, G1, A, "a2")},
        {"op": "withdraw", "hub": main, "group": G1, "identity": A, "instances": None},
        {"op": "read", "sub": "S1"},
        {"op": "read", "sub": "S3"},
        # Too slow: past its queue's size it is dropped, and gets nothing more.
        *(
            {"op": "deliver", "hub": main, "view": view(G2), "delivery": d(10 + i, G2, B, "b1")}
            for i in range(SUBSCRIBER_QUEUE + 1)
        ),
        {"op": "read", "sub": "S2"},
        {"op": "deliver", "hub": main, "view": view(G2), "delivery": d(20, G2, B, "b1")},
        {"op": "read", "sub": "S2"},
        {"op": "unsubscribe", "sub": "S1"},
        {"op": "unsubscribe", "sub": "S3"},
        # Past the retention: the next append purges, and a resume from
        # before the purged items gets the gap first.
        {"op": "advance", "secs": RETENTION + 1},
        {"op": "subscribe", "hub": main, "group": None, "last_event_id": None},
        {"op": "deliver", "hub": main, "view": view(G1), "delivery": d(21, G1, B, "b2")},
        {"op": "subscribe", "hub": main, "group": None, "last_event_id": "1"},
        {"op": "read", "sub": "S7"},
        {"op": "advance", "secs": 60},
        {"op": "purge", "hub": main},
        # The restricted tier's hub: its own feed, its own sequence.
        {"op": "deliver", "hub": tier, "view": view(G2), "delivery": d(30, G2, B, "b1")},
        {"op": "subscribe", "hub": tier, "group": None, "last_event_id": None},
        {"op": "deliver", "hub": tier, "view": view(G2), "delivery": d(30, G2, B, "b1")},
        {"op": "event", "hub": tier, "view": view(G2), "event": e(3, G2)},
        {"op": "read", "sub": "S8"},
        {"op": "withdraw", "hub": tier, "group": G2, "identity": B, "instances": None},
        {"op": "subscribe", "hub": tier, "group": None, "last_event_id": "0"},
        {"op": "read", "sub": "S9"},
    ]


def _unread(sub: sse.Subscription) -> list[sse.Item]:
    """What ``sub`` holds unread, left unread: taken and put back in order."""
    items = [sub.queue.get_nowait() for _ in range(sub.queue.qsize())]
    for item in items:
        sub.queue.put_nowait(item)
    return items


def _item(item: sse.Item) -> dict[str, Any]:
    return {
        "id": item.id,
        "group_id": item.group_id,
        "payload": item.payload,
        "frame": item.frame().decode(),
    }


class _Run:
    """The two hubs, the clock, and the subscriptions by name."""

    def __init__(self, hubs: dict[str, sse.SseAdapter], clock: FakeClock, store: Any) -> None:
        self.hubs, self.clock, self.store = hubs, clock, store
        self.subs: dict[str, sse.Subscription] = {}

    async def step(self, step: dict[str, Any]) -> Any:  # noqa: PLR0911 - one per op
        op = step["op"]
        if op == "deliver":
            inner = Delivery.from_json(step["delivery"])
            hub = self.hubs[step["hub"]]
            result = await hub.deliver(GroupView(**step["view"]), inner.sender, ["*"], inner)
            return result.value
        if op == "event":
            view = None if step["view"] is None else GroupView(**step["view"])
            await self.hubs[step["hub"]].on_event(view, Event(**step["event"]))
            return None
        if op == "subscribe":
            sub = self.hubs[step["hub"]].subscribe(step["group"], step["last_event_id"])
            name = f"S{len(self.subs) + 1}"
            self.subs[name] = sub
            return name
        if op == "read":
            sub = self.subs[step["sub"]]
            items = [sub.queue.get_nowait() for _ in range(sub.queue.qsize())]
            return {"items": [_item(i) for i in items], "overflowed": sub.overflowed}
        if op == "unsubscribe":
            for hub in self.hubs.values():
                hub.unsubscribe(self.subs[step["sub"]])  # a no-op where it isn't
            return None
        if op == "withdraw":
            with self.store.tx():
                return self.hubs[step["hub"]].withdraw(
                    step["group"], step["identity"], step["instances"]
                )
        if op == "advance":
            self.clock.advance(step["secs"])
            return None
        if op == "purge":
            return self.hubs[step["hub"]].purge()
        raise ValueError(op)

    def _listed(self, sub: sse.Subscription) -> bool:
        return any(sub in h._subs for h in self.hubs.values())

    def snapshot(self) -> dict[str, Any]:
        db = self.store._db
        feeds = {
            table: [list(r) for r in db.execute(query).fetchall()]
            for table, query in FEED_QUERIES.items()
        }
        marks = {k: self.store.kv_get(k) for k in ("feed_purged", "feed_purged_restricted")}
        subs = {
            name: {
                "unread": [i.seq for i in _unread(sub)],
                "listening": self._listed(sub),
                "overflowed": sub.overflowed,
            }
            for name, sub in self.subs.items()
        }
        return {"feeds": feeds, "purged": marks, "subs": subs}


async def _record(root: Path, steps: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seed = json.loads((root / "testdata" / "data-dir.json").read_text())["seed"]
    with tempfile.TemporaryDirectory() as tmp:
        data = Path(tmp) / "data"
        shutil.copytree(root / "testdata" / "data-dir", data)
        keystore = FileKeystore(Path(tmp) / "keys")
        keystore.put("db_key", hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest())
        config = Config(
            relay_url="ws://127.0.0.1:1",
            relay_host="127.0.0.1:1",
            data_dir=data,
            keystore="file",
            api_socket=Path(tmp) / "s.sock",
        )
        clock = FakeClock(datetime.fromtimestamp(START, UTC))
        rt = Runtime(
            config,
            adapters=[],
            clock=clock,
            keystore=keystore,
            options=Options(testing=Seeded(seed)),
            serve_api=False,
        )
        store = rt._engine.store
        main = sse.SseAdapter(clock, RETENTION)
        tier = sse.SseAdapter(clock, RETENTION, restricted=True)
        main.bind_store(store)
        tier.bind_store(store)
        run = _Run({"main": main, "restricted": tier}, clock, store)
        out = []
        for step in steps:
            result = await run.step(step)
            out.append({**step, "result": result, "after": run.snapshot()})
        await rt.stop(flush=0)
        return out


def vectors(gen: Any) -> dict[str, Any]:
    root = Path(gen.ROOT)
    # A small subscriber queue, so a few items overflow one: the module's
    # constant, set through its namespace for this run only.
    queue_size = sse.SUBSCRIBER_QUEUE
    vars(sse)["SUBSCRIBER_QUEUE"] = SUBSCRIBER_QUEUE
    try:
        steps = asyncio.run(_record(root, _steps()))
    finally:
        vars(sse)["SUBSCRIBER_QUEUE"] = queue_size
    return {
        "about": (
            "The SSE hub over the runtime's store, step by step: what each deliver, "
            "event, subscribe, read, withdraw, clock move and purge returned, both "
            "feeds' rows and purge marks after it, and what each subscription holds."
        ),
        "start": START,
        "constants": {
            "retention_secs": RETENTION,
            "subscriber_queue": SUBSCRIBER_QUEUE,
            "feed_keep": sse.FEED_KEEP,
            "max_purge_interval": sse.MAX_PURGE_INTERVAL,
            "gap_event": sse.GAP_EVENT,
        },
        "steps": steps,
    }
