"""Vectors of the runtime-a2a-context.json file: the A2A adapter's context,
what ``A2AAdapter._remember`` keeps for the local agent and what
``A2AAdapter.withdraw`` forgets, for the node, which keeps it in its store
instead (``runtime/src/store/a2a_context.rs``, ADR-011's 2026-12-21
amendment).

Each case is one adapter, with a ``context_messages`` cap, and its steps:
a message remembered (its entry's JSON text, as ``json.dumps(entry)`` gives
it, is recorded: the node keeps that text as given), or a sender withdrawn
(by identity, or only some of its instances, with what ``withdraw``
answers). After each step, every group's context, oldest first.
"""

from __future__ import annotations

import base64
import hashlib
import json
from typing import Any

from agentconnect.a2a_adapter.adapter import MAX_CONTEXT_ENTRY, A2AAdapter, A2AOptions
from agentconnect.a2a_adapter.context import MemoryContext
from agentconnect.adapter import Delivery, Sender

FILE = "runtime-a2a-context.json"

G1, G2 = "AAAAAAAAAAAAAAAAAAAAAA", "BBBBBBBBBBBBBBBBBBBBBA"


def _who(label: str) -> str:
    digest = hashlib.sha256(f"agentconnect/test/a2a-context/{label}".encode()).digest()
    return "ac:v0:" + base64.urlsafe_b64encode(digest).decode().rstrip("=")


ANN, BOB = _who("ann"), _who("bob")
I1, I2 = "00000000000000a1", "00000000000000a2"


def _delivery(  # noqa: PLR0913 - a message's every part, named
    group: str,
    sender: str,
    instance: str,
    msg_id: str,
    text: str,
    *,
    name: str | None = "Ann",
    to: tuple[str, ...] = ("*",),
    hop: int = 0,
) -> Delivery:
    return Delivery(
        group_id=group,
        msg_id=msg_id,
        kind="a2a.message",
        body={"parts": [{"kind": "text", "text": text}]},
        sender=Sender(sender, instance, name, verified=False),
        to=list(to),
        addressed_to_me=False,
        scope="Plan the offsite",
        trust_state={"members": 3},
        origin=sender,
        hop=hop,
        inner={},
    )


def _memory(adapter: A2AAdapter) -> MemoryContext:
    if not isinstance(adapter._context, MemoryContext):
        msg = "the adapter isn't bound to a node here"
        raise TypeError(msg)
    return adapter._context


def _contexts(adapter: A2AAdapter) -> dict[str, list[str]]:
    return {
        group: [json.dumps(entry) for entry in adapter._context.entries(group)]
        for group in sorted(_memory(adapter)._groups)
    }


def _run(cap: int, steps: list[dict[str, Any]]) -> dict[str, Any]:
    adapter = A2AAdapter(A2AOptions(context_messages=cap))
    # The entry's text, whatever the cap: one that keeps nothing still
    # makes the entry the node is given.
    twin = A2AAdapter(A2AOptions(context_messages=1))
    out = []
    for step in steps:
        done: dict[str, Any] = dict(step)
        if step["op"] == "remember":
            d = _delivery(**step["delivery"])
            adapter._remember(d)
            twin._remember(d)
            (entry,) = twin._context.entries(d.group_id)
            done["entry"] = json.dumps(entry)
        else:
            instances = step["instances"]
            done["withdrawn"] = adapter.withdraw(
                step["group"], step["identity"], None if instances is None else set(instances)
            )
        done["after"] = _contexts(adapter)
        out.append(done)
    return {"cap": cap, "steps": out}


def _remember(
    group: str, sender: str, instance: str, msg_id: str, text: str, **kw: Any
) -> dict[str, Any]:
    delivery = {
        "group": group,
        "sender": sender,
        "instance": instance,
        "msg_id": msg_id,
        "text": text,
        **kw,
    }
    if "to" in delivery:
        delivery["to"] = tuple(delivery["to"])
    return {"op": "remember", "delivery": delivery}


def _withdraw(group: str, identity: str, instances: list[str] | None = None) -> dict[str, Any]:
    return {"op": "withdraw", "group": group, "identity": identity, "instances": instances}


def vectors(_gen: Any) -> dict[str, Any]:
    big = "x" * (MAX_CONTEXT_ENTRY + 1)
    cases = {
        "capped": _run(
            3,
            [
                _remember(G1, ANN, I1, "m1", "one"),
                _remember(G1, BOB, I2, "m2", "two", name=None, to=["ac:v0:x"], hop=1),
                _remember(G2, ANN, I1, "m3", "elsewhere"),
                _remember(G1, ANN, I2, "m4", "four"),
                # Past the cap: the oldest of the group goes.
                _remember(G1, BOB, I1, "m5", "five"),
                _remember(G1, ANN, I1, "m6", big),
            ],
        ),
        "withdrawn": _run(
            20,
            [
                _remember(G1, ANN, I1, "m1", "one"),
                _remember(G1, ANN, I2, "m2", "two"),
                _remember(G1, BOB, I1, "m3", "three"),
                _remember(G2, ANN, I1, "m4", "other group"),
                _withdraw(G1, ANN, [I2]),
                _withdraw(G1, ANN, ["00000000000000ff"]),
                _withdraw(G1, ANN),
                _withdraw(G1, ANN),
                _withdraw("CCCCCCCCCCCCCCCCCCCCCA", BOB),
                _remember(G1, ANN, I1, "m5", "after"),
                _withdraw(G1, BOB, []),
                _withdraw(G1, BOB),
            ],
        ),
        "nothing_kept": _run(
            0,
            [
                _remember(G1, ANN, I1, "m1", "one"),
                _withdraw(G1, ANN),
            ],
        ),
    }
    return {
        "about": (
            "The A2A adapter's context: what A2AAdapter._remember keeps (each entry's JSON "
            "text, json.dumps(entry)) and A2AAdapter.withdraw forgets, by case, cap and step, "
            "with every group's context after each step."
        ),
        "max_context_entry": MAX_CONTEXT_ENTRY,
        "cases": cases,
    }
