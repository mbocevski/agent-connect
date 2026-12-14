"""Vectors of the runtime-capabilities.json file: what this instance tells a
group it accepts, and when it sends its own Agent Card, as the Python
runtime's ``Engine.send_capabilities``, ``Engine._queue_card`` and
``Engine.card_after_hold`` do (``runtime/tests/capabilities_vectors.rs``).

Each case gives the group's adapters, in the order the group delivers to
them (their names, the words each accepts, the card each has, if any), what
the send answers (taken, or refused with a code), and what the store holds
(a card kept back, a connection ending). It records what the runtime asked
to send (the group, the body, to whom, the kind, internal), what it wrote
to the store, and what it logged (the event and its fields).

- ``capabilities``: the accepted words of every adapter, in order, once
  each; a word that isn't a control word dropped and logged with its
  adapter's name; a refused send logged with its code, never raised.
- ``card``: the first adapter with a card speaks for the group; a card the
  A2A form doesn't read is refused and never sent; a send held while a
  connection ends keeps the card back (``card_held/<group>``); any other
  refusal is logged with its code.
- ``after_hold``: a card kept back goes to the whole group once no
  connection in it is ending, and the mark goes with it.
"""

import asyncio
import types
from typing import Any

from agentconnect.runtime import engine as engine_module
from agentconnect.runtime.engine import DaemonError, Engine

FILE = "runtime-capabilities.json"

GROUP = "fIdXQ_h9VnIUKzSKeIp6xw"

# A card the A2A form reads, and two it doesn't (a name that isn't text,
# skills that aren't a list).
CARD = {
    "name": "Planner",
    "description": "Plans releases.",
    "version": "1.0.0",
    "supportedInterfaces": [{"url": "http://localhost/", "protocolBinding": "JSONRPC"}],
    "capabilities": {},
    "defaultInputModes": ["text/plain"],
    "defaultOutputModes": ["text/plain"],
    "skills": [{"id": "plan", "name": "Plan", "description": "Plans.", "tags": ["plan"]}],
}
OTHER = CARD | {"name": "Other"}
BAD_NAME = CARD | {"name": 5}
BAD_SKILLS = CARD | {"skills": "plan"}


class _Adapter:
    def __init__(self, accepts: list[str], card: dict[str, Any] | None) -> None:
        self._caps = types.SimpleNamespace(accepts=accepts, agent_card=card)

    def capabilities(self) -> Any:
        return self._caps


def _engine(case: dict[str, Any], out: dict[str, Any]) -> Engine:
    """An engine whose adapters, send and store are the case's, each call
    recorded in ``out``."""
    engine = object.__new__(Engine)
    adapters = {a["name"]: _Adapter(a["accepts"], a.get("card")) for a in case["adapters"]}
    engine.adapters = adapters  # ty: ignore[invalid-assignment]
    names = [a["name"] for a in case["adapters"]]
    engine.adapter_names = lambda _gid: list(names)  # ty: ignore[invalid-assignment]
    engine.targets = lambda _gid: [adapters[n] for n in names]  # ty: ignore[invalid-assignment]
    refused = case.get("refused")

    def send_message(group_id: str, body: Any, **kw: Any) -> str:
        out["sent"].append(
            {
                "group": group_id,
                "body": body,
                "to": kw.get("to"),
                "kind": kw.get("kind"),
                "internal": kw.get("internal", False),
            }
        )
        if refused is not None:
            raise DaemonError(refused, "refused")
        return "m-1"

    engine.send_message = send_message
    kv: dict[str, str] = dict(case.get("kv", {}))
    out["kv"] = kv

    def kv_set(key: str, value: str) -> None:
        kv[key] = value

    def kv_delete(key: str) -> None:
        kv.pop(key, None)

    engine.store = types.SimpleNamespace(  # ty: ignore[invalid-assignment]
        kv_get=kv.get,
        kv_set=kv_set,
        kv_delete=kv_delete,
        auto_ending=lambda _gid: case.get("ending", False),
    )
    return engine


class _Log:
    """The engine's logger, each line recorded: its level, event and fields."""

    def __init__(self) -> None:
        self.lines: list[dict[str, Any]] = []

    def __getattr__(self, level: str) -> Any:
        def line(event: str, **fields: Any) -> None:
            self.lines.append({"level": level, "event": event, **dict(sorted(fields.items()))})

        return line


def _run(op: str, case: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {"op": op, "case": case, "sent": []}
    engine = _engine(case, out)
    log, real = _Log(), engine_module.LOG
    engine_module.LOG = log
    try:
        if op == "capabilities":
            asyncio.run(engine.send_capabilities(GROUP))
        elif op == "card":
            engine._queue_card(GROUP, case["to"])
        else:
            engine.card_after_hold(GROUP)
    finally:
        engine_module.LOG = real
    out["logs"] = log.lines
    out["kv"] = dict(sorted(out["kv"].items()))
    return out


def _cases() -> list[tuple[str, dict[str, Any]]]:
    def adapters(*specs: tuple[str, list[str], dict[str, Any] | None]) -> list[Any]:
        return [{"name": n, "accepts": a, "card": c} for n, a, c in specs]

    held = {f"card_held/{GROUP}": "1"}
    return [
        # The words each adapter accepts, in order, once each.
        ("capabilities", {"adapters": adapters(("a2a", ["text", "data"], None))}),
        (
            "capabilities",
            {
                "adapters": adapters(
                    ("a2a", ["text", "data"], None), ("sse", ["data", "x.custom/v1"], None)
                )
            },
        ),
        ("capabilities", {"adapters": []}),
        ("capabilities", {"adapters": adapters(("quiet", [], None))}),
        # A word that isn't a control word stays here, logged.
        (
            "capabilities",
            {
                "adapters": adapters(
                    ("custom", ["Text", "two words", "x" * 65, "ok-1", ""], None),
                    ("a2a", ["text"], None),
                )
            },
        ),
        ("capabilities", {"adapters": adapters(("edge", ["x" * 64, "a/b.c_d-e"], None))}),
        # A refused send is logged with its code, never raised.
        ("capabilities", {"adapters": adapters(("a2a", ["text"], None)), "refused": "not_found"}),
        # The first adapter with a card speaks for the group.
        ("card", {"adapters": adapters(("a2a", ["text"], CARD)), "to": ["*"]}),
        (
            "card",
            {
                "adapters": adapters(
                    ("sse", ["data"], None), ("a2a", ["text"], CARD), ("b", ["text"], OTHER)
                ),
                "to": ["ac:v0:newcomer"],
            },
        ),
        ("card", {"adapters": adapters(("sse", ["data"], None)), "to": ["*"]}),
        ("card", {"adapters": [], "to": ["*"]}),
        # A card the form doesn't read is refused and never sent.
        ("card", {"adapters": adapters(("a2a", ["text"], BAD_NAME)), "to": ["*"]}),
        ("card", {"adapters": adapters(("a2a", ["text"], BAD_SKILLS)), "to": ["*"]}),
        (
            "card",
            {
                "adapters": adapters(("a2a", ["text"], BAD_NAME), ("b", ["text"], OTHER)),
                "to": ["*"],
            },
        ),
        # Held while a connection ends: kept back for later.
        (
            "card",
            {"adapters": adapters(("a2a", ["text"], CARD)), "to": ["*"], "refused": "not_sent"},
        ),
        # Any other refusal is logged with its code.
        (
            "card",
            {"adapters": adapters(("a2a", ["text"], CARD)), "to": ["*"], "refused": "too_large"},
        ),
        # A card kept back goes once no connection here is ending.
        ("after_hold", {"adapters": adapters(("a2a", ["text"], CARD)), "kv": held}),
        (
            "after_hold",
            {"adapters": adapters(("a2a", ["text"], CARD)), "kv": held, "ending": True},
        ),
        ("after_hold", {"adapters": adapters(("a2a", ["text"], CARD))}),
        ("after_hold", {"adapters": adapters(("a2a", ["text"], CARD)), "ending": True}),
        (
            "after_hold",
            {
                "adapters": adapters(("a2a", ["text"], CARD)),
                "kv": held,
                "refused": "not_sent",
            },
        ),
    ]


def vectors(gen: Any) -> dict[str, Any]:
    del gen  # nothing random: every case is written out
    return {
        "about": (
            "What this instance tells a group it accepts and when it sends its own Agent "
            "Card, as the Python runtime's send_capabilities, _queue_card and "
            "card_after_hold do: each case's adapters, send answer and store, with what was "
            "sent, written and logged."
        ),
        "group": GROUP,
        "cases": [_run(op, case) for op, case in _cases()],
    }
