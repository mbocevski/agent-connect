"""Vectors of the runtime-failed.json file: what a message that fails alone
is reported with (``_failure_labels`` and ``_failure_sender`` in
``agentconnect.runtime.engine``) and when its ``message_failed`` event is
raised (``Engine._failed_report`` and ``Engine._failed_counted``), for
``runtime::failed`` (``runtime/tests/failed_vectors.rs``).

* ``labels``: an envelope and the core's event for it (``None`` when the
  core gave none), its plaintext base64 as the Rust runtime's event carries
  it (base64url, unpadded), and the identity, kind, size and inner message
  reported. Envelopes
  and events of every shape, sound or not: a report never fails on the
  input that failed the message.
* ``senders``: who a failure is reported against, checked by the core or
  not.
* ``reports``: seeded runs of failures over a few groups and senders, each
  with its time, the group's violation window, the count its event carries
  (``None``: counted toward the next one) and the pairs tracked after it,
  oldest first, with a small cap so the oldest are forgotten.
"""

# ruff: noqa: PLR2004 - the seeded draws' odds

import base64
import collections
import json
import random
from types import SimpleNamespace
from typing import Any, cast

from agentconnect.runtime import engine as engine_module
from agentconnect.runtime.engine import Engine, _failure_labels, _failure_sender

FILE = "runtime-failed.json"

KINDS = ["a2a.message", "a2a.task_status", "control.pause", "not.a.kind", "", 7, None]
ENVELOPE_KINDS = ["application", "commit", "welcome_wrapped", "knock", "bogus", 3, None]


def _b64(raw: bytes) -> str:
    """Base64url without padding, as the core encodes a plaintext."""
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _plaintext(rng: random.Random) -> Any:
    """A plaintext as the Rust event carries it (base64), or a value of
    another type."""
    pick = rng.randrange(7)
    if pick == 0:
        return 12
    if pick == 1:
        return None
    if pick == 2:
        return _b64(b"not json")
    if pick == 3:
        return _b64(b"[1, 2]")
    kind = rng.choice(KINDS)
    inner: dict[str, Any] = {"v": 1, "kind": kind, "body": {"text": "x" * rng.randrange(40)}}
    if rng.random() < 0.3:
        inner["origin"] = rng.choice(["human", "agent"])
    return _b64(json.dumps(inner).encode())


def _sender(rng: random.Random) -> Any:
    pick = rng.randrange(5)
    if pick == 0:
        return {"identity": f"ac:v0:{rng.randrange(1000)}"}
    if pick == 1:
        return {"identity": 5}
    if pick == 2:
        return "ac:v0:flat"
    if pick == 3:
        return {}
    return None


def _event(rng: random.Random) -> Any:
    pick = rng.randrange(6)
    if pick == 0:
        return None
    if pick == 1:
        return ["not", "a", "dict"]
    if pick == 2:
        return {"type": "commit"}
    event: dict[str, Any] = {"type": "application"}
    if rng.random() < 0.9:
        event["sender"] = _sender(rng)
    if rng.random() < 0.9:
        event["plaintext"] = _plaintext(rng)
    return event


def _env(rng: random.Random) -> dict[str, Any]:
    env: dict[str, Any] = {"msg_id": f"m-{rng.randrange(1000)}"}
    if rng.random() < 0.85:
        env["sender"] = rng.choice([f"mbox-{rng.randrange(100)}", 9])
    if rng.random() < 0.9:
        env["kind"] = rng.choice(ENVELOPE_KINDS)
    if rng.random() < 0.8:
        env["ct"] = rng.choice(["Y" * rng.randrange(1, 60), 77])
    return env


def _python_event(event: Any) -> Any:
    """The event as the Python runtime's core hands it: plaintext bytes."""
    if not isinstance(event, dict) or not isinstance(event.get("plaintext"), str):
        return event
    return {**event, "plaintext": _unb64(event["plaintext"])}


def _labels(rng: random.Random) -> list[dict[str, Any]]:
    cases = []
    for _ in range(80):
        env, event = _env(rng), _event(rng)
        identity, kind, size, inner = _failure_labels(env, _python_event(event))
        cases.append(
            {
                "env": env,
                "event": event,
                "identity": identity,
                "kind": kind,
                "size": size,
                "inner": inner,
            }
        )
    return cases


def _senders() -> list[dict[str, Any]]:
    cases = []
    for identity in ["ac:v0:alice", "mailbox:mbox-1", "unknown"]:
        for checked in [True, False]:
            reported, audited, claimed = _failure_sender(identity, checked)
            cases.append(
                {
                    "identity": identity,
                    "checked": checked,
                    "reported": reported,
                    "audited": audited,
                    "claimed": claimed,
                }
            )
    return cases


def _report_run(rng: random.Random, cap: int) -> dict[str, Any]:
    """One run of failures through the engine's own two methods, on a
    stand-in that has only what they read."""
    clock = {"now": 1_000}
    windows = {"g1": 60, "g2": 300, "": 30}
    stub = cast(
        "Engine",
        SimpleNamespace(
            now=lambda: clock["now"],
            safety=SimpleNamespace(
                settings=lambda g: SimpleNamespace(violation_window_secs=windows[g])
            ),
            _failed=collections.OrderedDict(),
        ),
    )
    steps = []
    module = cast("Any", engine_module)
    saved = module.MAX_FAILED_TRACKED
    module.MAX_FAILED_TRACKED = cap
    try:
        for _ in range(60):
            clock["now"] += rng.choice([0, 1, 5, 20, 45, 70, 400])
            key = (rng.choice(["g1", "g2", ""]), rng.choice(["ac:v0:a", "ac:v0:b", "unverified"]))
            count = Engine._failed_report(stub, key)
            Engine._failed_counted(stub, key, reported=count is not None)
            steps.append(
                {
                    "now": clock["now"],
                    "group": key[0],
                    "identity": key[1],
                    "window": windows[key[0]],
                    "count": count,
                    "tracked": [
                        [g, i, last, since] for (g, i), (last, since) in stub._failed.items()
                    ],
                }
            )
    finally:
        module.MAX_FAILED_TRACKED = saved
    return {"cap": cap, "steps": steps}


def vectors(gen: Any) -> dict[str, Any]:
    rng = random.Random(gen.SEED + 8101)  # noqa: S311 - test vectors, not secrets
    return {
        "about": "what a message that fails alone is reported with, and when",
        "max_failed_tracked": engine_module.MAX_FAILED_TRACKED,
        "labels": _labels(rng),
        "senders": _senders(),
        "reports": [_report_run(rng, cap) for cap in (3, 6, 10_000)],
    }
