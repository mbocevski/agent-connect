"""Write testdata/runtime-leaves.json: what the Python runtime's leaf modules
(``agentconnect.backoff``, ``agentconnect.limits``) answer for a fixed set
of inputs, so the Rust runtime (ADR-011) can be checked against them
(``runtime/tests/leaf_vectors.rs``). ``daemon/tests/test_runtime_vectors.py``
recomputes every answer, so the file can't drift from the Python.

usage: gen_runtime_vectors.py [--check]
"""

# The probabilities and sizes below shape random test inputs; naming each
# one would say nothing more.
# ruff: noqa: PLR2004

from __future__ import annotations

import json
import random
import sys
from pathlib import Path
from typing import Any

from agentconnect.backoff import Backoff
from agentconnect.clock import FakeClock
from agentconnect.limits import (
    DrainBudget,
    Limits,
    RateLimiter,
    _part_size,
    content_problem,
    inner_problem,
    json_too_deep,
    part_kind,
    valid_hop,
)

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "testdata" / "runtime-leaves.json"
SEED = 2026_11_30
START = 1_735_689_600  # 2025-01-01T00:00:00Z, the fake clocks' start
ALPHABET = ['"', "\\", "[", "]", "{", "}", ",", ":", "a", " ", "\n", "é", "\U0001f600"]


def _text(rng: random.Random) -> str:
    return "".join(rng.choice(ALPHABET) for _ in range(rng.randint(0, 12)))


def _value(rng: random.Random, level: int, top: int) -> Any:
    if level >= top or rng.random() < 0.3:
        return rng.choice(
            [_text(rng), rng.randint(-(2**40), 2**40), None, True, False, _float(rng)]
        )
    if rng.random() < 0.5:
        return [_value(rng, level + 1, top) for _ in range(rng.randint(0, 3))]
    return {_text(rng): _value(rng, level + 1, top) for _ in range(rng.randint(0, 3))}


def _float(rng: random.Random) -> float:
    edges = [0.5, -0.0, 1e16, 1.5e-7, 1e15, 0.0001, 1e-5, 2.5, 123456789012345678.0, 1e22]
    return rng.choice([*edges, rng.uniform(-1e6, 1e6) * 10 ** rng.randint(-12, 20)])


def backoff() -> dict[str, Any]:
    params = [(0.5, 60.0, 2.0), (1.0, 8.0, 2.0), (0.1, 30.0, 1.5), (2.0, 2.0, 3.0), (1.0, 1e9, 1.0)]
    return {
        "ceilings": [
            {
                "base": base,
                "cap": cap,
                "factor": factor,
                "attempts": [0, 1, 2, 5, 10, 63, 64, 65, 10_000],
                "ceiling": [
                    Backoff(base, cap, factor).ceiling(a)
                    for a in (0, 1, 2, 5, 10, 63, 64, 65, 10_000)
                ],
            }
            for base, cap, factor in params
        ],
        "invalid": [
            {"base": base, "cap": cap, "factor": factor}
            for base, cap, factor in [
                (0.0, 1.0, 2.0),
                (2.0, 1.0, 2.0),
                (1.0, 2.0, 0.5),
                (-1.0, 1.0, 2.0),
            ]
        ],
    }


def depth(rng: random.Random) -> list[dict[str, Any]]:
    cases = []
    for _ in range(300):
        text = json.dumps(_value(rng, 0, rng.randint(0, 9)), ensure_ascii=rng.random() < 0.5)
        if rng.random() < 0.3:  # not JSON: cut short, or a stray quote or backslash
            cut = rng.randint(0, len(text))
            text = text[:cut] + rng.choice(['"', "\\", "[", "{", "]"]) + text[cut:]
        limit = rng.randint(0, 10)
        cases.append({"text": text, "limit": limit, "deep": json_too_deep(text, limit)})
    return cases


PART_SHAPES: list[Any] = [
    {"text": "x"},
    {"kind": "text", "text": "x"},
    {"text": 1},
    {"data": {}},
    {"kind": "data", "data": None},
    {"file": {"uri": "x"}},
    {"raw": "AAAA", "mediaType": "x/y", "filename": "f"},
    {"url": "https://x", "metadata": {}},
    {"kind": "file", "url": "u"},
    {"kind": "text", "url": "u"},
    {"kind": 1, "data": {}},
    {"text": "x", "data": {}},
    {"data": {}, "extra": 1},
    {},
    "text",
    None,
    [],
]


VALID_SHAPES: list[dict[str, Any]] = [
    {"text": "x"},
    {"data": {"k": 1}},
    {"raw": "AAAA"},
    {"url": "https://x"},
    {"kind": "file", "file": {"uri": "x"}},
]


def parts(rng: random.Random) -> list[dict[str, Any]]:
    cases = [{"part": p, "kind": part_kind(p)} for p in PART_SHAPES]
    for _ in range(100):
        p = dict(rng.choice([s for s in PART_SHAPES if isinstance(s, dict)]))
        if rng.random() < 0.5:
            p[rng.choice(["kind", "metadata", "text", "data", "zz", "file"])] = _value(rng, 0, 2)
        cases.append({"part": p, "kind": part_kind(p)})
    return cases


def sizes(rng: random.Random) -> list[dict[str, Any]]:
    """A part's size as ``content_problem`` measures a ``file`` part."""
    cases = []
    for _ in range(200):
        value = {"raw": _value(rng, 0, rng.randint(0, 5)), _text(rng): _value(rng, 0, 3)}
        cases.append({"value": value, "size": _part_size(value)})
    return cases


def messages(rng: random.Random) -> list[dict[str, Any]]:
    """Inner messages of the content kinds (whose schema accepts any body),
    with ``inner_problem`` and ``content_problem`` under a few limits."""
    kinds = ["a2a.message", "a2a.task_status", "a2a.task_artifact", "x.unknown"]
    extras = [
        {},
        {"hop": 2**32 - 1},
        {"hop": 2**32},
        {"hop": None},
        {"hop": True},
        {"to": ["*"]},
        {"to": ["x"] * 51},
        {"to": ["x" * 129]},
        {"to": [1]},
        {"to": "*"},
        {"addressee": ["x" * 129]},
        {"addressee": "x"},
        {"addressee": [1]},
    ]
    limits_list: list[dict[str, Any]] = [
        {},
        {"allow_files": True},
        {"allow_files": True, "max_file_bytes": 40},
        {"allow_files": True, "max_file_bytes": 20},
        {"max_message_bytes": 100},
    ]
    cases = []
    for _ in range(300):
        kind = rng.choice(kinds[:3]) if rng.random() < 0.9 else kinds[3]
        shapes = (
            VALID_SHAPES if rng.random() < 0.7 else [s for s in PART_SHAPES if isinstance(s, dict)]
        )
        part = dict(rng.choice(shapes))
        if "raw" in part or "url" in part or "file" in part:
            part[next(k for k in ("raw", "url", "file") if k in part)] = "x" * rng.randint(0, 60)
        listed = rng.choice([[part], [part, {"text": "y"}], [part], [], "x", None])
        body: Any = {
            "a2a.message": {"parts": listed},
            "a2a.task_status": {"status": {"message": {"parts": listed}}},
            "a2a.task_artifact": {"artifact": {"parts": listed}},
            "x.unknown": {},
        }[kind]
        if rng.random() < 0.05:
            body = rng.choice([[], "x", None])
        inner = {"kind": kind, "body": body} | (rng.choice(extras) if rng.random() < 0.4 else {})
        if rng.random() < 0.05:
            inner["body"] = {"parts": [{"data": _deep(rng.randint(60, 70))}]}
        size = rng.choice([10, 10, 10, 99, 100, 101, 300_000])
        limits = rng.choice(limits_list)
        cases.append(
            {
                "inner": inner,
                "size": size,
                "limits": limits,
                "inner_problem": inner_problem(inner),
                "content_problem": content_problem(inner, size, Limits(**limits)),
            }
        )
    return cases


def _deep(levels: int) -> Any:
    value: Any = 0
    for n in range(levels):
        value = [value] if n % 2 else {"a": value}
    return value


def hops() -> list[dict[str, Any]]:
    values: list[Any] = [0, 1, 2**32 - 1, 2**32, -1, True, False, "1", 1.0, None, 2**64]
    return [{"value": v, "valid": valid_hop(v)} for v in values]


def rates(rng: random.Random) -> list[dict[str, Any]]:
    """Sequences of ``allow``/``allow_inner`` calls on one limiter with small
    limits, clock steps between them, and what each answered."""
    sequences = []
    for _ in range(16):
        limits: dict[str, Any] = {
            "sender_per_minute": rng.randint(1, 5),
            "group_per_minute": rng.randint(2, 12),
            "identity_rate_multiple": rng.randint(1, 3),
            "task_per_minute": rng.randint(1, 8),
            "group_task_per_minute": rng.randint(2, 16),
        }
        clock = FakeClock()  # starts at 2025-01-01T00:00:00Z, as START
        limiter = RateLimiter(clock)
        steps = []
        for _ in range(60):
            advance_ms = rng.choice([0, 0, 0, 0, 0, 500, 5_000, 30_000, 61_000])
            clock.advance(advance_ms / 1000)
            call: dict[str, Any] = {
                "advance_ms": advance_ms,
                "group": rng.choice(["g1", "g1", "g1", "g2"]),
                "sender": rng.choice(["a", "a", "b", "c"]),
                "identity": rng.choice([None, "ac:v0:x", "ac:v0:y"]),
                "direction": rng.choice(["in", "out"]),
            }
            if rng.random() < 0.3:
                call["op"] = "allow"
                answer = limiter.allow(
                    call["group"],
                    call["sender"],
                    Limits(**limits),
                    identity=call["identity"],
                    direction=call["direction"],
                )
            else:
                call["op"] = "allow_inner"
                call["kind"] = rng.choice(
                    ["a2a.message", "a2a.task_status", "a2a.task_artifact", 7]
                )
                call["body"] = rng.choice(
                    [{"taskId": "t1"}, {"taskId": "t2"}, {"taskId": ""}, {"taskId": 3}, {}, "x"]
                )
                call["requested"] = rng.random() < 0.8
                answer = limiter.allow_inner(
                    call["group"],
                    call["sender"],
                    call["kind"],
                    call["body"],
                    Limits(**limits),
                    identity=call["identity"],
                    direction=call["direction"],
                    requested=call["requested"],
                )
            steps.append(call | {"allowed": answer})
        sequences.append({"limits": limits, "steps": steps})
    return sequences


def drains(rng: random.Random) -> list[dict[str, Any]]:
    sequences = []
    for _ in range(16):
        total = rng.randint(1, 10)
        budget = DrainBudget(total=total)
        steps = []
        now = 0
        for _ in range(60):
            now += rng.choice([0, 0, 10, 600, 3599, 3600])
            if rng.random() < 0.1:
                forget = rng.random() < 0.5
                budget.reset(now if forget else None)
                steps.append({"op": "reset", "now": now if forget else None})
            else:
                sender, cap = rng.choice(["a", "b", "c"]), rng.randint(0, 4)
                steps.append(
                    {
                        "op": "take",
                        "sender": sender,
                        "cap": cap,
                        "now": now,
                        "taken": budget.take(sender, cap, now),
                    }
                )
        sequences.append({"total": total, "steps": steps})
    return sequences


def vectors() -> dict[str, Any]:
    rng = random.Random(SEED)  # noqa: S311 - test vectors, not secrets
    return {
        "description": (
            "What the Python runtime's leaf modules (agentconnect.backoff, agentconnect.limits) "
            "answer for these inputs; the Rust runtime must answer the same (ADR-011). Written by "
            "scripts/gen_runtime_vectors.py."
        ),
        "backoff": backoff(),
        "json_too_deep": depth(rng),
        "part_kind": parts(rng),
        "part_size": sizes(rng),
        "valid_hop": hops(),
        "messages": messages(rng),
        "rates": rates(rng),
        "drains": drains(rng),
    }


def render() -> str:
    """One case per line, compact within it."""
    lines = ["{"]
    items = list(vectors().items())
    for i, (key, value) in enumerate(items):
        comma = "," if i < len(items) - 1 else ""
        if isinstance(value, list):
            lines.append(f"{json.dumps(key)}: [")
            lines.extend(
                _compact(case) + ("," if j < len(value) - 1 else "") for j, case in enumerate(value)
            )
            lines.append("]" + comma)
        else:
            lines.append(f"{json.dumps(key)}: {_compact(value)}{comma}")
    lines.append("}")
    return "\n".join(lines) + "\n"


def _compact(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def main(argv: list[str]) -> int:
    text = render()
    if "--check" in argv:
        if OUT.read_text(encoding="utf-8") != text:
            print(
                f"{OUT.relative_to(ROOT)} is stale: run scripts/gen_runtime_vectors.py",
                file=sys.stderr,
            )
            return 1
        return 0
    OUT.write_text(text, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
