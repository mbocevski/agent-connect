"""Write the trust vectors: what the Python runtime's standing rules and
approvals (``agentconnect.runtime.trust`` and its modules, ADR-007) answer
for seeded random and edge inputs, so the Rust runtime (ADR-011, phase 2g)
can be checked against them.

* ``testdata/runtime-trust-tier.json``: the restricted profile
  (``agentconnect.runtime.tier``): ``restricted_limits`` over changes in and
  out of range, and ``clamp_settings`` over groups' settings and their
  senders' overrides (``runtime/tests/trust_tier_vectors.rs``).

``daemon/tests/test_trust_vectors.py`` recomputes every answer, so the files
can't drift from the Python.

usage: gen_trust_vectors.py [--check]
"""

# The probabilities and sizes below shape random test inputs; naming each
# one would say nothing more.
# ruff: noqa: PLR2004

from __future__ import annotations

import dataclasses
import json
import random
import sys
from pathlib import Path
from typing import Any

from agentconnect.policy import Settings, check_changes
from agentconnect.runtime.tier import LIMITS, clamp_settings, restricted_limits

ROOT = Path(__file__).resolve().parents[1]
TIER_OUT = ROOT / "testdata" / "runtime-trust-tier.json"
SEED = 2026_12_07

# Names no limit has, spelled as `repr` writes them in interesting ways: a
# quote of each kind, an escape, non-ASCII that is and isn't printable.
ODD_NAMES = (
    "max_messages",
    "",
    "it's",
    'say "hi"',
    "both ' and \"",
    "back\\slash",
    "new\nline",
    "tab\t",
    "\x00nul",
    "\x7fdel",
    "\x85next line",
    "\xa0no-break",
    "\u200bzero width",
    chr(0x2028) + "line sep",
    chr(0xE000) + "private",
    "cr\xe8me",
    "\U0001f600",
    "\U000e0001tag",
    chr(0x3000) + "ideographic space",
)
# Values a limit may be given besides a whole number in range.
ODD_VALUES: tuple[Any, ...] = (0, -1, True, False, 1.0, 2.5, "4", None, [], {}, 10**15)


def _change(rng: random.Random) -> tuple[str, Any]:
    limit = rng.choice(LIMITS)
    roll = rng.random()
    if roll < 0.55:
        return limit.name, rng.randint(1, limit.ceiling)
    if roll < 0.65:
        return limit.name, rng.choice([1, limit.ceiling, limit.default])
    if roll < 0.75:
        return limit.name, limit.ceiling + rng.choice([1, 2, 1000])
    if roll < 0.9:
        return limit.name, rng.choice(ODD_VALUES)
    return rng.choice(ODD_NAMES), rng.randint(1, 10)


def limits_vectors(rng: random.Random) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = [{"raw": None, "limits": restricted_limits(None)}]
    for _ in range(260):
        raw = dict(_change(rng) for _ in range(rng.randint(0, 4)))
        # As text too: the first change refused is the first in its order.
        case: dict[str, Any] = {"raw": raw, "raw_text": json.dumps(raw)}
        try:
            case["limits"] = restricted_limits(raw)
        except ValueError as err:
            case["error"] = str(err)
        out.append(case)
    # Each odd name once whatever the draws, so every way `repr` spells one is
    # pinned; and a carriage return, kept out of the draws so the sections
    # after this one draw as they did.
    for name in (*ODD_NAMES, "carriage\rreturn"):
        raw = {name: 1}
        case = {"raw": raw, "raw_text": json.dumps(raw)}
        try:
            case["limits"] = restricted_limits(raw)
        except ValueError as err:
            case["error"] = str(err)
        out.append(case)
    return out


def _settings(rng: random.Random) -> dict[str, Any]:
    """Changes to a group's settings, and its senders' overrides."""
    values: dict[str, Any] = {}
    if rng.random() < 0.7:
        values["max_message_bytes"] = rng.choice([1024, 16 * 1024, 64 * 1024, 100_000, 262_144])
    if rng.random() < 0.7:
        values["sender_per_minute"] = rng.choice([1, 4, 10, 30])
    if rng.random() < 0.7:
        values["task_per_minute"] = rng.choice([1, 20, 60, 300])
    if rng.random() < 0.5:
        values["allow_files"] = rng.choice([True, False])
    if rng.random() < 0.4:
        values["max_file_bytes"] = rng.choice([1024, 200_000])
    if rng.random() < 0.3:
        values["frame_text"] = rng.choice([True, False])
    if rng.random() < 0.3:
        values["group_per_minute"] = rng.choice([10, 60, 120])
    if rng.random() < 0.6:
        senders: dict[str, Any] = {}
        for i in range(rng.randint(1, 3)):
            over: dict[str, Any] = {}
            for name, options in (
                ("max_message_bytes", [1024, 32 * 1024, 200_000]),
                ("sender_per_minute", [1, 8, 30]),
                ("task_per_minute", [5, 100, 300]),
                ("allow_files", [True, False]),
                ("max_file_bytes", [2048, 100_000]),
            ):
                if rng.random() < 0.5:
                    over[name] = rng.choice(options)
            senders[f"ac:v0:sender{i}"] = over
        values["senders"] = senders
    return values


def clamp_vectors(rng: random.Random) -> list[dict[str, Any]]:
    out = []
    for _ in range(160):
        # A group's stored overrides, as the store keeps them: each value
        # one its knob accepts (check_changes), the senders' apart.
        values = _settings(rng)
        check_changes({k: v for k, v in values.items() if k != "senders"}, sender=False)
        for over in (values.get("senders") or {}).values():
            check_changes(over, sender=True)
        settings = Settings().merged(values)
        raw = dict(_change(rng) for _ in range(rng.randint(0, 3)) if rng.random() < 0.8)
        try:
            limits = restricted_limits(raw)
        except ValueError:
            limits = restricted_limits()
            raw = {}
        clamped = clamp_settings(settings, limits)
        out.append(
            {
                "settings": values,
                "raw_text": json.dumps(raw),
                "clamped": dataclasses.asdict(clamped),
            }
        )
    # Stored overrides no knob check would accept, as a database written
    # elsewhere could hold: whole numbers past i64 and floats either side of
    # a limit, each clamped as min() clamps it. They draw nothing.
    for odd in (2**63, 2**64 - 1, 1e30, 2.5):
        values = {
            "senders": {
                "ac:v0:odd": dict.fromkeys(
                    ("max_message_bytes", "sender_per_minute", "task_per_minute"), odd
                )
            }
        }
        clamped = clamp_settings(Settings().merged(values), restricted_limits())
        out.append(
            {
                "settings": values,
                "raw_text": "{}",
                "clamped": dataclasses.asdict(clamped),
            }
        )
    return out


def tier_vectors() -> dict[str, Any]:
    rng = random.Random(SEED)  # noqa: S311 - test vectors, not secrets
    return {
        "limits_table": [[x.name, x.default, x.ceiling] for x in LIMITS],
        "restricted_limits": limits_vectors(rng),
        "clamp_settings": clamp_vectors(rng),
    }


def render(data: dict[str, Any]) -> str:
    """One case per line, compact within it."""
    lines = ["{"]
    items = list(data.items())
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
    # ASCII only: names hold characters an editor or a hook would change.
    return json.dumps(value, separators=(",", ":"))


def outputs() -> dict[Path, str]:
    """Each vector file and what it should hold."""
    return {TIER_OUT: render(tier_vectors())}


def main(argv: list[str]) -> int:
    for path, text in outputs().items():
        if "--check" not in argv:
            path.write_text(text, encoding="utf-8")
        elif not path.exists() or path.read_text(encoding="utf-8") != text:
            print(
                f"{path.relative_to(ROOT)} is stale: run scripts/gen_trust_vectors.py",
                file=sys.stderr,
            )
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
