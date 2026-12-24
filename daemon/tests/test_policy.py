"""The safety policy (agentconnect.policy): every decision path, every limit,
settings and overrides, violations, the audit log and retention."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from agentconnect.config import ConfigError, load_config
from agentconnect.policy import KNOB, PolicyError

VECTORS = Path(__file__).resolve().parents[2] / "testdata" / "runtime-policy.json"

# -- decisions -----------------------------------------------------------------------


# -- limits ---------------------------------------------------------------------------


# -- settings -------------------------------------------------------------------------


@pytest.mark.parametrize(
    "line",
    [
        'require_approval = "maybe"',
        "sender_per_minute = 0",
        "audit_retention_days = 0",
        "transcript_max_bytes = 10",
        "audit_max_rows_per_group = 5",
        "audit_max_rows_per_sender = 999999",
    ],
)
def test_config_rejects_bad_policy_values(tmp_path: Path, line: str) -> None:
    cfg = tmp_path / "c.toml"
    cfg.write_text(f"[policy]\n{line}\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="policy"):
        load_config(cfg, environ={})


def test_each_setting_takes_and_refuses_the_recorded_values() -> None:
    """The bounds a ``[policy]`` table is held to before the node, which has
    its own (``runtime/tests/policy_vectors.rs``), sees it. A refusal names
    them, so a moved bound fails here."""
    refused: set[str] = set()
    for case in json.loads(VECTORS.read_text(encoding="utf-8"))["check_changes"]:
        ((name, value),) = case["changes"].items()
        knob = KNOB.get(name)
        if knob is None or value is None or (case["sender"] and not knob.per_sender):
            continue  # refused, or a reset, before the value is looked at
        try:
            answer: dict[str, Any] = {"ok": {name: knob.check(value)}}
        except PolicyError as e:
            answer = {"error": str(e)}
            refused.add(name)
        assert answer == {k: case[k] for k in ("ok", "error") if k in case}, case
    assert refused == KNOB.keys()


# -- violations ------------------------------------------------------------------------


# -- audit and transcript --------------------------------------------------------------


@pytest.mark.parametrize(
    "line", ["sender_per_minute = 31", "group_per_minute = 121", "max_message_bytes = 262145"]
)
def test_limits_can_only_be_lowered(tmp_path: Path, line: str) -> None:
    cfg = tmp_path / "c.toml"
    cfg.write_text(f"[policy]\n{line}\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="policy"):
        load_config(cfg, environ={})
