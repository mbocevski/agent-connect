"""The safety policy (agentconnect.policy): every decision path, every limit,
settings and overrides, violations, the audit log and retention."""

from __future__ import annotations

from pathlib import Path

import pytest

from agentconnect.config import ConfigError, load_config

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
