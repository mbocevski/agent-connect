"""Membership events, policy events and the update threshold
(docs/groups.md), and the ``[groups]`` config."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from agentconnect.config import (
    MAX_LEAVE_TIMEOUT_SECS,
    MIN_LEAVE_TIMEOUT_SECS,
    ConfigError,
    load_config,
)


def _load(tmp_path: Path, text: str) -> Any:
    path = tmp_path / "config.toml"
    path.write_text(text, encoding="utf-8")
    return load_config(path, {"HOME": str(tmp_path)})


def test_the_leave_timeout_can_only_be_shortened(tmp_path: Path) -> None:
    assert _load(tmp_path, "").groups_leave_timeout_secs == MAX_LEAVE_TIMEOUT_SECS
    cfg = _load(tmp_path, f"[groups]\nleave_timeout_secs = {MIN_LEAVE_TIMEOUT_SECS}\n")
    assert cfg.groups_leave_timeout_secs == MIN_LEAVE_TIMEOUT_SECS
    for bad in (MIN_LEAVE_TIMEOUT_SECS - 1, MAX_LEAVE_TIMEOUT_SECS + 1):
        with pytest.raises(ConfigError, match="leave_timeout_secs"):
            _load(tmp_path, f"[groups]\nleave_timeout_secs = {bad}\n")
    with pytest.raises(ConfigError, match="unknown key"):
        _load(tmp_path, "[groups]\nauto_leave = true\n")
    with pytest.raises(ConfigError, match="must be int"):
        _load(tmp_path, '[groups]\nleave_timeout_secs = "soon"\n')


# -- roles and the policy -----------------------------------------------------------------


def test_departed_roles_cleanup_can_be_turned_off(tmp_path: Path) -> None:
    assert _load(tmp_path, "").groups_cleanup_departed_roles is True
    cfg = _load(tmp_path, "[groups]\ncleanup_departed_roles = false\n")
    assert cfg.groups_cleanup_departed_roles is False
    with pytest.raises(ConfigError, match="must be bool"):
        _load(tmp_path, '[groups]\ncleanup_departed_roles = "no"\n')
