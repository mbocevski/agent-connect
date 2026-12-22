"""A config written back as tables (``config_tables``) makes the same config
again, so a host that has only the ``Config`` can open the Rust node, which
reads tables and an environment."""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path
from typing import Any

import pytest

from agentconnect.config import (
    CONFIG_KEYS,
    Config,
    ConfigError,
    config_from_tables,
    config_tables,
)

VECTORS = Path(__file__).parents[2] / "testdata" / "runtime-config.json"
CASES: list[dict[str, Any]] = json.loads(VECTORS.read_text(encoding="utf-8"))["cases"]
#: What the caller's environment would say instead, were it let through.
OUTRANKING = {
    "AC_RELAY_URL": "wss://other.example.org",
    "AC_RELAY_HOST": "other.example.org",
    "AC_DATA_DIR": "/srv/other",
}


def test_every_recorded_config_is_made_again() -> None:
    made, valid = 0, sum("config" in case for case in CASES)
    for case in CASES:
        path, locked = Path(case["file"]), case["root_owned"]
        try:
            config = config_from_tables(case["tables"], locked, path, case["environ"])
        except ConfigError:
            continue
        tables, environ = config_tables(config, {**case["environ"], **OUTRANKING})
        json.dumps(tables)  # as the node takes them
        assert config_from_tables(tables, locked, path, environ) == config, case["name"]
        made += 1
    assert made == valid > 0


def test_every_field_of_a_config_has_a_key() -> None:
    """One added without a key would be lost on the way to the node."""
    fields = {f.name for f in dataclasses.fields(Config)}
    assert fields - {k.field for k in CONFIG_KEYS} == {"relay_rest_url", "config_root_owned"}


def test_what_no_key_says_is_refused() -> None:
    config = config_from_tables({}, False, Path("/c/config.toml"), {})
    with pytest.raises(ValueError, match="relay_rest_url"):
        config_tables(config.with_overrides(relay_rest_url="http://127.0.0.1:1"), {})


def test_only_the_variables_that_outrank_a_key_go() -> None:
    config = config_from_tables({}, False, Path("/c/config.toml"), {})
    _, environ = config_tables(config, {**OUTRANKING, "HTTPS_PROXY": "http://proxy.test"})
    assert environ == {"HTTPS_PROXY": "http://proxy.test"}
