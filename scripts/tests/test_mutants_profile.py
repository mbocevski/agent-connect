"""The build cargo-mutants tests: its dependencies are optimised, so that a
nightly shard finishes inside its job's time limit, and the workspace crates
are built as the tests build them, so a mutant behaves as it would there."""

from __future__ import annotations

import tomllib
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[2]


def _toml(name: str) -> dict[str, Any]:
    return tomllib.loads((REPO / name).read_text(encoding="utf-8"))


def test_mutants_build_with_a_profile_that_optimises_only_dependencies() -> None:
    config = _toml(".cargo/mutants.toml")
    profiles = _toml("Cargo.toml")["profile"]
    name = config["profile"]
    profile = profiles[str(name)]
    # As `test` for the crates under mutation: no optimisation level of its own,
    # and overflow checks and debug assertions left on.
    assert profile["inherits"] == "test"
    assert not {"opt-level", "overflow-checks", "debug-assertions"} & set(profile)
    assert profile["package"] == {"*": {"opt-level": 2}}


def test_a_short_baseline_doesnt_shorten_a_mutants_timeout_to_seconds() -> None:
    timeout = _toml(".cargo/mutants.toml")["minimum_test_timeout"]
    assert timeout >= 120
