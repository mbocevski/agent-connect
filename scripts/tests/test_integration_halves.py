"""CI runs the integration tier as two jobs; together they are `just test-int`."""

from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
JUSTFILE = (REPO / "justfile").read_text(encoding="utf-8")
CI = (REPO / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")


def _recipe(name: str) -> tuple[list[str], str]:
    """A recipe's dependencies and its commands."""
    found = re.search(rf"^{name}:(.*)\n((?:    .*\n)*)", JUSTFILE, flags=re.M)
    assert found, name
    return str(found[1]).split(), str(found[2])


def _job() -> str:
    return CI.split("\n  integration:\n", 1)[1].split("\n  ci-ok:\n", 1)[0]


def _halves() -> list[str]:
    found = re.search(r"^ +half: \[([^\]]+)\]$", _job(), flags=re.M)
    assert found
    return [h.strip() for h in str(found[1]).split(",")]


def test_the_whole_tier_is_its_two_halves_and_nothing_else() -> None:
    needs, commands = _recipe("test-int")
    assert needs == [f"test-int-{h}" for h in _halves()]
    assert commands == ""


def test_ci_runs_each_half_in_a_job_with_a_cache_of_its_own() -> None:
    assert _halves() == ["stores", "demos"]
    assert "- run: just test-int-${{ matrix.half }}\n" in _job()
    assert "key: ${{ matrix.half }}" in _job()


def test_only_the_demos_build_the_demo_image() -> None:
    stores_needs, stores = _recipe("test-int-stores")
    demos_needs, demos = _recipe("test-int-demos")
    assert stores_needs == []
    assert demos_needs == ["demo-image"]
    assert "agentconnect-relay --locked --run-ignored only" in stores
    assert "agentconnect-directory --locked --run-ignored only" in stores
    assert "pytest -q integration/tests" in demos
