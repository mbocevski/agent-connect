"""Only runs on main save Rust caches, and some jobs save none.

A cache a pull request saves can be read by that pull request alone, and the
repository's caches share one size limit, so every such copy pushes out one
that other runs could use."""

from __future__ import annotations

import re
from pathlib import Path

WORKFLOWS = Path(__file__).resolve().parents[2] / ".github" / "workflows"
SAVE_IF = "save-if: ${{ github.ref == 'refs/heads/main' }}"
# A job that runs a third-party binary saves no cache at all
# (test_browser_tests_cache.py).
NEVER = "save-if: false"


def _cache_steps() -> list[tuple[str, str]]:
    """The workflow and the text of each step that uses rust-cache."""
    found: list[tuple[str, str]] = []
    for path in sorted(WORKFLOWS.glob("*.yml")):
        steps = re.split(r"^(?= {6}- )", path.read_text(encoding="utf-8"), flags=re.M)
        found += [(path.name, s) for s in steps if "uses: Swatinem/rust-cache@" in s]
    return found


def test_every_rust_cache_step_saves_only_on_main() -> None:
    steps = _cache_steps()
    assert steps
    for name, step in steps:
        assert SAVE_IF in step or NEVER in step, f"{name}: {step}"
