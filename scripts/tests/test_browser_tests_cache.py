"""The browser-tests job writes no caches.

It runs a browser build Playwright downloads with no digest check, a
third-party binary. A cache it saved on main would be restored by other jobs,
a release among them, so it restores and saves none: setup-uv's cache off,
rust-cache never saving, no actions/cache."""

from __future__ import annotations

import re
from pathlib import Path

WORKFLOW = Path(__file__).resolve().parents[2] / ".github" / "workflows" / "browser-tests.yml"


def _steps() -> list[str]:
    text = WORKFLOW.read_text(encoding="utf-8")
    return [str(s) for s in re.split(r"^(?= {6}- )", text, flags=re.M)[1:]]


def test_setup_uv_keeps_no_cache() -> None:
    steps = [s for s in _steps() if "uses: astral-sh/setup-uv@" in s]
    assert steps
    for step in steps:
        assert re.search(r"^ {10}enable-cache: false$", step, re.M), step


def test_rust_cache_never_saves() -> None:
    for step in (s for s in _steps() if "uses: Swatinem/rust-cache@" in s):
        assert re.search(r"^ {10}save-if: false$", step, re.M), step


def test_no_other_cache_action() -> None:
    for step in _steps():
        assert "uses: actions/cache" not in step, step
