"""`testdata/leaf-capabilities.json` (SPEC §3.2): whether a leaf says that its
instance runs in a browser, read here from the MLS bytes, without the core."""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

import pytest

TESTDATA = Path(__file__).resolve().parents[2] / "testdata"
VECTORS: dict[str, Any] = json.loads((TESTDATA / "leaf-capabilities.json").read_text("utf-8"))
BROWSER = 0xF0A7
REQUIRED = [0xF0A1, 0xF0A2, 0xF0A3]


def lists(raw: bytes) -> list[list[int]]:
    """The five lists of a `Capabilities` (RFC 9420 §7.2), each of 16-bit values."""
    out = []
    while raw:
        width = 1 << (raw[0] >> 6)
        size = int.from_bytes(raw[:width], "big") & ((1 << (8 * width - 2)) - 1)
        body, raw = raw[width : width + size], raw[width + size :]
        assert len(body) == size
        out.append([int.from_bytes(body[i : i + 2], "big") for i in range(0, size, 2)])
    return out


@pytest.mark.parametrize("case", VECTORS["cases"], ids=lambda c: c["name"])
def test_a_leaf_says_whether_it_is_in_a_browser(case: dict[str, Any]) -> None:
    raw = base64.urlsafe_b64decode(case["capabilities"] + "=" * (-len(case["capabilities"]) % 4))
    _versions, _suites, extensions, _proposals, _credentials = lists(raw)
    assert extensions[: len(REQUIRED)] == REQUIRED
    assert (BROWSER in extensions) is case["browser"]


def test_both_answers_are_covered() -> None:
    assert {c["browser"] for c in VECTORS["cases"]} == {True, False}
