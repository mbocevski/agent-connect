"""Relay-sent binary fields are canonical unpadded base64url (SPEC 7.1):
``agentconnect.base64url.unb64`` decodes exactly those and refuses any other
spelling, as the Rust runtime does (``testdata/base64url.json``)."""

from __future__ import annotations

import json
import random
from pathlib import Path

import pytest

from agentconnect.base64url import b64, unb64

VECTORS = Path(__file__).resolve().parents[2] / "testdata" / "base64url.json"


def test_the_vectors_decode_and_refuse_as_listed() -> None:
    cases = json.loads(VECTORS.read_text(encoding="utf-8"))["cases"]
    assert sum(1 for c in cases if c.get("refused")) > 100
    for case in cases:
        if case.get("refused"):
            with pytest.raises(ValueError, match="not canonical"):
                unb64(case["text"])
        else:
            assert unb64(case["text"]).hex() == case["bytes"], case["text"]
            assert b64(bytes.fromhex(case["bytes"])) == case["text"]


@pytest.mark.parametrize(
    ("text", "why"),
    [
        ("Zm9v=", "padding"),
        ("Zg==", "padding that completes a quad"),
        ("AA=AAAA=", "data after padding"),
        ("Zm9+", "the standard alphabet's +"),
        ("Zm9/", "the standard alphabet's /"),
        ("Zm 9v", "whitespace"),
        ("Zm9v.", "a character outside the alphabet"),
        ("Zm9vé", "a character past ASCII"),
        ("Zm9vY", "one character over a multiple of four"),
        ("Zh", "unused bits that aren't zero (one byte)"),
        ("Zm9", "unused bits that aren't zero (two bytes)"),
    ],
)
def test_every_other_spelling_is_refused(text: str, why: str) -> None:
    with pytest.raises(ValueError, match="not canonical"):
        unb64(text)


def test_canonical_text_decodes(rng: random.Random) -> None:
    for n in range(48):
        raw = bytes(rng.getrandbits(8) for _ in range(n))
        assert unb64(b64(raw)) == raw
