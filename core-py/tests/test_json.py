"""JSON from a peer or the relay, and A2A parts, as the binding reads them for
the A2A adapter and the SDK: the runtime's own rules (testdata/runtime-json.json,
testdata/a2a-parts.json), with no panic and nothing of the text in an error."""

from __future__ import annotations

import json
import math
import random
import threading
from pathlib import Path
from typing import Any

import pytest

import agentconnect_core as ac

TESTDATA = Path(__file__).resolve().parents[2] / "testdata"
VECTORS = json.loads((TESTDATA / "runtime-json.json").read_text(encoding="utf-8"))
PARTS = json.loads((TESTDATA / "a2a-parts.json").read_text(encoding="utf-8"))
MAX_LEVELS = 128
REASONS = {"not UTF-8", "JSON nested too deep", "integer out of range", "not JSON"}


def _exact(value: Any) -> str:
    """Types, key order, the sign of a zero and every digit of a float."""
    return repr(value)


def _refusal(text: Any) -> str:
    with pytest.raises(ValueError) as e:  # noqa: PT011 - the text is checked by the callers
        ac.load_json(text)
    assert type(e.value) is ValueError
    assert e.value.__context__ is None
    assert str(e.value) in REASONS
    return str(e.value)


def test_every_text_is_read_as_the_vectors_say() -> None:
    assert len(VECTORS["loads"]) > 400
    for case in VECTORS["loads"]:
        text = case["text"]
        for given in (text, text.encode(), bytearray(text.encode())):
            if case.get("refused"):
                _refusal(given)
            else:
                assert json.dumps(ac.load_json(given)) == case["dumped"], text
                assert _exact(ac.load_json(given)) == _exact(json.loads(text)), text


def test_bytes_are_utf_8() -> None:
    for case in VECTORS["bytes"]:
        raw = bytes.fromhex(case["hex"])
        if case.get("refused"):
            _refusal(raw)
        else:
            assert ac.load_json(raw) == case["value"]
    assert _refusal(b'"\xff"') == "not UTF-8"
    # A str can hold a lone surrogate itself, not only its escape.
    assert _refusal('"\ud800"') == "not UTF-8"


def test_json_nested_past_128_levels_is_refused_before_it_is_parsed() -> None:
    seen = set()
    for case in VECTORS["nested"]:
        if case["limit"] != MAX_LEVELS:
            continue
        text = case["open"] * case["levels"] + "1" + case["close"] * case["levels"]
        seen.add(case["refused"])
        if case["refused"]:
            assert _refusal(text) == "JSON nested too deep"
        else:
            assert ac.load_json(text) == json.loads(text)
    assert seen == {True, False}


def test_deep_json_on_a_small_stack_is_refused_or_read() -> None:
    """The smallest stack a secondary thread has on the platforms (macOS)."""
    answers: list[object] = []

    def read() -> None:
        for levels in (MAX_LEVELS, MAX_LEVELS + 1, 500_000):
            try:
                ac.load_json("[" * levels + "]" * levels)
                answers.append(None)
            except ValueError as e:
                answers.append(str(e))

    before = threading.stack_size(512 * 1024)
    try:
        thread = threading.Thread(target=read)
        thread.start()
    finally:
        threading.stack_size(before)
    thread.join()
    assert answers == [None, "JSON nested too deep", "JSON nested too deep"]


def test_a_refusal_never_quotes_the_text() -> None:
    for text in (
        '{"password": hunter2}',
        '{"password": "hunter2"',
        '["hunter2", 99999999999999999999]',
        '"hunter2\\ud800"',
        '"hunter2\ud800"',
        b'"hunter2\xff"',
        "hunter2",
    ):
        assert "hunter2" not in _refusal(text)


def test_a_lone_surrogate_a_repeated_key_replaces_is_refused_too() -> None:
    """``json.loads`` never hands such a value out, so a check of what it
    returned misses it. SPEC 7.2 allows no lone surrogate, so the text is
    refused: the one input where the runtime is stricter than
    ``agentconnect.limits.loads``."""
    assert json.loads('{"a": "\\ud800", "a": 1}') == {"a": 1}
    _refusal('{"a": "\\ud800", "a": 1}')


@pytest.mark.parametrize("text", [None, 1, ["{}"], memoryview(b"{}")])
def test_anything_but_text_is_a_type_error(text: Any) -> None:
    with pytest.raises(TypeError, match="str, bytes or bytearray"):
        ac.load_json(text)


def test_random_and_damaged_json_is_read_as_python_reads_it(rng: random.Random) -> None:
    def value(depth: int) -> Any:  # noqa: PLR0911
        pick = rng.randrange(8 if depth < 4 else 6)
        if pick == 0:
            return rng.choice([None, True, False])
        if pick == 1:
            return rng.randrange(-(2**63), 2**64)
        if pick == 2:
            return rng.uniform(-1, 1) * 10.0 ** rng.randrange(-300, 300)
        if pick == 3:
            return rng.randrange(1, 100)
        if pick in {4, 5}:
            return "".join(rng.choice('ab"\\[]{}:, \n\x00é😀') for _ in range(rng.randrange(8)))
        if pick == 6:
            return [value(depth + 1) for _ in range(rng.randrange(4))]
        return {str(value(4)): value(depth + 1) for _ in range(rng.randrange(4))}

    def exact(text: str) -> Any:
        """``json.loads``, refusing what no runtime holds exactly (SPEC 7.2)."""

        def refuse(_: str) -> Any:
            raise ValueError

        def integer(digits: str) -> int:
            n = int(digits)
            if digits == "-0" or not -(2**63) <= n < 2**64:
                raise ValueError
            return n

        def number(digits: str) -> float:
            if not math.isfinite(float(digits)):
                raise ValueError
            return float(digits)

        out = json.loads(text, parse_constant=refuse, parse_int=integer, parse_float=number)
        json.dumps(out, ensure_ascii=False).encode()  # a lone surrogate has no UTF-8
        return out

    refused = 0
    for _ in range(3000):
        text = json.dumps(value(0), ensure_ascii=rng.random() < 0.5)
        if rng.random() < 0.6:
            at = rng.randrange(len(text) + 1)
            text = text[:at] + rng.choice('"\\[]{}:,0-1e. \n') + text[at + rng.randrange(2) :]
        try:
            want = _exact(exact(text))
        except ValueError:
            want = None
        if want is None:
            _refusal(text)
            refused += 1
        else:
            assert _exact(ac.load_json(text)) == want, text
    assert refused > 100


def test_a_part_has_the_kind_the_vectors_give() -> None:
    for case in PARTS["valid"]:
        assert ac.part_kind(case["part"]) == case["kind"], case
    for case in PARTS["invalid"]:
        assert ac.part_kind(case["part"]) == "invalid", case


@pytest.mark.parametrize(
    "part",
    [
        None,
        "text",
        ["text"],
        {},
        {"text": b"x"},
        {"text": "x", 1: 2},
        {"text": "x", "\ud800": 1},
        {"text": "x", "kind": None},
        {"text": "x", "kind": ["text"]},
        {"text": "x", "kind": "\ud800"},
        {"text": "x", "kind": ""},
        {"text": "x", "data": {}},
    ],
)
def test_what_is_no_part_is_invalid(part: object) -> None:
    assert ac.part_kind(part) == "invalid"


def test_a_part_may_hold_anything_under_its_member() -> None:
    assert ac.part_kind({"text": "\ud800"}) == "text"
    assert ac.part_kind({"data": object()}) == "data"
    assert ac.part_kind({"url": None, "metadata": object()}) == "file"


def test_the_signatures_of_a_card_are_capped() -> None:
    assert ac.MAX_CARD_SIGNATURES == 4
