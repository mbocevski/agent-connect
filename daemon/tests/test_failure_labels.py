"""A failed message's report never fails on the message (SPEC 7.2, "fails
alone"): every field it reads may hold any JSON value."""

from __future__ import annotations

import json
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from agentconnect.runtime.engine import _failed_env, _failure_labels

JSON = st.recursive(
    st.none() | st.booleans() | st.integers() | st.floats(allow_nan=False) | st.text(),
    lambda inner: st.lists(inner, max_size=3) | st.dictionaries(st.text(), inner, max_size=3),
    max_leaves=8,
)


# Fast here; a loaded runner measuring coverage is far slower.
@pytest.mark.timeout(120)
@settings(max_examples=100, deadline=None)
@given(
    env=st.dictionaries(
        st.sampled_from(["sender", "kind", "ct", "group_id", "msg_id"]), JSON, max_size=5
    ),
    event=JSON
    | st.fixed_dictionaries(
        {"type": st.just("application")},
        optional={"sender": JSON, "plaintext": JSON | st.binary(max_size=64)},
    ),
)
def test_the_report_never_raises(env: dict[str, Any], event: Any) -> None:
    identity, kind, size, inner = _failure_labels(env, event)
    assert isinstance(identity, str)
    assert isinstance(kind, str)
    assert isinstance(size, int)
    assert inner is None or isinstance(inner, dict)


def test_placeholders_and_values() -> None:
    env: dict[str, Any] = {"sender": ["x"], "kind": {"commit": 1}, "ct": 7}
    assert _failure_labels(env, None) == ("unknown", "unknown", 0, None)
    env = {"sender": "box", "kind": "application", "ct": "abcd"}
    assert _failure_labels(env, None) == ("mailbox:box", "application", 4, None)
    message = {"kind": [], "body": {}}
    event = {
        "type": "application",
        "sender": {"identity": "ac:v0:someone"},
        "plaintext": json.dumps(message).encode(),
    }
    identity, kind, size, inner = _failure_labels(env, event)
    assert (identity, kind, inner) == ("ac:v0:someone", "unknown", message)
    assert size == len(event["plaintext"])
    event = {"type": "application", "sender": "x", "plaintext": b"\xff not json"}
    assert _failure_labels(env, event) == ("mailbox:box", "unknown", 10, None)


HOSTILE = [
    "",
    "x" * 65,
    "x" * 5000,
    "mbox\nforged: line",
    "mbox\x00",
    "mbox\u2028",
    "mbox\x7f",
    "mbox\x85",
    "mb\u202ecod.exe",
    "mbox\u2067",
    "mbox\u200b",
    "mbox\ufeff",
    "mbox\u2066x\u2069",
]


@pytest.mark.parametrize("sender", HOSTILE)
def test_a_hostile_sender_is_never_recorded_as_it_came(sender: str) -> None:
    """A sender a peer chose that is empty, longer than the envelope's 64
    characters, or holds a control or format character or a line or
    paragraph separator is recorded by a digest of it (the same text, the same record,
    so its redelivery is still recognised) and reported as ``invalid``."""
    env = {"sender": sender, "msg_id": "m", "kind": "application"}
    clean = _failed_env(env)
    recorded = clean["sender"]
    assert recorded.startswith("invalid:")
    assert len(recorded) == len("invalid:") + 32
    assert all(c in "0123456789abcdef" for c in recorded[len("invalid:") :])
    assert _failed_env(env) == clean
    assert {k: v for k, v in clean.items() if k != "sender"} == {
        k: v for k, v in env.items() if k != "sender"
    }
    assert _failure_labels(env, None)[0] == "invalid"


def test_a_sound_sender_is_recorded_as_it_came() -> None:
    env = {"sender": "mbox-1", "msg_id": "m"}
    assert _failed_env(env) is env
    assert _failure_labels(env, None)[0] == "mailbox:mbox-1"
    number = {"sender": 9, "msg_id": "m"}
    assert _failed_env(number) is number
    assert _failure_labels(number, None)[0] == "unknown"
