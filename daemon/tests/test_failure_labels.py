"""A failed message's report never fails on the message (SPEC 7.2, "fails
alone"): every field it reads may hold any JSON value."""

from __future__ import annotations

import json
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from agentconnect.runtime.engine import _failure_labels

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
