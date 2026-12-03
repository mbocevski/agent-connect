"""Reading a malformed envelope's ciphertext only to name its invite: any
spelling decodes, and anything else is no bytes rather than an error."""

from __future__ import annotations

from typing import Any

import pytest

from agentconnect.relay import b64
from agentconnect.runtime.engine import _lenient_b64


def test_any_spelling_of_the_same_bytes_decodes() -> None:
    data = bytes(range(40))
    text = b64(data)
    for spelled in (text, text + "==", text[:8] + " " + text[8:], text[:8] + "." + text[8:]):
        assert _lenient_b64(spelled) == data


@pytest.mark.parametrize("value", [None, 7, ["x"], "A", "é" * 4])
def test_what_isnt_base64url_is_no_bytes(value: Any) -> None:
    assert _lenient_b64(value) is None
