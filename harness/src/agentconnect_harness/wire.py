"""What a scenario needs to write a message itself, as a member with a
runtime of its own would: ids, encodings and canonical JSON (SPEC 7)."""

from __future__ import annotations

import base64
import json
import secrets
from typing import Any


def b64(raw: bytes) -> str:
    """Unpadded base64url (SPEC 7.1)."""
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def unb64(text: str) -> bytes:
    """What :func:`b64` made. ``ValueError`` for any other text."""
    raw = base64.b64decode(text + "=" * (-len(text) % 4), altchars=b"-_", validate=True)
    if b64(raw) != text:
        msg = "not canonical base64url"
        raise ValueError(msg)
    return raw


def new_msg_id() -> str:
    """A fresh message id."""
    return b64(secrets.token_bytes(16))


def canonical(value: Any) -> bytes:
    """``value`` as canonical JSON (RFC 8785), for the values the protocol
    signs: no floats."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def a2a_text(group_id: str, text: str, *, human: bool) -> dict[str, Any]:
    """``text`` as an A2A v1.0 ``Message`` (SPEC 7.2)."""
    return {
        "messageId": new_msg_id(),
        "contextId": group_id,
        "role": "ROLE_USER" if human else "ROLE_AGENT",
        "parts": [{"text": text}],
    }
