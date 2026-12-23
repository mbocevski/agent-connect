"""Canonical unpadded base64url (SPEC §7.1), as every binary field is written."""

from __future__ import annotations

import base64
import re


def b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


#: Canonical base64url's characters (SPEC §7.1): no padding, no ``+`` or ``/``.
_B64URL = re.compile(r"[A-Za-z0-9_-]*")


def unb64(text: str) -> bytes:
    """Canonical unpadded base64url (SPEC §7.1), decoded: each value has
    one spelling. ``ValueError`` for any other text: a character outside
    ``A-Z a-z 0-9 - _`` (padding, ``+``, ``/``, whitespace), a length that
    leaves one character over a multiple of four, or unused bits in the last
    character that aren't zero."""
    if not _B64URL.fullmatch(text) or len(text) % 4 == 1:
        msg = "not canonical base64url"
        raise ValueError(msg)
    raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    if b64(raw) != text:
        msg = "not canonical base64url"
        raise ValueError(msg)
    return raw
