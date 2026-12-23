"""Ids a test can call by name."""

from __future__ import annotations

import base64


def named_id(name: str) -> str:
    """The envelope id a test calls ``name``: its bytes, padded to 16, in
    base64url (SPEC 7.1), as the Rust runtime's ``named_id`` makes it."""
    raw = name.encode()
    if len(raw) > 16:  # noqa: PLR2004 - an id's length
        msg = f"{name!r} is longer than an id"
        raise ValueError(msg)
    return base64.urlsafe_b64encode(raw.ljust(16, b"\0")).rstrip(b"=").decode()
