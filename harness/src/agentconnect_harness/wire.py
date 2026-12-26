"""What a scenario needs to write a message itself, as a member with a
runtime of its own would: ids, encodings and canonical JSON (SPEC 7)."""

from __future__ import annotations

import base64
import json
import secrets
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

import agentconnect_core as ac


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


def join_request(ct: str, url: str) -> dict[str, Any]:
    """The JoinRequest in an envelope's ``ct``, as a holder of the invite link
    ``url`` reads it (SPEC 6.1)."""
    outer: dict[str, Any] = json.loads(unb64(ct))
    if "sealed" not in outer:
        return outer
    link, sealed = ac.parse_invite_url(url), unb64(outer["sealed"])
    label = b"agentconnect/v0/join-seal"
    key = HKDF(SHA256(), 32, link.invite_id, label + sealed[:32]).derive(link.secret_bytes())
    padded = ChaCha20Poly1305(key).decrypt(bytes(12), sealed[32:], label + link.invite_id)
    request: dict[str, Any] = json.loads(padded[4 : 4 + int.from_bytes(padded[:4], "big")])
    return request


def a2a_text(group_id: str, text: str, *, human: bool) -> dict[str, Any]:
    """``text`` as an A2A v1.0 ``Message`` (SPEC 7.2)."""
    return {
        "messageId": new_msg_id(),
        "contextId": group_id,
        "role": "ROLE_USER" if human else "ROLE_AGENT",
        "parts": [{"text": text}],
    }
