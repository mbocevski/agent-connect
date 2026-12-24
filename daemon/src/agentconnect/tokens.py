"""The local API's bearer tokens and other 0600 secret files.

``api-token`` (agent scope) and ``human-token`` (human scope) live in the
data directory, created on first start by the node, which keeps only their
SHA-256 (ADR-005, Decision 4). The CLI reads the file per command; the SDK and
agent integrations read ``api-token`` only.
"""

from __future__ import annotations

import os
import secrets
from pathlib import Path

from agentconnect.keystore import write_private

API_TOKEN_FILE = "api-token"  # noqa: S105 - a file name
HUMAN_TOKEN_FILE = "human-token"  # noqa: S105 - a file name


def load_token(path: Path) -> str:
    """Read the token at ``path``, creating it (0600) if missing. An existing
    token file must be ours and private (no group or other bits)."""
    if path.exists():
        st = path.stat()
        if st.st_mode & 0o077 or st.st_uid != os.geteuid():
            msg = f"{path.name} must be owned by this user with mode 0600"
            raise PermissionError(msg)
        return path.read_text(encoding="ascii").strip()
    token = secrets.token_urlsafe(32)
    write_private(path, token.encode("ascii"))
    return token
