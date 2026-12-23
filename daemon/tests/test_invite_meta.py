"""What the relay answers for an invite's public metadata is passed on only
as SPEC 4.2 gives it. The vectors (``testdata/runtime-group-invite-api.json``)
hold the odd answers both runtimes refuse; a lone surrogate, which JSON's
escapes can spell and the binding can't take as text, isn't one a vector
file can carry."""

from __future__ import annotations

import json
from typing import Any

import pytest

from agentconnect.runtime.engine import _invite_meta

META: dict[str, Any] = {
    "invite_id": "A" * 22,
    "group_name": "Ops",
    "inviter_name": "Ann",
    "purpose": "",
    "expires_at": 600,
    "max_uses": 3,
    "uses_left": 2,
    "status": "open",
    "protocol": 0,
}


def test_only_an_invites_own_fields_are_passed_on() -> None:
    assert _invite_meta(META, "A" * 22) == META
    assert _invite_meta({**META, "note": "x"}, "A" * 22) == META
    assert _invite_meta(META, "B" * 22) is None


@pytest.mark.parametrize("field", ["invite_id", "group_name", "inviter_name", "purpose", "status"])
def test_a_lone_surrogate_is_no_text(field: str) -> None:
    answer = json.loads(json.dumps({**META, field: "\ud800"}))
    assert _invite_meta(answer, "A" * 22) is None
