"""An invite's ``ttl_secs`` outside the core's bounds (SPEC 4.3: 1 second to
7 days) is the caller's mistake: the create route refuses it with ``400``
before anything runs, for either token, rather than failing inside the
engine with ``500``."""

from typing import Any, cast

import pytest

from agentconnect.runtime.api import MAX_INVITE_TTL_SECS, SCOPE, ApiError, ApiServer


class _Recorded:
    """An ApiServer's agent and daemon that record the create they're asked."""

    def __init__(self) -> None:
        self.created: list[Any] = []

    async def create_invite(self, *args: Any, **kw: Any) -> dict[str, Any]:
        self.created.append((args, kw))
        return {}


@pytest.mark.parametrize("scope", ["human", "agent"])
@pytest.mark.parametrize("ttl", [-1, 0, MAX_INVITE_TTL_SECS + 1, 2**63])
async def test_a_ttl_outside_the_cores_bounds_is_a_bad_request(scope: str, ttl: int) -> None:
    calls = _Recorded()
    server = cast("ApiServer", type("S", (), {"agent": calls, "daemon": calls})())
    with pytest.raises(ApiError) as refused:
        await ApiServer._create_invite(server, {SCOPE: scope, "gid": "g0"}, {"ttl_secs": ttl})
    assert (refused.value.status, refused.value.code, str(refused.value)) == (
        400,
        "bad_request",
        "ttl_secs must be 1 to 604800 (7 days)",
    )
    assert calls.created == []


@pytest.mark.parametrize("ttl", [1, MAX_INVITE_TTL_SECS])
async def test_a_ttl_at_either_bound_is_taken(ttl: int) -> None:
    calls = _Recorded()
    server = cast("ApiServer", type("S", (), {"agent": calls, "daemon": calls})())
    await ApiServer._create_invite(server, {SCOPE: "agent", "gid": "g0"}, {"ttl_secs": ttl})
    assert calls.created == [(("g0",), {"ttl_secs": ttl, "max_uses": 1, "inviter_name": None})]
