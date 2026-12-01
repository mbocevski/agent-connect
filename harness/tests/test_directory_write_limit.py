"""The harness directory takes more writes from one address than the production
limit of 120 an hour, so a session's publishing scenarios can't use it up."""

from __future__ import annotations

import httpx

from agentconnect_harness.directory import DirectoryProcess

PRODUCTION_WRITES_PER_HOUR = 120


async def test_a_session_may_write_past_the_production_limit(
    directory: DirectoryProcess,
) -> None:
    """The limit counts a request before it is read, so refused bodies do."""
    async with httpx.AsyncClient(base_url=directory.url, trust_env=False) as client:
        statuses = [
            (await client.post("/v0/listings", content=b"{}")).status_code
            for _ in range(PRODUCTION_WRITES_PER_HOUR + 1)
        ]
    assert set(statuses) == {400}, statuses
