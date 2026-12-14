"""Vectors of the runtime-listing-routes.json file: what the owner's listing
routes ask of the listing manager, the Python's own ``ApiServer`` handlers
(``_listing_preview``, ``_listing_publish``, ``_listing_withdraw``) over a
stand-in manager that records each call, for the node's routes
(``runtime/src/node/api/listing.rs``).

The manager's own answers are pinned by ``runtime-listing-publish.json`` and
``runtime-drafts.json``; these pin the route layer: which call a body and a
caller reach, and what the route refuses before any.

``cases``: the route, the caller (``human`` or ``agent``) and the body, and
either the call the manager got (``call``: its name and arguments) or the
refusal (``error``: status and code).
"""

import asyncio
import types
from typing import Any

FILE = "runtime-listing-routes.json"

_FORCES: list[Any] = [None, True, False, "yes", "true", 1, 0, [], {}, "absent"]


class _Listings:
    """A stand-in listing manager: each call recorded, answered with its
    own name."""

    def __init__(self, calls: list[dict[str, Any]]) -> None:
        self._calls = calls

    async def preview(self, body: dict[str, Any]) -> dict[str, Any]:
        self._calls.append({"name": "preview", "body": body})
        return {"called": "preview"}

    async def publish(self, body: dict[str, Any]) -> dict[str, Any]:
        self._calls.append({"name": "publish", "body": body})
        return {"called": "publish"}

    async def withdraw(self, *, force: bool = False, human: bool = False) -> dict[str, Any]:
        self._calls.append({"name": "withdraw", "force": force, "human": human})
        return {"called": "withdraw"}


def _outcome(route: str, scope: str, body: dict[str, Any]) -> dict[str, Any]:
    from agentconnect.runtime.agent import AgentApi  # noqa: PLC0415
    from agentconnect.runtime.api import SCOPE, ApiServer  # noqa: PLC0415
    from agentconnect.runtime.errors import ApiError  # noqa: PLC0415

    calls: list[dict[str, Any]] = []
    listings = _Listings(calls)
    agent = types.SimpleNamespace(_engine=types.SimpleNamespace(listings=listings))
    agent.withdraw_listing = types.MethodType(AgentApi.withdraw_listing, agent)
    server = types.SimpleNamespace(daemon=types.SimpleNamespace(listings=listings), agent=agent)
    handler = types.MethodType(getattr(ApiServer, route), server)
    try:
        asyncio.run(handler({SCOPE: scope}, body))
    except ApiError as e:
        if calls:
            raise RuntimeError(f"refused after a call: {calls}") from e
        return {"error": {"status": e.status, "code": e.code}}
    if len(calls) != 1:
        raise RuntimeError(f"not one call: {calls}")
    return {"call": calls[0]}


def vectors(gen: Any) -> dict[str, Any]:
    del gen  # every case is listed: nothing is drawn
    cases = []
    for scope in ("human", "agent"):
        for force in _FORCES:
            body = {} if force == "absent" else {"force": force}
            cases.append(
                {
                    "route": "withdraw",
                    "caller": scope,
                    "body": body,
                    **_outcome("_listing_withdraw", scope, body),
                }
            )
    # Preview and publish take the body as it came, the human's only (the
    # route table admits no other caller).
    shown = {"directory": "directory.example.org", "card": "{}", "token": "{}"}
    for route, body in (
        ("preview", shown),
        ("publish", {**shown, "content_sha256": "0" * 64}),
        ("preview", {}),
        ("publish", {}),
    ):
        cases.append(
            {
                "route": route,
                "caller": "human",
                "body": body,
                **_outcome(f"_listing_{route}", "human", body),
            }
        )
    return {
        "about": "the listing routes' handlers over a stand-in manager that records each call",
        "cases": cases,
    }
