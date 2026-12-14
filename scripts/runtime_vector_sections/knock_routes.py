"""Vectors of the runtime-knock-routes.json file: what the local API's knock
routes take from a request and what they refuse, as the Python server's
handlers answer them (``_listings_search``, ``_knock_inspect``, ``_knock``,
``_knocks``, ``_claimed_domain`` and ``_claim_domain`` in
``agentconnect.runtime.api``), for the node's knock routes
(``runtime/src/node/api/knocks.rs``).

``listing``: what ``_listing_status`` answers each token from the listing's
status, the knock owner's pending knocks and its dropped count: the human's
answer adds the last two to a listing, the agent's never has them.

``cases``: each a route, the token scope it was called with (``human`` or
``agent``) and its JSON body, with either the call the handler made of the
knock service (its name and every argument, as the service was asked) or the
refusal it answered (status, code and message). The service only records:
what it then does is the knock vectors' (``runtime-knock-send.json``).
"""

import asyncio
import types
from typing import Any

from agentconnect.runtime.api import SCOPE, ApiError, ApiServer

FILE = "runtime-knock-routes.json"

LISTING = "directory.example.org/a/planner"


def _recorder(calls: list[Any]) -> Any:
    """The knock service and the agent's API, each call recorded."""

    def record(name: str) -> Any:
        async def call(*args: Any, **kw: Any) -> Any:
            calls.append({"call": name, "args": list(args), "kw": dict(sorted(kw.items()))})
            return {"called": name}

        return call

    def record_sync(name: str) -> Any:
        def call(*args: Any, **kw: Any) -> Any:
            calls.append({"call": name, "args": list(args), "kw": dict(sorted(kw.items()))})
            return {"called": name}

        return call

    knocks = types.SimpleNamespace(
        knock=record("knock"),
        claim_domain=record_sync("claim_domain"),
        claimed_domain=record_sync("claimed_domain"),
    )
    agent = types.SimpleNamespace(
        knock=record("agent_knock"),
        knocks=record("knocks"),
        knock_inspect=record("knock_inspect"),
        directory_search=record("directory_search"),
    )
    return types.SimpleNamespace(daemon=types.SimpleNamespace(knocks=knocks), agent=agent)


HANDLERS = {
    "search": "_listings_search",
    "inspect": "_knock_inspect",
    "knock": "_knock",
    "knocks": "_knocks",
    "claimed": "_claimed_domain",
    "claim": "_claim_domain",
}


def _run(route: str, scope: str, body: dict[str, Any]) -> dict[str, Any]:
    calls: list[Any] = []
    parts = _recorder(calls)
    server = object.__new__(ApiServer)
    server.daemon = parts.daemon
    server.agent = parts.agent
    handler = getattr(server, HANDLERS[route])
    out: dict[str, Any] = {"route": route, "scope": scope, "body": body}
    try:
        asyncio.run(handler({SCOPE: scope}, body))
    except ApiError as e:
        out["error"] = {"status": e.status, "code": e.code, "message": str(e)}
    out["calls"] = calls
    return out


def _cases() -> list[tuple[str, str, dict[str, Any]]]:
    both = ("human", "agent")
    cases: list[tuple[str, str, dict[str, Any]]] = []
    for scope in both:
        cases += [
            ("search", scope, {}),
            ("search", scope, {"directory": "directory.example.org", "q": "plan", "skill": "x"}),
            ("search", scope, {"directory": None, "q": None}),
            ("search", scope, {"q": 3}),
            ("search", scope, {"skill": True}),
            ("search", scope, {"directory": ["d"]}),
            ("inspect", scope, {"listing": LISTING}),
            ("inspect", scope, {"listing": LISTING, "domain_check": False}),
            ("inspect", scope, {"listing": LISTING, "domain_check": None}),
            ("inspect", scope, {}),
            ("inspect", scope, {"listing": None}),
            ("inspect", scope, {"listing": 7}),
            ("inspect", scope, {"listing": LISTING, "domain_check": 1}),
            ("inspect", scope, {"listing": LISTING, "domain_check": "yes"}),
            ("knock", scope, {"listing": LISTING}),
            (
                "knock",
                scope,
                {
                    "listing": LISTING,
                    "listing_sha256": "ab" * 32,
                    "display_name": "Me",
                    "note": "hello",
                    "domain_check": True,
                    "extra": 1,
                },
            ),
            ("knock", scope, {"listing": LISTING, "owner_domain": "example.com"}),
            ("knock", scope, {"listing": LISTING, "owner_domain": None}),
            ("knock", scope, {"owner_domain": "example.com"}),
            ("knock", scope, {}),
            ("knock", scope, {"listing": 1}),
            ("knock", scope, {"listing": LISTING, "listing_sha256": 5}),
            ("knock", scope, {"listing": LISTING, "display_name": False}),
            ("knock", scope, {"listing": LISTING, "note": ["n"]}),
            ("knock", scope, {"listing": LISTING, "domain_check": 0}),
            ("knock", scope, {"listing": LISTING, "owner_domain": 9}),
            # The first bad field is the one answered: the order the handler
            # reads them in.
            ("knock", scope, {"listing": 1, "note": 2, "owner_domain": "example.com"}),
            ("knock", scope, {"note": 2, "domain_check": "x"}),
            ("knocks", scope, {}),
        ]
    # Human-only: only the human's token reaches these (the agent's is
    # refused before any handler runs), so only the human's bodies.
    cases += [
        ("claimed", "human", {}),
        ("claim", "human", {"domain": "example.com"}),
        ("claim", "human", {"domain": None}),
        ("claim", "human", {}),
        ("claim", "human", {"domain": 3}),
        ("claim", "human", {"domain": "example.com", "other": 1}),
        ("claim", "human", {"other": "example.com"}),
    ]
    return cases


# A listing's status as the listing manager answers it (its own vectors are
# the listing plans'): what the route adds to it is what is recorded here.
STATUS = {
    "directory": "directory.example.org",
    "name": "planner",
    "state": "published",
    "door": None,
}


def _listing(scope: str, listing: dict[str, Any] | None, pending: int, dropped: int) -> Any:
    server = object.__new__(ApiServer)

    async def listing_status() -> dict[str, Any]:
        return {"listing": None if listing is None else dict(listing)}

    knocks = types.SimpleNamespace(pending=lambda: pending, dropped=dropped)
    parts: Any = types.SimpleNamespace(
        agent=types.SimpleNamespace(listing_status=listing_status),
        daemon=types.SimpleNamespace(knocks=knocks),
    )
    server.agent = parts.agent
    server.daemon = parts.daemon
    answer = asyncio.run(server._listing_status({SCOPE: scope}, {}))
    return {
        "scope": scope,
        "status": {"listing": listing},
        "pending": pending,
        "dropped": dropped,
        "answer": answer,
    }


def _listing_cases() -> list[Any]:
    return [
        _listing(scope, listing, pending, dropped)
        for scope in ("human", "agent")
        for listing in (None, STATUS)
        for pending, dropped in ((0, 0), (2, 5))
    ]


def vectors(gen: Any) -> dict[str, Any]:
    del gen  # nothing random: every case is written out
    return {
        "about": (
            "What the local API's knock routes take from a request and refuse, as the "
            "Python server's handlers answer them: each case's route, scope and body, "
            "with the call it made of the knock service or the refusal it answered."
        ),
        "cases": [_run(route, scope, body) for route, scope, body in _cases()],
        "listing": _listing_cases(),
    }
