"""Vectors of the runtime-api-routes-listings.json file: what the Python's local
API answers the owner's listing routes and the directories' search (``POST
/v0/listing/preview``, ``.../publish`` and ``.../withdraw``, ``GET
/v0/listing`` and ``POST /v0/listings/search``), for the routes the Rust
node binds (``runtime/src/api_server/handlers/listings.rs``).

The cases run on one runtime, in order (``_api_routes``), with no
directory reachable: no case gets as far as one. A request that would
reach a directory (a publish, a search, an owner domain's file) waits out
the runtime's retries, and what the listing manager does there is the
listing vectors' (``runtime-listing-routes.json`` and the listings'). So the
admission cases of the routes that would carry a body refused past
admission, and the cases are what the routes read and refuse before
reaching out.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import _api_routes as routes

FILE = "runtime-api-routes-listings.json"


def _body(value: Any) -> str:
    return json.dumps(value)


def _cases() -> list[dict[str, Any]]:
    c = routes.case
    preview, publish = "/v0/listing/preview", "/v0/listing/publish"
    withdraw, search = "/v0/listing/withdraw", "/v0/listings/search"
    cases = [
        *routes.matrix("listing_preview", "POST", preview, _body({"directory": 1})),
        *routes.matrix("listing_publish", "POST", publish, _body({"directory": 1})),
        *routes.matrix("listing_withdraw", "POST", withdraw, _body({"force": "yes"})),
        *routes.matrix("listing_status", "GET", "/v0/listing"),
        *routes.matrix("listings_search", "POST", search, _body({"q": 1})),
    ]
    for label, body in (
        ("empty", {}),
        ("unknown_directory", {"directory": "nowhere.example.org", "name": "desk"}),
        ("name_number", {"directory": "directory.example.org", "name": 1}),
    ):
        cases.append(c(f"listing_preview/{label}", "POST", preview, "human", body=_body(body)))
        cases.append(c(f"listing_publish/{label}", "POST", publish, "human", body=_body(body)))
    for who in ("agent", "human"):
        cases.append(c(f"listing_withdraw/{who}/none", "POST", withdraw, who))
        cases.append(
            c(
                f"listing_withdraw/{who}/force",
                "POST",
                withdraw,
                who,
                body=_body({"force": True}),
            )
        )
        cases.append(c(f"listing_status/{who}/none", "GET", "/v0/listing", who))
        for label, body in (
            ("directory_number", {"directory": 1}),
            ("skill_number", {"skill": 1}),
            ("unknown_directory", {"directory": "nowhere.example.org"}),
        ):
            cases.append(c(f"listings_search/{who}/{label}", "POST", search, who, body=_body(body)))
    return cases


def vectors(gen: Any) -> dict[str, Any]:
    return routes.record(
        Path(gen.ROOT),
        (
            "The Python's local API answering the owner's listing routes and the directories' "
            "search on a copy of testdata/data-dir with no directory reachable, by token kind, "
            "socket and gate."
        ),
        [],
        _cases(),
    )
