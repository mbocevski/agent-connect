"""Vectors of the runtime-api-routes-knocks.json file: what the Python's local
API answers the knocker's routes and the human's owner-domain claim
(``POST /v0/knocks/inspect``, ``POST /v0/knocks``, ``GET /v0/knocks``, and
``GET`` and ``POST /v0/trust/claim-domain``), for the routes the Rust node
binds (``runtime/src/api_server/handlers/knocks.rs``).

The cases run on one runtime, in order (``_api_routes``), with no
directory reachable: no case gets as far as one (it would wait out the
runtime's retries; what a knock does there is the knock vectors'). So the
admission cases of the routes that would carry a body refused past
admission, and the cases are what the routes read and refuse before
reaching out, the knocks list, and the claim set, read back and cleared.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import _api_routes as routes

FILE = "runtime-api-routes-knocks.json"


def _body(value: Any) -> str:
    return json.dumps(value)


def _cases() -> list[dict[str, Any]]:
    c = routes.case
    inspect, knock, claim = "/v0/knocks/inspect", "/v0/knocks", "/v0/trust/claim-domain"
    cases = [
        *routes.matrix("knock_inspect", "POST", inspect, _body({"listing": 1})),
        *routes.matrix("knock", "POST", knock, _body({"listing": 1})),
        *routes.matrix("knocks", "GET", knock),
        *routes.matrix("claimed_domain", "GET", claim),
        *routes.matrix("claim_domain", "POST", claim, _body({})),
    ]
    for who in ("agent", "human"):
        for label, body in (
            ("no_listing", {}),
            ("check_text", {"listing": "x", "domain_check": "yes"}),
            ("not_a_listing", {"listing": "not a listing"}),
        ):
            cases.append(c(f"knock_inspect/{who}/{label}", "POST", inspect, who, body=_body(body)))
        for label, body in (
            ("no_listing", {}),
            ("sha_number", {"listing": "x", "listing_sha256": 1}),
            ("name_number", {"listing": "x", "display_name": 1}),
            ("note_number", {"listing": "x", "note": 1}),
            ("check_text", {"listing": "x", "domain_check": "yes"}),
            ("claim", {"listing": "x", "owner_domain": "example.org"}),
            ("claim_number", {"listing": "x", "owner_domain": 1}),
            ("not_a_listing", {"listing": "not a listing"}),
        ):
            cases.append(c(f"knock/{who}/{label}", "POST", knock, who, body=_body(body)))
        cases.append(c(f"knocks/{who}/none", "GET", knock, who))
    for label, body in (
        ("extra", {"domain": "example.org", "x": 1}),
        ("number", {"domain": 1}),
        ("not_a_domain", {"domain": "not a domain"}),
        ("good", {"domain": "example.org"}),
    ):
        cases.append(c(f"claim_domain/{label}", "POST", claim, "human", body=_body(body)))
    cases += [
        c("claimed_domain/after_claim", "GET", claim, "human"),
        c("claim_domain/clear", "POST", claim, "human", body=_body({"domain": None})),
        c("claimed_domain/after_clear", "GET", claim, "human"),
    ]
    return cases


def vectors(gen: Any) -> dict[str, Any]:
    return routes.record(
        Path(gen.ROOT),
        (
            "The Python's local API answering the knocker's routes and the human's owner-domain "
            "claim on a copy of testdata/data-dir with no directory reachable, by token kind, "
            "socket and gate."
        ),
        [],
        _cases(),
    )
