"""Vectors of the runtime-api-routes-deliveries-none.json file: what the
Python's local API answers the deliveries routes (``GET /v0/deliveries``,
``POST /v0/deliveries/ack`` and ``.../release``) when its delivery queue is
not one of its adapters: ``409 no_deliveries``, as the Rust node answers
them (``runtime/src/api_server/handlers/deliveries.rs``)."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import _api_routes as routes

FILE = "runtime-api-routes-deliveries-none.json"


def _cases() -> list[dict[str, Any]]:
    c = routes.case
    body = json.dumps({"lease": "guessed", "ids": ["1"]})
    return [
        c("deliveries/no_queue", "GET", "/v0/deliveries?timeout=0"),
        c("deliveries_ack/no_queue", "POST", "/v0/deliveries/ack", body=body),
        c("deliveries_release/no_queue", "POST", "/v0/deliveries/release", body=body),
        # The queue's refusal comes before the body is read.
        c("deliveries_ack/no_queue/bad_body", "POST", "/v0/deliveries/ack", body="{}"),
    ]


def vectors(gen: Any) -> dict[str, Any]:
    return routes.record(
        Path(gen.ROOT),
        (
            "The Python's local API answering the deliveries routes on a copy of "
            "testdata/data-dir with no delivery queue among its adapters: 409 no_deliveries."
        ),
        [],
        _cases(),
    )
