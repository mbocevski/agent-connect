"""The local API's routes, read from the table the Rust server is built from."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from agentconnect.shapes import Opt

TABLE = Path(__file__).resolve().parents[3] / "runtime" / "src" / "api_server" / "routes.json"


@dataclass(frozen=True)
class Route:
    """One route (``Entry`` in ``runtime/src/api_server/routes.rs``)."""

    method: str
    path: str
    handler: str
    summary: str
    request: Any  # shape of the JSON body (None: no body); see shapes.py
    response: Any  # shape of the JSON answer
    query: str
    human: bool
    restricted: bool


def _shape(value: Any) -> Any:
    """A shape from the table's JSON: ``{"$opt": inner}`` is ``Opt(inner)``."""
    if isinstance(value, dict):
        if set(value) == {"$opt"}:
            return Opt(_shape(value["$opt"]))
        return {k: _shape(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_shape(v) for v in value]
    return value


ROUTES = [
    Route(**{**r, "request": _shape(r["request"]), "response": _shape(r["response"])})
    for r in json.loads(TABLE.read_text(encoding="utf-8"))
]
