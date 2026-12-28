"""The local API's routes, read from the table the Rust server is built from."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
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

#: The routes that refuse a field they don't know (``EXACT`` in
#: ``runtime/src/api_server/routes.rs``).
EXACT = frozenset({"_create_invite", "_remove", "_send", "_set_safety", "_trust_revoke"})


def check_fields(method: str, path: str, body: Mapping[str, Any] | None) -> None:
    """Fail for a request that the server would refuse for a field it doesn't
    know: what a test's stand-in for the server calls with each request."""
    for route in ROUTES:
        pattern = re.sub(r"\{\w+\}", "[^/]+", route.path)
        if route.handler in EXACT and route.method == method and re.fullmatch(pattern, path):
            unknown = set(body or {}) - {name.rstrip("?") for name in route.request}
            if unknown:
                raise AssertionError(f"{method} {route.path} has no field {sorted(unknown)}")
