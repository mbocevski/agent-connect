"""Write the local API's route table for the Rust server from the Python's.

``agentconnect.runtime.api.ROUTE_SPECS`` is the route table while the Python
runtime lives; ``runtime/src/api_server/routes.json`` is the same table as
data, which the Rust server is built from and ``docs/api.md`` is generated
from. A shape's optional value (``Opt``) is written ``{"$opt": inner}``: no
field is named ``$opt``.

Usage: gen_api_routes.py [--check]
"""

import json
import sys
from pathlib import Path
from typing import Any

from agentconnect.runtime.api import ROUTE_SPECS
from agentconnect.shapes import Opt

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "runtime" / "src" / "api_server" / "routes.json"


def shape(value: Any) -> Any:
    """A shape as JSON."""
    if isinstance(value, Opt):
        return {"$opt": shape(value.inner)}
    if isinstance(value, list):
        return [shape(v) for v in value]
    if isinstance(value, dict):
        return {k: shape(v) for k, v in value.items()}
    return value


def table() -> str:
    routes = [
        {
            "method": spec.method,
            "path": spec.path,
            "handler": spec.handler,
            "summary": spec.summary,
            "request": shape(spec.request),
            "response": shape(spec.response),
            "query": spec.query,
            "human": spec.human,
            "restricted": spec.restricted,
        }
        for spec in ROUTE_SPECS
    ]
    return json.dumps(routes, indent=2, ensure_ascii=False) + "\n"


def main(argv: list[str]) -> int:
    text = table()
    if argv[1:] == ["--check"]:
        if OUT.read_text(encoding="utf-8") != text:
            print(f"{OUT.relative_to(ROOT)} is out of date: run scripts/gen_api_routes.py")
            return 1
        return 0
    OUT.write_text(text, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
