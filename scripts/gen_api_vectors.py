"""Write the local API's vectors: what the Python runtime's `ApiServer`
(``agentconnect.runtime.api``) answers, so the Rust node's API face
(``runtime/src/node/api.rs``, ADR-011 §3) can be checked against it.

``testdata/runtime-api.json`` holds:

* ``admission``: ``ApiServer._route``'s decision for every kind of token
  (none, empty, the human's, the agent's, the restricted tier's, another)
  against every kind of route (human or not, open to the restricted tier
  or not) and connection (the restricted tier's socket or not, and the
  separate-OS-user gate's verdicts): the scope it admits, or the refusal.
  Only the tokens' kinds are kept, never their values: each side makes its
  own tokens.
* ``rules``: ``GET /v0/trust/rules`` and ``/v0/trust/rules/{name}``, as
  ``RuleService.list`` and ``get`` answer them on a copy of the
  data-directory fixture after the setup's rows.

``daemon/tests/test_api_vectors.py`` recomputes the file, so it can't drift
from the Python. ``runtime/tests/node_api.rs`` replays it.

usage: gen_api_vectors.py [--check]
"""

# The probabilities below shape random test inputs; naming each one would
# say nothing more.
# ruff: noqa: PLR2004

from __future__ import annotations

import hashlib
import itertools
import json
import random
import secrets
import shutil
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from agentconnect.runtime.api import SCOPE, ApiServer, Connection, Route
from agentconnect.runtime.errors import ApiError
from agentconnect.runtime.trust import RuleService
from agentconnect.store import Store
from agentconnect.tokens import TokenDigest

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "testdata" / "runtime-api.json"
SEED = 2026_12_10
START = 1_735_689_600

KINDS = ("none", "empty", "human", "agent", "restricted", "other")


def _admission() -> list[dict[str, Any]]:
    # Tokens of this run only: the vectors keep their kinds.
    tokens = {k: secrets.token_urlsafe(32) for k in ("human", "agent", "restricted", "other")}
    server = object.__new__(ApiServer)
    server._tokens = {k: TokenDigest(tokens[k]) for k in ("human", "agent", "restricted")}
    server._agent_requests = server._human_requests = server._restricted_requests = 0
    cases = []
    for kind, human, restricted, socket, human_ok, restricted_ok in itertools.product(
        KINDS, (False, True), (False, True), (False, True), (False, True), (False, True)
    ):

        async def handler(_p: dict[str, str], _b: dict[str, Any]) -> Any:
            return None

        server.routes = [Route("GET", "/v0/x", handler, human=human, restricted=restricted)]
        server.gate = SimpleNamespace(  # ty: ignore[invalid-assignment]
            human_allowed=lambda ok=human_ok: ok, restricted_allowed=lambda ok=restricted_ok: ok
        )
        headers = {}
        if kind == "empty":
            headers["authorization"] = "Bearer "
        elif kind != "none":
            headers["authorization"] = f"Bearer {tokens[kind]}"
        case: dict[str, Any] = {
            "token": kind,
            "access": {"human": human, "restricted": restricted},
            "peer": {
                "restricted_socket": socket,
                "human_allowed": human_ok,
                "restricted_allowed": restricted_ok,
            },
        }
        try:
            _, args = server._route("GET", "/v0/x", headers, Connection(restricted=socket))
            case["scope"] = args[SCOPE]
        except ApiError as e:
            case["error"] = {"status": e.status, "code": e.code, "message": str(e)}
        cases.append(case)
    return cases


def _rule(rng: random.Random, name: str, kind: str, fields: dict[str, Any]) -> dict[str, Any]:
    return {
        "name": name,
        "kind": kind,
        "enabled": rng.random() < 0.7,
        "created_at": START - rng.randint(0, 9999),
        "changed_at": START,
        "caps": {"new_per_hour": rng.randint(1, 9), "lifetime_secs": rng.choice([None, 3600])},
        "profile": rng.choice(["standard", "restricted"]),
        "purpose": rng.choice([None, "for the build bots", "ünïcode"]),
        "fields": fields,
    }


def _rules() -> dict[str, Any]:
    rng = random.Random(SEED)  # noqa: S311 - test vectors, not secrets
    key = hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest()
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "daemon.sqlite3"
        shutil.copy(ROOT / "testdata" / "data-dir" / "daemon.sqlite3", path)
        store = Store(path, key)
        try:
            service = RuleService(SimpleNamespace(store=store))  # ty: ignore[invalid-argument-type]
            empty = service.list()
            for rule in (
                _rule(
                    rng, "pinned", "pinned", {"entries": [{"fingerprint": "ab cd", "label": "x"}]}
                ),
                _rule(rng, "door", "open", {"directory": "directory.example.org", "name": "n"}),
                _rule(rng, "domains", "owner_domain", {"domains": ["example.org"]}),
            ):
                store.put_trust_rule(rule)
            setup = [
                ["INSERT INTO trust_rules VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", list(r)]
                for r in store._db.execute("SELECT * FROM trust_rules")  # the rows as stored
            ]
            gets = []
            for name in ("door", "pinned", "gone"):
                try:
                    gets.append({"name": name, "result": service.get(name)})
                except ApiError as e:
                    gets.append(
                        {
                            "name": name,
                            "error": {"status": e.status, "code": e.code, "message": str(e)},
                        }
                    )
            return {"empty": empty, "setup": setup, "list": service.list(), "get": gets}
        finally:
            store.close()


def vectors() -> dict[str, Any]:
    return {
        "description": (
            "The Python runtime's local API (agentconnect.runtime.api): ApiServer._route's "
            "admission for every kind of token, route and connection (token kinds only, "
            "never values), and the trust rules' read routes on a copy of "
            "testdata/data-dir/daemon.sqlite3. Written by scripts/gen_api_vectors.py."
        ),
        "admission": _admission(),
        "rules": _rules(),
    }


def render(data: dict[str, Any]) -> str:
    """One case per line, compact within it."""
    lines = ["{"]
    items = list(data.items())
    for i, (key, value) in enumerate(items):
        comma = "," if i < len(items) - 1 else ""
        if isinstance(value, list):
            lines.append(f"{json.dumps(key)}: [")
            lines.extend(
                json.dumps(case, separators=(",", ":"), ensure_ascii=False)
                + ("," if j < len(value) - 1 else "")
                for j, case in enumerate(value)
            )
            lines.append("]" + comma)
        else:
            compact = json.dumps(value, separators=(",", ":"), ensure_ascii=False)
            lines.append(f"{json.dumps(key)}: {compact}{comma}")
    lines.append("}")
    return "\n".join(lines) + "\n"


def outputs() -> dict[Path, str]:
    return {OUT: render(vectors())}


def main(argv: list[str]) -> int:
    for path, text in outputs().items():
        if "--check" not in argv:
            path.write_text(text, encoding="utf-8")
        elif not path.exists() or path.read_text(encoding="utf-8") != text:
            print(
                f"{path.relative_to(ROOT)} is stale: run scripts/gen_api_vectors.py",
                file=sys.stderr,
            )
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
