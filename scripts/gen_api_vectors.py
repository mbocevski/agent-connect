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
* ``trust``: the human's other trust routes (the rules' preview, commit,
  disable and remove, the connections and their revokes, introductions and
  the agent's leave to ask for them), as a Python runtime opened on a copy
  of the data-directory fixture answers them, one call after another: each
  call's answer or refusal, and a digest of the tables they write after it,
  with those tables in full at the end. Only paths whose effects are ported
  to the Rust node are here.

``daemon/tests/test_api_vectors.py`` recomputes the file, so it can't drift
from the Python. ``runtime/tests/node_api.rs`` replays it.

usage: gen_api_vectors.py [--check]
"""

# The probabilities below shape random test inputs; naming each one would
# say nothing more.
# ruff: noqa: PLR2004

from __future__ import annotations

import asyncio
import base64
import hashlib
import itertools
import json
import logging
import random
import secrets
import shutil
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from agentconnect import log
from agentconnect.clock import FakeClock
from agentconnect.config import Config
from agentconnect.identity import Seeded
from agentconnect.isolation import PeerGate
from agentconnect.keystore import FileKeystore
from agentconnect.runtime import Runtime
from agentconnect.runtime.api import SCOPE, ApiServer, Connection, Route
from agentconnect.runtime.engine import Options
from agentconnect.runtime.errors import ApiError, error_reply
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


# The rows of the tables the trust routes write, each in its order. Each
# event's id is the runtime's random draw, so the vectors leave it out and
# the replay checks they are distinct.
TRUST_TABLES = {
    "trust_rules": "SELECT * FROM trust_rules ORDER BY name",
    "auto_connections": "SELECT * FROM auto_connections ORDER BY group_id, identity",
    "rule_uses": "SELECT * FROM rule_uses ORDER BY rowid",
    "introductions": "SELECT * FROM introductions ORDER BY intro_id",
    "outbox": "SELECT * FROM outbox ORDER BY seq",
    "events": "SELECT seq, group_id, type, data, at, notified FROM events ORDER BY seq",
    "audit": "SELECT * FROM audit ORDER BY rowid",
    "kv": "SELECT * FROM kv WHERE key LIKE 'rules/%' OR key LIKE 'introductions/%' ORDER BY key",
}


def _cell(value: Any) -> Any:
    return {"hex": bytes(value).hex()} if isinstance(value, bytes | memoryview) else value


def _tables(store: Store) -> dict[str, list[list[Any]]]:
    db = store._db  # the vectors read the rows as stored
    return {t: [[_cell(c) for c in row] for row in db.execute(q)] for t, q in TRUST_TABLES.items()}


def _digest(tables: dict[str, Any]) -> str:
    text = json.dumps(tables, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(text.encode()).hexdigest()


class TrustRun:
    """The trust routes on a Python runtime opened on a copy of the fixture,
    as the Rust node opens it: one step per call."""

    def __init__(self, rt: Runtime) -> None:
        self.rt, self.engine = rt, rt._engine
        self.steps: list[dict[str, Any]] = []

    def isolation(self, rules_active: bool) -> None:
        self.engine.rules.gate = PeerGate(enabled=rules_active, config_locked=rules_active)
        self.steps.append({"op": "isolation", "args": {"rules_active": rules_active}})

    def sql(self, statements: list[list[Any]]) -> None:
        """Rows both sides write before the next call."""
        with self.engine.store.tx():
            for q, params in statements:
                self.engine.store._db.execute(q, params)
        self.steps.append({"op": "sql", "args": statements})

    async def call(self, op: str, args: dict[str, Any], f: Any) -> Any:
        step: dict[str, Any] = {"op": op, "args": args}
        try:
            result = f()
            if asyncio.iscoroutine(result):
                result = await result
            step["result"] = result
        except Exception as e:
            reply = error_reply(e)
            if reply is None:
                raise
            status, code, message = reply
            step["error"] = {"status": status, "code": code, "message": message}
            result = None
        step["tables"] = _digest(_tables(self.engine.store))
        self.steps.append(step)
        return result

    async def run(self) -> None:
        rules, intros = self.engine.rules, self.engine.introductions
        group = json.loads((ROOT / "testdata" / "data-dir.json").read_text())["group_id"]

        def connections() -> Any:
            live = [c for c in self.engine.automatic() if c["state"] != "ended"]
            return {"connections": live}

        # A peer's fingerprint as `agentconnect status` prints one.
        fingerprint = hashlib.sha256(b"agentconnect/test/api/pinned").hexdigest()[:32]
        pins = {
            "action": "create",
            "name": "pinned",
            "kind": "pinned",
            "fields": {"entries": [{"fingerprint": fingerprint, "label": "the build bot"}]},
        }
        await self.call("connections", {}, connections)
        # Outside the separate-OS-user mode: a rule that widens is refused.
        self.isolation(False)
        await self.call("preview", {"body": pins}, lambda: rules.preview(pins))
        await self.call(
            "agent_introductions",
            {"group_id": group, "allow": True},
            lambda: intros.allow_agent(group, True),
        )
        self.isolation(True)
        shown = await self.call("preview", {"body": pins}, lambda: rules.preview(pins))
        stale = {**pins, "hash": "0" * 64}
        await self.call("commit", {"body": stale}, lambda: rules.commit(stale))
        made = {**pins, "hash": shown["hash"]}
        await self.call("commit", {"body": made}, lambda: rules.commit(made))
        again = {
            "action": "change",
            "name": "pinned",
            "fields": {"entries": [{"fingerprint": fingerprint, "label": "the nightly bot"}]},
        }
        shown = await self.call("preview", {"body": again}, lambda: rules.preview(again))
        changed = {**again, "hash": shown["hash"]}
        await self.call("commit", {"body": changed}, lambda: rules.commit(changed))
        for allow in (True, False):
            await self.call(
                "agent_introductions",
                {"group_id": group, "allow": allow},
                lambda allow=allow: intros.allow_agent(group, allow),
            )
        await self.call(
            "agent_introductions",
            {"group_id": "AAAAAAAAAAAAAAAAAAAAAA", "allow": True},
            lambda: intros.allow_agent("AAAAAAAAAAAAAAAAAAAAAA", True),
        )
        flags = {"end_connections": False, "withdraw_listing": False, "withdraw": False}
        await self.call(
            "disable", {"name": "pinned", **flags}, lambda: rules.disable("pinned", **flags)
        )
        await self.call(
            "disable", {"name": "gone", **flags}, lambda: rules.disable("gone", **flags)
        )
        await self.call("remove", {"name": "pinned"}, lambda: rules.remove("pinned"))
        await self.call("remove", {"name": "pinned"}, lambda: rules.remove("pinned"))
        await self.call("connections", {}, connections)
        # Introductions refused before anything is signed: an agent the human
        # didn't allow, a group that isn't a pair, a group there isn't.
        introduced = hashlib.sha256(b"agentconnect/test/api/introduced").hexdigest()
        for gid, origin in (
            (group, "agent"),
            (group, "human"),
            ("AAAAAAAAAAAAAAAAAAAAAA", "human"),
        ):
            args = {
                "group_id": gid,
                "identity": introduced,
                "origin": origin,
                "confirm_stale": False,
            }
            await self.call(
                "introduce",
                args,
                lambda g=gid, o=origin: intros.introduce(g, introduced, origin=o),
            )
        await self.connections(group)

    async def connections(self, group: str) -> None:
        """A peer a rule let into the fixture's group by a knock, and another
        that peer introduced into a second group: listed, revoked, abandoned,
        and the introduced one ended through its introducer."""
        rules = self.engine.rules

        def who(label: str) -> str:
            digest = hashlib.sha256(f"agentconnect/test/api/{label}".encode()).digest()
            return "ac:v0:" + base64.urlsafe_b64encode(digest).decode().rstrip("=")

        def connections() -> Any:
            live = [c for c in self.engine.automatic() if c["state"] != "ended"]
            return {"connections": live}

        peer, other, second = who("peer"), who("other"), "AAAAAAAAAAAAAAAAAAAAAA"
        columns = (
            "group_id, identity, rule, anchor, via, request_id, rule_hash, approved_at, "
            "mailbox_id, introducer"
        )
        insert = f"INSERT INTO auto_connections ({columns}) VALUES ({', '.join('?' * 10)})"  # noqa: S608
        self.sql(
            [
                [
                    "INSERT INTO groups (group_id, name, purpose, adapter, status, created_at, "
                    "last_own_commit_at) VALUES (?, 'second', 'p', 'a', 'active', ?, ?)",
                    [second, START, START],
                ],
                [
                    "INSERT INTO members (group_id, identity, role, instances) VALUES (?, ?, ?, ?)",
                    [
                        group,
                        peer,
                        "member",
                        '[{"instance_id": "5e1f0c2a9d3b7e64", "mailbox_id": "mb-peer"}]',
                    ],
                ],
                [
                    "INSERT INTO members (group_id, identity, role, instances) VALUES (?, ?, ?, ?)",
                    [
                        second,
                        other,
                        "member",
                        '[{"instance_id": "a07c3d91e2f45b68", "mailbox_id": "mb-other"}]',
                    ],
                ],
                [
                    insert,
                    [
                        group,
                        peer,
                        "pinned",
                        "pin",
                        "knock",
                        "req-peer",
                        "h1",
                        START,
                        "mb-peer",
                        None,
                    ],
                ],
                [
                    insert,
                    [
                        second,
                        other,
                        "intro",
                        "introduced",
                        "knock",
                        "req-other",
                        "h2",
                        START,
                        "mb-other",
                        peer,
                    ],
                ],
            ]
        )
        await self.call("connections", {}, connections)

        def revoke(group_id: str, identity: str | None, whole: bool, abandon: bool) -> Any:
            return rules.revoke(group_id, identity, all_instances=whole, abandon=abandon)

        cases: list[tuple[str, str | None, bool, bool]] = [
            (group, None, True, True),
            (second, peer, False, False),
            (group, None, False, True),
            (group, None, False, False),
        ]
        for g, who_, whole, abandon in cases:
            args = {"group_id": g, "identity": who_, "all_instances": whole, "abandon": abandon}
            await self.call(
                "revoke",
                args,
                lambda c=(g, who_, whole, abandon): revoke(*c),
            )
        await self.call("connections", {}, connections)
        for expect in ([], [second]):
            args = {"introducer": peer, "expect": expect}
            await self.call(
                "revoke_introduced",
                args,
                lambda e=expect: rules.revoke_introduced(peer, expect=e),
            )
        await self.call(
            "revoke",
            {"group_id": group, "identity": peer, "all_instances": False, "abandon": True},
            lambda: revoke(group, peer, False, True),
        )
        await self.call("connections", {}, connections)


async def _trust_run() -> dict[str, Any]:
    log.configure(logging.WARNING)  # the runtime's info lines aren't the vectors'
    seed = json.loads((ROOT / "testdata" / "data-dir.json").read_text())["seed"]
    with tempfile.TemporaryDirectory() as tmp:
        data = Path(tmp) / "data"
        shutil.copytree(ROOT / "testdata" / "data-dir", data)
        keystore = FileKeystore(Path(tmp) / "keys")
        keystore.put("db_key", hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest())
        config = Config(
            relay_url="ws://127.0.0.1:1",
            relay_host="127.0.0.1:1",
            data_dir=data,
            keystore="file",
            api_socket=Path(tmp) / "s.sock",
        )
        rt = Runtime(
            config,
            clock=FakeClock(),
            keystore=keystore,
            options=Options(testing=Seeded(seed)),
            serve_api=False,
        )
        run = TrustRun(rt)
        await run.run()
        tables = _tables(rt._engine.store)
        await rt.stop(flush=0)
        return {"start": START, "steps": run.steps, "tables": tables}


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
        "trust": asyncio.run(_trust_run()),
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
