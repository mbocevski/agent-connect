"""Vectors of the runtime-api-routes-rules.json file: what the Python's local
API answers the human's standing-rule routes (``GET /v0/trust/rules``,
``GET`` and ``DELETE /v0/trust/rules/{name}``, ``POST
/v0/trust/rules/preview``, ``POST /v0/trust/rules`` and ``POST
/v0/trust/rules/{name}/disable``), for the routes the Rust node binds
(``runtime/src/api_server/handlers/rules.rs``).

The cases run on one runtime, in order (``_api_routes``), with standing
rules counting (the separate-OS-user mode's start-up check found a config
file root owns). The setup keeps an owner-domain rule; the cases list and
read it, preview and commit the daemon's pinned rule, disable it and remove
it, each read back by the cases after it. What the rule service
then does is the trust vectors' (``runtime-api.json``).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import _api_routes as routes

FILE = "runtime-api-routes-rules.json"

_RULE = (
    "INSERT INTO trust_rules (name, kind, enabled, created_at, changed_at, caps, profile, "
    "purpose, fields) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"
)


def _setup(start: int) -> list[list[Any]]:
    caps = json.dumps({"lifetime_secs": 3600, "new_per_hour": 4}, sort_keys=True)
    return [
        [
            _RULE,
            [
                "domains",
                "owner_domain",
                0,
                start - 90,
                start - 90,
                caps,
                "standard",
                None,
                json.dumps({"domains": ["example.org"]}, sort_keys=True),
            ],
        ],
    ]


def _body(value: Any) -> str:
    return json.dumps(value)


RULE = {
    "action": "create",
    "name": "pinned",
    "kind": "pinned",
    "fields": {
        "entries": [{"fingerprint": "0123456789abcdef0123456789abcdef", "label": "ops bot"}]
    },
}


def _cases(shown: str) -> list[dict[str, Any]]:
    """The cases, the commit carrying the hash ``shown`` its preview gave."""
    c = routes.case
    rule = RULE
    cases = [
        *routes.matrix("rules", "GET", "/v0/trust/rules"),
        *routes.matrix("rule", "GET", "/v0/trust/rules/domains"),
        *routes.matrix("rule_preview", "POST", "/v0/trust/rules/preview", _body({"kind": 1})),
        *routes.matrix("rule_commit", "POST", "/v0/trust/rules", _body({"kind": 1})),
        *routes.matrix(
            "rule_disable", "POST", "/v0/trust/rules/pinned/disable", _body({"other": True})
        ),
        *routes.matrix("rule_remove", "DELETE", "/v0/trust/rules/none"),
        c("rule/missing", "GET", "/v0/trust/rules/none", "human"),
        c("rule/domains", "GET", "/v0/trust/rules/domains", "human"),
    ]
    for label, body in (
        ("empty", {}),
        ("no_action", {k: v for k, v in rule.items() if k != "action"}),
        ("unknown_kind", {"action": "create", "name": "x", "kind": "nope", "fields": {}}),
        (
            "no_entries",
            {"action": "create", "name": "x", "kind": "pinned", "fields": {"entries": []}},
        ),
        ("bad_caps", {**rule, "caps": {"new_per_hour": "many"}}),
    ):
        cases.append(
            c(f"rule_preview/{label}", "POST", "/v0/trust/rules/preview", "human", body=_body(body))
        )
    # The rule service on the node answers a preview, a commit and a disable
    # from maps that sort their keys: the same JSON, in another order.
    unordered = routes.SAME_UNORDERED
    cases.append(
        c(
            "rule_preview/good",
            "POST",
            "/v0/trust/rules/preview",
            "human",
            body=_body(rule),
            kind=unordered,
        )
    )
    for label, body in (
        ("no_hash", rule),
        ("stale_hash", {**rule, "hash": "0" * 64}),
        ("good", {**rule, "hash": shown}),
        ("again", {**rule, "hash": shown}),
    ):
        kind = unordered if label == "good" else routes.SAME
        cases.append(
            c(
                f"rule_commit/{label}",
                "POST",
                "/v0/trust/rules",
                "human",
                body=_body(body),
                kind=kind,
            )
        )
    cases.append(c("rules/after_commit", "GET", "/v0/trust/rules", "human"))
    for label, body in (
        ("flag_text", {"withdraw": "yes"}),
        ("flag_null", {"end_connections": None}),
        ("not_an_object_flag", {"withdraw_listing": 1}),
    ):
        cases.append(
            c(
                f"rule_disable/{label}",
                "POST",
                "/v0/trust/rules/pinned/disable",
                "human",
                body=_body(body),
            )
        )
    cases += [
        c("rule_disable/missing", "POST", "/v0/trust/rules/none/disable", "human"),
        c(
            "rule_disable/ends",
            "POST",
            "/v0/trust/rules/pinned/disable",
            "human",
            body=_body({"end_connections": True, "withdraw": True}),
            kind=unordered,
        ),
        c("rule_disable/again", "POST", "/v0/trust/rules/pinned/disable", "human", kind=unordered),
        c("rule/after_disable", "GET", "/v0/trust/rules/pinned", "human"),
        c("rule_remove/pinned", "DELETE", "/v0/trust/rules/pinned", "human"),
        c("rule_remove/again", "DELETE", "/v0/trust/rules/pinned", "human"),
        c("rules/after_remove", "GET", "/v0/trust/rules", "human"),
    ]
    return cases


def vectors(gen: Any) -> dict[str, Any]:
    root = Path(gen.ROOT)
    # The hash the preview shows, which the commit must carry: the same run's
    # preview, on its own.
    probe = routes.record(
        root,
        "",
        _setup(routes.START),
        [routes.case("preview", "POST", "/v0/trust/rules/preview", "human", body=_body(RULE))],
        rules_active=True,
    )
    shown = json.loads(probe["cases"][0]["answer"]["body"])["hash"]
    return routes.record(
        root,
        (
            "The Python's local API answering the human's standing-rule routes on a copy of "
            "testdata/data-dir with standing rules counting, by token kind, socket and gate, "
            "each change read back by the cases after it."
        ),
        _setup(routes.START),
        _cases(shown),
        rules_active=True,
    )
