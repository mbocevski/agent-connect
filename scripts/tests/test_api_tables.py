"""The local API's tables (``runtime/src/api_server/routes.json``, which the
Rust server is built from, and ``errors.json`` beside it) are the source of
the API reference."""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest

from agentconnect.shapes import Opt, conforms

_spec = importlib.util.spec_from_file_location(
    "gen_reference_tables", Path(__file__).resolve().parents[1] / "gen_reference.py"
)
assert _spec is not None
assert _spec.loader is not None
ref = importlib.util.module_from_spec(_spec)
sys.modules["gen_reference_tables"] = ref
_spec.loader.exec_module(ref)


def test_every_route_is_there_once_and_says_what_it_does() -> None:
    routes = ref.routes()
    assert len({(r.method, r.path) for r in routes}) == len(routes)
    assert all(r.summary and r.path.startswith("/v0/") for r in routes)


@pytest.mark.parametrize("path", [ref.ROUTES, ref.ERRORS], ids=["routes", "errors"])
def test_a_table_is_laid_out_one_way(path: Path) -> None:
    """So a change to it shows as only that change."""
    text = path.read_text(encoding="utf-8")
    assert text == json.dumps(json.loads(text), indent=2, ensure_ascii=False) + "\n"


def test_an_optional_value_in_a_shape_reads_back() -> None:
    shape: dict[str, Any] = {"a": {"$opt": ["str"]}, "b?": [{"c": {"$opt": "int"}}]}
    assert ref._shape(shape) == {"a": Opt(["str"]), "b?": [{"c": Opt("int")}]}


# Rows the fixtures write straight into the database, with less in them than the
# runtime writes: a member's instance without its leaf, a rule with two caps.
SPARSE = {
    *(f"group_info/{who}" for who in ("agent", "human", "restricted")),
    *("rules/human", "rules/after_commit", "rules/after_remove", "rule/human", "rule/domains"),
}

# Fields that a route's answer got after the vectors were recorded.
LATER = {"_status": {"device_key"}}
# The same, in an object of the answer.
LATER_WITHIN = {("_status", "relay"): {"missing_features"}}


def test_every_answer_the_routes_recorded_has_its_declared_shape() -> None:
    """The answers in the route vectors, which the Rust routes repeat."""
    patterns = [
        (r, re.compile(re.sub(r"{\w+}", r"[A-Za-z0-9_:.-]+", r.path))) for r in ref.routes()
    ]
    checked = set()
    for path in sorted((ref.REPO / "testdata").glob("runtime-api-routes-*.json")):
        for case in json.loads(path.read_text(encoding="utf-8"))["cases"]:
            answer = case["answer"]
            if not answer or answer["status"] != 200 or case["name"] in SPARSE:
                continue
            target = case["target"].partition("?")[0]
            (route,) = (
                r for r, p in patterns if r.method == case["method"] and p.fullmatch(target)
            )
            body = json.loads(answer["body"])
            later = LATER.get(route.handler, set())
            assert not later & body.keys(), (path.name, case["name"])
            shape = {k: v for k, v in route.response.items() if k not in later} if later else None
            shape = dict(shape or route.response)
            for (handler, name), new in LATER_WITHIN.items():
                if handler == route.handler:
                    assert not new & body[name].keys(), (path.name, case["name"])
                    shape[name] = {k: v for k, v in shape[name].items() if k not in new}
            assert conforms(body, shape), (path.name, case["name"])
            checked.add(route.handler)
    assert "_rule_preview" in checked
