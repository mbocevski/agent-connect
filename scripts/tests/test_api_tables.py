"""The local API's tables (``runtime/src/api_server/routes.json``, which the
Rust server is built from, and ``errors.json`` beside it) are the source. While
the Python runtime lives, its own tables say the same."""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest

from agentconnect.runtime.api import API_ERRORS, ROUTE_SPECS
from agentconnect.shapes import Opt, conforms

_spec = importlib.util.spec_from_file_location(
    "gen_reference_tables", Path(__file__).resolve().parents[1] / "gen_reference.py"
)
assert _spec is not None
assert _spec.loader is not None
ref = importlib.util.module_from_spec(_spec)
sys.modules["gen_reference_tables"] = ref
_spec.loader.exec_module(ref)


def test_the_pythons_routes_are_the_tables() -> None:
    fields = [vars(route) for route in ref.routes()]
    assert fields == [vars(spec) for spec in ROUTE_SPECS], (
        "routes.json and ROUTE_SPECS differ: change both"
    )


def test_the_pythons_errors_are_the_tables() -> None:
    assert ref.errors() == list(API_ERRORS), "errors.json and API_ERRORS differ: change both"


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
            assert conforms(body, route.response), (path.name, case["name"])
            checked.add(route.handler)
    assert "_rule_preview" in checked
