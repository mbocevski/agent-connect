"""The local API's tables (``runtime/src/api_server/routes.json``, which the
Rust server is built from, and ``errors.json`` beside it) are the source. While
the Python runtime lives, its own tables say the same."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from typing import Any

import pytest

from agentconnect.runtime.api import API_ERRORS, ROUTE_SPECS
from agentconnect.shapes import Opt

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
