"""Contract vectors ``testdata/runtime-held-store.json``,
``testdata/runtime-held-routes.json`` and
``testdata/runtime-held-safety.json``: what the Python store's held-message
and safety tables (``agentconnect.store``: ``held`` and ``group_safety``,
SPEC 10.2), and the engine's held-message and safety routes, answer, call and
keep for a set of inputs, which the Rust runtime must answer, call and keep
too (``runtime/tests/held_store_vectors.rs``,
``runtime/tests/held_routes_vectors.rs``,
``runtime/tests/held_safety_vectors.rs``, ADR-011). This test recomputes
every answer from the Python, so the files can't drift from it: after a
change to those tables or routes, run ``scripts/gen_held_vectors.py``."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location(
    "gen_held_vectors", ROOT / "scripts" / "gen_held_vectors.py"
)
assert _spec is not None
assert _spec.loader is not None
gen = importlib.util.module_from_spec(_spec)
sys.modules["gen_held_vectors"] = gen
_spec.loader.exec_module(gen)


def test_the_held_vectors_are_what_the_python_answers() -> None:
    """Every held-message vector file."""
    for path, text in gen.outputs().items():
        committed = path.read_text(encoding="utf-8")
        assert committed == text, f"{path.name} is stale: run scripts/gen_held_vectors.py"
