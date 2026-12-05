"""Contract vectors ``testdata/runtime-floor-rules.json``: what the Python
runtime's floor rules (``agentconnect.runtime.floor``, SPEC 9.3) answer for a
set of inputs, which the Rust runtime must answer too
(``runtime/tests/floor_rules_vectors.rs``, ADR-011). This test recomputes
every answer from the Python modules, so the file can't drift from them:
after a change to the floor rules or ``engine.addressed_to_me``, run
``scripts/gen_floor_vectors.py``."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location(
    "gen_floor_vectors", ROOT / "scripts" / "gen_floor_vectors.py"
)
assert _spec is not None
assert _spec.loader is not None
gen = importlib.util.module_from_spec(_spec)
sys.modules["gen_floor_vectors"] = gen
_spec.loader.exec_module(gen)


def test_the_floor_vectors_are_what_the_python_answers() -> None:
    """Every floor vector file."""
    for path, text in gen.outputs().items():
        committed = path.read_text(encoding="utf-8")
        assert committed == text, f"{path.name} is stale: run scripts/gen_floor_vectors.py"
