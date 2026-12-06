"""Contract vector ``testdata/runtime-tier-budget.json``: what the Python
runtime's safety policy answers for a restricted tier's daily budgets
(ADR-007 Decision 6), which the Rust runtime must answer too
(``runtime/tests/budget_vectors.rs``, ADR-011). This test recomputes every
answer from the Python modules, so the file can't drift from them: after a
change to the safety policy's budgets, ``Engine._tier_budget`` or the store's
``tier_budget_take``, run ``scripts/gen_budget_vectors.py``."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location(
    "gen_budget_vectors", ROOT / "scripts" / "gen_budget_vectors.py"
)
assert _spec is not None
assert _spec.loader is not None
gen = importlib.util.module_from_spec(_spec)
sys.modules["gen_budget_vectors"] = gen
_spec.loader.exec_module(gen)


def test_the_budget_vectors_are_what_the_python_answers() -> None:
    """The tier budgets' vector file."""
    for path, text in gen.outputs().items():
        committed = path.read_text(encoding="utf-8")
        assert committed == text, f"{path.name} is stale: run scripts/gen_budget_vectors.py"
