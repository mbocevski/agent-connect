"""Contract vector ``testdata/runtime-leaves.json``: what the Python
runtime's leaf modules answer for a set of inputs, which the Rust runtime
must answer too (``runtime/tests/leaf_vectors.rs``, ADR-011). This test
recomputes every answer from the Python modules, so the file can't drift
from them: after a change to ``agentconnect.backoff`` or
``agentconnect.limits``, run ``scripts/gen_runtime_vectors.py``."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location(
    "gen_runtime_vectors", ROOT / "scripts" / "gen_runtime_vectors.py"
)
assert _spec is not None
assert _spec.loader is not None
gen = importlib.util.module_from_spec(_spec)
sys.modules["gen_runtime_vectors"] = gen
_spec.loader.exec_module(gen)


def test_the_runtime_leaves_vectors_are_what_the_python_answers() -> None:
    committed = (ROOT / "testdata" / "runtime-leaves.json").read_text(encoding="utf-8")
    assert committed == gen.render(), "stale: run scripts/gen_runtime_vectors.py"
