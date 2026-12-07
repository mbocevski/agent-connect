"""Contract vectors ``testdata/runtime-succession-store.json`` and
``testdata/runtime-succession.json``: what the Python runtime's owner
succession (``agentconnect.runtime.succession`` and the store's
``succession_votes`` table, ADR-008) answers and stores, which the Rust
runtime must do too (``runtime/tests/succession_*.rs``, ADR-011). This
test recomputes every file from the Python, so they can't drift from it:
after a change there, run ``scripts/gen_succession_vectors.py``."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location(
    "gen_succession_vectors", ROOT / "scripts" / "gen_succession_vectors.py"
)
assert _spec is not None
assert _spec.loader is not None
gen = importlib.util.module_from_spec(_spec)
sys.modules["gen_succession_vectors"] = gen
_spec.loader.exec_module(gen)


def test_the_succession_vectors_are_what_the_python_does() -> None:
    for path, text in gen.outputs().items():
        committed = path.read_text(encoding="utf-8")
        assert committed == text, f"{path.name} is stale: run scripts/gen_succession_vectors.py"
