"""Contract vector ``testdata/runtime-forkwatch.json``: what the Python
runtime's fork watch (``agentconnect.runtime.forkwatch``, SPEC 8.3) keeps and
reports for a set of commits and messages, which the Rust runtime must keep
and report too (``runtime/tests/forkwatch_vectors.rs``, ADR-011). This test
recomputes every answer from the Python, so the file can't drift from it:
after a change to the fork watch, run ``scripts/gen_forkwatch_vectors.py``."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location(
    "gen_forkwatch_vectors", ROOT / "scripts" / "gen_forkwatch_vectors.py"
)
assert _spec is not None
assert _spec.loader is not None
gen = importlib.util.module_from_spec(_spec)
sys.modules["gen_forkwatch_vectors"] = gen
_spec.loader.exec_module(gen)


def test_the_forkwatch_vectors_are_what_the_python_answers() -> None:
    """Every fork-watch vector file."""
    for path, text in gen.outputs().items():
        committed = path.read_text(encoding="utf-8")
        assert committed == text, f"{path.name} is stale: run scripts/gen_forkwatch_vectors.py"
