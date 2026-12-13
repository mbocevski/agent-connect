"""Contract vectors ``testdata/runtime-join-receive.json`` and
``testdata/runtime-join-record.json``: what the Python
runtime's join path answers for a set of inputs, which the Rust runtime must
answer too (``runtime/tests/join_receive_vectors.rs``,
``runtime/tests/join_record_vectors.rs``, ADR-011). This test
recomputes every answer from the Python modules, so the files can't drift from
them: after a change to how the engine receives, verifies, counts or records
join requests, run ``scripts/gen_join_vectors.py``."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location(
    "gen_join_vectors", ROOT / "scripts" / "gen_join_vectors.py"
)
assert _spec is not None
assert _spec.loader is not None
gen = importlib.util.module_from_spec(_spec)
sys.modules["gen_join_vectors"] = gen
_spec.loader.exec_module(gen)


def test_the_join_vectors_are_what_the_python_answers() -> None:
    """The join path's vector files."""
    for path, text in gen.outputs().items():
        committed = path.read_text(encoding="utf-8")
        assert committed == text, f"{path.name} is stale: run scripts/gen_join_vectors.py"
