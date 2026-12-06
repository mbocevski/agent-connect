"""Contract vectors ``testdata/runtime-sas-leaves.json``,
``testdata/runtime-sas-store.json`` and ``testdata/runtime-sas-runs.json``:
what the Python runtime's SAS runs (``agentconnect.runtime.sas``, SPEC 11)
and the store's SAS tables answer and do for a set of inputs, which the Rust
runtime must answer and do too (``runtime/tests/sas_leaves_vectors.rs``,
``runtime/tests/sas_store_vectors.rs``, ``runtime/tests/sas_runs_vectors.rs``,
ADR-011). This test recomputes every
answer from the Python modules, so the files can't drift from them: after a
change to the SAS runs' limits, texts and checks or the store's SAS tables,
run ``scripts/gen_sas_vectors.py``."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location(
    "gen_sas_vectors", ROOT / "scripts" / "gen_sas_vectors.py"
)
assert _spec is not None
assert _spec.loader is not None
gen = importlib.util.module_from_spec(_spec)
sys.modules["gen_sas_vectors"] = gen
_spec.loader.exec_module(gen)


def test_the_sas_vectors_are_what_the_python_answers() -> None:
    """Every SAS vector file."""
    for path, text in gen.outputs().items():
        committed = path.read_text(encoding="utf-8")
        assert committed == text, f"{path.name} is stale: run scripts/gen_sas_vectors.py"
