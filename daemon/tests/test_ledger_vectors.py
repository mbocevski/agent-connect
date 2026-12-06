"""Contract vectors ``testdata/runtime-ledger.json``: what the Python
runtime's replay ledgers (``agentconnect.runtime.ledger``, SPEC 6.2
"Replays" and 6.6.3 step 6) answer and store, which the Rust runtime must
answer and store too (``runtime/tests/ledger_vectors.rs``, ADR-011). This
test recomputes the file from the Python, so it can't drift from it: after a
change to the ledgers or their store calls, run
``scripts/gen_ledger_vectors.py``."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location(
    "gen_ledger_vectors", ROOT / "scripts" / "gen_ledger_vectors.py"
)
assert _spec is not None
assert _spec.loader is not None
gen = importlib.util.module_from_spec(_spec)
sys.modules["gen_ledger_vectors"] = gen
_spec.loader.exec_module(gen)


def test_the_ledger_vectors_are_what_the_python_answers() -> None:
    """Every ledger vector file."""
    for path, text in gen.outputs().items():
        committed = path.read_text(encoding="utf-8")
        assert committed == text, f"{path.name} is stale: run scripts/gen_ledger_vectors.py"
