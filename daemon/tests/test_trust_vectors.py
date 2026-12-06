"""Contract vectors ``testdata/runtime-trust-tier.json``,
``testdata/runtime-trust-rules.json``,
``testdata/runtime-trust-anchors.json``,
``testdata/runtime-trust-store.json``,
``testdata/runtime-trust-evaluation.json`` and
``testdata/runtime-trust-service.json`` (and the other
``testdata/runtime-trust-*.json`` as they come): what the Python
runtime's standing rules and approvals (``agentconnect.runtime.trust`` and
its modules, ADR-007) answer for a set of inputs, which the Rust runtime
must answer too (``runtime/tests/trust_*_vectors.rs``, ADR-011). This test
recomputes every answer from the Python modules, so the files can't drift
from them: after a change to those modules, run
``scripts/gen_trust_vectors.py``."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location(
    "gen_trust_vectors", ROOT / "scripts" / "gen_trust_vectors.py"
)
assert _spec is not None
assert _spec.loader is not None
gen = importlib.util.module_from_spec(_spec)
sys.modules["gen_trust_vectors"] = gen
_spec.loader.exec_module(gen)


def test_the_trust_vectors_are_what_the_python_answers() -> None:
    """Every trust vector file."""
    for path, text in gen.outputs().items():
        committed = path.read_text(encoding="utf-8")
        assert committed == text, f"{path.name} is stale: run scripts/gen_trust_vectors.py"
