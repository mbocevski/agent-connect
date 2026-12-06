"""Contract vector ``testdata/runtime-api.json``: what the Python runtime's
local API (``agentconnect.runtime.api``) admits and answers, which the Rust
node's API face must do too (``runtime/tests/node_api.rs``, ADR-011 §3). This
test recomputes the file from the Python, so it can't drift from it: after a
change there, run ``scripts/gen_api_vectors.py``."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location(
    "gen_api_vectors", ROOT / "scripts" / "gen_api_vectors.py"
)
assert _spec is not None
assert _spec.loader is not None
gen = importlib.util.module_from_spec(_spec)
sys.modules["gen_api_vectors"] = gen
_spec.loader.exec_module(gen)


def test_the_api_vectors_are_what_the_python_does() -> None:
    for path, text in gen.outputs().items():
        committed = path.read_text(encoding="utf-8")
        assert committed == text, f"{path.name} is stale: run scripts/gen_api_vectors.py"
