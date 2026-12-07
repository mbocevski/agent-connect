"""Contract vectors ``testdata/runtime-rule-connections.json`` and
``testdata/runtime-rule-revoke.json``: what the Python runtime's
``RuleService`` (``agentconnect.runtime.trust``, ADR-007) does with the
connections the standing rules made, and when the human revokes them, owner
files are fetched again or a rule meets a cap, step by step in seeded runs:
each operation's answer, the calls it makes to the rest of the runtime with
what they answered, and the tables. The Rust runtime must do the same
(``runtime/tests/rule_connections_vectors.rs``, ADR-011). This test
recomputes the file from the Python, so it can't drift from it: after a
change to the service, run ``scripts/gen_connections_vectors.py``."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location(
    "gen_connections_vectors", ROOT / "scripts" / "gen_connections_vectors.py"
)
assert _spec is not None
assert _spec.loader is not None
gen = importlib.util.module_from_spec(_spec)
sys.modules["gen_connections_vectors"] = gen
_spec.loader.exec_module(gen)


def test_the_rule_connections_vectors_are_what_the_python_does() -> None:
    for path, text in gen.outputs().items():
        committed = path.read_text(encoding="utf-8")
        assert committed == text, f"{path.name} is stale: run scripts/gen_connections_vectors.py"
