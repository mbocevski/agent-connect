"""Contract vectors ``testdata/runtime-leaves.json``,
``testdata/runtime-policy.json`` and ``testdata/runtime-config.json``: what
the Python runtime's leaf modules, safety policy and config answer for a set
of inputs, which the Rust runtime must answer too
(``runtime/tests/leaf_vectors.rs``, ``runtime/tests/policy_vectors.rs``,
``runtime/tests/config_vectors.rs``, ADR-011). This test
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


def test_the_runtime_vectors_are_what_the_python_answers() -> None:
    """``runtime-leaves.json``, ``runtime-policy.json``, ``runtime-schemas.json``,
    ``runtime-json.json``, ``base64url.json``, ``runtime-inbox.json``,
    ``runtime-events.json``, ``runtime-queue.json``, ``runtime-inbound.json``,
    ``runtime-envelopes.json``, ``runtime-journal.json``, ``runtime-bare.json``,
    ``runtime-receive.json``, ``runtime-settle.json``, ``runtime-effects.json``,
    ``runtime-make.json``, ``runtime-deliver.json``, ``runtime-emit.json``,
    ``runtime-notify.json``, ``runtime-retention.json``, ``runtime-violations.json``,
    ``runtime-forget.json``, ``runtime-safety-purge.json``, ``runtime-expire.json``,
    ``runtime-store-schema.json``, ``runtime-log.json`` and ``runtime-held.json``."""
    for path, text in gen.outputs().items():
        committed = path.read_text(encoding="utf-8")
        assert committed == text, f"{path.name} is stale: run scripts/gen_runtime_vectors.py"
