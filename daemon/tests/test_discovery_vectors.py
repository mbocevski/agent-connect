"""Contract vectors ``testdata/runtime-directory.json``,
``testdata/runtime-ownerfile.json``, ``testdata/runtime-listings.json`` and
``testdata/runtime-drafts.json``:
what the Python runtime's discovery modules answer for a set of inputs, which
the Rust runtime must answer too (``runtime/tests/directory_vectors.rs``,
``runtime/tests/ownerfile_vectors.rs``, ``runtime/tests/listings_vectors.rs``,
``runtime/tests/drafts_vectors.rs``,
ADR-011). This test recomputes every answer from the Python modules, so the
files can't drift from them: after a change to
``agentconnect.directory_client``, ``agentconnect.ownerfile``, the store's
listings and doors, or the listing manager's drafts, run
``scripts/gen_discovery_vectors.py``."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location(
    "gen_discovery_vectors", ROOT / "scripts" / "gen_discovery_vectors.py"
)
assert _spec is not None
assert _spec.loader is not None
gen = importlib.util.module_from_spec(_spec)
sys.modules["gen_discovery_vectors"] = gen
_spec.loader.exec_module(gen)


def test_the_discovery_vectors_are_what_the_python_answers() -> None:
    """The four discovery vector files."""
    for path, text in gen.outputs().items():
        committed = path.read_text(encoding="utf-8")
        assert committed == text, f"{path.name} is stale: run scripts/gen_discovery_vectors.py"
