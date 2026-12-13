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
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location(
    "gen_runtime_vectors", ROOT / "scripts" / "gen_runtime_vectors.py"
)
assert _spec is not None
assert _spec.loader is not None
gen = importlib.util.module_from_spec(_spec)
sys.modules["gen_runtime_vectors"] = gen
_spec.loader.exec_module(gen)


def _declared() -> set[str]:
    """The files whose manifest entry or sidecar says this generator writes them."""
    testdata = ROOT / "testdata"
    entries = json.loads((testdata / "MANIFEST.json").read_text(encoding="utf-8"))["files"]
    for sidecar in (testdata / "manifest.d").glob("*.json"):
        entries[sidecar.name] = json.loads(sidecar.read_text(encoding="utf-8"))
    return {
        name
        for name, entry in entries.items()
        if entry.get("generated_by", [""])[0] == "scripts/gen_runtime_vectors.py"
    }


def test_the_generator_writes_the_files_the_manifest_says_it_does() -> None:
    """A file one side lists and the other doesn't is one no test reads. The
    generator holds its own tables and sections to the list it gives
    ``check_manifest``."""
    assert gen.output_names() == _declared()


@pytest.mark.parametrize("replayed", [False, True])
def test_a_dropped_message_counts_as_a_violation_replayed_or_not(replayed: bool) -> None:
    """A replay follows an attempt that failed, whose alert may have rolled
    back with it: its drop counts as a violation all the same, and the alert
    it raises is emitted."""
    case = {
        "event": {
            "type": "application",
            "epoch": 1,
            "sender": {"identity": "ac:v0:p", "instance_id_hex": "00", "mailbox_id": "mb"},
            "plaintext": "hi",
            "replayed": replayed,
        },
        "env_epoch": 1,
        "max_turns": 20,
        "made": {
            "delivery": None,
            "verdict": "drop",
            "reason": "malformed",
            "kind": "k",
            "hop": None,
        },
        "daemon_only": False,
        "grant": None,
        "alert": {"count": 3},
    }
    calls, state = gen._effects_calls(case)
    assert state == "dropped"
    assert calls[-2:] == ["violation:ac:v0:p:malformed", 'emit:repeated_violations:{"count": 3}']


@pytest.mark.parametrize("name", sorted(gen.output_names()))
def test_a_runtime_vector_file_is_what_the_python_answers(name: str) -> None:
    """One file at a time, so that none is slower than the test timeout and a run
    can spread them: every ``testdata/runtime-*.json`` and ``base64url.json``,
    those the generator writes itself and each module of
    ``scripts/runtime_vector_sections/``."""
    committed = (ROOT / "testdata" / name).read_text(encoding="utf-8")
    assert committed == gen.render_output(name), (
        f"{name} is stale: run scripts/gen_runtime_vectors.py"
    )
