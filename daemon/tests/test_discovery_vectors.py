"""Contract vectors of the discovery port (ADR-011, phase 2f): what the
Python runtime's discovery modules answer for a set of inputs, which the
Rust runtime must answer too. ``scripts/gen_discovery_vectors.py`` writes
them (its docstring lists each file and the Rust test that reads it); this
test recomputes every answer from the Python, so the files can't drift from
it: after a change to a module they record, run the script."""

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
    """Every discovery vector file."""
    for path, text in gen.outputs().items():
        committed = path.read_text(encoding="utf-8")
        assert committed == text, f"{path.name} is stale: run scripts/gen_discovery_vectors.py"


def test_the_script_writes_every_discovery_vector_file() -> None:
    """The files the script owns, each read by its Rust test."""
    assert sorted(p.name for p in gen.outputs()) == [
        "runtime-directory.json",
        "runtime-drafts.json",
        "runtime-knock-add.json",
        "runtime-knock-approve.json",
        "runtime-knock-lookups.json",
        "runtime-knock-owner.json",
        "runtime-knock-pass.json",
        "runtime-knock-requests.json",
        "runtime-knock-send.json",
        "runtime-knock-welcome.json",
        "runtime-listing-plans.json",
        "runtime-listing-publish.json",
        "runtime-listing-rounds.json",
        "runtime-listing-worker.json",
        "runtime-listings.json",
        "runtime-owner-domain-schedule.json",
        "runtime-owner-domains.json",
        "runtime-ownerfile.json",
    ]


def test_the_knock_vectors_leave_the_knock_module_as_they_found_it() -> None:
    """The knock vectors script the directory by replacing the knock
    module's client; the knock tests that run after them in the same process
    must get the real one back."""
    from agentconnect.directory_client import DirectoryClient  # noqa: PLC0415
    from agentconnect.runtime import knocks  # noqa: PLC0415

    gen.knock_lookup_vectors()
    assert knocks.DirectoryClient is DirectoryClient


def test_the_knock_owner_vectors_leave_the_evaluation_as_they_found_it() -> None:
    """The owner's vectors script the rules' evaluation by replacing the
    knock module's ``decide`` and ``still_approves``; the tests that run
    after them in the same process must get the real ones back."""
    from agentconnect.runtime import evaluation, knocks  # noqa: PLC0415

    gen.knock_owner_vectors()
    assert knocks.decide is evaluation.decide
    assert knocks.still_approves is evaluation.still_approves


def test_the_knock_approve_vectors_leave_the_knock_module_as_they_found_it() -> None:
    """The approval vectors script the rules' evaluation and count message
    ids by replacing the knock module's ``still_approves`` and ``new_msg_id``;
    the tests that run after them in the same process must get the real
    ones back."""
    from agentconnect.runtime import engine, evaluation, knocks  # noqa: PLC0415

    gen.knock_approve_vectors()
    assert knocks.still_approves is evaluation.still_approves
    assert knocks.new_msg_id is engine.new_msg_id


def test_the_knock_add_vectors_leave_the_knock_module_as_they_found_it() -> None:
    """The Add vectors script the rules' evaluation and count message ids by
    replacing the knock module's ``still_approves`` and ``new_msg_id``; the
    tests that run after them in the same process must get the real ones
    back."""
    from agentconnect.runtime import engine, evaluation, knocks  # noqa: PLC0415

    gen.knock_add_vectors()
    assert knocks.still_approves is evaluation.still_approves
    assert knocks.new_msg_id is engine.new_msg_id


def test_the_knock_pass_vectors_leave_the_knock_module_as_they_found_it() -> None:
    """The pass vectors script the rules' evaluation and count message ids
    by replacing the knock module's ``decide``, ``still_approves`` and
    ``new_msg_id``; the tests that run after them in the same process must
    get the real ones back."""
    from agentconnect.runtime import engine, evaluation, knocks  # noqa: PLC0415

    gen.knock_pass_vectors()
    assert knocks.decide is evaluation.decide
    assert knocks.still_approves is evaluation.still_approves
    assert knocks.new_msg_id is engine.new_msg_id


def test_the_knock_send_vectors_leave_the_knock_module_as_they_found_it() -> None:
    """The send vectors script the directory and count message ids by
    replacing the knock module's ``DirectoryClient`` and ``new_msg_id``;
    the tests that run after them in the same process must get the real
    ones back."""
    from agentconnect.runtime import engine, knocks  # noqa: PLC0415

    real = knocks.DirectoryClient
    gen.knock_send_vectors()
    assert knocks.DirectoryClient is real
    assert knocks.new_msg_id is engine.new_msg_id


def test_the_knock_welcome_vectors_leave_the_core_as_they_found_it() -> None:
    """The Welcome vectors script the core's pending knock by replacing
    ``PendingKnock`` on the knock module's binding, and the directory by
    replacing ``DirectoryClient``; the tests that run after them in the
    same process must get the real ones back."""
    from agentconnect.runtime import knocks  # noqa: PLC0415

    real = (knocks.ac.PendingKnock, knocks.DirectoryClient)
    gen.knock_welcome_vectors()
    assert knocks.ac.PendingKnock is real[0]
    assert knocks.DirectoryClient is real[1]
