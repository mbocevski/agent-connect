"""Contract vectors ``testdata/runtime-groups.json``,
``testdata/runtime-invites.json``, ``testdata/runtime-group-policy.json``,
``testdata/runtime-group-policy-ops.json``,
``testdata/runtime-group-invites.json``,
``testdata/runtime-group-events.json``,
``testdata/runtime-group-members.json``,
``testdata/runtime-group-followup.json``,
``testdata/runtime-group-leaves.json``,
``testdata/runtime-group-mismatch.json`` and
``testdata/runtime-group-invite-api.json``:
what the Python runtime's group path answers for a set of inputs, which the
Rust runtime must answer too (``runtime/tests/groups_vectors.rs``,
``runtime/tests/invites_vectors.rs``,
``runtime/tests/group_policy_vectors.rs``,
``runtime/tests/group_invites_vectors.rs``,
``runtime/tests/group_events_vectors.rs``,
``runtime/tests/group_members_vectors.rs``,
``runtime/tests/group_invite_api_vectors.rs``, ADR-011). This test recomputes
every answer from the Python modules, so the files can't drift from them:
after a change to the store's groups, members, cards, invites, join
approvals, join ledger or joins, to what forgetting a group deletes, or to
the policy's arithmetic or operations, to closing and revoking invites,
to a commit's events, to member state after one, to following a commit,
a removal or a leave proposal, to the SAS mismatch's action, or to
creating, revoking, inspecting or accepting an invite, run
``scripts/gen_group_vectors.py``."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location(
    "gen_group_vectors", ROOT / "scripts" / "gen_group_vectors.py"
)
assert _spec is not None
assert _spec.loader is not None
gen = importlib.util.module_from_spec(_spec)
sys.modules["gen_group_vectors"] = gen
_spec.loader.exec_module(gen)


def test_the_group_vectors_are_what_the_python_answers() -> None:
    """The group path's vector files."""
    for path, text in gen.outputs().items():
        committed = path.read_text(encoding="utf-8")
        assert committed == text, f"{path.name} is stale: run scripts/gen_group_vectors.py"
