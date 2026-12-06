"""Contract vectors ``testdata/runtime-outbox.json``,
``testdata/runtime-outbox-schedule.json``,
``testdata/runtime-send-app.json``, ``testdata/runtime-send-commit.json``,
``testdata/runtime-send-frame.json``, ``testdata/runtime-outbox-worker.json``
and ``testdata/runtime-queue-message.json``: what the Python runtime's send
path answers for a set of inputs, which the Rust runtime must answer too
(``runtime/tests/outbox_vectors.rs``,
``runtime/tests/outbox_schedule_vectors.rs``,
``runtime/tests/send_app_vectors.rs``,
``runtime/tests/send_commit_vectors.rs``,
``runtime/tests/send_frame_vectors.rs``,
``runtime/tests/outbox_worker_vectors.rs``,
``runtime/tests/queue_message_vectors.rs``, ADR-011). This test recomputes
every answer from the Python modules, so the files can't drift from them:
after a change to the store's outbox, the engine's outbox scheduling, how
it seals and sends an application message, builds, sends and confirms a
commit, sends a frame, runs the outbox worker's turns, or queues a message,
run ``scripts/gen_send_vectors.py``."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location(
    "gen_send_vectors", ROOT / "scripts" / "gen_send_vectors.py"
)
assert _spec is not None
assert _spec.loader is not None
gen = importlib.util.module_from_spec(_spec)
sys.modules["gen_send_vectors"] = gen
_spec.loader.exec_module(gen)


def test_the_send_vectors_are_what_the_python_answers() -> None:
    """The send path's vector files."""
    for path, text in gen.outputs().items():
        committed = path.read_text(encoding="utf-8")
        assert committed == text, f"{path.name} is stale: run scripts/gen_send_vectors.py"
