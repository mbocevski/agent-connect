"""Contract vector ``testdata/relay-frames.json``: the daemon builds the
envelope-less relay frames the relay parses (SPEC §8.2)."""

from __future__ import annotations

import json
from pathlib import Path

from agentconnect.relay import group_delete_frame

VECTORS = Path(__file__).resolve().parents[2] / "testdata" / "relay-frames.json"


def test_a_group_delete_frame_is_the_vectors() -> None:
    cases = json.loads(VECTORS.read_text(encoding="utf-8"))["group_delete"]["valid"]
    (with_id,) = [c for c in cases if "msg_id" in c["frame"]]
    frame = with_id["frame"]
    assert group_delete_frame(frame["group_id"], frame["msg_id"]) == frame
    assert with_id["correlation"] == frame["msg_id"]
