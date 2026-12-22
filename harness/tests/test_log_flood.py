"""However many frames a relay makes up, it can't fill a node's log. The Rust
runtime's half is ``made_up_frames_cant_fill_the_log`` in the runtime crate."""

from __future__ import annotations

import json
import logging

import pytest

from agentconnect import log
from agentconnect.log_limit import KIND_BURST
from agentconnect_harness.cluster import Cluster


@pytest.mark.hosts("daemon", "embedded")
async def test_made_up_frames_cant_fill_the_log(
    cluster: Cluster, capfd: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setitem(log._state, "level", logging.INFO)  # whatever another test left
    monkeypatch.setattr(log.LIMITED, "now", lambda: 0.0)
    n = await cluster.node("n")
    await n.connected()
    for i in range(1_000):
        await n.proxy.inject({"t": f"marzipan-{i}"})
        await n.proxy.inject({"t": "deliver", "seq": i, "env": {"kind": "marzipan", "msg_id": 5}})
    await n.idle()
    await n.stop()
    err = capfd.readouterr().err
    assert "marzipan" not in err
    lines = [json.loads(line) for line in err.splitlines() if line.startswith("{")]
    events = [line["event"] for line in lines]
    left_out = {
        line["type"]: line["count"] for line in lines if line["event"] == "log_lines_left_out"
    }
    for event in ("relay_frame_ignored", "envelope_malformed"):
        assert events.count(event) == KIND_BURST, event
        assert left_out[event] == 1_000 - KIND_BURST, event
