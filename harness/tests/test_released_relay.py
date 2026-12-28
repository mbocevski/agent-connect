"""Whether the run against a released relay (`just nightly-released-relay`)
really meets that relay: every other test would pass on this checkout's too."""

from __future__ import annotations

import os
import re
import urllib.request

import pytest

from agentconnect_harness.relay import RelayProcess

RELEASED = "AC_RELEASED_RELAY"


@pytest.mark.skipif(RELEASED not in os.environ, reason="only against a released relay")
def test_the_relay_is_the_released_one(relay: RelayProcess) -> None:
    (port,) = {
        m[1] for line in relay.output if (m := re.search(r"metrics listening.*?:(\d+)", line))
    }
    with urllib.request.urlopen(f"http://127.0.0.1:{port}/metrics", timeout=5) as answer:
        metrics = answer.read().decode()
    info = re.search(r'agentconnect_relay_build_info\{version="([^"]+)"', metrics)
    assert info is not None
    assert info[1] == os.environ[RELEASED]
