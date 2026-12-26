"""How the harness stops its relay."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from agentconnect_harness import relay

STUBBORN = f"""#!{sys.executable}
import os, signal
# Not print(): the signal can come while the one below still flushes.
signal.signal(signal.SIGTERM, lambda *_: os.write(1, b"asked to stop\\n"))
print("relay listening", flush=True)
while True:
    signal.pause()
"""


def test_a_relay_that_doesnt_exit_is_ended_and_its_log_shown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary = tmp_path / "relay"
    binary.write_text(STUBBORN)
    binary.chmod(0o755)
    monkeypatch.setenv("AC_RELAY_BIN", str(binary))
    monkeypatch.setattr(relay, "EXIT_WITHIN", 0.5)
    ran: list[relay.RelayProcess] = []
    with pytest.raises(subprocess.TimeoutExpired) as slow, relay.run_relay(tmp_path) as started:
        ran.append(started)
    assert ran[0].proc.returncode is not None, "it still runs"
    (note,) = slow.value.__notes__
    assert "relay listening\n" in note
