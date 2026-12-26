"""Logs never carry local variables or message content (AGENTS.md)."""

from __future__ import annotations

import io
import json
import logging
import subprocess
import sys
from types import SimpleNamespace
from typing import override

import pytest
import structlog

from agentconnect import log

MARKER = "PLAINTEXT-MARKER-in-a-local"


def fail_with_secret_locals() -> None:
    envelope = {"ct": MARKER, "inner": {"text": MARKER}}
    secret = MARKER.encode()
    msg = f"failed after {len(secret)} bytes"
    raise RuntimeError(msg + str(len(envelope)))


def test_a_forced_exception_logs_no_locals(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    # The log's own stream: ``sys.stderr`` is the process's, and a thread an
    # earlier test left behind can swap it between two lines.
    logged = io.StringIO()
    monkeypatch.setattr(log, "sys", SimpleNamespace(stderr=logged, exc_info=sys.exc_info))
    # Even if the embedding application configured structlog's console
    # renderer, which prints locals with every traceback.
    structlog.configure(processors=[structlog.dev.ConsoleRenderer()])
    try:
        logger = log.get("test")
        try:
            fail_with_secret_locals()
        except RuntimeError:
            logger.exception("inbound_failed", t="deliver")
        logger.info("redacted", body={"text": MARKER}, env=MARKER, url=MARKER, kept="ok")
    finally:
        structlog.reset_defaults()
    assert MARKER not in capsys.readouterr().err  # nothing printed around the log
    err = logged.getvalue()
    assert MARKER not in err
    lines = [json.loads(line) for line in err.splitlines()]
    assert len(lines) == 2, err
    failed, redacted = lines
    assert failed["event"] == "inbound_failed"
    assert failed["level"] == "error"
    assert "fail_with_secret_locals" in failed["exception"]  # a traceback
    assert "RuntimeError" in failed["exception"]
    assert redacted["body"] == redacted["env"] == redacted["url"] == "[redacted]"
    assert redacted["kept"] == "ok"
    assert redacted["logger"] == "test"


def test_levels_filter(capsys: pytest.CaptureFixture[str]) -> None:
    logger = log.get("test")
    log.configure(logging.WARNING)
    try:
        logger.info("hidden")
        logger.warning("shown", exc_info=RuntimeError("boom"))
        logger.error("also", exc_info=False)
    finally:
        log.configure(logging.INFO)
    lines = [json.loads(line) for line in capsys.readouterr().err.splitlines()]
    assert [x["event"] for x in lines] == ["shown", "also"]
    assert "boom" in lines[0]["exception"]
    assert "exception" not in lines[1]


@pytest.mark.parametrize("field", ["nonce", "invite_secret", "db_key", "content"])
def test_secret_and_content_fields_are_redacted(
    field: str, capsys: pytest.CaptureFixture[str]
) -> None:
    log.get("test").info("redacted", **{field: MARKER})
    line = json.loads(capsys.readouterr().err)
    assert line[field] == "[redacted]"
    assert MARKER not in json.dumps(line)


# A Rust node's records, forwarded to this module's chain. Each runs in a child
# interpreter: the forwarding is the process's own, once.
_NODE_MARKER = "node-body-marker-0c41"
_FORWARDED = f"""
import json, sys, threading
import agentconnect_core as ac
from agentconnect import log

class Lines:
    def __init__(self):
        self.lines, self.seen = [], threading.Event()
        self.accounted = 0  # flooded records written, and those said to be dropped
    def write(self, s):
        for line in s.splitlines():
            if line.startswith("{{"):
                got = json.loads(line)
                self.lines.append(got)
                if got["event"].startswith("flooded"):
                    self.accounted += 1
                elif got["event"] == "node_log_dropped":
                    self.accounted += got["count"]
                if got["event"] == "relay_error" or self.accounted >= 10_000:
                    self.seen.set()
    def flush(self):
        pass

out = Lines()
sys.stderr = out
mode = sys.argv[1]
assert log.forward_node_logs()
assert not log.forward_node_logs(), "the process's own, once"
if mode == "one":
    ac._native._log_for_testing("warning", "relay_error", "{_NODE_MARKER}", "kept")
elif mode == "same":
    for n in range(10_000):
        ac._native._log_for_testing("info", "same", "{_NODE_MARKER}", str(n))
    ac._native._log_for_testing("warning", "relay_error", "{_NODE_MARKER}", "kept")
else:
    # The host holds the GIL through the flood: no switch to the writer
    # until it is over, and each record is handed over without waiting. Of
    # one kind only so many are logged, so the records have a hundred kinds
    # between them: not one each, since this module's log looks at every kind
    # it has seen for every line, and the writer then takes seconds on a busy
    # machine.
    sys.setswitchinterval(1000)
    for n in range(10_000):
        ac._native._log_for_testing("info", f"flooded_{{n % 100}}", "{_NODE_MARKER}", str(n))
    sys.setswitchinterval(0.005)
assert out.seen.wait(30)
print(json.dumps(out.lines), file=sys.__stdout__)
"""


def _forwarded(mode: str) -> list[dict[str, object]]:
    done = subprocess.run(
        [sys.executable, "-c", _FORWARDED, mode], capture_output=True, text=True, check=False
    )
    assert done.returncode == 0, done.stderr
    assert _NODE_MARKER not in done.stdout + done.stderr
    return list(json.loads(done.stdout))


def test_a_node_record_reaches_the_chain_redacted() -> None:
    """A record a node logs reaches this module's output under
    ``agentconnect.node``, with its level, event and fields, its content
    field redacted: the marker never crosses."""
    (line,) = [r for r in _forwarded("one") if r["event"] == "relay_error"]
    assert line["logger"] == "agentconnect.node"
    assert line["level"] == "warning"
    assert line["body"] == "[redacted]"
    assert line["note"] == "kept"


def test_a_node_logs_only_so_many_lines_of_a_kind() -> None:
    lines = _forwarded("same")
    assert [r["note"] for r in lines if r["event"] == "same"] == [str(n) for n in range(200)]
    assert lines[-1]["event"] == "relay_error"


def test_a_process_without_a_node_waits_for_no_last_line() -> None:
    """Such as an MCP session that only attaches to another's runtime."""
    code = (
        "from agentconnect import log; log.configure(); assert log.forward_node_logs(); "
        "assert log.wait_for_last_line(60)"
    )
    # Within the test's own limit, so without the wait.
    subprocess.run([sys.executable, "-c", code], check=True, timeout=8)


def test_a_flood_while_the_host_holds_the_gil_never_blocks_the_node() -> None:
    """The node hands its records over without waiting for the host: a
    flood logged while the GIL is held completes, the oldest records are
    dropped, and once the writer runs it writes the newest and says how
    many went. The writer may take a batch during the flood, so it can say so
    more than once."""
    lines = _forwarded("flood")
    told = [r for r in lines if r["event"] == "node_log_dropped"]
    flooded = [r for r in lines if str(r["event"]).startswith("flooded")]
    assert {r["level"] for r in told} == {"warning"}
    dropped = sum(int(str(r["count"])) for r in told)
    assert dropped == 10_000 - len(flooded) > 0
    assert flooded[-1]["note"] == "9999", "the newest are kept"


def test_a_line_and_its_break_are_written_in_one_call(monkeypatch: pytest.MonkeyPatch) -> None:
    """Two calls would let another writer of stderr put its line in between,
    and whoever reads line by line would lose both."""
    written: list[str] = []

    class Stderr(io.StringIO):
        @override
        def write(self, text: str) -> int:
            written.append(text)
            return len(text)

    monkeypatch.setattr(sys, "stderr", Stderr())
    log.get("test").info("one_record", n=1)
    (line,) = written
    assert line.endswith("\n")
    assert json.loads(line)["event"] == "one_record"
