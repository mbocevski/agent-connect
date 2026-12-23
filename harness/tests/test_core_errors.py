"""Core errors are classified: transient ones (storage, a panic) are retried
without acking, and a commit that can't be merged marks the group
``out_of_sync`` instead of silently forking the member."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any

import pytest

import agentconnect_core as ac
from agentconnect.runtime.engine import _core_error
from agentconnect_harness.cluster import Node, advance_until
from agentconnect_harness.limits import MAX_TRANSIENT_RETRIES

# These scenarios replace the Python daemon's core client with one that
# fails on purpose, which goes with the Python runtime. The node's own
# classification and retries are pinned by the runtime's receive and
# refused-message vectors.
pytestmark = pytest.mark.hosts("daemon", "embedded")

GroupFixture = Callable[..., Awaitable[tuple[list[Node], str]]]
Advance = Callable[[float], Awaitable[None]]


class FlakyCore:
    """Wraps a core client; ``process`` raises the queued errors first."""

    def __init__(self, client: ac.Client) -> None:
        self._client = client
        self.errors: list[Exception] = []
        self.calls = 0

    def process(self, gid: bytes, message: bytes, **journal: Any) -> dict[str, Any]:
        self.calls += 1
        if self.errors:
            raise self.errors.pop(0)
        return self._client.process(gid, message, **journal)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._client, name)


def core_error(message: str, kind: str) -> ac.AgentConnectError:
    """An error as the core raises it: the message, and the kind callers branch on."""
    e = ac.AgentConnectError(message)
    e.kind = kind
    return e


def flaky(node: Node, monkeypatch: pytest.MonkeyPatch) -> FlakyCore:
    core = FlakyCore(node.daemon.client)
    monkeypatch.setattr(node.daemon, "client", core)
    return core


@pytest.mark.parametrize(
    ("error", "kind"),
    [
        (core_error("storage error: database is locked", "transient"), "transient"),
        (core_error("wrong database key, or not an encrypted store", "transient"), "transient"),
        (core_error("internal error: x", "transient"), "transient"),
        (ac.CoreError("the core panicked; the operation did not complete"), "transient"),
        (core_error("message is for a different epoch", "other"), "rejected"),
        (core_error("unauthorized commit: x", "unauthorized"), "unauthorized_commit"),
        (core_error("message already processed", "duplicate"), "duplicate"),
        (
            core_error("an own commit discarded earlier was accepted", "own_commit_lost"),
            "own_commit_lost",
        ),
        # The message text decides nothing: only the kind.
        (ac.AgentConnectError("storage error: no kind"), "rejected"),
    ],
)
def test_classification(error: Exception, kind: str) -> None:
    assert _core_error(error) == kind


async def test_transient_errors_are_retried_without_acking(
    group: GroupFixture, advance: Advance, monkeypatch: pytest.MonkeyPatch
) -> None:
    (a, b), gid = await group(2)
    core = flaky(b, monkeypatch)
    core.errors = [
        core_error("storage error: disk I/O error", "transient"),
        ac.CoreError("the core panicked; the operation did not complete"),
    ]
    msg_id = a.daemon.send_message(gid, {"text": "eventually"})
    await b.wait(lambda: core.calls == 1 and b.clock.sleepers > 0)
    # Not recorded, so not acked: the relay still holds it.
    assert b.daemon.store.inbox_state(a.daemon.mailbox, msg_id) is None
    await advance_until(advance, 300, lambda: core.calls == 2)
    await advance_until(advance, 300, lambda: core.calls == 3)
    assert await b.wait_texts(gid, 1) == ["eventually"]
    assert core.calls == 3
    assert not b.adapter.of_type("out_of_sync")


async def test_persistent_transient_errors_give_up_unacked(
    group: GroupFixture, advance: Advance, monkeypatch: pytest.MonkeyPatch
) -> None:
    (a, b), gid = await group(2)
    core = flaky(b, monkeypatch)
    core.errors = [core_error("storage error: x", "transient")] * MAX_TRANSIENT_RETRIES
    msg_id = a.daemon.send_message(gid, {"text": "later"})
    for n in range(1, MAX_TRANSIENT_RETRIES):
        await advance_until(advance, 300, lambda n=n: core.calls == n + 1)
    await b.adapter.wait_for(lambda: bool(b.adapter.of_type("processing_failed")))
    assert b.daemon.store.inbox_state(a.daemon.mailbox, msg_id) is None
    # A reconnect redelivers it and it goes through.
    await b.restart()
    assert await b.wait_texts(gid, 1) == ["later"]


async def test_a_commit_that_fails_marks_the_group_out_of_sync(
    group: GroupFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    (a, b), gid = await group(2)
    core = flaky(b, monkeypatch)
    core.errors = [ac.AgentConnectError("invalid group context: something")]
    a.daemon.update(gid)
    await b.adapter.wait_for(lambda: bool(b.adapter.of_type("out_of_sync")))
    (event,) = b.adapter.of_type("out_of_sync")
    assert event.data["reason"] == "commit_rejected"
    assert b.daemon.group_info(gid)["out_of_sync"]
