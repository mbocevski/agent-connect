"""The edges of failing alone, one at a time: what happens when the
bookkeeping of a failure itself can't be done, a count runs out before a
message is handled, or an adapter can't write a message out."""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable
from types import SimpleNamespace
from typing import Any

import pytest

import agentconnect_core as ac
from agentconnect.adapter import DeliveryResult
from agentconnect.failpoints import FailpointError, Failpoints
from agentconnect.runtime import engine as engine_module
from agentconnect.runtime.engine import Engine, journal_key
from agentconnect_harness.cluster import Cluster, Node
from agentconnect_harness.proxy import RelayProxy
from agentconnect_harness.wire import unb64

from .test_poison_messages import audit_row, events, handled, raw_send, until, unwedged

GroupFixture = Callable[..., Awaitable[tuple[list[Node], str]]]
Proxy = Callable[[Node], RelayProxy]


async def test_a_message_counted_out_before_it_arrives_fails_alone(
    group: GroupFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Handlings that never finished (crashes) count before the next one runs:
    past the bound it fails alone without being handled."""
    monkeypatch.setattr(engine_module, "MAX_ENTRY_ATTEMPTS", 1)
    (a, b), gid = await group(2)
    msg_id = raw_send(a, gid, {"parts": [{"text": "x"}]})
    key = journal_key(a.daemon.mailbox, msg_id)
    b.daemon.store.attempt(key, b.daemon.now())
    # It failed before the core checked its sender: recorded apart (SPEC 7.1).
    unchecked = f"unchecked:{a.daemon.mailbox}"
    await b.wait(lambda: b.daemon.store.inbox_state(unchecked, msg_id) == "failed")
    assert b.daemon.store.inbox_state(a.daemon.mailbox, msg_id) is None
    (event,) = events(b, "message_failed")
    assert (event["msg_id"], event["reason"]) == (msg_id, "RetriesExhausted")
    assert audit_row(b, gid, msg_id)["reason"] == "processing_failed"
    assert b.daemon.store.attempt_count(key) == 0
    await unwedged(b, a, gid)


async def test_counts_that_cant_be_stored_are_retried(
    group: GroupFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    (_a, b), _gid = await group(2)
    e = b.daemon
    assert e._count(None) == 0
    e._uncount(None)

    def broken(*_args: Any) -> int:
        msg = "disk I/O error"
        raise ac.AgentConnectError(msg)

    monkeypatch.setattr(e.store, "attempt", broken)
    monkeypatch.setattr(e.store, "attempt_clear", broken)
    e._counted = set()
    assert e._count("k") == 0
    e._uncount("k")  # logged, not raised


async def test_failing_alone_survives_its_own_failures(
    group: GroupFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    (a, b), gid = await group(2)
    e = b.daemon
    # A frame with no message to fail is only logged.
    await e._fail_frame({"t": "caught_up"}, ValueError("x"))
    # The journal can't be read: no entry.
    monkeypatch.setattr(e, "client", SimpleNamespace(journal_pending=_raises_core))
    assert e._journal_entry({"sender": "s", "msg_id": "m"}) is None
    monkeypatch.undo()

    async def failing(*_args: Any, **_kw: Any) -> str:
        msg = "storage gone"
        raise RuntimeError(msg)

    monkeypatch.setattr(e, "_fail_message", failing)
    env = {"sender": a.daemon.mailbox, "msg_id": "m-1", "group_id": gid, "kind": "application"}
    await e._fail_frame({"t": "deliver", "env": env}, ValueError("x"))  # logged
    assert e.store.inbox_state(a.daemon.mailbox, "m-1") is None
    monkeypatch.undo()
    # The last resort can fail too: the frame stays unsettled.
    monkeypatch.setattr(e, "_record_failed", lambda _env: _raises_core())
    assert not await e._fail_bare(env)
    monkeypatch.undo()
    # A message recorded already isn't recorded again.
    done = raw_send(a, gid, {"parts": [{"text": "ok"}]})
    assert await handled(b, a, done) == "done"
    env = {"sender": a.daemon.mailbox, "msg_id": done, "group_id": gid, "kind": "application"}
    assert await e._fail_message(env, ValueError("x")) == "done"
    assert not events(b, "message_failed")


def _raises_core() -> list[Any]:
    msg = "the core panicked"
    raise ac.CoreError(msg)


async def test_an_unreadable_journal_deletes_no_ended_group(
    group: GroupFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A journal that can't be read can't say which of the ended groups this
    instance rejoined: the recovery deletes none, and the next one that
    reads it does."""
    (a, b), gid = await group(2)
    a.daemon.remove_member(gid, b.me)
    await b.wait(lambda: all(g.status == "removed" for g in b.daemon.store.groups()))
    e = b.daemon
    deleted: list[bytes] = []
    client = SimpleNamespace(journal_pending=_raises_core, delete_group=deleted.append)
    monkeypatch.setattr(e, "client", client)
    e._recover()
    assert deleted == []
    client.journal_pending = list
    e._recover()
    assert deleted == [unb64(gid)]


async def test_journal_entries_that_cant_fail_alone_stay(
    group: GroupFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    (_a, b), _gid = await group(2)
    e = b.daemon
    assert not await e._fail_entry({"key": "k", "context": b"{", "welcome": False}, ValueError())
    # An entry that isn't the daemon's own goes, with nothing to record.
    entry = {"key": "k2", "context": b'{"env": 1}', "welcome": False, "group_id": b"g"}
    monkeypatch.setattr(e, "client", SimpleNamespace(journal_consume=lambda *_a: None))
    assert await e._fail_entry(entry, ValueError())
    monkeypatch.undo()
    # The last resort: an entry with no message is consumed; one the core
    # can't consume stays. (A Welcome's: the test after this one.)
    consumed: list[str] = []
    monkeypatch.setattr(
        e, "client", SimpleNamespace(journal_consume=lambda k, *_a: consumed.append(k))
    )
    assert await e._fail_entry_bare({"key": "k3", "context": b"{", "group_id": b"g"})
    assert consumed == ["k3"]
    monkeypatch.setattr(e, "client", SimpleNamespace(journal_consume=lambda *_a: _raises_core()))
    assert not await e._fail_entry_bare({"key": "k5", "context": b"{", "group_id": b"g"})
    monkeypatch.undo()
    # One that can't fail alone stays, and the replay goes on.
    monkeypatch.setattr(engine_module, "MAX_ENTRY_ATTEMPTS", 0)

    async def stays(_entry: dict[str, Any], _error: Exception) -> bool:
        return False

    replayed: list[str] = []

    async def replay(entry: dict[str, Any]) -> None:
        replayed.append(entry["key"])

    entries = [{"key": "a"}, {"key": "b"}]

    async def bare_stays(_entry: dict[str, Any]) -> bool:
        return False

    fake = SimpleNamespace(
        client=SimpleNamespace(journal_pending=lambda: entries),
        _count=lambda _key: 1,
        _uncount=lambda _key: None,
        _fail_entry=stays,
        _fail_entry_bare=bare_stays,
        _replay_entry=replay,
    )
    await Engine._replay_journal(fake)  # ty: ignore[invalid-argument-type]
    assert replayed == []
    monkeypatch.setattr(engine_module, "MAX_ENTRY_ATTEMPTS", 8)

    async def broken(entry: dict[str, Any]) -> None:
        raise OverflowError

    fake._replay_entry = broken
    await Engine._replay_journal(fake)  # ty: ignore[invalid-argument-type]


async def test_a_journal_entry_whose_failure_cant_be_recorded_settles(
    group: GroupFixture, monkeypatch: pytest.MonkeyPatch, malicious_relay: Proxy
) -> None:
    """An entry with no relay copy (its redeliveries never arrive, as for a
    frame acked already) whose replay fails for good and whose failure
    report raises every time: each replay counts, and past the bound it is
    consumed without its report, so the runtime catches up instead of
    replaying it for good."""
    monkeypatch.setattr(engine_module, "MAX_ENTRY_ATTEMPTS", 2)
    (a, b), gid = await group(2)
    b.daemon.failpoints.arm("receive.after_core", "crash")
    msg_id = raw_send(a, gid, {"parts": [{"text": "x"}]})
    await a.idle()
    await until(lambda: "receive.after_core" in b.daemon.failpoints.fired)
    key = journal_key(a.daemon.mailbox, msg_id)
    assert [e["key"] for e in b.daemon.client.journal_pending()] == [key]
    malicious_relay(b).drop_deliveries(lambda env: env.get("msg_id") == msg_id)
    replay = Engine._replay_entry

    async def failing(self: Engine, entry: dict[str, Any]) -> None:
        if entry["key"] == key:
            msg = "bug"
            raise ValueError(msg)
        await replay(self, entry)

    monkeypatch.setattr(Engine, "_replay_entry", failing)
    # Armed on every daemon the restarts start: each failure report raises.
    hit = Failpoints.hit
    reports: list[str] = []

    def report_fails(self: Failpoints, name: str) -> None:
        if name == "poison.report":
            reports.append(name)
            raise FailpointError(name)
        hit(self, name)

    monkeypatch.setattr(Failpoints, "hit", report_fails)
    for _ in range(engine_module.MAX_ENTRY_ATTEMPTS + 2):
        await b.restart()
        if not b.daemon.client.journal_pending():
            break
    assert b.daemon.client.journal_pending() == []
    # A replay that failed and couldn't record it, then the bound: once
    # more without, and the bare record.
    assert len(reports) == 2
    assert b.daemon.store.inbox_state(a.daemon.mailbox, msg_id) == "failed"
    assert not events(b, "message_failed")
    monkeypatch.setattr(Failpoints, "hit", hit)
    await b.wait(b.daemon.caught_up)


async def test_a_joined_welcome_whose_failure_cant_be_recorded_stays_visible(
    cluster: Cluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A Welcome the core joined, whose replay fails for good and whose
    failure report raises every time: past the bound its entry is consumed,
    and the membership stays visible (the group recorded out of sync, for
    the human to see and leave) and the join ends, so its secret goes."""
    monkeypatch.setattr(engine_module, "MAX_ENTRY_ATTEMPTS", 2)
    a = await cluster.node("alice", auto_approve=True)
    b = await cluster.node("bob")
    gid = a.daemon.create_group("G", "")
    await a.idle()
    b.daemon.failpoints.arm("welcome.after_core", "crash")
    await b.daemon.accept_invite((await a.daemon.create_invite(gid))["url"])
    (join,) = b.daemon.store.pending_joins()
    invite_id = join["invite_id"]
    await until(lambda: "welcome.after_core" in b.daemon.failpoints.fired)
    assert [bool(e["welcome"]) for e in b.daemon.client.journal_pending()] == [True]
    replay = Engine._replay_entry

    async def failing(self: Engine, entry: dict[str, Any]) -> None:
        if entry.get("welcome"):
            msg = "bug"
            raise ValueError(msg)
        await replay(self, entry)

    monkeypatch.setattr(Engine, "_replay_entry", failing)
    hit = Failpoints.hit

    def report_fails(self: Failpoints, name: str) -> None:
        if name == "poison.report":
            raise FailpointError(name)
        hit(self, name)

    monkeypatch.setattr(Failpoints, "hit", report_fails)
    for _ in range(engine_module.MAX_ENTRY_ATTEMPTS + 4):
        await b.restart()
        if not b.daemon.client.journal_pending():
            break
    assert b.daemon.client.journal_pending() == []
    group = b.daemon.store.group(gid)
    assert group is not None
    assert (group.out_of_sync, group.out_of_sync_reason) == (True, "welcome_failed")
    assert [e["reason"] for e in events(b, "out_of_sync")] == ["welcome_failed"]
    assert b.daemon.store.pending_joins() == []
    assert b.daemon.keystore.get(f"join/{invite_id}") is None
    assert not events(b, "message_failed")


async def test_a_joined_welcome_settled_bare_through_its_frame_stays_visible(
    cluster: Cluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The relay's redelivery of a Welcome the core joined can reach the
    bare record before the journal's replay does (they race after a
    reconnect): settled through its frame, the membership stays visible
    and the join ends, as through its journal entry."""
    a = await cluster.node("alice", auto_approve=True)
    b = await cluster.node("bob")
    gid = a.daemon.create_group("G", "")
    await a.idle()
    b.daemon.failpoints.arm("welcome.after_core", "crash")
    await b.daemon.accept_invite((await a.daemon.create_invite(gid))["url"])
    (join,) = b.daemon.store.pending_joins()
    invite_id = join["invite_id"]
    await until(lambda: "welcome.after_core" in b.daemon.failpoints.fired)
    replay = Engine._replay_entry

    async def failing(self: Engine, entry: dict[str, Any]) -> None:
        if entry.get("welcome"):
            msg = "bug"
            raise ValueError(msg)
        await replay(self, entry)

    monkeypatch.setattr(Engine, "_replay_entry", failing)
    await b.restart()  # the replay fails; the entry stays pending
    (entry,) = b.daemon.client.journal_pending()
    env = json.loads(entry["context"])["env"]
    assert env["kind"] == "welcome_wrapped"
    real_bare = b.daemon._fail_entry_bare

    async def unsettled(_entry: dict[str, Any]) -> bool:
        return False

    # Its entry can't be settled either: nothing goes, the frame stays.
    monkeypatch.setattr(b.daemon, "_fail_entry_bare", unsettled)
    assert not await b.daemon._fail_bare(env)
    assert len(b.daemon.client.journal_pending()) == 1
    monkeypatch.setattr(b.daemon, "_fail_entry_bare", real_bare)
    assert await b.daemon._fail_bare(env)
    assert b.daemon.client.journal_pending() == []
    group = b.daemon.store.group(gid)
    assert group is not None
    assert (group.out_of_sync, group.out_of_sync_reason) == (True, "welcome_failed")
    assert b.daemon.store.pending_joins() == []
    assert b.daemon.keystore.get(f"join/{invite_id}") is None


async def joined_welcome_pending(
    cluster: Cluster, monkeypatch: pytest.MonkeyPatch
) -> tuple[Node, str, str, dict[str, Any]]:
    """``b`` joined ``a``'s group in the core, its Welcome's journal entry
    still pending (its replay fails): the node, the group, the invite and
    the Welcome's envelope."""
    a = await cluster.node("alice", auto_approve=True)
    b = await cluster.node("bob")
    gid = a.daemon.create_group("G", "")
    await a.idle()
    b.daemon.failpoints.arm("welcome.after_core", "crash")
    await b.daemon.accept_invite((await a.daemon.create_invite(gid))["url"])
    (join,) = b.daemon.store.pending_joins()
    await until(lambda: "welcome.after_core" in b.daemon.failpoints.fired)
    replay = Engine._replay_entry

    async def failing(self: Engine, entry: dict[str, Any]) -> None:
        if entry.get("welcome"):
            msg = "bug"
            raise ValueError(msg)
        await replay(self, entry)

    monkeypatch.setattr(Engine, "_replay_entry", failing)
    await b.restart()
    (entry,) = b.daemon.client.journal_pending()
    return b, gid, str(join["invite_id"]), json.loads(entry["context"])["env"]


async def test_a_joined_welcome_is_never_consumed_without_its_group(
    cluster: Cluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Its last resort writes nothing if making the group visible fails, and
    settling it later (a redelivery found recorded, a replay) never consumes
    its entry while the group has no row: either the group is recorded, or
    the entry stays pending."""
    b, gid, invite_id, env = await joined_welcome_pending(cluster, monkeypatch)
    e = b.daemon
    real = e._joined_out_of_sync

    async def broken(*_args: Any) -> None:
        msg = "disk"
        raise RuntimeError(msg)

    monkeypatch.setattr(e, "_joined_out_of_sync", broken)
    assert not await e._fail_bare(env)
    # Nothing written: no inbox row for a redelivery to take as recorded.
    assert e.store.inbox_state(env["sender"], env["msg_id"]) is None
    assert len(e.client.journal_pending()) == 1
    monkeypatch.setattr(e, "_joined_out_of_sync", real)
    # A row written anyway (a daemon before this fix): settling the
    # redelivery as recorded makes the group visible, never consumes blind.
    e.store.record_inbox(env["sender"], env["msg_id"], None, "failed", e.now())
    real_pending = e.client

    class Unreadable:
        """The core's client, its journal failing to read."""

        def __getattr__(self, name: str) -> Any:
            return getattr(real_pending, name)

        def journal_pending(self) -> list[dict[str, Any]]:
            raise ac.CoreError("the core panicked")

    e.client = Unreadable()  # ty: ignore[invalid-assignment]
    await e._settle_recorded(env)  # can't tell: consumes nothing
    e.client = real_pending
    assert len(e.client.journal_pending()) == 1
    await e._settle_recorded(env)
    assert e.client.journal_pending() == []
    group = e.store.group(gid)
    assert group is not None
    assert (group.out_of_sync, group.out_of_sync_reason) == (True, "welcome_failed")
    assert e.store.pending_joins() == []
    assert e.keystore.get(f"join/{invite_id}") is None


async def test_a_message_with_no_journal_entry_is_settled_bare(group: GroupFixture) -> None:
    """One the core never journalled is marked failed and acked, nothing
    else to settle."""
    (a, b), gid = await group(2)
    env = {"sender": a.daemon.mailbox, "msg_id": "no-entry", "group_id": gid, "kind": "application"}
    assert await b.daemon._fail_bare(env)
    # The core never checked its sender: recorded apart (SPEC 7.1).
    assert b.daemon.store.inbox_state(f"unchecked:{a.daemon.mailbox}", "no-entry") == "failed"
    assert b.daemon.store.inbox_state(a.daemon.mailbox, "no-entry") is None


async def test_a_hostile_sender_is_recorded_by_its_digest_only(group: GroupFixture) -> None:
    """A sender a peer chose that is too long, or holds a line break or a
    control character, is never recorded as it came, whether its failure
    is recorded in full or bare: its rows name a digest of it, its reports
    name ``invalid``, and its redelivery is still recognised."""
    (_a, b), gid = await group(2)
    e = b.daemon
    hostile = "x" * 5000 + "\nforged: line\x00"
    env = {"sender": hostile, "msg_id": "m-h", "group_id": gid, "kind": "application"}
    assert await e._fail_message(env, ValueError("x"), checked=False) == "failed"
    clean = engine_module._failed_env(env)["sender"]
    assert clean.startswith("invalid:")
    assert e.store.inbox_state(f"unchecked:{clean}", "m-h") == "failed"
    assert audit_row(b, gid, "m-h")["sender"] == "unverified:invalid"
    (failed,) = events(b, "message_failed")
    assert (failed["sender"], failed["claimed_sender"]) == ("unverified", "invalid")
    assert await e._fail_message(env, ValueError("x"), checked=False) == "failed"
    assert len(events(b, "message_failed")) == 1, "its redelivery is recognised"
    bare = {**env, "msg_id": "m-b"}
    assert await e._fail_bare(bare)
    assert e.store.inbox_state(f"unchecked:{clean}", "m-b") == "failed"
    recorded = json.dumps([e.store.audit(gid), events(b, "message_failed")])
    assert "forged" not in recorded
    assert "x" * 100 not in recorded


async def test_a_committed_transaction_whose_event_cant_be_handed_on_answers_its_result(
    group: GroupFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Once its writes committed, a transaction answers its result even if
    handing one of its events on fails: a caller that retried on an error
    would repeat what is already recorded. The event stays recorded,
    unnotified, and the events worker hands it on."""
    (_a, b), gid = await group(2)
    e = b.daemon
    real = e._queue_event
    calls = {"n": 0}

    def failing_once(event: Any) -> None:
        calls["n"] += 1
        if calls["n"] == 1:
            msg = "the store can't be read"
            raise RuntimeError(msg)
        real(event)

    monkeypatch.setattr(e, "_queue_event", failing_once)

    def deferred() -> None:
        msg = "an effect outside the store failed"
        raise RuntimeError(msg)

    async def body() -> str:
        await e.emit(gid, "out_of_sync", reason="test")
        e._defer(deferred)  # it fails after the commit too
        return "done"

    assert await e._apply("test", body) == "done", "its result, not the failure"
    (recorded,) = [ev for ev in e.store.events(limit=10_000) if ev["type"] == "out_of_sync"]
    unnotified = [ev["event_id"] for ev in e.store.unnotified_events()]
    assert recorded["event_id"] in unnotified, "left unnotified, not lost"
    monkeypatch.undo()
    # It was left unnotified; the events worker, woken, hands it on.
    await b.wait(
        lambda: all(ev["event_id"] != recorded["event_id"] for ev in e.store.unnotified_events())
    )


async def test_followups_and_bookkeeping_edges(
    group: GroupFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    (a, b), gid = await group(2)
    e = b.daemon
    # Parked frames released by a join are handled after the frame, also
    # when a test hands frames over directly.
    e._followups.append({"kind": "application", "msg_id": "m", "sender": "s"})
    await e._handle_frame({"t": "ignored"})
    assert not e._followups
    # message_failed reports are tracked for a bounded number of pairs.
    monkeypatch.setattr(engine_module, "MAX_FAILED_TRACKED", 1)
    e._failed_counted(("g", "x"), reported=True)
    e._failed_counted(("g", "y"), reported=True)
    assert list(e._failed) == [("g", "y")]
    # A joined group the daemon has a row for already goes out of sync.
    with e.store.tx():
        await e._joined_out_of_sync(gid, None)
    info = e.group_info(gid)
    assert (info["out_of_sync"], info["out_of_sync_reason"]) == (True, "welcome_failed")
    # The loop guard of a failed message: a malformed hop decides nothing,
    # a hop past the group's turns pauses.
    paused: list[int] = []

    async def guard(_group: Any, _msg_id: str, _identity: str, hop: int) -> None:
        paused.append(hop)

    monkeypatch.setattr(e, "_loop_guard", guard)
    row = e.store.group(gid)
    assert row is not None
    await e._guard_failed(row, "m", a.me, {"hop": -1})
    await e._guard_failed(row, "m", a.me, {"hop": 10_000, "to": ["*"]})
    assert paused == [10_000]


async def test_an_adapter_that_cant_write_a_message_out_fails_it_alone(
    group: GroupFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Every adapter, not only MCP: a UnicodeError while writing out is the
    message's, so the adapter acks it and the human hears, once per window."""
    (a, b), gid = await group(2)
    deliver = b.adapter.deliver
    bad: set[str] = set()

    async def writing(view: Any, sender: Any, to: Any, delivery: Any) -> DeliveryResult:
        if delivery.msg_id in bad:
            raise UnicodeEncodeError("utf-8", "\ud800", 0, 1, "surrogates not allowed")
        return await deliver(view, sender, to, delivery)

    monkeypatch.setattr(b.adapter, "deliver", writing)
    first = raw_send(a, gid, {"parts": [{"text": "one"}]})
    second = raw_send(a, gid, {"parts": [{"text": "two"}]})
    bad.update({first, second})
    mailbox = a.daemon.mailbox
    await b.wait(lambda: b.daemon.store.inbox_state(mailbox, second) == "done")
    assert b.daemon.store.inbox_state(mailbox, first) == "done"
    (event,) = events(b, "message_failed")
    assert (event["msg_id"], event["reason"], event["count"]) == (first, "unencodable", 1)
    await unwedged(b, a, gid)
