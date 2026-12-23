"""The leave of a member that reported a SAS mismatch, until a member commits
it (SPEC 11.5).

A leave proposal is void once its epoch ends, so one proposal isn't enough:
another commit may land first, the member may be behind, or the relay may
fail. After the report nothing passes to or from the agent, and the group is
``left`` for everyone who asks. Only the group's MLS state stays, for this:
the member follows the group's commits in the core alone, and proposes its
leave once in each epoch it reaches.

It ends when the removal is committed, when the member can't follow the group
any more, when it became the owner's last instance and can't hand ownership
over, and at the latest :data:`KEEP_SECS` after the report, by this
instance's own clock. Whatever ends it, the state is erased and the human is
told how it went (``mismatch_leave``)."""

from __future__ import annotations

import asyncio
import contextlib
import json
from typing import TYPE_CHECKING, Any

import agentconnect_core as ac
from agentconnect import log
from agentconnect.backoff import Backoff
from agentconnect.relay import RelayError, b64, unb64
from agentconnect.runtime.engine import (
    RETRYABLE_RELAY_ERRORS,
    TransientError,
    _core_error,
    canonical,
    new_msg_id,
)
from agentconnect.tasks import cancel_and_wait

if TYPE_CHECKING:
    from agentconnect.runtime.engine import Engine
    from agentconnect.store import GroupRow

LOG = log.get("agentconnect.mismatch_leave")

KEY = "mismatch_leave"
KEEP_SECS = 24 * 3600
# An answer the relay holds back is waited for this long; the same bytes go
# out again after it, under the same msg_id (SPEC 8.3).
ANSWER_SECS = 30

ACCEPTED = "accepted"
NO_ANSWER = "no_answer"

PENDING = "pending"
THROUGH = "through"
TIMED_OUT = "timed_out"
CANNOT_FOLLOW = "cannot_follow"
NO_OWNER = "no_owner"


STATES = frozenset({PENDING, THROUGH, TIMED_OUT, CANNOT_FOLLOW, NO_OWNER})


def _parsed(kept: str) -> dict[str, Any] | None:
    """A kept record, or None for one this runtime didn't write."""
    try:
        rec = json.loads(kept)
    except ValueError:
        return None
    if (
        not isinstance(rec, dict)
        or rec.get("state") not in STATES
        or type(rec.get("until")) is not int
    ):
        return None
    if rec["state"] != PENDING:
        return rec
    envs = [rec.get(k, ...) for k in ("commit", "notice", "proposal")]
    known = (
        all(env is None or _is_env(env) for env in envs)
        and type(rec.get("refused")) is bool
        and type(rec.get("handed_over")) is bool
        and type(rec.get("tried", ...)) in (int, type(None))
    )
    return rec if known else None


def _is_env(env: Any) -> bool:
    return (
        isinstance(env, dict)
        and isinstance(env.get("msg_id"), str)
        and type(env.get("epoch")) is int
    )


class MismatchLeaves:
    """The leaves under way after a mismatch, one record per group."""

    def __init__(self, engine: Engine) -> None:
        self._engine = engine
        self._wake = asyncio.Event()
        # Between tries of the same bytes, by group; a restart starts anew.
        self._backoff: dict[str, Backoff] = {}
        self._retry_at: dict[str, float] = {}

    # -- the record -------------------------------------------------------------

    def _load(self, group_id: str) -> dict[str, Any] | None:
        """The group's record. One that makes no sense is a leave that can't
        be followed: its time is over, so the group's state isn't kept for it
        and the next :meth:`expire` ends it and tells the human. A store that
        can't be read raises, and decides nothing."""
        kept = self._engine.store.kv_get(f"{KEY}/{group_id}")
        if kept is None:
            return None
        rec = _parsed(kept)
        if rec is None:
            LOG.warning("mismatch_leave_unreadable", group=log.hid(group_id))
            return {"state": PENDING, "until": 0, "unreadable": True}
        return rec

    def _pending(self, group_id: str) -> dict[str, Any] | None:
        rec = self._load(group_id)
        return rec if rec is not None and rec["state"] == PENDING else None

    def _save(self, group_id: str, rec: dict[str, Any]) -> None:
        self._engine.store.kv_set(f"{KEY}/{group_id}", json.dumps(rec))

    def _update(self, group_id: str, **fields: Any) -> None:
        """Record ``fields``, unless the leave ended while something was
        waited for."""
        rec = self._pending(group_id)
        if rec is not None:
            self._save(group_id, {**rec, **fields})

    def keeps(self, group_id: str) -> bool:
        """Whether the group's core state stays for a leave under way."""
        rec = self._pending(group_id)
        return rec is not None and self._engine.now() < int(rec["until"])

    def view(self, group_id: str) -> dict[str, Any] | None:
        """For the group view: how the leave went, or until when it is tried."""
        rec = self._load(group_id)
        if rec is None:
            return None
        state = CANNOT_FOLLOW if "unreadable" in rec else rec["state"]
        return {"state": state, "until": int(rec["until"])}

    def forget(self, group_id: str) -> None:
        """The group was joined again: its new membership isn't left."""
        self._engine.store.kv_delete(f"{KEY}/{group_id}")
        self._retry_at.pop(group_id, None)
        self._backoff.pop(group_id, None)

    def begin(self, group_id: str, since: int) -> None:
        """Start the leave, in the caller's transaction: the limit counts from
        ``since``, the report.

        An own commit still pending in the core blocks the proposal. The
        outbox row that would settle it fails with the group, so its envelope
        moves here. The row gets the envelope before the first send: without
        one, the commit was never sent."""
        commit = next(
            (
                row.payload["env"]
                for row in self._engine.store.outbox()
                if row.kind == "commit" and row.group_id == group_id and "env" in row.payload
            ),
            None,
        )
        self._save(
            group_id,
            {
                "state": PENDING,
                "until": since + KEEP_SECS,
                "commit": commit,
                "refused": False,
                "tried": None,
                "notice": None,
                "proposal": None,
                "handed_over": False,
            },
        )
        self._engine._defer(self.wake)

    async def _end(self, group_id: str, outcome: str) -> None:
        """Record how the leave went, tell the human, and erase the state."""
        e = self._engine

        async def body() -> str:
            rec = self._pending(group_id)
            if rec is None:
                return "none"
            until = e.now() if "unreadable" in rec else rec["until"]
            self._save(group_id, {"state": outcome, "until": until})
            await e.emit(group_id, KEY, cause=f"{KEY}/{group_id}/{until}", outcome=outcome)

            def erase() -> None:
                with contextlib.suppress(ac.AgentConnectError, ac.CoreError):
                    e.client.delete_group(unb64(group_id))

            if not e.joined_again(group_id):
                e._defer(erase)
            return outcome

        await e._apply(KEY, body)
        self._retry_at.pop(group_id, None)
        self._backoff.pop(group_id, None)
        LOG.info("mismatch_leave_ended", group=log.hid(group_id), outcome=outcome)

    async def expire(self) -> None:
        """End every leave whose time is over, or whose record makes no
        sense. Also run at start, before the node connects: no relay is
        needed for it."""
        for group in self._engine.store.groups():
            rec = self._pending(group.group_id) if group.status != "active" else None
            if rec is not None and self._engine.now() >= int(rec["until"]):
                outcome = CANNOT_FOLLOW if "unreadable" in rec else TIMED_OUT
                await self._end(group.group_id, outcome)

    # -- following the group ------------------------------------------------------

    async def follow(  # noqa: PLR0911, PLR0912
        self, group: GroupRow, env: dict[str, Any]
    ) -> None:
        """A frame of the group, for the core alone: no event, no delivery, no
        journal entry. Application messages aren't opened. A frame of an
        epoch that ended (an old commit delivered again) changes nothing.
        The core checks the envelope's sender (SPEC 7.1) and the group policy
        (SPEC 9.2) as for any member: a commit it refuses isn't merged, and
        the member can't follow the group past it.

        Raises what :meth:`Engine._handle_env` tries again for a failure that
        may pass."""
        e, gid = self._engine, unb64(group.group_id)
        try:
            ct = unb64(str(env["ct"]))
            head = ac.peek_header(ct)
            epoch = e._core_epoch_strict(gid)
        except (ac.AgentConnectError, ac.CoreError, ValueError, KeyError) as err:
            self._raise_if_transient(group.group_id, err)
            return
        if head["group_id"] != gid:
            return
        if head["content_type"] != env.get("kind"):
            # SPEC 7.1: every member drops it, so nobody merges a commit under
            # another label. Anything else labelled a commit took the epoch's
            # place in the relay's order: nobody can follow past it.
            if env.get("kind") == "commit" and env.get("epoch") == epoch:
                await self._end(group.group_id, CANNOT_FOLLOW)
            return
        if head["content_type"] == "application":
            return
        if int(head["epoch"]) < epoch:
            return
        commit = head["content_type"] == "commit"
        if int(head["epoch"]) > epoch:
            if commit:
                await self._end(group.group_id, CANNOT_FOLLOW)
            return
        try:
            e.client.process(gid, ct, sender=str(env["sender"]))
        except (ac.AgentConnectError, ac.CoreError) as err:
            self._raise_if_transient(group.group_id, err)
            # Another member's message under this sender's name changed nothing
            # (SPEC 7.1): the real one may still come.
            if commit and getattr(err, "kind", None) != "sender_mismatch":
                await self._end(group.group_id, CANNOT_FOLLOW)
            return
        if commit:
            # First, as the check below may fail for now: the next step then
            # finds the member removed, or goes on in the new epoch.
            self._update(group.group_id, commit=None, refused=False)
            self._retry_at.pop(group.group_id, None)
            self.wake()
            try:
                removed = self._removed(gid)
            except ac.AgentConnectError as err:
                self._raise_if_transient(group.group_id, err)
                raise
            if removed:
                await self._end(group.group_id, THROUGH)

    @staticmethod
    def _raise_if_transient(group_id: str, err: Exception) -> None:
        if isinstance(err, ac.AgentConnectError | ac.CoreError) and _core_error(err) == "transient":
            raise TransientError(group_id, type(err).__name__) from None

    def _removed(self, gid: bytes) -> bool:
        """Whether the core's group no longer has this instance. A failure
        that may pass says nothing about it, and is raised."""
        try:
            members = self._engine.client.members(gid)
        except ac.AgentConnectError as err:
            if _core_error(err) == "transient":
                raise
            return True
        return all(m["mailbox_id"] != self._engine.mailbox for m in members)

    # -- leaving ------------------------------------------------------------------

    def wake(self) -> None:
        self._wake.set()

    async def step(self) -> float | None:
        """One pass over the leaves under way; when the next is due."""
        e = self._engine
        await self.expire()
        times: list[float] = []
        for group in e.store.groups():
            rec = self._pending(group.group_id) if group.status != "active" else None
            if rec is None:
                continue
            times.append(float(rec["until"]))
            if not e.drained() or e.joined_again(group.group_id):
                continue  # catching up wakes this
            wait = self._retry_at.get(group.group_id, 0.0)
            if wait <= e.now():
                try:
                    await self._advance(group, rec)
                except (ac.AgentConnectError, ac.CoreError) as err:
                    LOG.info("mismatch_leave_not_now", reason=type(err).__name__)
                    self._later(group.group_id)
                wait = self._retry_at.get(group.group_id, 0.0)
            if wait > e.now() and self._pending(group.group_id) is not None:
                times.append(wait)
        return min(times) if times else None

    def _later(self, group_id: str) -> None:
        backoff = self._backoff.setdefault(
            group_id, Backoff(base=1.0, cap=300.0, rng=self._engine.options.backoff_rng)
        )
        self._retry_at[group_id] = self._engine.now() + backoff.next()

    async def _advance(self, group: GroupRow, rec: dict[str, Any]) -> None:  # noqa: PLR0911
        """Whatever the leave needs next in the core's epoch."""
        e, group_id = self._engine, group.group_id
        gid = unb64(group_id)
        if self._removed(gid):
            await self._end(group_id, THROUGH)  # merged right before a crash
            return
        if e.client.has_pending_commit(gid) and not await self._settle_commit(gid, group_id, rec):
            return
        if e.groups.owner_must_transfer(gid):
            await self._hand_over(group, rec)
            return
        epoch = int(e.client.epoch(gid))
        if rec["tried"] == epoch:
            return  # once in an epoch: its next commit wakes this
        for step in ("notice", "proposal"):
            rec = self._pending(group_id) or {}
            if not rec or int(e.client.epoch(gid)) != epoch:
                self.wake()
                return
            env = rec[step]
            if env is not None and (step == "notice" and env["sent"]):
                continue
            if env is None or int(env["epoch"]) != epoch:
                env = self._notice(gid, epoch) if step == "notice" else self._proposal(gid, epoch)
                self._update(group_id, **{step: env})
            answer = await self._send(group_id, {k: v for k, v in env.items() if k != "sent"})
            if answer in (NO_ANSWER, *RETRYABLE_RELAY_ERRORS):
                self._later(group_id)
                return
            if step == "notice" and answer == ACCEPTED:
                self._update(group_id, notice={**env, "sent": True})
            elif step == "proposal" or answer == "epoch_conflict":
                # Taken, or refused for this epoch: either way the group's
                # next commit decides what follows.
                self._update(group_id, tried=epoch)
                return

    def _notice(self, gid: bytes, epoch: int) -> dict[str, Any]:
        """``control.leave``, right before the first proposal (SPEC 9.2). It
        never brings a key update with it (SPEC 3.1)."""
        e = self._engine
        inner = e.inner("control.leave", {}, ["*"])
        return {
            **self._env("application", gid, epoch, e.client.seal(gid, canonical(inner))),
            "sent": False,
        }

    def _proposal(self, gid: bytes, epoch: int) -> dict[str, Any]:
        return self._env("proposal", gid, epoch, self._engine.client.propose_leave(gid))

    def _env(self, kind: str, gid: bytes, epoch: int, ct: bytes) -> dict[str, Any]:
        return {
            "v": 0,
            "kind": kind,
            "group_id": b64(gid),
            "epoch": epoch,
            "msg_id": new_msg_id(),
            "sender": self._engine.mailbox,
            "ct": b64(ct),
        }

    async def _settle_commit(self, gid: bytes, group_id: str, rec: dict[str, Any]) -> bool:
        """Settle an own commit from before the report; whether it is.

        One that was never sent is discarded. Any other may have been taken,
        so the same bytes go out again: ``accepted`` confirms it. A refusal
        of the repeat proves nothing, since a relay forgets a ``msg_id`` in
        time (SPEC 8.3). The group's messages decide then: the commit's own
        copy merges it, another member's commit replaces it."""
        e, env = self._engine, rec["commit"]
        if env is None:
            e.client.discard_pending_commit(gid)
            return True
        if rec["refused"]:
            return False
        answer = await self._send(group_id, env)
        if self._pending(group_id) is None:
            return False
        if answer == ACCEPTED:
            if e.client.has_pending_commit(gid):
                e.client.confirm_pending_commit(gid, str(env["msg_id"]))
            self._update(group_id, commit=None)
            return True
        if answer in (NO_ANSWER, *RETRYABLE_RELAY_ERRORS):
            self._later(group_id)
        else:
            self._update(group_id, refused=True)
        return False

    async def _hand_over(self, group: GroupRow, rec: dict[str, Any]) -> None:
        """This instance became the owner's last one meanwhile: one bounded
        hand-over, as at the report. Without it nobody can commit the leave,
        and the group has to be created again."""
        e, group_id = self._engine, group.group_id
        new_owner = None if rec["handed_over"] else e.groups._next_owner(group)
        self._update(group_id, handed_over=True)
        if new_owner is not None and await e.groups.transfer_ownership(group, new_owner):
            self.wake()
            return
        await self._end(group_id, NO_OWNER)

    async def _send(self, group_id: str, env: dict[str, Any]) -> str:
        """Send ``env``: ``accepted``, the relay's error code, or
        ``no_answer``. Never waits past the leave's own limit."""
        e = self._engine
        rec = self._pending(group_id)
        left = 0 if rec is None else int(rec["until"]) - e.now()
        send = asyncio.ensure_future(e._request({"t": "send", "env": env}, str(env["msg_id"])))
        timer = asyncio.ensure_future(e._sleep(max(0, min(ANSWER_SECS, left))))
        try:
            await asyncio.wait({send, timer}, return_when=asyncio.FIRST_COMPLETED)
            if not send.done() or send.cancelled():
                return NO_ANSWER
            err = send.exception()
        finally:
            await cancel_and_wait(send, timer, ignore=(Exception,))
        if err is None:
            self._backoff.pop(group_id, None)
            return ACCEPTED
        return err.code if isinstance(err, RelayError) else NO_ANSWER

    async def run(self) -> None:
        """The timer (as :meth:`GroupService.run`)."""
        e = self._engine
        backoff = Backoff(base=1.0, cap=300.0, rng=e.options.backoff_rng)
        while True:
            self._wake.clear()
            try:
                due = await self.step()
                backoff.reset()
            except Exception as err:
                LOG.warning("mismatch_leave_failed", error=type(err).__name__)
                due = e.now() + backoff.next()
            woken = asyncio.ensure_future(self._wake.wait())
            waits: set[asyncio.Future[Any]] = {woken}
            if due is not None:
                waits.add(asyncio.ensure_future(e.clock.sleep_until(due, deadline=True)))
            try:
                await asyncio.sleep(0)
                e._pulse()
                await asyncio.wait(waits, return_when=asyncio.FIRST_COMPLETED)
            finally:
                for w in waits:
                    w.cancel()


__all__ = ["KEEP_SECS", "KEY", "MismatchLeaves"]
