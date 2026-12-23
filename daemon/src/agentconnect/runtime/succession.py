"""Owner succession (ADR-008, SPEC 7.3 and 9.2): admins vote to replace an
owner whose identity is lost, and a quorum of their votes replaces it in one
commit.

A vote is a ``control.succession_vote``, signed with the voter's identity
key. It stays in the daemon, like an introduction: it is never delivered to
an adapter, it triggers nobody, and the agent can neither send one nor see
one. The human casts a vote, withdraws its votes, and (as the owner) makes
the "present" commit that ends the round, all with the human token.

Each valid vote is kept in the encrypted database until it expires, its round
ends (an owner commit) or its voter withdraws; every kept vote is checked
again against the policy after each commit, and one that no longer passes is
dropped. Expiry decides only what this daemon keeps and commits: members
accept a succession commit without a clock.

Who commits: the daemon whose own vote completes the quorum commits at once.
Another admin's daemon that sees a quorum commits only if no succession
lands within a delay of 30 to 120 seconds, drawn per instance and round (so
it survives a restart), and two that race are ordered by the relay
(``epoch_conflict``; the second finds its votes stale and stops).
"""

from __future__ import annotations

import hashlib
import json
import secrets
from collections import deque
from typing import TYPE_CHECKING, Any

import agentconnect_core as ac
from agentconnect import log
from agentconnect.relay import b64, unb64
from agentconnect.runtime.errors import ApiError
from agentconnect.succession_notices import QUORUM_ONE_WARNING, VOTE_NOTICE

if TYPE_CHECKING:
    from agentconnect.runtime.engine import Engine
    from agentconnect.store import GroupRow, Store

LOG = log.get("agentconnect.succession")

KIND = "control.succession_vote"
#: A vote this daemon signs is valid this long (the longest SPEC 7.3 allows).
LIFETIME_SECS = 7 * 86_400
#: How long another admin's daemon waits, after it sees a quorum, before it
#: commits the succession itself.
DELAY_MIN_SECS, DELAY_MAX_SECS = 30, 120
#: Votes taken from one sender a minute: they don't go through the safety
#: policy's per-sender rates.
VOTES_PER_MINUTE = 10
MINUTE = 60
#: The longest a daemon whose succession commit failed for good waits before
#: it commits it again: its delay doubles with each failure in the round.
RETRY_MAX_SECS = 3600
DELAY_INFO = "agentconnect/succession-delay"


def commit_delay(group_id: str, round_: int, instance_id: str) -> int:
    """Seconds another admin's daemon waits before it commits a quorum it
    saw: drawn per instance and round in [30, 120]. Derived, so it survives
    a restart."""
    digest = hashlib.sha256(
        json.dumps([DELAY_INFO, group_id, round_, instance_id], separators=(",", ":")).encode()
    )
    span = DELAY_MAX_SECS - DELAY_MIN_SECS + 1
    return DELAY_MIN_SECS + int.from_bytes(digest.digest()[:8], "big") % span


def canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def _dues(row: dict[str, Any] | None, round_: int | None) -> dict[str, int]:
    """Each pair's due time in a kept ``succession/due`` row, for ``round_``
    (any round when ``None``); none for no row, another round's, or a row
    an older daemon wrote (one due time for the whole group)."""
    if row is None or (round_ is not None and row.get("round") != round_):
        return {}
    dues = row.get("due")
    return {str(k): int(v) for k, v in dues.items()} if isinstance(dues, dict) else {}


def _order(vote: dict[str, Any]) -> tuple[int, int, int, bytes]:
    """Which of one voter's signed votes about one owner it made later: by
    round, then counter, then time, then (two instances voting in the same
    second) the canonical bytes, so every member orders them alike (SPEC
    7.3)."""
    return int(vote["round"]), int(vote["seq"]), int(vote["issued_at"]), canonical(vote)


def vote_inner(inner: dict[str, Any]) -> dict[str, Any] | None:
    """The ``vote`` object of a ``control.succession_vote`` inner message, or
    ``None`` when its body has none."""
    body = inner.get("body")
    obj = body.get("vote") if isinstance(body, dict) else None
    return obj if isinstance(obj, dict) else None


class SuccessionService:
    """Succession votes and commits for one :class:`Engine`."""

    def __init__(self, engine: Engine) -> None:
        self._engine = engine
        # Per sender: when its recent votes arrived (in memory: a restart
        # forgets it, which only resets a minute's window).
        self._arrivals: dict[str, deque[int]] = {}

    @property
    def _store(self) -> Store:
        return self._engine.store

    def _policy(self, gid: bytes) -> tuple[bytes, dict[str, Any]]:
        raw = self._engine.client.policy(gid)
        return raw, json.loads(raw)

    def _kv(self, key: str) -> dict[str, Any] | None:
        raw = self._store.kv_get(key)
        return None if raw is None else json.loads(raw)

    # -- receiving --------------------------------------------------------------

    def _take(self, sender: str) -> bool:
        now = self._engine.now()
        times = self._arrivals.setdefault(sender, deque())
        while times and now - times[0] >= MINUTE:
            times.popleft()
        if len(times) >= VOTES_PER_MINUTE:
            return False
        times.append(now)
        return True

    def _drop(self, group_id: str, sender: str, reason: str) -> None:
        self._engine.safety.audit(
            group_id,
            "in",
            sender=sender,
            msg_id="",
            kind=KIND,
            size=0,
            decision="drop",
            reason=f"succession:{reason}",
        )
        LOG.info("succession_vote_dropped", reason=reason)

    def on_message(self, group: GroupRow, event: dict[str, Any], inner: dict[str, Any]) -> None:
        """A ``control.succession_vote`` from this group (inside the event's
        transaction): the checks of SPEC 7.3, then kept, shown to the human
        and audited. The first failure drops it, with an audit row."""
        group_id, sender = group.group_id, str(event["sender"]["identity"])
        if not self._take(sender):
            self._drop(group_id, sender, "rate_limited")
            return
        obj = vote_inner(inner)
        if obj is None:
            self._drop(group_id, sender, "malformed")
            return
        if obj.get("voter") != sender:
            # SPEC 7.3 check 2: the voter is the authenticated sender.
            self._drop(group_id, sender, "voter")
            return
        try:
            vote = self._check(unb64(group_id), canonical(obj))
        except ac.AgentConnectError as e:
            self._drop(group_id, sender, getattr(e, "kind", "malformed"))
            return
        kept = self._kept(group_id, vote["voter"], vote["old_owner"])
        if kept is not None and _order(obj) <= _order(kept):
            # Not the voter's latest: the relay chooses the delivery order,
            # so the last vote delivered isn't the last one made.
            self._drop(group_id, sender, "stale")
            return
        self._keep(group_id, vote, canonical(obj))
        self._engine.safety.audit(
            group_id,
            "in",
            sender=sender,
            msg_id="",
            kind=KIND,
            size=0,
            decision="succession_vote",
            reason=f"for={vote['new_owner']}",
        )
        LOG.info("succession_vote_received")
        self._on_quorum_change(group_id, own=None)

    def _check(self, gid: bytes, data: bytes) -> dict[str, Any]:
        raw, _ = self._policy(gid)
        return ac.verify_succession_vote(data, policy=raw, group_id=gid, now=self._engine.now())

    def _kept(self, group_id: str, voter: str, old_owner: str) -> dict[str, Any] | None:
        """The vote ``voter`` has kept here about ``old_owner``, as signed."""
        row = self._store.succession_vote(group_id, voter, old_owner)
        return None if row is None else dict(json.loads(bytes(row["vote"])))

    def _keep(self, group_id: str, vote: dict[str, Any], data: bytes) -> None:
        """Store a checked vote (replacing the voter's earlier one about the
        same owner) and tell the human."""
        engine = self._engine
        self._store.put_succession_vote(
            {
                "group_id": group_id,
                "voter": vote["voter"],
                "old_owner": vote["old_owner"],
                "new_owner": vote["new_owner"],
                "round": int(vote["round"]),
                "seq": int(vote["seq"]),
                "expires_at": int(vote["expires_at"]),
                "vote": data,
                "received_at": engine.now(),
            }
        )
        parts = [vote[k] for k in ("voter", "round", "seq", "issued_at")]
        cause = "/".join(map(str, [f"succession={group_id}", *parts]))
        row = engine._record(
            group_id,
            "succession_vote",
            cause,
            {
                "voter": vote["voter"],
                "old_owner": vote["old_owner"],
                "new_owner": vote["new_owner"],
                "expires_at": int(vote["expires_at"]),
            },
        )
        engine._notify_soon([] if row is None else [row])

    # -- the votes that count -----------------------------------------------------

    def valid_votes(self, group_id: str) -> list[dict[str, Any]]:
        """The kept votes that still pass every check, with the clock: one
        whose round ended, whose voter withdrew or is no longer an admin, or
        that expired is dropped here."""
        gid = unb64(group_id)
        raw, _ = self._policy(gid)
        now, out = self._engine.now(), []
        for row in self._store.succession_votes(group_id):
            try:
                ac.verify_succession_vote(bytes(row["vote"]), policy=raw, group_id=gid, now=now)
            except ac.AgentConnectError:
                self._store.delete_succession_vote(group_id, row["voter"], row["old_owner"])
                continue
            out.append(row)
        return out

    def quorums(self, group_id: str) -> dict[tuple[str, str], list[dict[str, Any]]]:
        """Every ``(old_owner, new_owner)`` pair whose valid votes reach the
        quorum, with those votes, in the order each pair's first vote was
        kept. Votes for different new owners count separately."""
        _, policy = self._policy(unb64(group_id))
        succession = policy.get("succession")
        if not isinstance(succession, dict):
            return {}
        by_pair: dict[tuple[str, str], list[dict[str, Any]]] = {}
        for row in self.valid_votes(group_id):
            by_pair.setdefault((row["old_owner"], row["new_owner"]), []).append(row)
        needed = int(succession["quorum"])
        return {
            pair: votes
            for pair, votes in by_pair.items()
            if len({v["voter"] for v in votes}) >= needed
        }

    def quorum(
        self, group_id: str, pair: tuple[str, str] | None = None
    ) -> list[dict[str, Any]] | None:
        """The valid votes of ``pair`` (``(old_owner, new_owner)``) if they
        reach the quorum, else ``None``; with no pair, of the first pair that
        does."""
        reached = self.quorums(group_id)
        if pair is not None:
            return reached.get(pair)
        return next(iter(reached.values()), None)

    def _admin(self, policy: dict[str, Any]) -> bool:
        me = self._engine.me
        admins = policy.get("admins") or []
        return me != policy.get("owner") and me in admins

    def _on_quorum_change(self, group_id: str, *, own: tuple[str, str] | None) -> None:
        """After a vote was kept: with a quorum, the daemon whose own vote
        completed it commits that pair now; another admin's waits for that
        pair's delay (the group timer). ``own`` is the pair this human's vote
        was for, if it was this human's: only that pair's quorum skips the
        delay, the old owner's window to show presence, so a vote for one
        candidate never hurries the succession of another. It skips the wait
        after a failed commit too, and starts the count of failures over, so
        the human hears whether this one lands."""
        _, policy = self._policy(unb64(group_id))
        if not self._admin(policy):
            return
        reached = self.quorums(group_id)
        if not reached:
            return
        round_ = int(policy.get("succession_round", 0))
        if own is not None and own in reached:
            if not self._queued(group_id, round_):
                self._store.kv_delete(f"succession/failed/{group_id}")
            self._queue(group_id, round_, own)
        else:
            self._engine.groups.wake()

    def _queued(self, group_id: str, round_: int) -> bool:
        """Whether a succession commit is queued in ``round_``."""
        queued = self._kv(f"succession/queued/{group_id}")
        return queued is not None and bool(queued.get("round") == round_)

    def _queue(self, group_id: str, round_: int, pair: tuple[str, str]) -> None:
        """Queue the succession commit of ``pair``, one at a time in a round:
        the commit carries only that pair's votes (:meth:`build_commit`)."""
        if self._queued(group_id, round_):
            return
        old, new = pair
        row = {"round": round_, "old_owner": old, "new_owner": new}
        self._store.kv_set(f"succession/queued/{group_id}", json.dumps(row))
        intent = {"type": "succession", "old_owner": old, "new_owner": new, "round": round_}
        self._engine._enqueue("commit", group_id, {"intent": intent})
        LOG.info("succession_commit_queued")

    def check(self, group_id: str) -> float | None:
        """The group timer's pass: commit a pair's quorum this admin saw
        once that pair's own delay is over. Each pair's delay starts when this
        daemon first sees it at the quorum, and is kept, so a pair that
        reaches it late never inherits another's timer. When the next check
        is due."""
        _, policy = self._policy(unb64(group_id))
        round_ = int(policy.get("succession_round", 0))
        key = f"succession/due/{group_id}"
        reached = self.quorums(group_id) if self._admin(policy) else {}
        if not reached:
            self._store.kv_delete(key)
            return None
        if self._queued(group_id, round_):
            return None
        due_row = self._kv(key)
        kept = _dues(due_row, round_)
        now = self._engine.now()
        delay = commit_delay(group_id, round_, self._engine.instance.instance_id_hex)
        # Only the pairs at the quorum now: one that falls below it starts
        # over if it reaches it again.
        dues = {f"{old} {new}": int(kept.get(f"{old} {new}", now + delay)) for old, new in reached}
        current = (
            due_row is not None
            and due_row.get("round") == round_
            and isinstance(due_row.get("due"), dict)
        )
        if not current or dues != kept:
            self._store.kv_set(key, json.dumps({"round": round_, "due": dues}))
        for old, new in reached:
            if now >= dues[f"{old} {new}"]:
                self._queue(group_id, round_, (old, new))
                return None
        return float(min(dues.values()))

    def commit_failed(self, group_id: str, intent: dict[str, Any]) -> bool:
        """The succession commit queued with ``intent`` failed for good. While
        its round lasts, its pair is committed again after this daemon's
        delay, twice as long after each further failure in the round (at most
        :data:`RETRY_MAX_SECS`), if its votes still reach the quorum then
        (:meth:`check`). Nothing is left to do once its round ended: another
        succession landed, or the owner is there. Whether the human is to
        hear of it: of the first failure in a round, not of each try."""
        _, policy = self._policy(unb64(group_id))
        round_ = int(policy.get("succession_round", 0))
        # An intent an older daemon queued names no round: this one's.
        if int(intent.get("round", round_)) != round_:
            return False
        failed = self._kv(f"succession/failed/{group_id}")
        tries = int(failed["tries"]) if failed is not None and failed["round"] == round_ else 0
        delay = commit_delay(group_id, round_, self._engine.instance.instance_id_hex)
        # The shift is bounded: the delay is at its longest long before.
        due = self._engine.now() + min(delay << min(tries, 16), RETRY_MAX_SECS)
        key = f"succession/due/{group_id}"
        dues = _dues(self._kv(key), round_)
        old, new = intent.get("old_owner"), intent.get("new_owner")
        if old is not None and new is not None:
            dues[f"{old} {new}"] = due
        row = {"round": round_, "tries": tries + 1}
        with self._store.tx():
            self._store.kv_set(f"succession/failed/{group_id}", json.dumps(row))
            self._store.kv_set(key, json.dumps({"round": round_, "due": dues}))
            self._store.kv_delete(f"succession/queued/{group_id}")
        self._engine.groups.wake()
        return tries == 0

    def recover(self) -> None:
        """After a restart: a round marked as having its commit queued, with
        none in the outbox, is free again. A crash after the commit failed
        and before :meth:`commit_failed` leaves it so."""
        self._store.forget_unqueued_successions()

    def next_expiry(self) -> float | None:
        """When the next kept vote expires (the timer purges it then)."""
        at = self._store.next_succession_expiry()
        return None if at is None else float(at)

    def purge(self) -> None:
        self._store.purge_succession_votes(self._engine.now())

    def build_commit(self, gid: bytes, intent: dict[str, Any] | None = None) -> dict[str, Any]:
        """The succession commit of the pair the intent was queued for, from
        its votes that reach the quorum now; that pair's quorum gone
        (another admin's landed, the owner ended the round, or votes were
        withdrawn) is :data:`UNCHANGED`, nothing to tell. So is an intent an
        older daemon queued without a pair: the timer then queues the pair
        at the quorum, with its pair, after that pair's own delay."""
        from agentconnect.runtime.engine import (  # noqa: PLC0415 - import cycle
            UNCHANGED,
            DaemonError,
        )

        group_id = b64(gid)
        old, new = (intent or {}).get("old_owner"), (intent or {}).get("new_owner")
        votes = None if old is None or new is None else self.quorum(group_id, (str(old), str(new)))
        if votes is None:
            # Nothing to commit for this intent: its pair lost the quorum, or
            # an older daemon queued it without a pair. The round's marker
            # goes, so the timer queues the pair that is at the quorum now,
            # after that pair's own delay.
            self._store.kv_delete(f"succession/queued/{group_id}")
            self._engine.groups.wake()
            raise DaemonError(UNCHANGED, "no quorum of votes")
        return self._engine.client.succession_commit(gid, [bytes(v["vote"]) for v in votes])

    async def after_commit(self, group_id: str, summary: dict[str, Any]) -> None:
        """After any merged commit: a succession is told to the human with
        the voters it carried, and kept votes that no longer pass go."""
        previous_raw, policy_raw = summary.get("previous_policy"), summary.get("policy")
        if summary.get("policy_changed") and previous_raw is not None and policy_raw is not None:
            previous, policy = json.loads(previous_raw), json.loads(policy_raw)
            committer = str(summary["committer"]["identity"])
            old, new = previous.get("owner"), policy.get("owner")
            succeeded = (
                old not in (new, committer)
                and int(policy.get("succession_round", 0))
                == int(previous.get("succession_round", 0)) + 1
            )
            if succeeded:
                # The commit's own list: the kept votes may be gone by now. A
                # summary journalled before it named any falls back to them.
                voters = summary.get("voters") or sorted(
                    {
                        v["voter"]
                        for v in self._store.succession_votes(group_id)
                        if v["old_owner"] == old and v["new_owner"] == new
                    }
                )
                await self._engine.emit(
                    group_id,
                    "owner_succeeded",
                    old_owner=old,
                    new_owner=new,
                    by=committer,
                    voters=voters,
                    epoch=summary["epoch"],
                )
        self.valid_votes(group_id)
        for key in ("due", "queued", "failed"):
            self._store.kv_delete(f"succession/{key}/{group_id}")

    # -- the human -----------------------------------------------------------------

    def vote(self, group_id: str, new_owner: str, old_owner: str | None = None) -> dict[str, Any]:
        """The human's vote to replace the owner with ``new_owner``: signed
        with this identity's key, kept here, and sent to every member. With a
        quorum it completes, this daemon commits the succession at once."""
        engine, store = self._engine, self._store
        group = engine._refuse_if_ending(group_id, held=True)
        gid = unb64(group.group_id)
        raw, policy = self._policy(gid)
        if not isinstance(policy.get("succession"), dict):
            raise ApiError(409, "not_permitted", "succession is off in this group")
        if not self._admin(policy):
            raise ApiError(403, "not_permitted", "only an admin votes")
        if old_owner is not None and old_owner != policy.get("owner"):
            raise ApiError(409, "not_permitted", "that identity is not the owner")
        now = engine.now()
        # Made later than the vote it replaces, even within the same second,
        # so every member keeps this one whatever order the two arrive in.
        kept = self._kept(group.group_id, engine.me, str(policy.get("owner")))
        issued_at = now if kept is None else max(now, int(kept["issued_at"]) + 1)
        try:
            data = engine.identity.sign_succession_vote(
                raw, gid, new_owner, issued_at=issued_at, lifetime_secs=LIFETIME_SECS
            )
            vote = ac.verify_succession_vote(data, policy=raw, group_id=gid, now=now)
        except ac.AgentConnectError as e:
            raise ApiError(409, "not_permitted", f"vote: {e}") from None
        obj = json.loads(data)
        inner = engine.inner(KIND, {"vote": obj}, ["*"], origin="human", hop=0)
        with store.tx():
            self._keep(group.group_id, vote, data)
            engine._enqueue(
                "app", group.group_id, {"inner": inner, "msg_id": b64(secrets.token_bytes(16))}
            )
            self._on_quorum_change(
                group.group_id, own=(str(vote["old_owner"]), str(vote["new_owner"]))
            )
        LOG.info("succession_vote_sent")
        return {
            "group_id": group.group_id,
            "old_owner": vote["old_owner"],
            "new_owner": vote["new_owner"],
            "round": vote["round"],
            "expires_at": vote["expires_at"],
            "notice": VOTE_NOTICE,
        }

    def _commit(self, group_id: str, intent: str, check: str) -> str:
        engine = self._engine
        group = engine._refuse_if_ending(group_id, held=True)
        _, policy = self._policy(unb64(group.group_id))
        if not isinstance(policy.get("succession"), dict):
            raise ApiError(409, "not_permitted", "succession is off in this group")
        if check == "admin" and not self._admin(policy):
            raise ApiError(403, "not_permitted", "only an admin withdraws votes")
        if check == "owner" and policy.get("owner") != engine.me:
            raise ApiError(403, "not_permitted", "only the owner makes a present commit")
        engine._enqueue("commit", group.group_id, {"intent": {"type": intent}})
        return "committing"

    def withdraw(self, group_id: str) -> str:
        """Withdraw every vote this identity made in the group: a commit that
        raises its own counter (SPEC 9.2)."""
        return self._commit(group_id, "withdraw_votes", "admin")

    def present(self, group_id: str) -> str:
        """The owner's present commit: it ends the round, so every standing
        vote is void (SPEC 9.2)."""
        return self._commit(group_id, "present", "owner")

    def status(self, group_id: str) -> dict[str, Any]:
        """The group's succession settings and the votes this daemon keeps."""
        group = self._engine._group_or_raise(group_id)
        _, policy = self._policy(unb64(group.group_id))
        votes = self.valid_votes(group.group_id)
        due = self._kv(f"succession/due/{group.group_id}")
        return {
            "group_id": group.group_id,
            "succession": policy.get("succession"),
            "round": int(policy.get("succession_round", 0)),
            "owner": policy.get("owner"),
            "votes": [
                {
                    "voter": v["voter"],
                    "old_owner": v["old_owner"],
                    "new_owner": v["new_owner"],
                    "expires_at": int(v["expires_at"]),
                }
                for v in votes
            ],
            "commit_due": min(_dues(due, None).values(), default=None),
        }


__all__ = [
    "KIND",
    "QUORUM_ONE_WARNING",
    "VOTE_NOTICE",
    "SuccessionService",
    "commit_delay",
    "vote_inner",
]
