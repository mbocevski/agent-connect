"""Epoch freshness (SPEC 9.5, ADR-009): beacons, who this instance has heard
from, and whether it may send content.

In a group whose policy sets ``freshness = {interval: T, identities: k}``,
every instance sends a ``control.beacon`` at a random point in each interval,
at most ``T`` apart. A beacon received at ``r`` (this instance's wall clock,
unix seconds) with signed time ``at`` counts from ``min(r, at + S)`` for
``2T``, where ``S = T / 2``; one dated later than ``r + S`` doesn't count and
the human is told. The window spans epochs: no grace period when one
begins.

Only countable identities count: the members when this instance was last
fresh. A newcomer becomes countable once, in the epoch of its Add or later,
beacons that count have come from ``k`` countable identities other than the
newcomer and this instance's own, whoever committed the Add. The instance is
fresh while beacons that count come from at least ``k`` countable
identities, and stale otherwise; it starts stale. While stale, the outbox
holds content (:meth:`FreshnessService.holds`) and sends it once fresh.

The state of each group is kept in the store (``freshness/<group_id>``), so a
restart keeps the countable identities and what was heard: a restart while
stale never lets a newcomer count.
"""

from __future__ import annotations

import asyncio
import json
import random
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

import structlog

from agentconnect.backoff import Backoff

if TYPE_CHECKING:
    from agentconnect.runtime.engine import Engine
    from agentconnect.store import GroupRow, OutboxRow

LOG = structlog.get_logger("agentconnect.freshness")

BEACON = "control.beacon"
KEY = "freshness/"
# Kinds a stale instance still sends whatever their origin (SPEC 9.5); the
# SAS ceremony messages carry a ``sas`` mark in their outbox row instead.
ALWAYS_SENT = frozenset({BEACON})
# After a group's step failed, its next try.
RETRY_SECS = 30.0


@dataclass
class _State:
    """One group's freshness, as stored."""

    countable: set[str]
    # The group's identities (but this instance's) as of the last commit this
    # service processed: never the store's live list, which holds a commit's
    # newcomers before after_commit has marked them as such.
    members: set[str] = field(default_factory=set)
    # Newcomer identity -> the epoch of its Add, and the countable
    # identities heard from in that epoch or later.
    newcomers: dict[str, tuple[int, set[str]]] = field(default_factory=dict)
    # Identity -> until when its latest beacon counts (unix seconds).
    credits: dict[str, float] = field(default_factory=dict)
    stale: bool = True
    # Identities whose clock was told to be ahead, until a beacon of theirs counts.
    ahead: set[str] = field(default_factory=set)
    # Transitions so far: each one's event cause.
    turns: int = 0

    def to_json(self) -> str:
        return json.dumps(
            {
                "countable": sorted(self.countable),
                "members": sorted(self.members),
                "newcomers": {
                    n: [epoch, sorted(heard)] for n, (epoch, heard) in self.newcomers.items()
                },
                "credits": self.credits,
                "stale": self.stale,
                "ahead": sorted(self.ahead),
                "turns": self.turns,
            },
            sort_keys=True,
        )

    @classmethod
    def from_json(cls, raw: str) -> _State:
        d = json.loads(raw)
        return cls(
            countable=set(d["countable"]),
            members=set(d["members"]),
            newcomers={n: (int(v[0]), set(v[1])) for n, v in d["newcomers"].items()},
            credits={k: float(v) for k, v in d["credits"].items()},
            stale=bool(d["stale"]),
            ahead=set(d.get("ahead", [])),
            turns=int(d.get("turns", 0)),
        )


def settings(policy: dict[str, Any]) -> tuple[int, int] | None:
    """``(T, k)`` of a policy that sets ``freshness``, else ``None``."""
    f = policy.get("freshness")
    if not isinstance(f, dict):
        return None
    return int(f["interval"]), int(f["identities"])


class FreshnessService:
    """Beacons and the freshness of each group for one :class:`Engine`."""

    def __init__(self, engine: Engine) -> None:
        self._engine = engine
        self._wake = asyncio.Event()
        # When this instance next beacons in each group, and the beacon it
        # queued last (one waits at a time).
        self._next_beacon: dict[str, float] = {}
        self._queued: dict[str, str] = {}
        rng = engine.options.backoff_rng
        self._rng = rng if rng is not None else random.SystemRandom()

    def wake(self) -> None:
        self._wake.set()

    def next_beacon(self, group_id: str) -> float | None:
        """When this instance next beacons in the group (unix seconds), once
        the timer has planned it."""
        return self._next_beacon.get(group_id)

    def _now(self) -> float:
        return self._engine.clock.unix_millis() / 1000

    # -- state ---------------------------------------------------------------

    def _identities(self, group_id: str) -> set[str]:
        """The group's identities other than this instance's own."""
        me = self._engine.me
        return {m.identity for m in self._engine.store.members(group_id)} - {me}

    def _load(self, group_id: str) -> _State | None:
        """The stored state, or ``None``. State without ``members`` was
        written only by development builds before it was kept: it counts as
        absent, so the group starts stale and rebuilds."""
        raw = self._engine.store.kv_get(KEY + group_id)
        if raw is None or raw == "" or "members" not in json.loads(raw):
            return None
        return _State.from_json(raw)

    def _save(self, group_id: str, state: _State | None) -> None:
        self._engine.store.kv_set(KEY + group_id, "" if state is None else state.to_json())

    def _state(self, group_id: str, exclude: set[str] | frozenset[str] = frozenset()) -> _State:
        """The group's state, started now if it has none: stale, with the
        current members (but ``exclude``, just added) countable."""
        state = self._load(group_id)
        if state is None:
            present = self._identities(group_id)
            state = _State(countable=present - set(exclude), members=present - set(exclude))
            self._save(group_id, state)
        return state

    def is_stale(self, group: GroupRow) -> bool:
        """Whether ``group`` is stale (SPEC 9.5) now, from what was heard and
        when: never what the timer last stored, so a lapsed credit counts as
        lapsed whether or not the timer has run since. Never stale without
        ``freshness``."""
        cfg = settings(group.policy) if group.status == "active" else None
        if cfg is None:
            return False
        state = self._load(group.group_id)
        if state is None:
            return True
        return len(self._counted(state, group.group_id, self._now())) < cfg[1]

    def countable(self, group_id: str) -> set[str]:
        """The identities that count toward ``k`` once heard (SPEC 9.5)."""
        state = self._load(group_id)
        return set() if state is None else set(state.countable)

    def counted(self, group_id: str) -> set[str]:
        """The identities whose beacons count now (SPEC 9.5)."""
        state = self._load(group_id)
        return set() if state is None else self._counted(state, group_id, self._now())

    def credited(self, group_id: str) -> set[str]:
        """The identities with a beacon that counts now, countable or not."""
        state = self._load(group_id)
        now = self._now()
        return set() if state is None else {i for i, u in state.credits.items() if u > now}

    def holds(self, row: OutboxRow, group: GroupRow) -> bool:
        """Whether the outbox holds ``row`` while ``group`` is stale: content
        and the agent's controls. Beacons, SAS ceremony messages, the
        human's controls, commits, proposals and frames still go."""
        if row.kind != "app" or row.payload.get("sas") is not None:
            return False
        inner = row.payload.get("inner") or {}
        return self.would_hold(str(inner.get("kind", "")), inner.get("origin"), group)

    def would_hold(self, kind: str, origin: object, group: GroupRow) -> bool:
        """Whether a message of ``kind`` from ``origin`` waits in ``group``
        now (SPEC 9.5)."""
        if kind in ALWAYS_SENT or (kind.startswith("control.") and origin == "human"):
            return False
        return self.is_stale(group)

    # -- what this instance hears ---------------------------------------------

    def _counted(self, state: _State, group_id: str, now: float) -> set[str]:
        members = self._identities(group_id)
        return {
            i
            for i, until in state.credits.items()
            if until > now and i in state.countable and i in members
        }

    async def on_beacon(
        self, group: GroupRow, identity: str, epoch: int, body: dict[str, Any]
    ) -> None:
        """A beacon that passed the safety policy's rates (SPEC 10.2), from
        ``identity``, in MLS epoch ``epoch``."""
        cfg = settings(group.policy)
        e = self._engine
        if cfg is None or identity == e.me or int(body["epoch"]) != epoch:
            # SPEC 7.3: a beacon's epoch is the one it was sealed in.
            return
        interval, k = cfg
        now, at = self._now(), float(body["at"])
        skew = interval / 2
        state = self._state(group.group_id)
        if at > now + skew:
            if identity not in state.ahead:
                state.ahead.add(identity)
                self._save(group.group_id, state)
                await e.emit(
                    group.group_id,
                    "beacon_clock_ahead",
                    cause=f"ahead/{identity}/{int(at)}",
                    identity=identity,
                    ahead_secs=int(at - now),
                )
            return
        until = min(now, at + skew) + 2 * interval
        if until <= now:
            return  # signed too long ago: held back, or a clock far behind
        state.ahead.discard(identity)
        state.credits[identity] = max(state.credits.get(identity, 0.0), until)
        if identity in state.countable:
            for newcomer, (added, heard) in list(state.newcomers.items()):
                if newcomer != identity and epoch >= added:
                    heard.add(identity)
                    if len(heard) >= k:
                        # Fresh again without it: it counts from now on.
                        del state.newcomers[newcomer]
                        state.countable.add(newcomer)
        await self._settle(group, state, now)

    async def after_commit(self, group_id: str, summary: dict[str, Any], joined: list[str]) -> None:
        """After a merged commit: its newcomers wait to count, and a policy
        that turned ``freshness`` on or off starts or ends the state."""
        e = self._engine
        group = e.store.group(group_id)
        if group is None:
            return
        cfg = settings(group.policy)
        newcomers = set(joined) - {e.me}
        if cfg is None:
            ended = self._load(group_id)
            if ended is not None:
                # Turned off: nothing is held any more.
                self._save(group_id, None)
                if ended.stale:
                    cause = f"freshness/{group_id}/{ended.turns + 1}"
                    await e.emit(group_id, "group_fresh", cause=cause, reason="off")
                    e._outbox_wake.set()
            return
        started = self._load(group_id) is None
        state = self._state(group_id, exclude=newcomers)
        # Newcomers are the identities this commit joined that weren't
        # members before it (a new replica of a member isn't one). A reset
        # while the commit was being merged may have let one in: it goes
        # back out, and waits as any newcomer does.
        newcomers -= state.members
        present = self._identities(group_id)
        state.members = present
        # Who left stops counting with the commit that took it out: added
        # again later, it waits as a newcomer.
        state.countable &= present
        state.countable -= newcomers
        state.newcomers = {n: v for n, v in state.newcomers.items() if n in present}
        epoch = int(summary["epoch"])
        for n in newcomers:
            state.newcomers.setdefault(n, (epoch, set()))
        if started:
            # Turned on now: stale from the start, and told.
            state.turns += 1
            self._save(group_id, state)
            await self._tell(group, state)
            self.wake()
            return
        await self._settle(group, state, self._now())
        self.wake()

    async def _settle(self, group: GroupRow, state: _State, now: float) -> None:
        """Store ``state`` with its freshness as of ``now``, telling of a
        change."""
        cfg = settings(group.policy)
        if cfg is None:
            return
        _, k = cfg
        stale = len(self._counted(state, group.group_id, now)) < k
        changed = stale != state.stale
        state.stale = stale
        if changed:
            state.turns += 1
        if not stale:
            # Fresh: the members now are the ones that count, but for the
            # newcomers still waiting to.
            state.countable = state.members - set(state.newcomers)
        self._save(group.group_id, state)
        if changed:
            await self._tell(group, state)
            if not stale:
                self._engine._outbox_wake.set()

    async def _tell(self, group: GroupRow, state: _State) -> None:
        cfg = settings(group.policy)
        if cfg is None:
            return
        _, k = cfg
        cause = f"freshness/{group.group_id}/{state.turns}"
        if not state.stale:
            await self._engine.emit(group.group_id, "group_fresh", cause=cause, reason="heard")
            return
        identities = self._identities(group.group_id)
        reason = "too_few_identities" if len(identities) < k else "too_few_heard"
        heard = len(self._counted(state, group.group_id, self._now()))
        await self._engine.emit(
            group.group_id, "group_stale", cause=cause, reason=reason, heard=heard, needed=k
        )

    # -- the timer -------------------------------------------------------------

    async def step(self) -> float | None:
        """Send the beacons that are due and let credits lapse; when to come
        back."""
        now = self._now()
        due: list[float] = []
        for group in self._engine.store.groups():
            try:
                due.extend(await self._step_group(group, now))
            except Exception as err:
                # One group's failure stops neither the others' beacons nor
                # their events; the gate decides from the state either way.
                LOG.warning("freshness_group_failed", error=type(err).__name__)
                due.append(now + RETRY_SECS)
        return min(due) if due else None

    async def _step_group(self, group: GroupRow, now: float) -> list[float]:
        """:meth:`step` for one group: the times to come back for it."""
        cfg = settings(group.policy) if group.status == "active" else None
        if cfg is None or group.out_of_sync:
            self._next_beacon.pop(group.group_id, None)
            return []
        interval, _ = cfg
        state = self._load(group.group_id)
        if state is None:
            state = self._state(group.group_id)
            state.turns += 1
            self._save(group.group_id, state)
            await self._tell(group, state)
        nxt = self._next_beacon.get(group.group_id)
        if nxt is None:
            # The first one soon after start or join, then at a random
            # point in each interval, never more than T apart.
            nxt = now + self._rng.uniform(0, interval / 4)
        if nxt <= now:
            self._beacon(group)
            nxt = now + self._rng.uniform(interval / 2, interval)
        self._next_beacon[group.group_id] = nxt
        await self._settle(group, state, now)
        return [nxt, *(u for u in state.credits.values() if u > now)]

    def _beacon(self, group: GroupRow) -> None:
        """Queue a beacon, unless the last one is still waiting to go: its
        epoch and ``at`` are filled in when it is sealed."""
        e = self._engine
        last = self._queued.get(group.group_id)
        if last is not None and e.store.outbox_state_of(last) == "queued":
            return
        from agentconnect.runtime.engine import DaemonError  # noqa: PLC0415 - import cycle

        try:
            msg_id = e.send_message(
                group.group_id, {"epoch": 0, "at": 0}, kind=BEACON, internal=True
            )
        except DaemonError as err:
            LOG.info("beacon_not_sent", code=err.code)
            return
        self._queued[group.group_id] = msg_id

    def seal(self, inner: dict[str, Any], epoch: int) -> None:
        """Fill a beacon's body as it is sealed: the epoch it goes in, and
        this instance's clock now."""
        if inner.get("kind") == BEACON:
            inner["body"] = {"epoch": epoch, "at": int(self._now())}

    async def run(self) -> None:
        """The beacon timer (as :meth:`GroupService.run`)."""
        e = self._engine
        backoff = Backoff(base=1.0, cap=300.0, rng=e.options.backoff_rng)
        while True:
            self._wake.clear()
            try:
                due = await self.step()
                backoff.reset()
            except Exception as err:
                LOG.warning("freshness_timer_failed", error=type(err).__name__)
                due = self._now() + backoff.next()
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


__all__ = ["BEACON", "FreshnessService", "settings"]
