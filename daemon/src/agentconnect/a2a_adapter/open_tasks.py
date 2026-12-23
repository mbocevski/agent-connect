"""How many messages the local agent works on at once, and for whom.

Each one holds a connection to the agent until the agent is done with it,
which may be never. So one peer, in however many groups, and one group have a
share each, and past a total only a group with nothing open gets one more. A
message over a limit waits for one that ends. What a member that is gone, or a
group that is, still has open ends then. What such a member had sent before
still goes to the agent, but never holds up its group again: nobody could
remove the member any more.
"""

from __future__ import annotations

import asyncio
from collections import Counter

from agentconnect import log

LOG = log.get("a2a")
PER_PEER = 16  # over all the groups the peer shares with this agent
PER_GROUP = 32
TOTAL = 64  # past it a group with nothing open still gets one
# How long, in all, the agent's first answers to what a gone member had sent may
# hold up its group: nobody could free the group by removing it any more.
GONE_SECS = 60.0


class Turn:
    """One message for the local agent: from :meth:`begin`, in the task that
    sends it, until that task has sent it and what forwards the agent's
    answer, if anything does, has ended."""

    __slots__ = ("_answer", "_dropped", "_open", "_sending", "group_id", "peer")

    def __init__(self, open_: OpenTasks, group_id: str, peer: str) -> None:
        self._open, self.group_id, self.peer = open_, group_id, peer
        self._sending: asyncio.Task[object] | None = None
        self._answer: asyncio.Task[None] | None = None
        self._dropped = False

    async def begin(self) -> bool:
        """Wait until the limits allow one more, and count it. False if it is
        to be dropped instead (:meth:`OpenTasks.gone`)."""
        self._sending = asyncio.current_task()
        return await self._open.admit(self)

    def answered(self, answer: asyncio.Task[None]) -> None:
        """The agent took it, and ``answer`` forwards what it says."""
        self._answer = answer

    def sent(self) -> None:
        """The task that began it goes on to something else."""
        self._sending = None
        if self._answer is None:
            self._open.end(self)
        else:
            self._answer.add_done_callback(lambda _: self._open.end(self))

    def is_sending(self) -> bool:
        """Whether it holds up its group's next messages."""
        return self._sending is not None

    def drop(self) -> None:
        """End it now, which closes its connection."""
        if self._sending is not None and not self._dropped:
            self._sending.cancel()
        self._dropped = True
        if self._answer is not None:
            self._answer.cancel()

    def was_dropped(self) -> bool:
        """Whether the ``CancelledError`` the sending task just caught is
        :meth:`drop`'s alone. It is taken back then, as ``asyncio.timeout``
        takes back its own."""
        return self._dropped and self._sending is not None and self._sending.uncancel() == 0


class OpenTasks:
    """The messages the local agent hasn't finished, by group and peer."""

    def __init__(self) -> None:
        self._counted: set[Turn] = set()
        self._groups: Counter[str] = Counter()
        self._peers: Counter[str] = Counter()
        # Those over a limit, the longest waiting first.
        self._waiting: dict[Turn, asyncio.Future[None]] = {}
        # The groups whose last message had to wait: said once, until one
        # of theirs doesn't.
        self._told: set[str] = set()
        # Members that went, by group, with what is left of GONE_SECS; and
        # those of them whose messages are dropped from now on. Without a
        # member: a group that ended for this node, and so everybody in it.
        self._departed: dict[tuple[str, str | None], float] = {}
        self._gone: set[tuple[str, str | None]] = set()

    def turn(self, group_id: str, peer: str) -> Turn:
        return Turn(self, group_id, peer)

    def _limit(self, turn: Turn) -> str | None:
        """The limit one more message would pass, if any."""
        if self._peers[turn.peer] >= PER_PEER:
            return "peer"
        if self._groups[turn.group_id] >= PER_GROUP:
            return "group"
        if self._groups[turn.group_id] and len(self._counted) >= TOTAL:
            return "total"
        return None

    def _count(self, turn: Turn) -> None:
        self._counted.add(turn)
        self._groups[turn.group_id] += 1
        self._peers[turn.peer] += 1

    async def admit(self, turn: Turn) -> bool:
        if self.gone(turn.group_id, turn.peer):
            return False
        limit = self._limit(turn)
        if limit is None:
            self._told.discard(turn.group_id)
            self._count(turn)
            return True
        if self.departed(turn.group_id, turn.peer):
            self.give_up(turn.group_id, turn.peer)
            return False
        if turn.group_id not in self._told:
            self._told.add(turn.group_id)
            LOG.warning("a2a_open_tasks_full", group=log.hid(turn.group_id), limit=limit)
        may_go = asyncio.Future[None]()
        self._waiting[turn] = may_go
        try:
            await may_go
        finally:
            self._waiting.pop(turn, None)
        return True

    def end(self, turn: Turn) -> None:
        """Nothing of ``turn`` is open any more, if it ever was. Whoever may
        go now goes."""
        if turn not in self._counted:
            return
        self._counted.discard(turn)
        for counts, key in ((self._groups, turn.group_id), (self._peers, turn.peer)):
            counts[key] -= 1
            if counts[key] <= 0:
                del counts[key]
        for waiting, may_go in list(self._waiting.items()):
            if not may_go.done() and self._limit(waiting) is None:
                self._count(waiting)
                may_go.set_result(None)

    def drop(self, group_id: str, peer: str | None = None, *, freed: bool = False) -> None:
        """``peer``, or without one everybody, is gone from ``group_id``:
        what they have open or waiting there ends. If one of those was
        waiting at a limit, or the human ``freed`` the group so (by removing
        ``peer`` or leaving) while the agent took its time over one, the next
        ones would do the same and are dropped (:meth:`gone`). Another
        member's message that holds up the group says nothing about
        ``peer``'s."""
        turns = [t for t in (*self._waiting, *self._counted) if t.group_id == group_id]
        if peer is None:
            self._told.discard(group_id)
        else:
            turns = [t for t in turns if t.peer == peer]
        self._departed.setdefault((group_id, peer), GONE_SECS)
        if any(t in self._waiting or (freed and t.is_sending()) for t in turns):
            self._gone.add((group_id, peer))
        for turn in turns:
            turn.drop()

    def sender(self, group_id: str, peer: str, *, gone: bool) -> None:
        """What the runtime knows about ``peer`` as a message of its comes up:
        an event may still be on its way, and none tells of a departure from
        before a restart."""
        if gone:
            self._departed.setdefault(self._key(group_id, peer), GONE_SECS)
            return
        if (group_id, None) in self._departed:
            self.back(group_id)
        self.back(group_id, peer)

    def _key(self, group_id: str, peer: str) -> tuple[str, str | None]:
        """Whose departure counts for ``peer``: the whole group's, if it
        ended."""
        ended = (group_id, None)
        return ended if ended in self._departed else (group_id, peer)

    def give_up(self, group_id: str, peer: str) -> None:
        """Drop what comes next of what ``peer``, which is gone, had sent."""
        self._gone.add(self._key(group_id, peer))

    def patience(self, group_id: str, peer: str) -> float | None:
        """How long the agent's first answer to ``peer`` may take: without
        end for a member."""
        return self._departed.get(self._key(group_id, peer))

    def spent(self, group_id: str, peer: str, seconds: float) -> None:
        """The agent took ``seconds`` over a message of ``peer``'s."""
        key = self._key(group_id, peer)
        left = self._departed.get(key)
        if left is not None:
            self._departed[key] = left - seconds
            if left <= seconds:
                self.give_up(group_id, peer)

    def back(self, group_id: str, peer: str | None = None) -> None:
        """``peer`` is a member of ``group_id`` again, or without one, this
        node is."""
        if peer is None:
            self._departed = {k: s for k, s in self._departed.items() if k[0] != group_id}
            self._gone = {k for k in self._gone if k[0] != group_id}
        else:
            self._departed.pop((group_id, peer), None)
            self._gone.discard((group_id, peer))

    def departed(self, group_id: str, peer: str) -> bool:
        """Whether ``peer`` is gone from ``group_id``: what it had sent
        before mustn't hold up the group or stay open."""
        return self._key(group_id, peer) in self._departed

    def gone(self, group_id: str, peer: str) -> bool:
        """Whether what ``peer`` had sent before it went is to be dropped."""
        return self._key(group_id, peer) in self._gone
