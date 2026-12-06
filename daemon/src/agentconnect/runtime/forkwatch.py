"""Noticing a commit the group never followed (SPEC 8.3).

A relay can make a commit look accepted to its sender alone (a forged
``accepted``, the fan-out withheld): the sender moves to the next epoch by
itself and the others go on in the old one. After an own commit merges into
epoch ``E+1``, this watches the instances that were members in ``E`` and
still are (the *survivors*; one the commit added is none, since with a forged
``accepted`` on an Add the joiner is welcomed into ``E+1``):

- anything a survivor sealed in ``E+1`` or later (a message, a proposal)
  shows that one followed: it is watched no more, and the others still are,
  since a relay can pass the commit to some and not to the rest;
- two messages one survivor sealed in ``E``, handled at least
  :data:`GRACE_SECS` after the merge and then at least that long after the
  first, raise ``relay_misbehaviour`` (``commit_not_fanned_out``) naming its
  member, once per group and epoch: the humans compare short codes (SAS). A
  relay that only delayed traffic looks the same, so the codes decide.

Both times are this instance's own clock when it handles the message. One
late message isn't enough: a member that did follow can still deliver a
message it sealed before, sent again byte for byte. Nothing handled in the
drain of a reconnect, or replayed from the journal, counts: after a restart
everything that waited would look late at once.

It needs the others to say something. A further commit of the group ends the
watch: the core keeps one past epoch's secrets, so what the others still seal
in ``E`` can't be read, or told from what the relay made up, any more. Interval
freshness (SPEC 9.5) still catches a member that moved on alone twice.

The state is one ``kv`` entry per group, written in the transaction of the
message or commit that changes it.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from agentconnect.runtime.engine import Engine
    from agentconnect.store import GroupRow

#: How long after the own commit, and then between the two late messages.
GRACE_SECS = 60
REASON = "commit_not_fanned_out"


def key(group_id: str) -> str:
    """Where a group's watch is kept (``Store.GROUP_KEYS``)."""
    return f"fork-watch/{group_id}"


class ForkWatch:
    def __init__(self, engine: Engine) -> None:
        self._engine = engine

    def others(self, group_id: str) -> set[str]:
        """The mailboxes of the group's other instances, as recorded now.
        An instance stored without a mailbox id, or with one that isn't
        text, is none of them: it can never be heard, so watching it would
        only keep the watch alive."""
        e = self._engine
        mailboxes: set[str] = set()
        for member in e.store.members(group_id):
            for instance in member.instances:
                mailbox = instance.get("mailbox_id")
                if isinstance(mailbox, str):
                    mailboxes.add(mailbox)
        return mailboxes - {e.mailbox, ""}

    def after_commit(self, group_id: str, epoch: int, own: bool, before: set[str]) -> None:
        """A commit moved the group to ``epoch``; ``before`` is
        :meth:`others` as it was. An own commit starts a watch over the
        survivors; any commit, merged on top, ends the one before it."""
        survivors = sorted(before & self.others(group_id)) if own else []
        if not survivors:
            self._engine.store.kv_delete(key(group_id))
            return
        self._save(
            group_id,
            {
                "epoch": epoch,
                # Mailbox -> when its first late message was handled.
                "survivors": dict.fromkeys(survivors),
                "since": self._engine.now(),
                "alerted": False,
            },
        )

    async def heard(
        self, group: GroupRow, mailbox: str, epoch: int, *, replayed: bool = False
    ) -> None:
        """An authenticated message or proposal from the instance at
        ``mailbox``, sealed in ``epoch`` (inside its journal entry's
        transaction)."""
        e = self._engine
        raw = e.store.kv_get(key(group.group_id))
        if raw is None:
            return
        state = json.loads(raw)
        survivors = state["survivors"]
        if mailbox not in survivors:
            return
        if epoch >= state["epoch"]:
            del survivors[mailbox]  # it followed
            if survivors:
                self._save(group.group_id, state)
            else:
                e.store.kv_delete(key(group.group_id))
            return
        now = e.now()
        late = not (state["alerted"] or replayed or not e.drained())
        if not late or now < state["since"] + GRACE_SECS:
            return
        first = survivors[mailbox]
        if first is None:
            survivors[mailbox] = now
            self._save(group.group_id, state)
        elif now >= first + GRACE_SECS:
            self._save(group.group_id, {**state, "alerted": True})
            await e.emit(
                group.group_id,
                "relay_misbehaviour",
                cause=f"{REASON}/{group.group_id}/{state['epoch']}",
                reason=REASON,
                epoch=state["epoch"],
                identity=self._identity(group.group_id, mailbox),
            )

    def _identity(self, group_id: str, mailbox: str) -> str:
        """The member the instance at ``mailbox`` belongs to: the one to
        compare short codes with."""
        for member in self._engine.store.members(group_id):
            if any(i.get("mailbox_id") == mailbox for i in member.instances):
                return member.identity
        return ""

    def _save(self, group_id: str, state: dict[str, Any]) -> None:
        self._engine.store.kv_set(key(group_id), json.dumps(state, sort_keys=True))
