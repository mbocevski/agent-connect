"""Introductions (ADR-007 Decision 5, SPEC 7.3): a peer B tells this daemon,
in their group of two, that it vouches for a third identity C, so that an
`introductions` rule may let C in when C knocks, or joins on an invite made
with `--pinned-only --or-introduced`.

The recipient side keeps checked introductions in the encrypted database
(the ``introductions`` table is also the ledger of ``intro_id``s); each is
used at most once, in the transaction of the decision that used it. The
sender side builds and queues one, on the human's word or, where the human
allowed it for a group, the agent's.

A ``control.introduction`` stays in the daemon, like the SAS ceremony
messages: it is never delivered to an adapter and it triggers nobody.
"""

from __future__ import annotations

import json
import secrets
from collections import deque
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any

import agentconnect_core as ac
from agentconnect import log
from agentconnect.relay import b64, unb64
from agentconnect.runtime.errors import ApiError
from agentconnect.runtime.trust import (
    INTRODUCTION_ANCHOR,
    INTRODUCTIONS,
    NOT_INTRODUCERS,
    Anchor,
    Introduced,
    Request,
)

if TYPE_CHECKING:
    from agentconnect.runtime.engine import Engine
    from agentconnect.store import GroupRow, Store

LOG = log.get("agentconnect.introductions")

KIND = "control.introduction"
#: An introduction this daemon sends is valid this long.
LIFETIME_SECS = 3600
#: The ledger keeps each entry this long after it expires.
LEDGER_GRACE_SECS = 300
#: A knock may be this much older than the introduction that matches it.
KNOCK_SLACK_SECS = 300
#: Unused introductions waiting per introducer.
MAX_UNUSED_PER_INTRODUCER = 8
#: Introductions kept at once, all introducers together.
LEDGER_CAPACITY = 2048
#: Rows one introducer may hold in the ledger, used and void ones included:
#: its share, so that it can't fill the ledger for the others.
LEDGER_PER_INTRODUCER = 64
#: ``control.introduction`` messages taken from one sender a minute: they
#: don't go through the safety policy's per-sender rates.
INTRODUCTIONS_PER_MINUTE = 10
#: Drops of these kinds are audited once per introducer in this window.
QUIET_DROPS = frozenset({"rate_limited", "ledger_full"})
AUDIT_WINDOW_SECS = 3600
#: Introductions the agent may ask for, per group and day.
AGENT_PER_DAY = 4
# SPEC 9.5: what the human is told before an introduction goes into a
# stale group.
STALE_WARNING = (
    "The group is stale: this instance hasn't heard from enough of its members "
    "lately, so a relay may be holding it in a view of the group the others left. "
    "An introduction sent now may reach only that view."
)
DAY = 86_400
#: The groups where the human let the agent ask for introductions.
AGENT_ALLOWED_KEY = "introductions/agent_allowed"


def introduction_inner(inner: Mapping[str, Any]) -> dict[str, Any] | None:
    """The ``introduction`` object of a ``control.introduction`` inner
    message, or ``None`` when its body has none."""
    body = inner.get("body")
    obj = body.get("introduction") if isinstance(body, dict) else None
    return obj if isinstance(obj, dict) else None


class IntroductionService:
    """Both sides of introductions for one :class:`Engine`."""

    def __init__(self, engine: Engine) -> None:
        self._engine = engine
        # Per sender: when its recent introductions arrived (in memory: a
        # restart forgets it, which only resets a minute's window).
        self._arrivals: dict[str, deque[int]] = {}
        # When a quiet drop was last audited, per (introducer, reason).
        self._audited: dict[tuple[str, str], int] = {}

    @property
    def _store(self) -> Store:
        return self._engine.store

    # -- the recipient ---------------------------------------------------------

    def _drop(self, group_id: str, sender: str, reason: str) -> None:
        now = self._engine.now()
        if reason in QUIET_DROPS:
            # A flood mustn't write an audit row per message.
            last = self._audited.get((sender, reason))
            if last is not None and now - last < AUDIT_WINDOW_SECS:
                return
            self._audited[(sender, reason)] = now
        self._engine.safety.audit(
            group_id,
            "in",
            sender=sender,
            msg_id="",
            kind=KIND,
            size=0,
            decision="drop",
            reason=f"introduction:{reason}",
        )
        LOG.info("introduction_dropped", reason=reason)

    def _two_of_us(self, group_id: str, introducer: str) -> bool:
        """The group has exactly two identities: this one and ``introducer``."""
        members = {m.identity for m in self._store.members(group_id)}
        return members == {self._engine.me, introducer}

    def _listed(self, introducer: str, origin: str, verified: bool) -> bool:
        """Check 7: an enabled rule lists the introducer, verified where it
        says so, and accepts the origin."""
        if not self._engine.rules.active:
            return False
        probe = Introduced("", introducer, origin, verified=verified, eligible=True)
        return any(
            r["kind"] == INTRODUCTIONS.name and r["enabled"] and _holds(r["fields"], probe)
            for r in self._store.trust_rules()
        )

    def _one_hop(self, group_id: str, introducer: str) -> bool:
        """Check 8, and the human's revoke: the introducer's connection in
        this group wasn't made by an introduction or an open door, isn't
        ending, and isn't one the human revoked."""
        auto = self._store.auto_connections(group_id).get(introducer)
        if auto is None:
            return True
        if auto["ending"] == "revoked":
            return False
        return auto["ended_at"] is not None or (
            auto["ending"] is None and auto["anchor"] not in NOT_INTRODUCERS
        )

    def _signer_here(self, group_id: str, introducer: str, instance_id: str) -> bool:
        """The instance that signed is still one of the introducer's in the
        group: an introduction doesn't outlive the instance that made it."""
        return any(
            m.identity == introducer
            and any(str(i.get("instance_id")) == instance_id for i in m.instances)
            for m in self._store.members(group_id)
        )

    def _verified(self, group_id: str, identity: str) -> bool:
        return any(m.identity == identity and m.verified for m in self._store.members(group_id))

    def _take(self, sender: str) -> bool:
        """Whether a sender is under :data:`INTRODUCTIONS_PER_MINUTE`; counts
        this one if it is."""
        now = self._engine.now()
        times = self._arrivals.setdefault(sender, deque())
        while times and times[0] <= now - 60:
            times.popleft()
        if len(times) >= INTRODUCTIONS_PER_MINUTE:
            return False
        times.append(now)
        return True

    def _verify(
        self, group_id: str, event: dict[str, Any], inner: dict[str, Any]
    ) -> tuple[dict[str, Any], bytes, bytes] | str:
        """Checks 1 to 6: the introduction, its JCS and the key it verified
        under, or why it failed."""
        sender = event["sender"]
        introducer = str(sender["identity"])
        if not self._two_of_us(group_id, introducer):
            return "group"
        obj = introduction_inner(inner)
        if obj is None:
            return "fields"
        data = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
        key = bytes(sender.get("signature_key") or b"")
        try:
            intro = ac.verify_introduction(
                data,
                group_id=unb64(group_id),
                sender=introducer,
                instance_id=str(sender["instance_id_hex"]),
                origin=str(inner.get("origin")),
                me=self._engine.me,
                sig_key=key,
                now=self._engine.now(),
            )
        except ac.AgentConnectError as e:  # a key of the wrong length is malformed too
            return str(e.kind)
        return intro, data, key

    def _refusal(self, group_id: str, intro: Mapping[str, Any]) -> str | None:
        """Checks 7 to 10: why the daemon won't keep this introduction."""
        store, now = self._store, self._engine.now()
        introducer = str(intro["introducer"])
        verified = self._verified(group_id, introducer)
        if not self._listed(introducer, str(intro["origin"]), verified):
            return "no_rule"
        if not self._one_hop(group_id, introducer):
            return "one_hop"
        if store.introduction(b64(intro["intro_id"])) is not None:
            return "replay"
        if (
            store.introductions_from(introducer, now) >= LEDGER_PER_INTRODUCER
            or store.introductions_count(now) >= LEDGER_CAPACITY
        ):
            return "ledger_full"
        # A newer introduction of the same identity replaces the older one,
        # so that one doesn't count against the limit.
        waiting = store.unused_from(introducer, now) - len(
            [
                r
                for r in store.unused_introductions(introduced=str(intro["introduced"]), now=now)
                if r["introducer"] == introducer
            ]
        )
        if waiting >= MAX_UNUSED_PER_INTRODUCER:
            return "too_many"
        return None

    def on_message(self, group: GroupRow, event: dict[str, Any], inner: dict[str, Any]) -> None:
        """A ``control.introduction`` from this group (inside the event's
        transaction). Checks 1 to 10 of ADR-007 Decision 5, in order; the
        first failure drops it silently, with an audit row."""
        engine, store = self._engine, self._store
        group_id, introducer = group.group_id, str(event["sender"]["identity"])
        if not self._take(introducer):
            self._drop(group_id, introducer, "rate_limited")
            return
        checked = self._verify(group_id, event, inner)
        if isinstance(checked, str):
            self._drop(group_id, introducer, checked)
            return
        intro, data, key = checked
        refused = self._refusal(group_id, intro)
        if refused is not None:
            self._drop(group_id, introducer, refused)
            return
        intro_id, introduced = b64(intro["intro_id"]), str(intro["introduced"])
        store.void_introductions(introducer=introducer, introduced=introduced)
        store.add_introduction(
            {
                "intro_id": intro_id,
                "group_id": group_id,
                "introducer": introducer,
                "instance_id": str(intro["instance_id"]),
                "introduced": introduced,
                "issued_at": int(intro["issued_at"]),
                "expires_at": int(intro["expires_at"]),
                "origin": str(intro["origin"]),
                "object": data,
                "sig_key": key,
                "received_at": engine.now(),
                "status": "unused",
            }
        )
        event_row = engine._record(
            None,
            "introduction_received",
            f"introduction={intro_id}/received",
            {
                "intro_id": intro_id,
                "group_id": group_id,
                "introducer": introducer,
                "introduced": introduced,
                "fingerprint": ac.fingerprint(unb64(introduced.removeprefix("ac:v0:"))),
                "origin": str(intro["origin"]),
                "expires_at": int(intro["expires_at"]),
            },
        )
        engine._notify_soon([] if event_row is None else [event_row])
        LOG.info("introduction_received")

    def _introduced(self, row: Mapping[str, Any]) -> Introduced:
        """An introduction as the rules see it, with what holds of its
        introducer now (checks 7 and 8, and still a member of that group of
        two)."""
        group_id, introducer = str(row["group_id"]), str(row["introducer"])
        group = self._store.group(group_id)
        eligible = (
            group is not None
            and group.status == "active"
            and self._two_of_us(group_id, introducer)
            and self._one_hop(group_id, introducer)
            and self._signer_here(group_id, introducer, str(row["instance_id"]))
        )
        return Introduced(
            intro_id=str(row["intro_id"]),
            introducer=introducer,
            origin=str(row["origin"]),
            verified=self._verified(group_id, introducer),
            eligible=eligible,
        )

    def candidates(self, identity: str, now: int, since: int) -> tuple[Introduced, ...]:
        """The unused introductions of ``identity``, for a request made at
        ``since`` (a knock's ``ts``, a join's receipt): one issued more than
        5 minutes after it doesn't match, so a request that was already
        waiting isn't approved after the fact."""
        return tuple(
            self._introduced(r)
            for r in self._store.unused_introductions(introduced=identity, now=now)
            if int(r["issued_at"]) - KNOCK_SLACK_SECS <= since
        )

    def used_by(self, intro_id: str | None) -> tuple[Introduced, ...]:
        """The introduction a decision used, for its re-checks (Decision 1):
        ``()`` once its row is gone or voided."""
        row = None if intro_id is None else self._store.introduction(intro_id)
        if row is None or row["status"] != "used":
            return ()
        return (self._introduced(row),)

    def pick(self, rule: str, introductions: tuple[Introduced, ...]) -> Introduced | None:
        """The introduction rule matched, of those it was shown."""
        row = self._store.trust_rule(rule)
        if row is None or row["kind"] != INTRODUCTIONS.name:
            return None
        return next((i for i in introductions if _holds(row["fields"], i)), None)

    def use(self, intro: Introduced, request_id: str) -> dict[str, Any]:
        """Mark ``intro`` used by ``request_id`` (in the decision's
        transaction): a failed Add doesn't give it back. Returns what the
        connection keeps of it."""
        self._store.set_introduction_status(intro.intro_id, "used", request_id)
        row = self._store.introduction(intro.intro_id) or {}
        event = self._engine._record(
            None,
            "introduction_used",
            f"introduction={intro.intro_id}/used",
            {"intro_id": intro.intro_id, "introducer": intro.introducer, "request_id": request_id},
        )
        self._engine._notify_soon([] if event is None else [event])
        return {
            "introducer": intro.introducer,
            "intro_id": intro.intro_id,
            "intro_group": row.get("group_id"),
        }

    def kept(self, intro_id: str | None) -> dict[str, Any]:
        """What a connection keeps of the introduction that made it: its
        introducer, id and group, which outlive the introduction's row."""
        row = None if intro_id is None else self._store.introduction(intro_id)
        if row is None:
            return {}
        return {
            "introducer": row["introducer"],
            "intro_id": row["intro_id"],
            "intro_group": row["group_id"],
        }

    def void_instances(self, group_id: str, leaves: list[Mapping[str, Any]]) -> None:
        """Instances removed from (or that left) the group: what each signed
        and hasn't been used is void."""
        for leaf in leaves:
            self._store.void_introductions(
                group_id=group_id,
                introducer=str(leaf["identity"]),
                instance_id=str(leaf["instance_id_hex"]),
            )

    def void_from(self, group_id: str, introducer: str) -> int:
        """The introducer left, was removed or revoked here: its pending
        introductions are void."""
        return self._store.void_introductions(group_id=group_id, introducer=introducer)

    def purge(self, now: int) -> None:
        self._store.purge_introductions(now - LEDGER_GRACE_SECS)

    # -- the introducer ----------------------------------------------------------

    def agent_allowed(self, group_id: str) -> bool:
        raw = self._store.kv_get(AGENT_ALLOWED_KEY)
        return raw is not None and group_id in json.loads(raw)

    def allow_agent(self, group_id: str, allow: bool) -> dict[str, Any]:
        """**Human-only**, in the separate-OS-user mode: let the agent ask for
        introductions in this group (at most :data:`AGENT_PER_DAY` a day)."""
        engine = self._engine
        if allow:
            engine.rules.require_active()
        if engine.store.group(group_id) is None:
            raise ApiError(404, "not_found", "no such group")
        raw = self._store.kv_get(AGENT_ALLOWED_KEY)
        groups = set(json.loads(raw)) if raw is not None else set()
        groups = groups | {group_id} if allow else groups - {group_id}
        self._store.kv_set(AGENT_ALLOWED_KEY, json.dumps(sorted(groups)))
        return {"group_id": group_id, "agent_may_introduce": allow}

    def _sent(self, group_id: str, now: int) -> list[int]:
        """When the agent asked for introductions here in the last day."""
        raw = self._store.kv_get(f"introductions/agent_sent/{group_id}")
        times = [] if raw is None else json.loads(raw)
        return [int(t) for t in times if int(t) > now - DAY]

    def _sent_today(self, group_id: str, now: int) -> int:
        return len(self._sent(group_id, now))

    def _note_sent(self, group_id: str, now: int) -> None:
        times = [*self._sent(group_id, now), now]
        self._store.kv_set(f"introductions/agent_sent/{group_id}", json.dumps(times))

    def introduce(
        self, group_id: str, identity: str, *, origin: str, confirm_stale: bool = False
    ) -> dict[str, Any]:
        """Sign and queue an introduction of ``identity`` to the other member
        of this group of two. ``origin`` ``agent`` only where the human
        allowed it here, and at most :data:`AGENT_PER_DAY` a day. The
        human's goes out even while the group is stale (SPEC 9.5), so in a
        stale group it needs ``confirm_stale``; the agent's waits there,
        held like its content."""
        engine, store = self._engine, self._store
        group = engine._refuse_if_ending(group_id, held=True)
        if origin == "agent" and not self.agent_allowed(group_id):
            raise ApiError(403, "human_only", "introducing needs the human token here")
        stale = origin == "human" and engine.freshness.is_stale(group)
        if stale and not confirm_stale:
            raise ApiError(409, "stale", STALE_WARNING + " Confirm to send it anyway.")
        others = [m.identity for m in store.members(group_id) if m.identity != engine.me]
        if len(others) != 1:
            raise ApiError(
                409, "not_a_pair", "introductions are made in a group of exactly two identities"
            )
        recipient, now = others[0], engine.now()
        if origin == "agent" and self._sent_today(group_id, now) >= AGENT_PER_DAY:
            raise ApiError(429, "rate_limited", f"at most {AGENT_PER_DAY} introductions a day")
        try:
            data = engine.client.create_introduction(
                unb64(group.group_id),
                recipient,
                identity,
                issued_at=now,
                lifetime_secs=LIFETIME_SECS,
                origin=origin,
            )
        except ac.AgentConnectError as e:
            # The refusal's kind only: the core's text may quote what it was
            # given, and an agent reads this answer.
            raise ApiError(400, "bad_request", f"identity: {e.kind}") from None
        obj = json.loads(data)
        inner = engine.inner(KIND, {"introduction": obj}, [recipient], origin=origin, hop=0)
        with store.tx():
            if origin == "agent":
                self._note_sent(group_id, now)
            msg_id = b64(secrets.token_bytes(16))
            engine._enqueue("app", group.group_id, {"inner": inner, "msg_id": msg_id})
        LOG.info("introduction_sent")
        out = {
            "intro_id": obj["intro_id"],
            "group_id": group.group_id,
            "recipient": recipient,
            "introduced": identity,
            "expires_at": obj["expires_at"],
        }
        if stale:
            out |= {"stale": True, "warning": STALE_WARNING}
        return out


def _holds(fields: Mapping[str, Any], intro: Introduced) -> bool:
    """Whether a rule with fields matches a knock carrying intro."""
    match = INTRODUCTIONS.match
    request = Request("knock", "", introductions=(intro,))
    return match is not None and match(fields, request) is Anchor.HOLDS


__all__ = ["INTRODUCTION_ANCHOR", "KIND", "IntroductionService", "introduction_inner"]
