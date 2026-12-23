"""Group membership in the runtime: who is in a group, how they leave or
are removed, who holds which role, and what each member is told (SPEC 9.2,
9.4, 11; docs/groups.md).

**Roles and the policy.** A role change, an ownership transfer and any other
policy change is a commit. It is queued as what it changes (a delta), not
as a whole policy: :func:`planned_policy` applies it to the policy in force
when the commit is built, so a rebuild after an epoch conflict keeps a
change another member committed meanwhile. Before queueing, the core's dry
run (``Client.check_policy_change``) says whether this instance may make
the change now; the core checks the commit again when it is built, and so
does every member that receives it. These operations are the human's
(``docs/api.md``): no agent-scope operation reaches them. After a commit:
an identity that may no longer invite closes its open invites for the
group, and the owner's instance drops departed identities from ``admins``
and ``floor_moderator`` (``groups.cleanup_departed_roles``).

**Leaves.** A leaving instance sends ``control.leave``, a notice only, then
a Remove proposal for its own leaf; membership changes only with the
commit that carries it. Which leaves are pending comes from the core
(``Client.pending_leaves``), never from memory, so a restart loses nothing:
the member with the lowest leaf that isn't itself leaving commits them, and
if they are still pending :data:`LEAVE_COMMIT_GRACE_SECS` after this instance
first saw one of them, the next one does, and so on. A leave proposed again
after a commit is the same leave: a new epoch doesn't restart the wait, or a
member that commits often, and leaves the leave out, could hold it up for good.
The check runs when a proposal arrives, on every (re)connect and on a timer.

A leave can end without a commit, and the leaver can tell: when every
instance of the owner proposes a leave at once, the one with the lowest leaf
stays (SPEC 9.2), and a transfer of ownership committed without the new
owner's pending leave ends it with the epoch. Either way the instance is now
the owner's last one, which may not leave before it hands over ownership.
It keeps its leave and reports ``leave_blocked`` once; the leave goes on
once ownership has moved. A leave that no commit completes within
``groups.leave_timeout_secs`` ends locally (``left`` with ``confirmed:
false``), but only once the runtime has caught up with the relay, and never
for an instance of the owner, whose view can't tell whether it became the
owner's last one: it keeps its state and reports ``leave_blocked`` with
``timed_out``. A group that is out of sync commits and times out no leaves.

**Events** come from the commit's summary, not from a diff of cached state,
so a replay of the same journal entry (ADR-004) reports the same:
``member_joined``, ``instance_joined``, ``member_left`` (every instance it
had left on its own), ``member_removed``, ``instance_left``,
``instance_removed``, ``policy_changed`` and ``role_changed``, each with the
committer as ``by``.

**Updates.** Each instance renews its leaf key at most 24 hours or a number
of messages after its last commit. The number is drawn per instance and
epoch in [900, 1000] (SPEC 3.1 asks for 1000 at most), so the members of a
busy group don't all commit at once.

Peer commits are untrusted: the core checks each against the group policy
before it is merged, on every member. Nothing here decides who may do what.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import re
from collections.abc import Iterable
from typing import Any

import agentconnect_core as ac
from agentconnect import log
from agentconnect.backoff import Backoff
from agentconnect.relay import RelayError, b64, group_delete_frame, unb64
from agentconnect.runtime.engine import (
    TRANSFER_TIMEOUT_SECS,
    UNCHANGED,
    UPDATE_AFTER_MESSAGES,
    UPDATE_AFTER_SECS,
    DaemonError,
    Engine,
    ac_identity_key,
    canonical,
    new_msg_id,
    no_winner_key,
)
from agentconnect.store import GroupRow, MemberRow, OutboxRow
from agentconnect.tasks import cancel_and_wait

LOG = log.get("agentconnect.groups")

# How long a pending leave waits for the member before the next one commits it.
LEAVE_COMMIT_GRACE_SECS = 60
# The update threshold is drawn in [UPDATE_AFTER_MESSAGES - spread, UPDATE_AFTER_MESSAGES].
UPDATE_JITTER_MESSAGES = 100
UPDATE_THRESHOLD_INFO = "agentconnect/update-threshold"
INSTANCE_ID = re.compile(r"^[0-9a-f]{16}$")
MAX_INSTANCES = 50  # SPEC 8.3: the group size
# Relay answers to an invite revocation that may succeed later.
RELAY_RETRY = frozenset({"relay_unreachable", "rate_limited", "internal"})
OWNER_MUST_TRANSFER = "owner_must_transfer"
OWNER_INSTANCE = "owner_instance"
LEAVE_BLOCKED_WARNING = (
    "This instance is the group owner's last one, so it can't leave yet (SPEC 9.2). "
    "Hand ownership over to another member first; the leave goes on after that."
)
OWNER_LEAVE_WARNING = (
    "No member committed this instance's leave, and an instance of the group's owner "
    "never times out on its own: it may not have seen that it is the owner's last one. "
    "Hand ownership over, or remove this instance from another instance of the owner."
)


def update_threshold(group_id: str, epoch: int, instance_id: str) -> int:
    """Messages after which this instance renews its leaf key in this epoch:
    drawn per instance and epoch in [900, 1000], so the members of a busy
    group don't reach it together. Derived, so it survives a restart."""
    digest = hashlib.sha256(canonical([UPDATE_THRESHOLD_INFO, group_id, epoch, instance_id]))
    spread = int.from_bytes(digest.digest()[:8], "big") % (UPDATE_JITTER_MESSAGES + 1)
    return UPDATE_AFTER_MESSAGES - UPDATE_JITTER_MESSAGES + spread


# The fields of a policy change (POST /v0/groups/{gid}/policy, `group policy`).
POLICY_FIELDS = frozenset(
    {
        "require_verified",
        "invite",
        "remove",
        "max_members",
        "floor",
        "floor_pinned",
        "floor_moderator",
        "max_agent_turns",
        "freshness",
        "succession",
    }
)
ROLES = ("admin", "member")  # what a role change sets; the owner changes by transfer


def policy_changes(fields: dict[str, Any]) -> dict[str, Any]:
    """The policy changes that the fields of a request ask for, as they sit
    in the policy: ``max_agent_turns`` goes in ``loop_guard``, and setting
    ``floor`` pins it (SPEC 9.1: no switch to ``mention`` when a third
    identity joins) unless the request says ``floor_pinned`` itself. Values
    are the core's to check."""
    unknown = sorted(set(fields) - POLICY_FIELDS)
    if unknown:
        raise DaemonError("bad_request", f"unknown policy field(s): {', '.join(unknown)}")
    if not fields:
        raise DaemonError("bad_request", "nothing to change")
    changes = dict(fields)
    if "max_agent_turns" in changes:
        changes["loop_guard"] = {"max_agent_turns": changes.pop("max_agent_turns")}
    if "floor" in changes:
        changes.setdefault("floor_pinned", True)
    return changes


def _merged(current: dict[str, Any], changes: dict[str, Any]) -> dict[str, Any]:
    """``changes`` over ``current``. ``freshness: null`` turns it off: the
    key goes, since a policy never holds ``null`` there (SPEC 9.1)."""
    merged = {**current, **changes}
    if "freshness" in merged and merged["freshness"] is None:
        del merged["freshness"]
    return merged


def may_invite(policy: dict[str, Any], identity: str) -> bool:
    """Whether the policy lets ``identity`` add members (SPEC 9.2)."""
    invite = policy.get("invite")
    admins = policy.get("admins")
    return bool(
        invite == "members"
        or identity == policy.get("owner")
        or (invite == "admins" and isinstance(admins, list) and identity in admins)
    )


def may_remove(policy: dict[str, Any], identity: str) -> bool:
    """Whether the policy lets ``identity`` remove other members (SPEC 9.2):
    the owner, or an admin where ``remove`` is ``admins``."""
    admins = policy.get("admins")
    return bool(
        identity == policy.get("owner")
        or (policy.get("remove") == "admins" and isinstance(admins, list) and identity in admins)
    )


def planned_policy(
    current: dict[str, Any], intent: dict[str, Any], present: set[str]
) -> dict[str, Any]:
    """The policy a policy intent makes of ``current``, the policy in force
    when its commit is built. ``present`` are the identities in the group.

    * ``policy``: ``changes`` over the current fields. A row queued before
      changes were deltas holds a whole ``policy``: only its
      ``require_verified`` is applied, the one field such a row could change.
    * ``owner``: ``identity`` becomes the owner and leaves ``admins``; with
      ``keep_admin`` the old owner becomes an admin.
    * ``role``: ``identity`` joins ``admins`` (``admin``) or leaves it
      (``member``).
    * ``drop_roles``: those of ``identities`` that are no longer in the group
      leave ``admins`` and ``floor_moderator``: it only narrows roles."""
    t = intent["type"]
    if t == "policy":
        changes = intent.get("changes")
        legacy = intent.get("policy")
        if changes is None and isinstance(legacy, dict) and "require_verified" in legacy:
            # Queued before changes were deltas: the only change such a row
            # could hold is require_verified (the API took nothing else).
            # Never the rest of the policy it cached, such as the owner.
            changes = {"require_verified": legacy["require_verified"]}
        out = _merged(current, changes if isinstance(changes, dict) else {})
        if out.get("succession") is None:
            # Off is written by leaving the field out (SPEC 9.1).
            out.pop("succession", None)
        return out
    admins = [a for a in current.get("admins") or [] if isinstance(a, str)]
    if t == "owner":
        new_owner, old = str(intent["identity"]), current.get("owner")
        if new_owner == old:
            return current
        admins = [a for a in admins if a != new_owner]
        if intent.get("keep_admin", True) and isinstance(old, str) and old not in admins:
            admins.append(old)
        return {**current, "owner": new_owner, "admins": admins}
    if t == "role":
        who = str(intent["identity"])
        if who == current.get("owner"):
            raise DaemonError("bad_request", "the owner's role changes only with a transfer")
        if intent.get("role") == "admin":
            if who not in present:
                # It left after the change was asked for (SPEC 9.2: roles
                # name members); don't hand a role to an absent identity.
                raise DaemonError("not_permitted", "that identity is no longer a member")
            return {**current, "admins": admins if who in admins else [*admins, who]}
        return {**current, "admins": [a for a in admins if a != who]}
    if t == "drop_roles":
        gone = {str(i) for i in intent.get("identities") or []} - present
        out = {**current, "admins": [a for a in admins if a not in gone]}
        if current.get("floor_moderator") in gone:
            out["floor_moderator"] = None
        return out
    raise DaemonError("bad_intent", f"unknown policy intent {t}")


def _role_holders(policy: dict[str, Any]) -> set[str]:
    """The identities a policy gives a role below the owner's."""
    admins = policy.get("admins")
    holders: set[str] = {str(a) for a in admins} if isinstance(admins, list) else set()
    moderator = policy.get("floor_moderator")
    if isinstance(moderator, str):
        holders.add(moderator)
    return holders


def role_of(policy: dict[str, Any], identity: str) -> str:
    if identity == policy.get("owner"):
        return "owner"
    admins = policy.get("admins")
    return "admin" if isinstance(admins, list) and identity in admins else "member"


def _leaf_key(m: dict[str, Any]) -> tuple[str, str]:
    """An instance as ``(instance_id, mailbox_id)``: a leaf that repeats an
    instance id with another key (the core refuses one, SPEC 9.2) is never
    taken for that instance."""
    return str(m["instance_id_hex"]), str(m.get("mailbox_id", ""))


def _by_identity(members: Iterable[dict[str, Any]]) -> dict[str, list[tuple[str, str]]]:
    out: dict[str, list[tuple[str, str]]] = {}
    for m in members:
        out.setdefault(str(m["identity"]), []).append(_leaf_key(m))
    return {identity: sorted(keys) for identity, keys in out.items()}


def membership_events(
    summary: dict[str, Any], current: list[dict[str, Any]]
) -> list[tuple[str, dict[str, Any]]]:
    """The membership events of a merged commit, from its summary and the
    members after it (``Client.members``), in a stable order. Instances are
    told apart by id and mailbox (:func:`_leaf_key`).

    An identity all of whose instances the commit added joined
    (``member_joined``); a new instance of an identity already in the group
    is ``instance_joined``. An identity with no instance left is
    ``member_left`` when every removed instance proposed its own leave
    (``summary["left"]``), else ``member_removed``; one that keeps an
    instance gets ``instance_left`` or ``instance_removed`` per instance."""
    by = str(summary["committer"]["identity"])
    after = _by_identity(current)
    left = {_leaf_key(m) for m in summary.get("left") or []}
    out: list[tuple[str, dict[str, Any]]] = []
    for identity, keys in sorted(_by_identity(summary.get("added") or []).items()):
        if set(after.get(identity, [])) <= set(keys):
            ids = [i for i, _ in keys]
            out.append(("member_joined", {"identity": identity, "instances": ids, "by": by}))
            continue
        out.extend(
            ("instance_joined", {"identity": identity, "instance_id": i, "by": by}) for i, _ in keys
        )
    for identity, keys in sorted(_by_identity(summary.get("removed") or []).items()):
        if identity not in after:
            kind = "member_left" if all(k in left for k in keys) else "member_removed"
            out.append((kind, {"identity": identity, "by": by}))
            continue
        for k in keys:
            kind = "instance_left" if k in left else "instance_removed"
            out.append((kind, {"identity": identity, "instance_id": k[0], "by": by}))
    return out


def policy_events(
    summary: dict[str, Any], current: dict[str, Any]
) -> list[tuple[str, dict[str, Any]]]:
    """``policy_changed`` and one ``role_changed`` per identity whose role
    (owner, admin, member) the commit changed, or that became or stopped
    being the ``floor_moderator`` (``moderator_from``, ``moderator_to``),
    from the policies in the summary. ``current`` is the policy the core
    holds now.

    A summary journalled before the core reported the policies says
    ``policy_changed`` with neither: the policy it set and whether any role
    changed are unknown. Its ``policy_changed`` carries the current policy,
    ``previous_policy: None`` and ``roles_known: False``, and no
    ``role_changed`` is made up for it."""
    by = str(summary["committer"]["identity"])
    previous_raw, policy_raw = summary.get("previous_policy"), summary.get("policy")
    if previous_raw is None or policy_raw is None:
        data = {"policy": current, "previous_policy": None, "roles_known": False, "by": by}
        return [("policy_changed", data)]
    previous, policy = json.loads(previous_raw), json.loads(policy_raw)
    out: list[tuple[str, dict[str, Any]]] = [
        (
            "policy_changed",
            {"policy": policy, "previous_policy": previous, "roles_known": True, "by": by},
        )
    ]
    named = {previous.get("owner"), policy.get("owner")}
    for p in (previous, policy):
        admins = p.get("admins")
        named.update(admins if isinstance(admins, list) else [])
        named.add(p.get("floor_moderator"))
    for identity in sorted(str(i) for i in named if isinstance(i, str)):
        before, now = role_of(previous, identity), role_of(policy, identity)
        was = previous.get("floor_moderator") == identity
        moderator = policy.get("floor_moderator") == identity
        if before != now or was != moderator:
            data = {
                "identity": identity,
                "from": before,
                "to": now,
                "moderator_from": was,
                "moderator_to": moderator,
                "by": by,
            }
            out.append(("role_changed", data))
    return out


def leaves_seen(
    kept: str,
    members: list[dict[str, Any]],
    pending: list[dict[str, Any]],
    epoch: int,
    now: int,
) -> dict[str, Any]:
    """The ``leave_seen`` record brought up to date: ``first``, when this
    instance first saw each leave, by the leaver's mailbox. A leave whose
    proposal ended with its epoch is kept, since it may be proposed again,
    until its leaf is gone. ``tried``, this instance's last try to commit
    them, counts in its own ``epoch`` only. What can't be read was never
    seen."""
    old: object = None
    with contextlib.suppress(ValueError):
        old = json.loads(kept)
    old = old if isinstance(old, dict) else {}
    before = old.get("first")
    here = {str(m["mailbox_id"]) for m in members}
    # Never later than now: a clock set back must not hold a leave up.
    first = {
        who: min(at, now)
        for who, at in (before.items() if isinstance(before, dict) else ())
        if who in here and type(at) is int
    }
    leaving = {int(m["leaf_index"]) for m in pending}
    for m in members:
        if m["leaf_index"] in leaving:
            first.setdefault(str(m["mailbox_id"]), now)
    seen: dict[str, Any] = {"epoch": epoch, "first": first}
    if type(old.get("tried")) is int and old.get("epoch") == epoch:
        seen["tried"] = min(old["tried"], now)
    return seen


class GroupService:
    """Membership for one :class:`Engine`: member state, commits' events,
    leaves, removals and the owner's hand-over after a SAS mismatch."""

    def __init__(self, engine: Engine) -> None:
        self._engine = engine
        self._wake = asyncio.Event()
        # Between tries of an invite revocation the relay refused for now.
        self._revoke_backoff = Backoff(base=1.0, cap=300.0, rng=engine.options.backoff_rng)

    # -- plumbing -------------------------------------------------------------

    @property
    def _client(self) -> ac.Client:
        return self._engine.client

    def _now(self) -> int:
        return self._engine.now()

    def _kv(self, key: str) -> str:
        return self._engine.store.kv_get(key) or ""

    def wake(self) -> None:
        self._wake.set()

    # -- member state ---------------------------------------------------------

    def refresh(self, group_id: str) -> None:
        """Re-read members, roles, policy and epoch from the core."""
        e = self._engine
        gid = unb64(group_id)
        policy = json.loads(self._client.policy(gid))
        epoch = self._client.epoch(gid)
        # The epoch each instance was first seen in, kept while it stays;
        # by id and mailbox, so a leaf repeating an id never inherits it.
        seen = {
            (str(i["instance_id"]), str(i.get("mailbox_id", ""))): int(i.get("joined_epoch", 0))
            for m in e.store.members(group_id)
            for i in m.instances
        }
        grouped: dict[str, list[dict[str, Any]]] = {}
        for m in self._client.members(gid):
            grouped.setdefault(m["identity"], []).append(
                {
                    "instance_id": m["instance_id_hex"],
                    "mailbox_id": m["mailbox_id"],
                    "leaf_index": m["leaf_index"],
                    "joined_epoch": seen.get(_leaf_key(m), epoch),
                }
            )
        members = {
            identity: (role_of(policy, identity), instances)
            for identity, instances in grouped.items()
        }
        _joined, gone = e.store.set_members(group_id, members)
        before = e.store.group(group_id)
        e.store.update_group(group_id, policy=policy, epoch=epoch)
        if before is not None and before.epoch != epoch:
            e.freshness.entered_epoch(group_id, epoch)
            e.store.kv_delete(no_winner_key(group_id))  # a winner came
        self.member_gone(group_id, gone)

    def member_gone(self, group_id: str, identities: set[str]) -> None:
        """Members no longer in the group: a connection a rule made with one
        has ended, and the human hears why (``left``, unless it ended
        already: a lifetime or a revocation removed it)."""
        events = []
        for identity in identities:
            events += self._engine.rules.connection_ended(group_id, identity, "left")
            # Its pending introductions here are void (ADR-007 Decision 5).
            self._engine.introductions.void_from(group_id, identity)
        self._engine._notify_soon(events)

    def trust_state(self, group_id: str) -> dict[str, Any]:
        """SPEC 10.1. A member a rule connected (``auto``) counts as not
        verified, so ``self`` and ``require_verified`` need nothing new."""
        members = self._engine.store.members(group_id)
        others = [m for m in members if m.identity != self._engine.me]
        verified = sum(1 for m in others if m.verified)
        auto = self._live_auto(group_id)
        return {
            "self": "verified" if others and verified == len(others) else "unverified",
            "verified_members": verified,
            "auto_members": sum(1 for m in others if not m.verified and m.identity in auto),
            "members": len(members),
        }

    def _live_auto(self, group_id: str) -> dict[str, dict[str, Any]]:
        """The members a rule connected, without connections that ended (an
        approval that failed, or that went back to the human)."""
        rows = self._engine.store.auto_connections(group_id)
        return {k: r for k, r in rows.items() if r["ended_at"] is None}

    def trust_of(self, group_id: str, identity: str, verified: bool) -> tuple[str, str | None]:
        """A member's trust state here, and the anchor of the rule that
        connected it, if one did (ADR-007 Decision 2). Only a human's SAS run
        makes it ``verified``, and that changes the state only: the
        connection stays under its rule, so the anchor stays."""
        row = self._live_auto(group_id).get(identity)
        # An open door's connection: its anchor is the human's to know
        # (ADR-007 Decision 6); the agent sees only `auto`.
        anchor = None if row is None or row["anchor"] == "open" else str(row["anchor"])
        if verified:
            return "verified", anchor
        return ("unverified" if row is None else "auto"), anchor

    def update_due(self, group: GroupRow) -> bool:
        """SPEC 3.1: renew this instance's leaf a day, or a drawn number of
        messages (:func:`update_threshold`), after its last commit."""
        threshold = update_threshold(
            group.group_id, group.epoch, self._engine.instance.instance_id_hex
        )
        return (
            self._now() - group.last_own_commit_at >= UPDATE_AFTER_SECS
            or group.msgs_since_commit >= threshold
        )

    def _own_leaf(self, members: list[dict[str, Any]]) -> int | None:
        mailbox = self._engine.mailbox
        return next((int(m["leaf_index"]) for m in members if m["mailbox_id"] == mailbox), None)

    def owner_must_transfer(self, gid: bytes) -> bool:
        """Whether this instance is the owner's last one, counting the
        instances whose leave is pending as gone: it may not propose a leave
        until it hands ownership over (SPEC 9.2)."""
        if json.loads(self._client.policy(gid)).get("owner") != self._engine.me:
            return False
        pending = {int(m["leaf_index"]) for m in self._client.pending_leaves(gid)}
        members = self._client.members(gid)
        own = self._own_leaf(members)
        return not any(
            m["identity"] == self._engine.me
            and int(m["leaf_index"]) != own
            and int(m["leaf_index"]) not in pending
            for m in members
        )

    # -- roles and the policy ---------------------------------------------------

    def _policy(self, gid: bytes) -> dict[str, Any]:
        return dict(json.loads(self._client.policy(gid)))

    def _identities(self, gid: bytes) -> set[str]:
        return {str(m["identity"]) for m in self._client.members(gid)}

    @staticmethod
    def policy_changes_of(fields: dict[str, Any]) -> dict[str, Any]:
        """:func:`policy_changes` (for the engine, which can't import it)."""
        return policy_changes(fields)

    def initial_policy(self, fields: dict[str, Any]) -> bytes:
        """A new group's policy: the SPEC 9.1 defaults with this identity as
        the owner, and the changes ``fields`` ask for (:func:`policy_changes`).
        A new group never starts with ``succession`` (a knock's included): its
        owner turns it on with a commit, which starts a round (SPEC 9.1)."""
        if "succession" in fields:
            msg = "turn succession on after the group is created (group policy)"
            raise DaemonError("bad_request", msg)
        defaults = json.loads(ac.default_group_policy(self._engine.me))
        return canonical(_merged(defaults, policy_changes(fields)))

    def change_policy(self, group_id: str, intent: dict[str, Any]) -> str:
        """Queue the commit of a policy intent (:func:`planned_policy`):
        ``committing``, then ``policy_changed`` or ``commit_failed``; or
        ``unchanged`` when the policy already says so. The core's dry run of
        the change, as it would be made now, refuses one this instance may
        not make with ``not_permitted`` before anything is queued."""
        e = self._engine
        group = e._group_or_raise(group_id)
        gid = unb64(group.group_id)
        current = self._policy(gid)
        new = planned_policy(current, intent, self._identities(gid))
        if new == current:
            return UNCHANGED
        self._dry_run(gid, new)
        e._enqueue("commit", group.group_id, {"intent": intent})
        return "committing"

    def _dry_run(self, gid: bytes, policy: dict[str, Any]) -> None:
        try:
            self._client.check_policy_change(gid, canonical(policy))
        except ac.AgentConnectError as err:
            kind = getattr(err, "kind", "other")
            if kind == "commit_pending":
                # An own commit is under way; the policy passed validation
                # (checked first). The core decides again when this one is built.
                return
            if kind in ("unauthorized", "not_permitted"):
                raise DaemonError("not_permitted", str(err)) from None
            if kind in ("malformed", "unsupported_version"):
                raise DaemonError("bad_request", str(err)) from None
            raise

    def build_policy_commit(self, gid: bytes, intent: dict[str, Any]) -> dict[str, Any]:
        """Build a policy intent's commit against the policy in force now; a
        change it already has fails as :data:`UNCHANGED` (nothing to tell)."""
        current = self._policy(gid)
        if intent["type"] == "drop_roles":
            # One that came back since it departed is new: it doesn't keep
            # the role (only a later grant gives it one again). Both are read
            # from the store: the core may have merged a commit the store
            # hasn't recorded yet, and would show one back that isn't known
            # as returned.
            back = self._returned(b64(gid), set(intent.get("identities") or []))
            present = {m.identity for m in self._engine.store.members(b64(gid))} - back
        else:
            present = self._identities(gid)
        new = planned_policy(current, intent, present)
        if new == current:
            raise DaemonError(UNCHANGED, "the policy already says so")
        return self._client.set_policy(gid, canonical(new))

    def _departed(self, group_id: str) -> dict[str, int]:
        """Identities that held a role when a commit took their last
        instance, each with the epoch that commit started (kv, per group)."""
        raw = json.loads(self._kv(f"departed_roles/{group_id}") or "{}")
        return {str(k): int(v) for k, v in raw.items()} if isinstance(raw, dict) else {}

    def _returned(self, group_id: str, identities: set[str]) -> set[str]:
        """Those of ``identities`` recorded as departed whose every instance
        joined after the departure: they came back."""
        departed = self._departed(group_id)
        out = set()
        for m in self._engine.store.members(group_id):
            since = departed.get(m.identity)
            if (
                m.identity in identities
                and since is not None
                and m.instances
                and all(int(i.get("joined_epoch", 0)) > since for i in m.instances)
            ):
                out.add(m.identity)
        return out

    def set_role(self, group_id: str, identity: str, role: str) -> str:
        """Make a member an admin or a plain member (the owner's role changes
        with :meth:`transfer_to`). Only the owner may, which the core checks."""
        if role not in ROLES:
            raise DaemonError("bad_request", "role must be admin or member")
        gid = unb64(self._engine._group_or_raise(group_id).group_id)
        if identity not in self._identities(gid):
            raise DaemonError("not_found", "no such member")
        current = self._policy(gid)
        if identity == current.get("owner"):
            msg = "that member is the owner: hand ownership over to change its role"
            raise DaemonError("bad_request", msg)
        grant = {"type": "role", "identity": identity, "role": role}
        if (
            role == "admin"
            and identity in self._departed(group_id)
            and identity in _role_holders(current)
        ):
            # It departed and came back, and the cleanup that drops its role
            # hasn't landed: answering "unchanged" would leave the role to
            # that cleanup. Drop the stale role, then grant it: every member
            # reads the second commit as a grant and forgets the departure.
            without = {
                **current,
                "admins": [a for a in current.get("admins") or [] if a != identity],
            }
            self._dry_run(gid, without)
            e = self._engine
            e._enqueue(
                "commit", group_id, {"intent": {"type": "drop_roles", "identities": [identity]}}
            )
            e._enqueue("commit", group_id, {"intent": grant})
            return "committing"
        return self.change_policy(group_id, grant)

    def transfer_to(self, group_id: str, identity: str, *, keep_admin: bool = True) -> str:
        """Hand ownership over to another member (SPEC 9.2); with
        ``keep_admin`` this identity stays an admin. A leave of this
        instance that waits for it goes on once it lands."""
        gid = unb64(self._engine._group_or_raise(group_id).group_id)
        if identity not in self._identities(gid):
            raise DaemonError("not_found", "no such member")
        if identity == self._policy(gid).get("owner"):
            raise DaemonError("bad_request", "that member is the owner already")
        intent = {"type": "owner", "identity": identity, "keep_admin": keep_admin}
        return self.change_policy(group_id, intent)

    def room(self, group_id: str) -> int | None:
        """How many more instances the group's ``max_members`` allows, counting
        leaves already pending as gone and the Adds under way as in; ``None``
        for a group that isn't active."""
        e = self._engine
        group = e.store.group(group_id)
        if group is None or group.status != "active":
            return None
        gid = unb64(group_id)
        members = self._client.members(gid)
        staying = len(members) - len(self._client.pending_leaves(gid))
        limit = int(self._policy(gid).get("max_members", MAX_INSTANCES))
        tier = e.tier_limits(group_id)
        if tier is not None:
            limit = min(limit, tier["max_members"])  # ADR-007 Decision 6: no replicas
        # An Add that merged already counts in the members until its Welcome
        # went out and its approval is done: count it once.
        leaves = {str(m["mailbox_id"]) for m in members}
        adding = [mb for mb in e.store.adding_to(group_id) if mb not in leaves]
        return limit - staying - len(adding)

    def _follow_policy(self, group_id: str, summary: dict[str, Any]) -> None:
        """After a merged commit: close this identity's open invites for the
        group once the policy no longer lets it invite (SPEC 9.2: the core
        would refuse their Adds), and on the owner's first instance queue a
        commit that drops identities the commit removed from ``admins`` and
        ``floor_moderator`` (SPEC 9.2, "Departed roles")."""
        e = self._engine
        gid = unb64(group_id)
        policy = self._policy(gid)
        if not may_invite(policy, e.me):
            self.close_invites(group_id, keep_replica=True)
        group = e.store.group(group_id)
        out_of_sync = group is not None and group.out_of_sync  # its commits can't land
        if not e.config.groups_cleanup_departed_roles or self.leaving(group_id) or out_of_sync:
            return
        self._record_departures(group_id, summary, policy)
        members = self._client.members(gid)
        owner = policy.get("owner")
        owner_leaves = sorted(int(m["leaf_index"]) for m in members if m["identity"] == owner)
        if not owner_leaves or self._own_leaf(members) != owner_leaves[0]:
            return
        present = {str(m["identity"]) for m in members}
        departed = set(self._departed(group_id))
        gone = sorted((departed - present) | self._returned(group_id, departed))
        if gone and not self._drop_queued(group_id, gone):
            LOG.info("departed_roles", group=log.hid(group_id), count=len(gone))
            e._enqueue("commit", group_id, {"intent": {"type": "drop_roles", "identities": gone}})

    def _record_departures(
        self, group_id: str, summary: dict[str, Any], policy: dict[str, Any]
    ) -> None:
        """Keep the departed-role record (:meth:`_departed`) current: an
        identity that held a role and lost its last instance in this commit
        is recorded with the commit's epoch; one that holds no role any
        more, or was granted one again in this commit, is forgotten."""
        e = self._engine
        roles = _role_holders(policy)
        present = self._identities(unb64(group_id))
        removed = {str(m["identity"]) for m in summary.get("removed") or []}
        before = json.loads(summary["previous_policy"]) if summary.get("previous_policy") else None
        granted: set[str] = set()
        if before is not None:
            granted = roles - _role_holders(before)
        record = {
            k: v for k, v in self._departed(group_id).items() if k in roles and k not in granted
        }
        for identity in (removed - present) & roles:
            record[identity] = int(summary["epoch"])
        key = f"departed_roles/{group_id}"
        if record != self._departed(group_id):
            e.store.kv_set(key, json.dumps(record, sort_keys=True) if record else "")

    def _drop_queued(self, group_id: str, gone: list[str]) -> bool:
        """Whether a cleanup that names all of ``gone`` waits to be built.
        One that names others only may find nothing left to drop and end with
        no commit after it, which nothing follows."""
        return any(
            r.kind == "commit"
            and r.group_id == group_id
            and "env" not in r.payload
            and (r.payload.get("intent") or {}).get("type") == "drop_roles"
            and set(gone) <= set(r.payload["intent"].get("identities") or [])
            for r in self._engine.store.outbox()
        )

    def close_invites(self, group_id: str, *, keep_replica: bool = False) -> None:
        """Close this instance's open invites for the group, those the relay
        still registers included, because it may no longer invite or is no
        longer in the group. They are ``revoking``
        at once, so a join request for one is ignored, and the timer revokes
        them at the relay (:meth:`revoke_closed_invites`), so a joiner that
        redeemed one hears it was used instead of waiting. ``keep_replica``
        keeps the replica invites open: adding an instance of one's own
        identity needs no `invite` permission (SPEC 9.2)."""
        e = self._engine
        ids = [
            str(i["invite_id"])
            for i in (*e.store.invites("open"), *e.store.invites("registering"))
            if i["group_id"] == group_id and not (keep_replica and i["replica"])
        ]
        if not ids:
            return
        for invite_id in ids:
            e.store.set_invite_status(invite_id, "revoking")
        LOG.info("invites_closed", group=log.hid(group_id), count=len(ids))
        e._defer(self.wake)

    def _group_gone(self, group_id: str) -> bool:
        group = self._engine.store.group(group_id)
        return group is None or group.status != "active"

    async def revoke_closed_invites(self) -> float | None:
        """Drop the secrets of the invites :meth:`close_invites` closed and
        revoke them at the relay. One the relay refused (while this runtime
        is connected) stays ``revoking``, whatever the reason, unless the
        relay holds no such invite: returns when to try again, after a
        backoff. So does one the relay still registers. The tries end when the
        invite does: it is ``expired`` then. Offline, the reconnect wakes the
        timer. An invite of a group this instance is no longer in goes once the
        relay revoked it, or once it expired (the relay refuses it then anyway)."""
        e = self._engine
        retry = False
        for invite in e.store.invites("revoking"):
            invite_id = str(invite["invite_id"])
            e._forget_secret(f"invite/{invite_id}")
            e._forget_invite_requests(invite_id)
            if invite_id in e._registering:
                retry = True  # the relay may not have it yet: once that ended
                continue
            gone = self._group_gone(str(invite["group_id"]))
            if gone and e.now() >= int(invite["expires_at"]):
                e.store.forget_ended_invite(invite_id)
                continue
            if not e.link.connected:
                continue
            try:
                await e.rest.revoke_invite(invite_id)
            except RelayError as err:
                if err.code != "invite_not_open":  # the relay may still hold it
                    if e.now() >= int(invite["expires_at"]):
                        e.store.set_invite_status(invite_id, "expired")
                    else:
                        LOG.info("invite_revoke_retry", code=err.code)
                        retry = True
                    continue
            e.store.set_invite_status(invite_id, "revoked")
            if gone:
                e.store.forget_ended_invite(invite_id)
        if not retry:
            self._revoke_backoff.reset()
            return None
        return float(self._now() + self._revoke_backoff.next())

    # -- commits --------------------------------------------------------------

    async def after_commit(
        self, group_id: str, summary: dict[str, Any], env: dict[str, Any] | None, own: bool
    ) -> None:
        """Bookkeeping after any merged commit, own or another member's.

        The cached members, roles, policy and epoch are re-read from the core
        first. The events come from the commit's summary (see the module
        docs), so a replay of the same journal entry emits the same ones."""
        e = self._engine
        gid = unb64(group_id)
        ending = self._ending(group_id)
        before = e.forks.others(group_id)
        self.refresh(group_id)
        e.forks.after_commit(group_id, int(summary["epoch"]), own, before)
        if env is not None:
            # Shapes were checked before processing (_envelope_problem).
            hinted = env.get("routing") or {}
            expected = summary["routing"]
            if sorted(hinted.get("add", [])) != sorted(expected["add"]) or sorted(
                hinted.get("remove", [])
            ) != sorted(expected["remove"]):
                await e.emit(
                    group_id,
                    "relay_misbehaviour",
                    reason="routing_mismatch",
                    epoch=summary["epoch"],
                )
            if env.get("epoch") is not None and env["epoch"] + 1 != summary["epoch"]:
                await e.emit(
                    group_id, "relay_misbehaviour", reason="epoch_mismatch", epoch=summary["epoch"]
                )
        if own:
            e.store.update_group(group_id, last_own_commit_at=self._now(), msgs_since_commit=0)
        # A rule's connection ends once the instances it brought in are gone,
        # though the identity stays (the human approved another instance).
        e._notify_soon(e.rules.instances_gone(group_id, summary.get("removed") or []))
        joined: list[str] = []
        for kind, data in membership_events(summary, self._client.members(gid)):
            await e.emit(group_id, kind, **data)
            if kind == "member_joined":
                await e._send_card(group_id, [data["identity"]])
            if kind in ("member_joined", "instance_joined"):
                joined.append(str(data["identity"]))
        if summary.get("policy_changed"):
            current = json.loads(self._client.policy(gid))
            for kind, data in policy_events(summary, current):
                await e.emit(group_id, kind, **data)
        await e.succession.after_commit(group_id, summary)
        await e.floor.after_commit(group_id, summary, joined)
        await e.freshness.after_commit(group_id, summary, joined)
        self._follow_policy(group_id, summary)
        trust = self.trust_state(group_id)
        await e.emit(
            group_id,
            "epoch_changed",
            epoch=summary["epoch"],
            verified=f"{trust['verified_members']} of {trust['members'] - 1} verified",
        )
        # SPEC 11.3: runs of the earlier epoch end. A commit of ours that
        # carried another member's leave is that member's doing.
        committer = str(summary["committer"]["identity"])
        others = [str(m["identity"]) for m in summary.get("left") or [] if m["identity"] != e.me]
        e.sas.on_epoch_changed(group_id, others[0] if committer == e.me and others else committer)
        ended = ending - self._ending(group_id)
        if ended and self._alone_now(group_id, ended):
            # As a sole member's own leave, in this commit's transaction: no
            # rule in what the agent hears.
            await self.gone(group_id, "left", cause=f"alone/{group_id}", confirmed=True)
            self.release(group_id)
            return
        if self.leaving(group_id):
            await self._propose_again(group_id)
        e._defer(self.wake)

    async def _propose_again(self, group_id: str) -> None:
        """After a commit while leaving: the epoch ended this instance's
        proposal, so it proposes again, unless it is now the owner's last
        instance."""
        e = self._engine
        if self.owner_must_transfer(unb64(group_id)):
            await self._blocked(group_id)
            return
        if self._kv(f"leave_blocked/{group_id}"):
            # Unblocked: the timeout counts from this proposal.
            e.store.kv_set(f"leave_blocked/{group_id}", "")
            e.store.kv_set(f"leaving_since/{group_id}", str(self._now()))
        if not self._proposal_queued(group_id):
            # One queued row proposes in whatever epoch it runs in.
            e._enqueue("proposal", group_id, {})

    async def on_removed(
        self, group_id: str, summary: dict[str, Any], *, legacy: bool = False
    ) -> None:
        """A commit removed this instance: a leave if the commit carried its
        own leave proposal, otherwise a removal, as every other member reads
        the same summary. Only a summary replayed from a journal entry an
        older daemon wrote (``legacy``) may predate the core's ``left``, which
        then reads back empty: there, a leaving instance reports a leave."""
        mailbox = self._engine.mailbox
        by = str(summary["committer"]["identity"])
        own_leave = any(m["mailbox_id"] == mailbox for m in summary.get("left") or [])
        if own_leave or (legacy and self.leaving(group_id)):
            await self.gone(group_id, "left", confirmed=True, by=by)
        else:
            await self.gone(group_id, "removed", by=by)

    async def gone(
        self,
        group_id: str,
        kind: str,
        *,
        cause: str | None = None,
        keep_core: bool = False,
        **data: Any,
    ) -> None:
        """This instance is no longer in the group (removed or left).

        The daemon's record goes first and the core's state after it (a
        crash in between is cleaned up by ``Engine._recover``): the other way
        round, a crash would leave an "active" group with no MLS state.
        ``keep_core``: the caller deletes the core's state itself."""
        e = self._engine
        gid = unb64(group_id)
        e.store.update_group(group_id, status=kind)
        await e._drop_group_holds(group_id)
        # Who was in it, kept for a rejoin's check of its inviter (SPEC §9.1).
        roster = sorted(m.identity for m in e.store.members(group_id))
        e.store.kv_set(f"group_roster/{group_id}", json.dumps(roster))
        e.store.delete_group_data(group_id)
        self._end_leave(group_id)
        self.close_invites(group_id)
        await e.emit(group_id, kind, cause=cause, **data)

        def forget_safety() -> None:
            e.safety.forget_group(group_id)

        def forget() -> None:
            forget_safety()
            with contextlib.suppress(ac.AgentConnectError, ac.CoreError):
                self._client.delete_group(gid)

        e._defer(forget_safety if keep_core else forget)

    def release(self, group_id: str) -> None:
        """Queue ``group.delete`` (SPEC §8.3): this instance was the
        group's sole member and has closed it, so the relay deletes it now,
        not at its idle sweep. In the outbox, with the caller's transaction:
        it goes out after a restart too. The relay refuses it while anyone
        else is a member there (``bad_request``)."""
        msg_id = new_msg_id()
        self._engine._enqueue(
            "frame", None, {"frame": group_delete_frame(group_id, msg_id), "msg_id": msg_id}
        )

    async def rejoined(self, group_id: str, meta: dict[str, Any]) -> dict[str, Any]:
        """This instance joined again a group it had a row for: it was removed
        or left (SPEC §9.1: added again), or it was out of sync and rejoined
        with a new invite (§8). The core replaced the old MLS state; here the
        daemon's record of the old membership goes, so none of it carries
        over: members, roles and verification (the new policy and members
        come from the core next, :meth:`refresh`), cards, rule connections,
        the introductions received in it, floor, tasks, SAS state, safety
        overrides and holds, a loop-guard pause, a leave under way, and
        anything queued to send to the old membership, which fails
        (``send_failed``, code ``rejoined``). A mismatch whose ownership
        transfer is still waited for is told first (``sas_mismatch``, not
        confirmed): its end finds nothing left to do. The group's adapter list and
        the inbox stay: the first is the human's, and what arrived while it
        was a member was its own."""
        e = self._engine
        gid = unb64(group_id)
        old = e.store.group(group_id)
        before = {
            "owner": None if old is None else old.policy.get("owner"),
            "members": sorted(m.identity for m in e.store.members(group_id))
            or json.loads(e.store.kv_get(f"group_roster/{group_id}") or "[]"),
        }
        # A mismatch the human reported, its ownership transfer still waited
        # for: they are told now, as its record goes with the old membership.
        mismatch = self._kv(f"sas_mismatch/{group_id}")
        if mismatch:
            await e.emit(group_id, "sas_mismatch", **json.loads(mismatch))
        await e._drop_group_holds(group_id)
        e.store.delete_group_data(group_id)
        e.store.forget_group_introductions(group_id)
        e.store.kv_delete(f"group_roster/{group_id}")
        self._end_leave(group_id)
        self.close_invites(group_id)
        for key in (
            "close_pending",
            "card_held",
            "trigger_from",
            "trigger_hop",
            "trigger_msg",
            "sas_mismatch",
        ):
            e.store.kv_delete(f"{key}/{group_id}")
        e.store.update_group(
            group_id,
            name=meta["name"],
            purpose=meta["purpose"],
            policy={},
            status="active",
            out_of_sync=False,
            out_of_sync_reason=None,
            epoch=self._client.epoch(gid),
            last_own_commit_at=self._now(),
            msgs_since_commit=0,
            hidden=False,
        )
        for row in e.store.outbox():
            if row.group_id == group_id:
                e.store.update_outbox(row.seq, state="failed")
                await e._row_failed(row, "rejoined")
        e.sas.on_epoch_changed(group_id, None)
        e.safety.forget_group(group_id)
        return before

    async def tell_rejoined(self, group_id: str, before: dict[str, Any], inviter_name: str) -> None:
        """After a rejoin, once the group is read again from the core: the
        human hears what changed (``group_rejoined``: who invited, by the
        identity that sent the Welcome and the name it claimed, the owner
        before and after, who joined or went meanwhile) and that every
        member is unverified again, so the short codes are compared anew. A
        member of the group could have given another group its id, its
        creator and its members, and only the humans' comparison tells them
        apart (SPEC §9.1, "Rejoining"). The agent gets ``rejoined``: what it
        knew of the group may not hold any more."""
        e = self._engine
        g = e.store.group(group_id)
        now = sorted(m.identity for m in e.store.members(group_id))
        await e.emit(
            group_id,
            "group_rejoined",
            inviter=e.client.welcome_sender(unb64(group_id)),
            inviter_name=inviter_name,
            owner_before=before["owner"],
            owner_after=None if g is None else g.policy.get("owner"),
            members_added=sorted(set(now) - set(before["members"])),
            members_gone=sorted(set(before["members"]) - set(now)),
            verification="reset",
        )
        await e.emit(group_id, "rejoined")

    # -- leaves ---------------------------------------------------------------

    def leaving(self, group_id: str) -> bool:
        return self._kv(f"leaving/{group_id}") == "1"

    def leave_state(self, group_id: str) -> dict[str, Any] | None:
        """``{since, blocked}`` while this instance is leaving the group."""
        if not self.leaving(group_id):
            return None
        return {
            "since": int(self._kv(f"leaving_since/{group_id}") or "0"),
            "blocked": self._kv(f"leave_blocked/{group_id}") != "",
        }

    def _end_leave(self, group_id: str) -> None:
        store = self._engine.store
        # Absent reads as not leaving: nothing kept once the group's gone.
        for key in ("leaving", "leaving_since", "leave_blocked", "leave_seen"):
            store.kv_delete(f"{key}/{group_id}")

    def recover(self, group: GroupRow) -> None:
        """After a restart: a leave recorded before its start time was kept
        starts its timeout now."""
        if self.leaving(group.group_id) and not self._kv(f"leaving_since/{group.group_id}"):
            self._engine.store.kv_set(f"leaving_since/{group.group_id}", str(self._now()))

    async def leave(self, group_id: str) -> str:
        """Leave the group (SPEC 9.2): a sole member deletes its state; the
        owner's last instance must hand ownership over first; anyone else
        sends ``control.leave`` and its leave proposal, and leaves once a
        member commits it."""
        e = self._engine
        e._group_or_raise(group_id)
        gid = unb64(group_id)
        if len(self._client.members(gid)) == 1:
            # Sole member: delete, recorded with its event and the relay's
            # release in one transaction.
            await self._gone_atomically("leave", group_id, "left", release=True, confirmed=True)
            return "left"
        if self.owner_must_transfer(gid):
            raise DaemonError("forbidden", "transfer ownership before leaving (SPEC 9.2)")
        if self.leaving(group_id):
            return "leaving"
        with e.store.tx():
            e.store.kv_set(f"leaving/{group_id}", "1")
            e.store.kv_set(f"leaving_since/{group_id}", str(self._now()))
            e.store.kv_set(f"leave_blocked/{group_id}", "")
            # SPEC 7.3: a notice right before the proposal; it changes nothing.
            e.send_message(group_id, {}, kind="control.leave", internal=True)
            e._enqueue("proposal", group_id, {})
        self.wake()
        return "leaving"

    async def _gone_atomically(
        self,
        path: str,
        group_id: str,
        kind: str,
        *,
        cause: str | None = None,
        release: bool = False,
        **data: Any,
    ) -> None:
        """:meth:`gone` in one daemon transaction (failpoints ``<path>.in_tx``
        and ``<path>.after_tx``): a crash leaves either the group and its leave
        as they were, or the group gone and its event recorded, which the
        adapter is told of after a restart. ``release``: this instance was
        the group's sole member, so the relay may delete it (:meth:`release`)."""

        async def body() -> str:
            await self.gone(group_id, kind, cause=cause, **data)
            if release:
                self.release(group_id)
            return kind

        await self._engine._apply(path, body)

    async def _blocked(
        self, group_id: str, *, timed_out: bool = False, reason: str = OWNER_MUST_TRANSFER
    ) -> None:
        """Tell the human (once, and once more at the timeout) that this
        leave waits for an ownership transfer."""
        key = f"leave_blocked/{group_id}"
        state, want = self._kv(key), "timeout" if timed_out else "blocked"
        if state in (want, "timeout"):
            return
        self._engine.store.kv_set(key, want)
        LOG.info("leave_blocked", group=log.hid(group_id), timed_out=timed_out)
        since = self._kv(f"leaving_since/{group_id}")
        await self._engine.emit(
            group_id,
            "leave_blocked",
            cause=f"leave_blocked/{since}/{want}",
            reason=reason,
            timed_out=timed_out,
            warning=LEAVE_BLOCKED_WARNING if reason == OWNER_MUST_TRANSFER else OWNER_LEAVE_WARNING,
        )

    async def run_proposal(self, row: OutboxRow, group: GroupRow) -> str:
        """Send this instance's leave proposal (an outbox row)."""
        e = self._engine
        gid = unb64(group.group_id)
        payload = dict(row.payload)
        if "env" in payload and int(payload["env"]["epoch"]) != int(self._client.epoch(gid)):
            payload.pop("env")  # built in an epoch that ended: propose in this one
        if "env" not in payload:
            if not self.leaving(group.group_id):
                return "failed"  # the leave ended meanwhile
            if self.owner_must_transfer(gid):
                await self._blocked(group.group_id)
                return "failed"
            members = self._client.members(gid)
            own = self._own_leaf(members)
            if any(int(m["leaf_index"]) == own for m in self._client.pending_leaves(gid)):
                return "done"  # proposed in this epoch already: once is enough
            try:
                proposal = self._client.propose_leave(gid)
            except ac.AgentConnectError as e_:
                LOG.info("leave_not_possible", reason=str(e_)[:60])
                if self.owner_must_transfer(gid):
                    await self._blocked(group.group_id)
                return "failed"
            payload["env"] = {
                "v": 0,
                "kind": "proposal",
                "group_id": group.group_id,
                "epoch": self._client.epoch(gid),
                "msg_id": new_msg_id(),
                "sender": e.mailbox,
                "ct": b64(proposal),
            }
            e.store.update_outbox(row.seq, payload=payload)
        try:
            await e._request({"t": "send", "env": payload["env"]}, str(payload["env"]["msg_id"]))
        except RelayError as err:
            # A stale proposal: the next commit we process triggers a resend.
            LOG.info("proposal_failed", code=err.code)
            await e.on_group_refused(group.group_id, err.code)
            return "failed"
        return "done"

    async def on_leave_proposed(self, group_id: str, member: dict[str, Any]) -> None:
        """Another member proposed its own removal (inside the journal
        entry's transaction)."""
        e = self._engine
        group = e.store.group(group_id)
        if group is not None:
            # A proposal is only processed in the current epoch (SPEC 7.1).
            await e.forks.heard(group, str(member["mailbox_id"]), group.epoch)
        await e.emit(
            group_id,
            "member_leaving",
            identity=str(member["identity"]),
            instance_id=str(member["instance_id_hex"]),
        )
        self.check_leaves(group_id)
        if self.leaving(group_id) and self.owner_must_transfer(unb64(group_id)):
            # Every owner instance proposed at once and this one, the lowest,
            # stays (SPEC 9.2): its own leave is not pending any more.
            await self._blocked(group_id)
        e._defer(self.wake)

    def _proposal_queued(self, group_id: str) -> bool:
        """Whether a leave proposal for the current epoch waits in the outbox:
        one not built yet (it proposes in whatever epoch it runs in), or built
        in this epoch and being sent. One built in an earlier epoch is for an
        epoch that ended, so it doesn't count."""
        epoch = int(self._client.epoch(unb64(group_id)))
        return any(
            r.kind == "proposal"
            and r.group_id == group_id
            and ("env" not in r.payload or int(r.payload["env"]["epoch"]) == epoch)
            for r in self._engine.store.outbox()
        )

    def _proposals_queued(self, group_id: str) -> bool:
        return any(
            r.kind == "commit"
            and r.group_id == group_id
            and (r.payload.get("intent") or {}).get("type") == "proposals"
            for r in self._engine.store.outbox()
        )

    def check_leaves(self, group_id: str) -> float | None:
        """Commit the group's pending leaves if this instance is the one to:
        the lowest leaf not itself leaving at once, the next one after
        :data:`LEAVE_COMMIT_GRACE_SECS`, and so on, counted from when this
        instance first saw one of them, in whatever epoch. Returns when to
        check again, or ``None``."""
        e = self._engine
        group = e.store.group(group_id)
        if group is None or group.out_of_sync:
            return None  # its commits can't land: a retry would only fail again
        gid = unb64(group_id)
        key = f"leave_seen/{group_id}"
        pending = self._client.pending_leaves(gid)
        text = self._kv(key)
        if not pending and not text:
            return None
        now, epoch = self._now(), int(self._client.epoch(gid))
        members = self._client.members(gid)
        seen = leaves_seen(text or "", members, pending, epoch, now)
        kept = json.dumps(seen) if seen["first"] else ""
        if kept != (text or ""):
            e.store.kv_set(key, kept)
        if not pending:
            return None
        leaving = {int(m["leaf_index"]) for m in pending}
        candidates = sorted(int(m["leaf_index"]) for m in members if m["leaf_index"] not in leaving)
        own = self._own_leaf(members)
        # While its own leave is queued or pending the core refuses its commits.
        # (The owner's kept instance, whose leave was dropped, commits.)
        if (
            own is None
            or own not in candidates
            or (self.leaving(group_id) and not self.owner_must_transfer(gid))
        ):
            return None
        first = [
            seen["first"][str(m["mailbox_id"])]
            for m in members
            if m["leaf_index"] in leaving and str(m["mailbox_id"]) in seen["first"]
        ]
        due = min(first, default=now) + candidates.index(own) * LEAVE_COMMIT_GRACE_SECS
        tried = seen.get("tried")
        if tried is not None:
            due = max(due, tried + LEAVE_COMMIT_GRACE_SECS)
        if now < due:
            return float(due)
        if not self._proposals_queued(group_id):
            e._enqueue("commit", group_id, {"intent": {"type": "proposals"}})
            seen["tried"] = now
            e.store.kv_set(key, json.dumps(seen))
        # Check again later: the commit may lose a race or fail.
        return float(now + LEAVE_COMMIT_GRACE_SECS)

    async def _leave_timeout(self, group: GroupRow) -> float | None:
        """D10: a leave no commit completes ends locally after
        ``groups.leave_timeout_secs``.

        Never for an instance of the owner (in the latest state it knows):
        a sibling's leave, or the commit that made it the owner's only
        instance, may not have reached it, so it keeps its state and reports
        ``leave_blocked`` with ``timed_out``. Anyone else times out only once
        its view is current (``Engine.caught_up``: connected, the reconnect
        drain handled, the journal replayed), and only if it is then still a
        member and still not the owner: a transfer to an instance that slept
        through its deadline reaches it first."""
        e = self._engine
        group_id = group.group_id
        if not self.leaving(group_id):
            return None
        since = int(self._kv(f"leaving_since/{group_id}") or str(self._now()))
        due = since + e.config.groups_leave_timeout_secs
        if self._now() < due:
            return float(due)
        gid = unb64(group_id)
        current = e.caught_up()
        if json.loads(self._client.policy(gid)).get("owner") == e.me:
            reason = OWNER_MUST_TRANSFER if self.owner_must_transfer(gid) else OWNER_INSTANCE
            await self._blocked(group_id, timed_out=True, reason=reason)
            return None
        if not current or self._own_leaf(self._client.members(gid)) is None:
            return None  # catching up wakes the timer
        LOG.info("leave_timed_out", group=log.hid(group_id))
        await self._gone_atomically(
            "leave_timeout", group_id, "left", cause=f"left/{group_id}/{since}", confirmed=False
        )
        return None

    async def step(self) -> float | None:
        """One pass of the timer over the active groups, after revoking the
        invites closed meanwhile; when the next is due."""
        revoke_again = await self.revoke_closed_invites()
        times: list[float] = [] if revoke_again is None else [revoke_again]
        succession = self._engine.succession
        succession.purge()
        expiry = succession.next_expiry()
        if expiry is not None:
            times.append(expiry)
        for group in self._engine.store.groups():
            if group.status != "active" or group.out_of_sync:
                continue  # an out-of-sync view decides nothing
            try:
                due = [
                    self.check_leaves(group.group_id),
                    await self._leave_timeout(group),
                    succession.check(group.group_id),
                ]
            except (ac.AgentConnectError, ac.CoreError) as err:
                LOG.info("group_timer_skipped", reason=type(err).__name__)
                continue
            except Exception as err:  # one group's must not stop the others'
                # A group whose state this daemon can't read keeps its own
                # timer from running, never another group's leave timeouts or
                # successions.
                LOG.warning(
                    "group_timer_failed", group=log.hid(group.group_id), reason=type(err).__name__
                )
                continue
            times.extend(d for d in due if d is not None)
        return min(times) if times else None

    def _ending(self, group_id: str) -> set[str]:
        """The identities whose rule connection in the group is ending: its
        removal queued by a revocation, the kill switch or a lifetime."""
        rows = self._engine.store.auto_connections(group_id)
        return {i for i, c in rows.items() if c["ended_at"] is None and c["ending"] is not None}

    def _alone_now(self, group_id: str, ended: set[str]) -> bool:
        """ADR-007 Decision 8: the commit just merged ended the connections
        of ``ended`` (their removal landed), and that leaves this instance
        alone in a group a rule made (a knock's new group). Nothing else may
        keep it: another leaf (another instance of this identity included),
        a live connection, an invite open or still registering, a join
        request waiting, or a commit or proposal queued (but the removals
        that just ended these connections). Checked in the commit's own
        transaction, never later: a connection that ended long ago doesn't
        close a group the human kept, or rejoined, since."""
        e = self._engine
        group = e.store.group(group_id)
        if (
            group is None
            or group.status != "active"
            or self.leaving(group_id)
            or (group.origin or {}).get("kind") != "knock"
            or len(self._client.members(unb64(group_id))) != 1
        ):
            return False
        if any(c["ended_at"] is None for c in e.store.auto_connections(group_id).values()):
            return False
        invites = [
            *e.store.invites("open"),
            *e.store.invites("registering"),
            *(i for i in map(e.store.invite, e._registering) if i is not None),
        ]
        if any(i["group_id"] == group_id for i in invites):
            return False
        if any(a["group_id"] == group_id for a in e.store.approvals("pending")):
            return False

        def removal(row: OutboxRow) -> bool:
            intent = row.payload.get("intent") or {}
            return (
                row.kind == "commit"
                and intent.get("type") in ("remove", "remove_instances")
                and intent.get("identity") in ended
            )

        return not any(
            r.group_id == group_id and r.kind in ("commit", "proposal") and not removal(r)
            for r in e.store.outbox()
        )

    async def run(self) -> None:
        """The membership timer: pending leaves this instance commits after
        the grace period, and leave timeouts. A pass that fails is logged by
        type and retried after a backoff."""
        e = self._engine
        backoff = Backoff(base=1.0, cap=300.0, rng=e.options.backoff_rng)
        while True:
            self._wake.clear()
            try:
                due = await self.step()
                backoff.reset()
            except Exception as err:
                LOG.warning("group_timer_failed", error=type(err).__name__)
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

    # -- removal --------------------------------------------------------------

    def remove_member(self, group_id: str, identity: str) -> None:
        """Commit the removal of every instance of ``identity`` (SPEC 9.2;
        the core checks this instance's role)."""
        group = self._engine._group_or_raise(group_id)
        self._engine._enqueue(
            "commit", group.group_id, {"intent": {"type": "remove", "identity": identity}}
        )

    def remove_instances(self, group_id: str, identity: str, instance_ids: list[str]) -> None:
        """Commit the removal of some of ``identity``'s instances, such as a
        dead replica (SPEC 9.2). One's own identity's other instances need
        no permission; anyone else's need ``remove``, which the core checks.
        This instance can't remove itself: it leaves."""
        e = self._engine
        group = e._group_or_raise(group_id)
        if not 0 < len(instance_ids) <= MAX_INSTANCES or not all(
            isinstance(i, str) and INSTANCE_ID.match(i) for i in instance_ids
        ):
            msg = f"instances must list 1 to {MAX_INSTANCES} instance ids (16 hex characters)"
            raise DaemonError("bad_request", msg)
        member = next((m for m in e.store.members(group_id) if m.identity == identity), None)
        if member is None:
            raise DaemonError("not_found", "no such member")
        known = {str(i["instance_id"]) for i in member.instances}
        if not set(instance_ids) <= known:
            raise DaemonError("not_found", "no such instance of this member")
        if e.instance.instance_id_hex in instance_ids:
            raise DaemonError("bad_request", "this instance can't remove itself: leave instead")
        e._enqueue(
            "commit",
            group.group_id,
            {
                "intent": {
                    "type": "remove_instances",
                    "identity": identity,
                    "instances": sorted(set(instance_ids)),
                }
            },
        )

    # -- SAS mismatch (SPEC 11) -------------------------------------------------

    async def sas_mismatch(self, group_id: str, run: str | None = None) -> str:
        """**Human-only.** The human compared the code of a SAS run and the
        codes differ, or took the mismatch action of a run that never paired
        or of the stop (SPEC 11.5): the group view may be forked. Always
        accepted, whatever happened since. Leave at once and raise
        ``sas_mismatch``.

        * The owner's last instance records the mismatch first: the group is
          ``left`` and out of sync, so nothing passes in either direction,
          and only its core state stays. Then it makes a best-effort
          ownership transfer (SPEC 9.2): a policy commit naming the
          lowest-index admin, or else the lowest-index other member, sent and
          awaited for at most ``TRANSFER_TIMEOUT_SECS``. If the relay
          confirms it, this instance is now a plain member and proposes its
          own removal. A stop or a crash during the wait undoes nothing:
          :meth:`finish_mismatch` runs then, or at the next start.
        * Anyone else sends a leave proposal when one is allowed.
        * A sole member just deletes.

        The local group state is deleted in every case, since nothing more
        from this view can be trusted."""
        e = self._engine
        group = e._group_or_raise(group_id)
        current = e._core_epoch(unb64(group_id))
        last_owner = self._is_last_owner_instance(group)
        new_owner = self._next_owner(group) if last_owner else None

        async def body() -> str:
            if new_owner is None:
                self._propose_own_leave(group_id)
            # And nothing it received before that the agent hasn't got yet.
            e.drop_waiting(group_id, "sas_mismatch")
            await self.gone(group_id, "left", keep_core=new_owner is not None, confirmed=False)
            e.store.update_group(group_id, out_of_sync=True, out_of_sync_reason="sas_mismatch")
            data: dict[str, Any] = {"epoch": current}
            if run is not None:
                data["run"] = run
            if new_owner is None:
                await e.emit(group_id, "sas_mismatch", **data)
            else:
                data["transfer"] = {"new_owner": new_owner, "confirmed": False}
                e.store.kv_set(f"sas_mismatch/{group_id}", json.dumps(data))
            return "left"

        await e._apply("sas_mismatch", body)
        if new_owner is None:
            return "left"
        confirmed = False
        try:
            confirmed = await self.transfer_ownership(group, new_owner)
        finally:
            # Also when the caller is cancelled: the leave doesn't wait for
            # a restart then.
            try:
                await self.finish_mismatch(group_id, confirmed=confirmed)
            except Exception as err:
                LOG.warning("sas_mismatch_unfinished", error=type(err).__name__)
        return "left"

    async def finish_mismatch(self, group_id: str, *, confirmed: bool) -> None:
        """End a mismatch recorded before its ownership transfer: propose
        this instance's leave if the transfer landed (``confirmed``), raise
        ``sas_mismatch`` and delete the core's state. Nothing if it was
        ended already, or the group was joined again meanwhile
        (:meth:`rejoined` told the human then). A rejoin the core made and
        nothing recorded yet keeps its state: the replay of the core's
        journal records it."""
        e = self._engine

        async def body() -> str:
            kept = self._kv(f"sas_mismatch/{group_id}")
            if not kept:
                return "none"
            data = json.loads(kept)
            data["transfer"]["confirmed"] = confirmed
            again = e.joined_again(group_id)
            if confirmed and not again:
                self._propose_own_leave(group_id)
            e.store.kv_delete(f"sas_mismatch/{group_id}")
            await e.emit(group_id, "sas_mismatch", **data)

            def forget() -> None:
                with contextlib.suppress(ac.AgentConnectError, ac.CoreError):
                    self._client.delete_group(unb64(group_id))

            if not again:
                e._defer(forget)
            return "left"

        await e._apply("sas_mismatch_end", body)

    async def finish_mismatches(self) -> None:
        """At start: end the mismatches a crash cut off. Whether their
        ownership transfer landed isn't known, so it counts as not
        confirmed."""
        for group in self._engine.store.groups():
            if group.status == "active":
                continue
            try:
                await self.finish_mismatch(group.group_id, confirmed=False)
            except Exception as err:
                LOG.warning("sas_mismatch_unfinished", error=type(err).__name__)

    def _is_last_owner_instance(self, group: GroupRow) -> bool:
        me = self._engine.me
        if group.policy.get("owner") != me:
            return False
        mine = [m for m in self._client.members(unb64(group.group_id)) if m["identity"] == me]
        return len(mine) == 1

    def _next_owner(self, group: GroupRow) -> str | None:
        """The lowest-index admin, else the lowest-index other member."""
        me = self._engine.me
        members = sorted(
            (m for m in self._client.members(unb64(group.group_id)) if m["identity"] != me),
            key=lambda m: m["leaf_index"],
        )
        admins = set(group.policy.get("admins", []))
        for m in members:
            if m["identity"] in admins:
                return str(m["identity"])
        return str(members[0]["identity"]) if members else None

    async def transfer_ownership(self, group: GroupRow, new_owner: str) -> bool:
        """Commit ``owner = new_owner`` and wait (bounded) for the relay:
        whether it landed. The caller deletes the group's core state after
        it, and an unconfirmed commit with it."""
        e = self._engine
        gid = unb64(group.group_id)
        try:
            policy = {**json.loads(self._client.policy(gid)), "owner": new_owner}
            policy["admins"] = [a for a in policy.get("admins", []) if a != new_owner]
            out = self._client.set_policy(gid, canonical(policy))
        except (ac.AgentConnectError, ac.CoreError, TypeError, ValueError) as err:
            LOG.info("ownership_transfer_not_built", reason=type(err).__name__)
            return False
        env = {
            "v": 0,
            "kind": "commit",
            "group_id": group.group_id,
            "epoch": out["epoch"],
            "msg_id": out["msg_id"],
            "sender": e.mailbox,
            "routing": out["routing"],
            "ct": b64(out["commit"]),
        }
        send = asyncio.ensure_future(e._request({"t": "send", "env": env}, out["msg_id"]))
        timer = asyncio.ensure_future(e._sleep(TRANSFER_TIMEOUT_SECS))
        try:
            await asyncio.wait({send, timer}, return_when=asyncio.FIRST_COMPLETED)
        except BaseException:
            await cancel_and_wait(send, timer, ignore=(Exception,))
            raise
        timer.cancel()
        if send.done() and not send.cancelled() and send.exception() is None:
            # Accepted; the fan-out echo may already have merged it.
            with contextlib.suppress(ac.AgentConnectError, ac.CoreError):
                self._client.confirm_pending_commit(gid, str(out["msg_id"]))
        try:
            confirmed = json.loads(self._client.policy(gid)).get("owner") == new_owner
        except (ac.AgentConnectError, ac.CoreError, ValueError):
            confirmed = False
        # Stops the send if it is still waiting; a cancellation of this task
        # meanwhile propagates.
        await cancel_and_wait(send, timer, ignore=(Exception,))
        LOG.info("ownership_transfer", confirmed=confirmed)
        return bool(confirmed)

    def _propose_own_leave(self, group_id: str) -> None:
        """Queue a self-Remove proposal when SPEC 9.2 allows one."""
        e = self._engine
        gid = unb64(group_id)
        try:
            # The envelope's epoch is what the relay and the members check
            # the proposal against: no proposal, rather than one at 0, when
            # it can't be read. Read first, so the core makes none unsent.
            epoch = int(self._client.epoch(gid))
            proposal = self._client.propose_leave(gid)
        except (ac.AgentConnectError, ac.CoreError) as err:
            LOG.info("sas_mismatch_no_proposal", reason=str(err)[:60])
            return
        msg_id = new_msg_id()
        env = {
            "v": 0,
            "kind": "proposal",
            "group_id": group_id,
            "epoch": epoch,
            "msg_id": msg_id,
            "sender": e.mailbox,
            "ct": b64(proposal),
        }
        e._enqueue("frame", None, {"frame": {"t": "send", "env": env}, "msg_id": msg_id})

    # -- the view -------------------------------------------------------------

    @staticmethod
    def _since_verified(member: MemberRow) -> list[str] | None:
        """The member's instances that joined after the human verified it
        (SPEC 11: the flag stays, and the view shows them as new). ``None``
        (unknown) for a member verified by a daemon that didn't record the
        epoch: verifying it again tells."""
        if not member.verified:
            return []
        if member.verified_epoch is None:
            return None
        return sorted(
            str(i["instance_id"])
            for i in member.instances
            if int(i.get("joined_epoch", 0)) > member.verified_epoch
        )

    def group_info(self, group_id: str) -> dict[str, Any]:
        e = self._engine
        group = e.store.group(group_id)
        if group is None:
            # The words the agent gets for a group hidden from it, so the two
            # can't be told apart (SR-32).
            raise DaemonError("not_found", "no such active group")
        policy = group.policy
        guard = policy.get("loop_guard")
        pending: list[dict[str, Any]] = []
        if group.status == "active":
            pending = [
                {"identity": str(m["identity"]), "instance_id": str(m["instance_id_hex"])}
                for m in self._client.pending_leaves(unb64(group_id))
            ]
        info: dict[str, Any] = {
            "group_id": group.group_id,
            "name": group.name,
            "purpose": group.purpose,
            "status": group.status,
            "epoch": group.epoch,
            "policy": group.policy,
            "out_of_sync": group.out_of_sync,
            "out_of_sync_reason": group.out_of_sync_reason,
            "stale": self._engine.freshness.is_stale(group),
            "adapters": group.adapters,
            "delivers_to": self._engine.adapter_names(group_id),
            "delivery_held": self._engine.unavailable(group_id) is not None,
            "trust_state": self.trust_state(group_id),
            "leaving": self.leave_state(group_id),
            "policy_summary": {
                "invite": policy.get("invite"),
                "remove": policy.get("remove"),
                "max_members": policy.get("max_members"),
                "max_agent_turns": guard.get("max_agent_turns")
                if isinstance(guard, dict)
                else None,
                "freshness": policy.get("freshness"),
            },
            "floor": e.floor.view(group_id, policy, group.status == "active"),
            "pending_leaves": pending,
            "members": [
                {
                    "identity": m.identity,
                    "fingerprint": ac.fingerprint(ac_identity_key(m.identity)),
                    "display_name": m.display_name,
                    "display_name_verified": False,
                    "role": m.role,
                    "verified": m.verified,
                    "trust": self.trust_of(group_id, m.identity, m.verified)[0],
                    "anchor": self.trust_of(group_id, m.identity, m.verified)[1],
                    "instances": [
                        {
                            **i,
                            "joined_epoch": int(i.get("joined_epoch", 0)),
                            "self": i.get("mailbox_id") == e.mailbox,
                        }
                        for i in m.instances
                    ],
                    "instances_since_verified": self._since_verified(m),
                    "self": m.identity == e.me,
                }
                for m in e.store.members(group_id)
            ],
            # SPEC 10.1: peer-supplied, so framed as untrusted.
            "agent_cards": {
                identity: {"untrusted": True, "card": card}
                for identity, card in e.store.cards(group_id).items()
            },
        }
        e._knock_origin(group_id, info)
        return info
