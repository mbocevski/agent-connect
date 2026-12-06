"""Whether a standing rule approves a connection request (ADR-007 Decision 1).

This is the one place that decides an automatic approval. It reads the rules
from the database and nothing else: no config key, policy verdict, hook result,
API route, SDK call or tool reaches it with a different answer.

It runs after the SPEC 6.6.3 checks 1 to 7 and the replay ledger, in the
transaction that records the request, and only where rules count at all
(:attr:`agentconnect.runtime.trust.RuleService.active`). Rules are tried in
:data:`~agentconnect.runtime.trust.KIND_ORDER`. A rule matches when it is
enabled, its kind is registered, its anchor holds, and the identity has no live
connection it made. The first match approves. An anchor check that can't prove
its anchor ends the evaluation: the request goes to the human, and no later rule
is tried, so a failed check never falls through to a wider one.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from agentconnect.runtime.trust import (
    DAILY_CONNECTIONS_CEILING,
    KIND_ORDER,
    KINDS,
    Anchor,
    Request,
    rule_hash,
)

if TYPE_CHECKING:
    from agentconnect.store import Store


@dataclass(frozen=True)
class Approval:
    """A rule approved the request: its name, the anchor the agent sees, and
    a hash of the rule's content when it decided (:func:`still_approves`)."""

    rule: str
    anchor: str
    hash: str


#: No rule approved, and the request waits for the human.
HUMAN = None
#: kv key: until when a relay ``quota_exceeded`` holds every rule at a cap.
RELAY_QUOTA_KEY = "rules/relay_quota_until"
#: How long a relay ``quota_exceeded`` on an automatic approval holds them.
RELAY_QUOTA_SECS = 3600
HOUR, DAY = 3600, 86_400
#: The rolling window of each cap that has one; ``open_at_once`` is told about
#: at most once an hour too.
CAP_WINDOWS = {
    "new_per_hour": HOUR,
    "new_per_day": DAY,
    "open_at_once": HOUR,
    "relay_quota": RELAY_QUOTA_SECS,
    "daily_ceiling": DAY,
    # An open rule's one new connection per identity a day (Decision 7).
    "per_identity": DAY,
}


@dataclass(frozen=True)
class Decision:
    """What the rules decided for one request (ADR-007 Decisions 1 and 7).

    ``approval``: the rule that approves it, if one does. Otherwise the
    request waits for the human, unless ``drop``: a knock whose only match
    was an ``open`` rule at a cap is dropped, so a flood can't fill the
    human's queue. ``capped``: the rules that matched but were at a cap, and
    which cap, for the human's ``rule_cap_reached``."""

    approval: Approval | None = None
    drop: bool = False
    capped: list[tuple[str, str]] = field(default_factory=list)
    #: A rule's check isn't done yet (an owner domain's fetch is due): the
    #: request waits for it, neither approved nor the human's yet.
    pending: bool = False


def _order(rule: dict[str, Any]) -> tuple[int, str]:
    kind = str(rule["kind"])
    rank = KIND_ORDER.index(kind) if kind in KIND_ORDER else len(KIND_ORDER)
    return rank, str(rule["name"])


def _cap_reached(store: Store, rule: dict[str, Any], now: int) -> str | None:
    """The first cap ``rule`` is at, or ``None`` with room. Windows are
    rolling, over the stored uses (Decision 7)."""
    name, caps = str(rule["name"]), rule["caps"]
    held = store.kv_get(RELAY_QUOTA_KEY)
    if held is not None and now < int(held):
        return "relay_quota"
    # Every rule's approvals in the day, removed rules' included: no rule
    # disabled, removed or made anew gets the ceiling back (Decision 7).
    if store.all_rule_uses_since(now - DAY) >= DAILY_CONNECTIONS_CEILING:
        return "daily_ceiling"
    for cap in ("new_per_hour", "new_per_day"):
        if store.rule_uses_since(name, now - CAP_WINDOWS[cap]) >= int(caps[cap]):
            return cap
    if store.live_auto_connections(name) >= int(caps["open_at_once"]):
        return "open_at_once"
    return None


def decide(
    store: Store, request: Request, *, active: bool, now: int, restricted: bool = False
) -> Decision:
    """What the rules decide for ``request`` at ``now``.

    ``active`` is whether rules count in this runtime (the separate-OS-user
    mode with a config file root owns): without it nothing is evaluated. A
    rule at a cap is passed over, and the next one tried. A rule with the
    restricted profile counts only with a restricted tier to connect into
    (``restricted``), and for a knock only: an invite's group isn't the tier's.
    An open rule connects one identity once a day at most.
    """
    if not active:
        return Decision()
    capped: list[tuple[str, str]] = []
    # A rule other than `open` matched, whether or not it could approve: the
    # request then waits for the human, never dropped (Decision 7).
    trusted = False
    # The identity already has a connection a rule made in this group (under
    # any rule): another one there is the human's to approve, never a second
    # rule's (fail closed: it would replace the first's hold and end).
    connected = request.group_id is not None and store.open_auto_connection(
        request.group_id, request.identity
    )
    for rule in sorted(store.trust_rules(), key=_order):
        if not rule["enabled"]:
            continue
        if rule["profile"] == "restricted" and (not restricted or request.via != "knock"):
            continue
        spec = KINDS.get(str(rule["kind"]))
        if spec is None or spec.match is None:
            continue
        found = spec.match(rule["fields"], request)
        if found is Anchor.UNPROVEN:
            return Decision(capped=capped)
        if found is Anchor.PENDING:
            # The check runs first; then the rules decide again (ADR-007
            # Decision 3). No later rule is tried meanwhile.
            return Decision(capped=capped, pending=True)
        if found is not Anchor.HOLDS:
            continue
        trusted = trusted or rule["kind"] != "open"
        if connected or store.live_auto_connection(str(rule["name"]), request.identity):
            continue
        cap = _cap_reached(store, rule, now)
        if (
            cap is None
            and rule["kind"] == "open"
            and store.open_identity_seen(str(rule["name"]), request.identity, now - DAY)
        ):
            cap = "per_identity"  # one new connection per identity a day (Decision 7)
        if cap is not None:
            capped.append((str(rule["name"]), cap))
            continue
        approval = Approval(
            str(rule["name"]), spec.anchor or str(rule["kind"]), str(rule_hash(rule))
        )
        return Decision(approval=approval, capped=capped)
    drop = bool(capped) and not trusted and request.via == "knock"
    return Decision(drop=drop, capped=capped)


def evaluate(store: Store, request: Request, *, active: bool, now: int) -> Approval | None:
    """The rule that approves ``request``, or ``None`` (:func:`decide`)."""
    return decide(store, request, active=active, now=now).approval


def still_approves(  # noqa: PLR0913
    store: Store,
    request: Request,
    rule: str,
    digest: str,
    *,
    active: bool,
    restricted: bool = False,
) -> bool:
    """Whether the rule behind an automatic approval still approves
    ``request``: read again before the approval is carried out and before
    the group is shown to the agent (Decision 1). The rule must be the one
    that decided, unchanged (``digest``, its content hash then): a rule
    disabled or narrowed since stops the approval. A rule removed has
    already ended its approvals in flight, at removal
    (:meth:`RuleService.remove`), so one made again under its name with the
    same content and hash doesn't revive them. And its anchor must still
    hold for the request."""
    row = store.trust_rule(rule) if active else None
    if row is None or not row["enabled"] or rule_hash(row) != digest:
        return False
    if row["profile"] == "restricted" and (not restricted or request.via != "knock"):
        return False
    spec = KINDS.get(str(row["kind"]))
    if spec is None or spec.match is None:
        return False
    return spec.match(row["fields"], request) is Anchor.HOLDS
