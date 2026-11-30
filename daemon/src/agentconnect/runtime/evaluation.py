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

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from agentconnect.runtime.trust import KIND_ORDER, KINDS, Anchor, Request

if TYPE_CHECKING:
    from agentconnect.store import Store


@dataclass(frozen=True)
class Approval:
    """A rule approved the request: its name and the anchor the agent sees."""

    rule: str
    anchor: str


#: No rule approved, and the request waits for the human.
HUMAN = None


def _order(rule: dict[str, Any]) -> tuple[int, str]:
    kind = str(rule["kind"])
    rank = KIND_ORDER.index(kind) if kind in KIND_ORDER else len(KIND_ORDER)
    return rank, str(rule["name"])


def evaluate(store: Store, request: Request, *, active: bool) -> Approval | None:
    """The rule that approves ``request``, or ``None`` for the human.

    ``active`` is whether rules count in this runtime (the separate-OS-user
    mode with a config file root owns): without it nothing is evaluated.
    """
    if not active:
        return HUMAN
    for rule in sorted(store.trust_rules(), key=_order):
        if not rule["enabled"]:
            continue
        spec = KINDS.get(str(rule["kind"]))
        if spec is None or spec.match is None:
            continue
        found = spec.match(rule["fields"], request)
        if found is Anchor.UNPROVEN:
            return HUMAN
        if found is not Anchor.HOLDS:
            continue
        if store.live_auto_connection(str(rule["name"]), request.identity):
            continue
        return Approval(str(rule["name"]), spec.anchor or str(rule["kind"]))
    return HUMAN


def still_approves(store: Store, rule: str, *, active: bool) -> bool:
    """Whether the rule behind an automatic approval still stands: read again
    before the group is shown to the agent (Decision 1)."""
    row = store.trust_rule(rule)
    return active and row is not None and bool(row["enabled"])
