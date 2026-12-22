"""Standing rules: a person's decision, made once, that this daemon may approve
matching connections on its own (ADR-007).

A rule is a row in the encrypted daemon database, read and changed only through
the human token's routes. Creating, widening or enabling one is refused outside
the separate-OS-user mode, whoever asks: on a same-user install the agent can
read the human token, so a rule would turn one injection into a standing
connection. The mode counts only as the start-up check found it, and only with
a config file root owns: the daemon's own user could otherwise write
``isolation.enabled`` itself. Narrowing works everywhere.

A change goes through a preview, whose hash covers what the rule is now and what
it would become, so the human commits what they saw. Every change raises
``rule_changed`` and writes an audit row.

:data:`KINDS` stays empty until an anchor is built: a rule of a kind nothing
evaluates would do nothing, silently.
"""

from __future__ import annotations

import dataclasses
import enum
import hashlib
import json
import re
import unicodedata
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import asdict, dataclass
from typing import TYPE_CHECKING, Any

import agentconnect_core as ac
from agentconnect import log
from agentconnect.isolation import PeerGate
from agentconnect.rule_kinds import DEFAULT_CAPS, Caps
from agentconnect.runtime.errors import ApiError
from agentconnect.runtime.tier import restricted_limits
from agentconnect.store import auto_instances

if TYPE_CHECKING:
    from agentconnect.runtime.engine import Engine

LOG = log.get("agentconnect.rules")

#: Rules together may approve this many new connections a day, below the relay's
#: 100 groups per mailbox (SPEC 8.3), so the human's own approvals still get groups.
DAILY_CONNECTIONS_CEILING = 80
MAX_PURPOSE_CHARS = 500
NAME = re.compile(r"[a-z0-9-]{1,32}")
PROFILES = frozenset({"standard", "restricted"})
CAP_LIMITS = ("new_per_hour", "new_per_day", "open_at_once")
RULE_FIELDS = frozenset({"kind", "caps", "profile", "purpose", "fields"})
NOT_ONE_LINE = frozenset({"Cc", "Cf", "Zl", "Zp", "Co", "Cs", "Cn"})
HOW = "`agentconnect trust rule`, with the human token"


#: The most any rule may set: no setting goes past these.
CEILINGS = Caps(
    new_per_hour=DAILY_CONNECTIONS_CEILING,
    new_per_day=DAILY_CONNECTIONS_CEILING,
    open_at_once=256,
    lifetime_secs=None,
)


class Anchor(enum.Enum):
    """What a kind's anchor check found for one request (ADR-007 Decision 1)."""

    #: The anchor holds: the rule may approve.
    HOLDS = "holds"
    #: The rule doesn't cover this request: try the next one.
    NOT_COVERED = "not_covered"
    #: The check couldn't prove the anchor (a fetch failed or didn't vouch):
    #: the request goes to the human and no later rule is tried.
    UNPROVEN = "unproven"
    #: The check isn't done yet (a fetch is due): the request waits for it,
    #: and no later rule is tried meanwhile.
    PENDING = "pending"


@dataclass(frozen=True)
class Introduced:
    """An unused, unexpired introduction of a request's identity (ADR-007
    Decision 5), with what holds of its introducer now: ``verified`` in the
    introduction's group, and ``eligible``: still a member of that group of
    two, under no revoke of the human's, and not itself connected by an
    introduction or an open door."""

    intro_id: str
    introducer: str
    origin: str  # "human" or "agent"
    verified: bool
    eligible: bool


@dataclass(frozen=True)
class Request:
    """A connection request, as the anchor checks see it: a knock on a
    listing's door, or a JoinRequest on an invite. Only verified facts."""

    via: str  # "knock" or "join"
    identity: str
    directory: str | None = None
    name: str | None = None
    invite_id: str | None = None
    # A join's group: one where the identity already has a connection a
    # rule made goes to the human (connections are one per group and
    # identity).
    group_id: str | None = None
    # A join on an invite the human made with `--pinned-only`: only then
    # may the `pinned` kind approve a join (ADR-007 Decision 4).
    pinned_only: bool = False
    # A knock's signed owner_domain claim (SPEC 6.6.2), and what checking it
    # found: a fetch result for the identity in this listing, or None before a fetch.
    owner_domain: str | None = None
    owner_check: str | None = None
    # A join on an invite made with `--pinned-only --or-introduced`: only
    # then may the `introductions` kind approve a join (Decision 5).
    or_introduced: bool = False
    # The unused introductions of this identity (Decision 5).
    introductions: tuple[Introduced, ...] = ()


@dataclass(frozen=True)
class KindSpec:
    """One kind of rule: an anchor registers this when it is built.

    ``validate`` returns the kind's clean fields, or raises ``ValueError``.
    ``narrows(old, new)`` says whether ``new`` lets in nothing ``old`` didn't.
    ``match(fields, request)`` is the anchor check, reading nothing but its
    arguments; ``anchor`` is what the agent is told of a connection it made
    (Decision 2). A kind with no ``match`` approves nothing."""

    name: str
    default_caps: Caps
    validate: Callable[[dict[str, Any]], dict[str, Any]]
    narrows: Callable[[dict[str, Any], dict[str, Any]], bool]
    ceilings: Caps = CEILINGS
    anchor: str = ""
    match: Callable[[Mapping[str, Any], Request], Anchor] | None = None


#: Recorded events, and entries of the human's list (``list`` is a method of
#: :class:`RuleService`, so its annotations can't name it).
EventList = list[Any]
EntryList = list[dict[str, Any]]


def ac_identity_key(identity: str) -> bytes:
    from agentconnect.runtime.engine import ac_identity_key as key  # noqa: PLC0415 - import cycle

    return key(identity)


def _fingerprint(identity: str) -> str:
    return str(ac.fingerprint(ac_identity_key(identity)))


#: At most this many pins (ADR-007 Decision 4), and this long a label.
MAX_PINS = 256
MAX_PIN_LABEL_CHARS = 64
IDENTITY = re.compile(r"ac:v0:[A-Za-z0-9_-]{43}")
FINGERPRINT_HEX = re.compile(r"[0-9a-f]{32}")


def _pin_key(entry: Mapping[str, Any]) -> tuple[str, str]:
    """What a pin admits: an identity, or a fingerprint (its canonical form)."""
    if "identity" in entry:
        return "identity", str(entry["identity"])
    return "fingerprint", str(entry["fingerprint"])


def _pin(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict) or set(raw) - {"identity", "fingerprint", "label"}:
        raise ValueError("a pin has an identity or a fingerprint, and an optional label")
    if ("identity" in raw) == ("fingerprint" in raw):
        raise ValueError("a pin has exactly one of identity and fingerprint")
    label = raw.get("label")
    if label is not None and (
        not isinstance(label, str) or len(label) > MAX_PIN_LABEL_CHARS or not _one_line(label)
    ):
        raise ValueError(f"a label is one line of at most {MAX_PIN_LABEL_CHARS} characters")
    if "identity" in raw:
        identity = raw["identity"]
        # 43 base64url characters are the 32 bytes of an `IK` (SPEC 2).
        if not isinstance(identity, str) or not IDENTITY.fullmatch(identity):
            raise ValueError("an identity is ac:v0: and its key, as agentconnect status prints")
        return {"identity": identity, "label": label}
    fingerprint = raw["fingerprint"]
    flat = fingerprint.replace(" ", "").lower() if isinstance(fingerprint, str) else ""
    if not FINGERPRINT_HEX.fullmatch(flat):
        raise ValueError("a fingerprint is 32 hex characters, as agentconnect status prints")
    canonical = " ".join(flat[i : i + 4] for i in range(0, 32, 4))
    return {"fingerprint": canonical, "label": label}


def _pins(fields: dict[str, Any]) -> dict[str, Any]:
    if set(fields) != {"entries"} or not isinstance(fields["entries"], list):
        raise ValueError("fields must be exactly entries, a list of pins")
    raw = fields["entries"]
    if not 0 < len(raw) <= MAX_PINS:
        raise ValueError(f"a pin list holds 1 to {MAX_PINS} pins")
    entries = [_pin(e) for e in raw]
    keys: set[tuple[str, str]] = set()
    for entry in entries:
        key = _pin_key(entry)
        # An identity and its fingerprint are the same pin twice.
        same = ("fingerprint", _fingerprint(key[1])) if key[0] == "identity" else None
        if key in keys or same in keys:
            raise ValueError("each identity is pinned once")
        keys.add(key)
        if same is not None:
            keys.add(same)
    return {"entries": entries}


def _fewer_pins(old: dict[str, Any], new: dict[str, Any]) -> bool:
    """Only dropping pins narrows; a label is the human's note and admits nothing."""
    return {_pin_key(e) for e in new["entries"]} <= {_pin_key(e) for e in old["entries"]}


def _pinned(fields: Mapping[str, Any], request: Request) -> Anchor:
    """A knock, or a join on a `--pinned-only` invite, from a pinned identity.
    The identity is the one the request's `sig` and instance certificate
    authenticated."""
    if request.via == "join" and not request.pinned_only:
        return Anchor.NOT_COVERED
    keys = {_pin_key(e) for e in fields["entries"]}
    if ("identity", request.identity) in keys:
        return Anchor.HOLDS
    if any(k[0] == "fingerprint" for k in keys) and (
        ("fingerprint", _fingerprint(request.identity)) in keys
    ):
        return Anchor.HOLDS
    return Anchor.NOT_COVERED


#: ADR-007 Decision 4: exact identities, one rule per daemon named `pinned`.
PINNED = KindSpec(
    name="pinned",
    default_caps=DEFAULT_CAPS["pinned"],
    validate=_pins,
    narrows=_fewer_pins,
    anchor="pinned",
    match=_pinned,
)

#: Kinds of which a daemon has one rule, under the kind's own name.


#: At most this many domains in an owner-domain rule (ADR-007 Decision 3).
MAX_OWNER_DOMAINS = 16
ON_REVOKE = ("remove", "leave")


def _is_owner_domain(domain: Any) -> bool:
    """The §13.1.1 form: the core refuses to build a file URL otherwise."""
    if not isinstance(domain, str):
        return False
    try:
        ac.owner_file_url(domain)
    except ac.AgentConnectError:
        return False
    return True


def _domains(fields: dict[str, Any]) -> dict[str, Any]:
    if set(fields) - {"domains", "on_revoke"} or "domains" not in fields:
        raise ValueError("fields must be domains, and optionally on_revoke")
    domains = fields["domains"]
    if not isinstance(domains, list) or not 0 < len(domains) <= MAX_OWNER_DOMAINS:
        raise ValueError(f"domains is a list of 1 to {MAX_OWNER_DOMAINS} owner domains")
    if not all(_is_owner_domain(d) for d in domains):
        raise ValueError(
            "a domain is an exact owner domain: lower case, no wildcard or dot at the end"
        )
    if len(set(domains)) != len(domains):
        raise ValueError("each domain is listed once")
    on_revoke = fields.get("on_revoke", "remove")
    if on_revoke not in ON_REVOKE:
        raise ValueError("on_revoke is remove or leave")
    return {"domains": list(domains), "on_revoke": on_revoke}


def _fewer_domains(old: dict[str, Any], new: dict[str, Any]) -> bool:
    """Dropping domains narrows, and so does `remove` in place of `leave`."""
    fewer = set(new["domains"]) <= set(old["domains"])
    return fewer and new["on_revoke"] in (old["on_revoke"], "remove")


def _vouched(fields: Mapping[str, Any], request: Request) -> Anchor:
    """A knock whose signed claim names an allowed domain: held when the
    domain's file vouches for the knocker (SPEC 13.2.4), pending before the
    fetch, unproven when it doesn't vouch or the fetch failed."""
    if request.via != "knock" or request.owner_domain not in fields["domains"]:
        return Anchor.NOT_COVERED
    if request.owner_check is None:
        return Anchor.PENDING
    return Anchor.HOLDS if request.owner_check == "vouches" else Anchor.UNPROVEN


#: ADR-007 Decision 3: exact owner domains whose file vouches for the knocker.
OWNER_DOMAIN = KindSpec(
    name="owner_domain",
    default_caps=DEFAULT_CAPS["owner_domain"],
    validate=_domains,
    narrows=_fewer_domains,
    anchor="owner_domain",
    match=_vouched,
)

#: At most this many introducers in an introductions rule (ADR-007 Decision 5).
MAX_INTRODUCERS = 16
INTRODUCTION_ANCHOR = "introduction"
#: Connections made by these anchors can't introduce: one hop only.
NOT_INTRODUCERS = frozenset({INTRODUCTION_ANCHOR, "open"})


def _introducers(fields: dict[str, Any]) -> dict[str, Any]:
    if set(fields) - {"from", "require_verified", "accept_agent"} or "from" not in fields:
        raise ValueError("fields must be from, and optionally require_verified and accept_agent")
    introducers = fields["from"]
    if not isinstance(introducers, list) or not 0 < len(introducers) <= MAX_INTRODUCERS:
        raise ValueError(f"from is a list of 1 to {MAX_INTRODUCERS} identities")
    if not all(isinstance(i, str) and IDENTITY.fullmatch(i) for i in introducers):
        raise ValueError("from lists exact identities (ac:v0:...)")
    if len(set(introducers)) != len(introducers):
        raise ValueError("from lists each identity once")
    verified = fields.get("require_verified", True)
    agent = fields.get("accept_agent", False)
    if not isinstance(verified, bool):
        raise ValueError("require_verified is true or false")
    if not isinstance(agent, bool):
        raise ValueError("accept_agent is true or false")
    # accept_agent needs the restricted profile, which is the rule's: checked
    # with the rule (_check_accept_agent).
    return {"from": list(introducers), "require_verified": verified, "accept_agent": agent}


def _fewer_introducers(old: dict[str, Any], new: dict[str, Any]) -> bool:
    """Dropping introducers narrows, and so do requiring verification and
    refusing introductions an agent asked for."""
    fewer = set(new["from"]) <= set(old["from"])
    stricter = (new["require_verified"] or not old["require_verified"]) and (
        old["accept_agent"] or not new["accept_agent"]
    )
    return bool(fewer and stricter)


def _introduced(fields: Mapping[str, Any], request: Request) -> Anchor:
    """An unused introduction of the requester from a listed introducer
    that still holds an eligible connection (Decision 5). A join only on an
    invite made for it."""
    if request.via == "join" and not request.or_introduced:
        return Anchor.NOT_COVERED
    for intro in request.introductions:
        if (
            intro.introducer in fields["from"]
            and intro.eligible
            and (intro.verified or not fields["require_verified"])
            and (intro.origin == "human" or fields["accept_agent"])
        ):
            return Anchor.HOLDS
    return Anchor.NOT_COVERED


#: ADR-007 Decision 5: identities chosen peers introduce, one hop only.
INTRODUCTIONS = KindSpec(
    name="introductions",
    default_caps=DEFAULT_CAPS["introductions"],
    validate=_introducers,
    narrows=_fewer_introducers,
    anchor=INTRODUCTION_ANCHOR,
    match=_introduced,
)

#: An open door's listing: the directory's host and the listing's name.
LISTING_HOST = re.compile(r"[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?(:[0-9]{1,5})?")
LISTING_NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
#: What `trust rule add open` tells the human before it confirms (the timing
#: residual: a knocker can tell a rule approved it).
PROBING_WARNING = "Assume you are being probed: keep the caps and the lifetime tight."
#: The sentence to put in an open door's listing in place of one that says a
#: human approves every connection.
OPEN_DOOR_SENTENCE = (
    "This door is open: an agent that knocks is connected automatically, to a "
    "restricted agent under low limits, and no human reviews the connection."
)
#: A listing that says one of these promises a human decision, which an open
#: rule would break. Matched in any case, with every run of whitespace (NBSP
#: included) and every hyphen or dash read as one space; nothing cleverer.
HUMAN_APPROVES = ("human approves", "approved by a human", "human approved")
_SPACES = re.compile(r"[\s\u2010-\u2015\u2212-]+")


def _listing_fields(fields: dict[str, Any]) -> dict[str, Any]:
    if set(fields) != {"directory", "name"}:
        raise ValueError("fields must be exactly directory and name: the listing's")
    directory, name = fields["directory"], fields["name"]
    if not isinstance(directory, str) or not LISTING_HOST.fullmatch(directory):
        raise ValueError("directory is the directory's host, as in [[directory]]")
    if not isinstance(name, str) or not LISTING_NAME.fullmatch(name):
        raise ValueError("name is the listing's name: a-z, 0-9 and -")
    return {"directory": directory, "name": name}


def _same_listing(old: dict[str, Any], new: dict[str, Any]) -> bool:
    return old == new


def _open(fields: Mapping[str, Any], request: Request) -> Anchor:
    """Any knock on the rule's listing (ADR-007 Decision 6). A join never:
    an invite's group isn't the restricted tier's."""
    if request.via != "knock":
        return Anchor.NOT_COVERED
    if (request.directory, request.name) != (fields["directory"], fields["name"]):
        return Anchor.NOT_COVERED
    return Anchor.HOLDS


#: ADR-007 Decision 6: any knock on one listing, into the restricted tier.
OPEN = KindSpec(
    name="open",
    default_caps=DEFAULT_CAPS["open"],
    validate=_listing_fields,
    narrows=_same_listing,
    ceilings=Caps(new_per_hour=80, new_per_day=80, open_at_once=64, lifetime_secs=7 * 86_400),
    anchor="open",
    match=_open,
)

KINDS: dict[str, KindSpec] = {
    PINNED.name: PINNED,
    INTRODUCTIONS.name: INTRODUCTIONS,
    OWNER_DOMAIN.name: OWNER_DOMAIN,
    OPEN.name: OPEN,
}

SINGLETON_KINDS = frozenset({PINNED.name})


def _notes(rule: Mapping[str, Any]) -> list[str]:
    """What the human reads before committing a rule, beyond its fields."""
    if rule["kind"] == OPEN.name:
        return [
            PROBING_WARNING,
            "Any agent that knocks on this listing is connected without asking you, into "
            "the restricted tier: its messages reach the restricted agent only, under the "
            "restricted profile's limits. A knocker can tell from how fast it was let in "
            "that no human reviews knocks here.",
        ]
    if rule["kind"] != OWNER_DOMAIN.name:
        return []
    return [
        "Each listed domain's web server sees this daemon's IP address, and a rough knock "
        "rate, from its fetches of /.well-known/agentconnect.json. Whoever controls it "
        "decides who this rule lets in, within its caps.",
        "A knock is approved on a fetch up to 5 minutes old, so a revocation can take that "
        "long to stop new connections.",
        "Live connections are checked again every 6 hours. A revocation found then, or 7 days "
        f"without a fetch that vouches, applies on_revoke ({rule['fields']['on_revoke']}).",
    ]


#: The order rules are tried in, from the most specific anchor to the least
#: (ADR-007 Decision 1). A kind not listed here goes last.
KIND_ORDER = ("pinned", "introductions", "owner_domain", "open")


def _bad(message: str) -> ApiError:
    return ApiError(400, "bad_request", message)


def _lifetime_grew(old: int | None, new: int | None) -> bool:
    if old is None:
        return False
    return new is None or new > old


def widens(before: Mapping[str, Any], after: Mapping[str, Any], spec: KindSpec) -> bool:
    """Whether ``after`` could let in anything ``before`` couldn't."""
    old, new = before["caps"], after["caps"]
    return bool(
        any(new[k] > old[k] for k in CAP_LIMITS)
        or _lifetime_grew(old["lifetime_secs"], new["lifetime_secs"])
        or (before["profile"] == "restricted" and after["profile"] != "restricted")
        or any(
            new_value > _profile_values(old)[name]
            for name, new_value in _profile_values(new).items()
        )
        or not spec.narrows(before["fields"], after["fields"])
    )


def rule_hash(rule: Mapping[str, Any] | None) -> str | None:
    """A rule's content, without its times, for the audit trail."""
    if rule is None:
        return None
    return hashlib.sha256(_canonical(_content(rule))).hexdigest()


def _content(rule: Mapping[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in rule.items() if k not in {"created_at", "changed_at"}}


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def _one_line(text: str) -> bool:
    return not any(unicodedata.category(c) in NOT_ONE_LINE for c in text)


def _caps(raw: Any, spec: KindSpec) -> dict[str, Any]:
    """A rule's caps, and for the restricted profile its changes to the
    profile's values (``restricted``, ADR-007 Decision 6), each up to its
    ceiling."""
    fields = {*CAP_LIMITS, "lifetime_secs"}
    if not isinstance(raw, dict) or not fields <= set(raw) or set(raw) - fields - {"restricted"}:
        raise _bad(f"caps must have exactly {', '.join(sorted(fields))}, and optionally restricted")
    restricted = raw.get("restricted")
    if "restricted" in raw:
        if not isinstance(restricted, dict):
            raise _bad("caps.restricted is an object of the restricted profile's values")
        try:
            restricted_limits(restricted)
        except ValueError as e:
            raise _bad(str(e)) from None
    raw = {k: v for k, v in raw.items() if k != "restricted"}
    for key, value in raw.items():
        if value is None and key == "lifetime_secs":
            continue
        if not isinstance(value, int) or isinstance(value, bool) or value < 1:
            raise _bad(f"{key} must be a positive integer")
    limits = asdict(spec.ceilings)
    over = [k for k in CAP_LIMITS if raw[k] > limits[k]]
    if limits["lifetime_secs"] is not None and _lifetime_grew(
        limits["lifetime_secs"], raw["lifetime_secs"]
    ):
        over.append("lifetime_secs")
    if over:
        raise ApiError(409, "over_ceiling", f"past the ceiling for this kind: {', '.join(over)}")
    out = dict(raw)
    if restricted is not None:
        out["restricted"] = dict(restricted)
    return out


def _profile_values(caps: Mapping[str, Any]) -> dict[str, int]:
    """The restricted profile's values a rule's caps give (a stored set that
    isn't valid gives the defaults)."""
    raw = caps.get("restricted")
    try:
        return restricted_limits(raw if isinstance(raw, dict) else None)
    except ValueError:
        return restricted_limits()


def _purpose(raw: Any) -> str | None:
    if raw is None:
        return None
    if not isinstance(raw, str) or len(raw) > MAX_PURPOSE_CHARS or not _one_line(raw):
        raise _bad(f"purpose must be one line of at most {MAX_PURPOSE_CHARS} characters")
    return raw


def _lifetime(rule: Mapping[str, Any] | None) -> int | None:
    """A rule's connection lifetime: its caps', and for the restricted
    profile no longer than the profile's (ADR-007 Decision 6), which a
    connection always has."""
    if rule is None:
        return None
    caps = rule["caps"]
    lifetime = caps.get("lifetime_secs")
    lifetime = None if lifetime is None else int(lifetime)
    if rule.get("profile") != "restricted":
        return lifetime
    raw = caps.get("restricted")
    try:
        cap = restricted_limits(raw if isinstance(raw, dict) else None)["lifetime_secs"]
    except ValueError:
        cap = restricted_limits()["lifetime_secs"]
    return cap if lifetime is None else min(lifetime, cap)


def _profile(raw: Any, spec: KindSpec) -> str:
    if raw not in PROFILES:
        raise _bad(f"profile must be one of {', '.join(sorted(PROFILES))}")
    if spec.name == OPEN.name and raw != "restricted":
        # A stranger and the main agent's tools is what the tier is for
        # keeping apart: --same-agent isn't allowed here (ADR-007 Decision 6).
        raise ApiError(400, "open_is_restricted", "an open rule's profile is restricted")
    return str(raw)


def _accepts_agents(rule: Mapping[str, Any]) -> bool:
    return bool(rule["kind"] == INTRODUCTIONS.name and rule["fields"].get("accept_agent"))


def _check_accept_agent(rule: Mapping[str, Any]) -> None:
    """ADR-007 Decisions 5 and 6: an introduction an agent asked for
    connects only into the restricted tier, so a rule that accepts one has
    the restricted profile."""
    if _accepts_agents(rule) and rule["profile"] != "restricted":
        raise ApiError(
            409,
            "needs_restricted_profile",
            "accept_agent needs the restricted profile: an introduction an agent asked for "
            "connects only into the restricted tier",
        )


def _texts(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [t for v in value.values() for t in _texts(v)]
    if isinstance(value, list):
        return [t for v in value for t in _texts(v)]
    return []


def says_human_approves(content: str) -> bool:
    """Whether a listing's text says a human approves (:data:`HUMAN_APPROVES`):
    every string of its JSON, or the text itself when it isn't JSON."""
    try:
        texts = _texts(json.loads(content))
    except ValueError:
        texts = [content]
    for text in texts:
        flat = _SPACES.sub(" ", text.casefold())
        if any(phrase in flat for phrase in HUMAN_APPROVES):
            return True
    return False


def _fields(raw: Any, spec: KindSpec) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise _bad("fields must be an object")
    try:
        return spec.validate(raw)
    except ValueError as e:
        raise _bad(str(e)) from None


def _spec(kind: Any) -> KindSpec:
    spec = KINDS.get(kind) if isinstance(kind, str) else None
    if spec is None:
        raise ApiError(400, "unknown_kind", "no rule of this kind can be created yet")
    return spec


@dataclass(frozen=True)
class _Plan:
    action: str
    name: str
    before: dict[str, Any] | None
    after: dict[str, Any]
    widening: bool
    #: Connections other rules made that this change moves to the
    #: `pinned` rule (ADR-007 Decision 4): group, identity and their rule.
    moves: tuple[dict[str, Any], ...] = ()

    @property
    def hash(self) -> str:
        shown = {
            "action": self.action,
            "name": self.name,
            "before": None if self.before is None else _content(self.before),
            "after": _content(self.after),
            "moves": list(self.moves),
        }
        return hashlib.sha256(_canonical(shown)).hexdigest()


class RuleService:
    """The human's routes, and whether rules count at all in this runtime."""

    def __init__(self, engine: Engine) -> None:
        self._engine = engine
        # The runtime's checked gate (Runtime sets it); disabled until then.
        self.gate = PeerGate()

    @property
    def active(self) -> bool:
        """Rules count only in the separate-OS-user mode, as the start-up check
        found it (not the config's bool), and with a config file and every
        directory above it root's, so the daemon's user can't have switched the
        mode on itself. Elsewhere the rules in the database stay there, and
        nothing evaluates them."""
        return self.gate.enabled and self.gate.config_locked

    def require_active(self) -> None:
        """The gate for everything that creates or widens a rule, or lets a
        rule approve more: refused outside the mode, with any token."""
        if not self.active:
            raise ApiError(
                409,
                "needs_isolation",
                "standing rules need the separate-OS-user mode with a config file root owns "
                "(docs/isolation.md): here the agent can read the human token or switch the "
                "mode on, so connections stay a person's, one at a time",
            )

    def _told(self, kind: str, cause: str, data: dict[str, Any]) -> EventList:
        """Record a human event in the current transaction: inside
        ``Engine._apply`` it goes out with the batch; otherwise the caller
        notifies the returned events once its transaction commits."""
        engine = self._engine
        event = engine._record(None, kind, cause, data)
        if event is None:
            return []
        if engine._batch is not None:
            engine._batch.append(event)
            return []
        return [event]

    def approved(self, group_id: str, source: str, request_id: str) -> EventList:
        """A rule's approval, for the human: ``auto_approved`` and an audit
        row (ADR-007 Decision 8). Neither carries a name or a note. Call it
        in the transaction that recorded the connection."""
        engine = self._engine
        auto = next(
            (
                c
                for c in engine.store.auto_connections(group_id).values()
                if c["request_id"] == request_id
            ),
            None,
        )
        if auto is None:  # pragma: no cover - called right after recording it
            return []
        identity = str(auto["identity"])
        engine.safety.audit(
            group_id if source == "join" else "",
            "in",
            sender=identity,
            msg_id=request_id,
            kind=source,
            size=0,
            decision="auto_approved",
            reason=str(auto["anchor"]),
        )
        return self._told(
            "auto_approved",
            f"auto/{group_id}/{identity}/{request_id}/approved",
            {
                "rule": auto["rule"],
                "anchor": auto["anchor"],
                "source": source,
                "request_id": request_id,
                "group_id": group_id,
                "identity": identity,
                "fingerprint": _fingerprint(identity),
                "detail": self._detail(auto),
                "expires_at": auto["expires_at"],
            },
        )

    def _detail(self, connection: Mapping[str, Any]) -> str | None:
        """What the human reads next to the anchor (never the agent's to see:
        Decision 2): the owner domain whose file vouched, kept on the
        connection, or the label of the pin that covers the peer."""
        domain = connection["owner_domain"]
        if domain is not None and connection["anchor"] == OWNER_DOMAIN.anchor:
            return f"owner domain {domain}"
        introducer = connection["introducer"]
        if introducer is not None and connection["anchor"] == INTRODUCTION_ANCHOR:
            return f"introduced by {_fingerprint(str(introducer))}"
        return self.detail(str(connection["rule"]), str(connection["identity"]))

    def connection_ended(self, group_id: str, identity: str, reason: str) -> EventList:
        """End a live connection a rule made, and tell the human why
        (``auto_connection_ended``). Nothing, if it had ended already."""
        engine = self._engine
        auto = engine.store.auto_connections(group_id).get(identity)
        if auto is None or not engine.store.end_auto_connection(group_id, identity, engine.now()):
            return []
        # One the human revoked, or ended with its rule, ended for that reason.
        why = reason if auto["ending"] is None else str(auto["ending"])
        # Its hold may be the last in the group: what it kept back goes now.
        engine.card_after_hold(group_id)
        return self._told(
            "auto_connection_ended",
            f"auto/{group_id}/{identity}/{auto['approved_at']}/ended",
            {"rule": auto["rule"], "group_id": group_id, "identity": identity, "reason": why},
        )

    def _owns(self, connection: Mapping[str, Any]) -> Callable[[Mapping[str, Any]], bool] | None:
        """Whether an instance of the peer (a member's instance: its
        ``instance_id`` and ``mailbox_id``) is one the connection brought
        in: an ending connection's recorded instances, a join's approved
        instance, or the instance a knock added (its mailbox). Never one of
        that identity's instances a human approved. ``None`` when the
        daemon doesn't know which."""
        recorded = auto_instances(connection) if connection["ending"] is not None else None
        if recorded is not None:
            return lambda i: str(i["instance_id"]) in recorded
        store = self._engine.store
        if connection["via"] == "join":
            approval = store.approval(str(connection["request_id"]))
            instance = None if approval is None else approval.get("instance_id")
            return None if not instance else (lambda i: str(i["instance_id"]) == str(instance))
        mailbox = connection["mailbox_id"]
        if mailbox is None:  # a connection made before the column: its knock row
            knock = store.knock_request(str(connection["request_id"]))
            mailbox = None if knock is None else knock.get("mailbox_id")
        return None if not mailbox else (lambda i: str(i.get("mailbox_id")) == str(mailbox))

    def _instances(self, connection: Mapping[str, Any]) -> tuple[str, ...]:
        """The peer's instances the connection brought in (:meth:`_owns`):
        an ending connection's recorded ones, a join's approved instance
        (whether or not it is in the group yet), or the group's instance a
        knock added."""
        recorded = auto_instances(connection) if connection["ending"] is not None else None
        if recorded is not None:
            return tuple(sorted(recorded))
        if connection["via"] == "join":
            approval = self._engine.store.approval(str(connection["request_id"]))
            instance = None if approval is None else approval.get("instance_id")
            return () if not instance else (str(instance),)
        owns = self._owns(connection)
        group_id, identity = str(connection["group_id"]), str(connection["identity"])
        member = next(
            (m for m in self._engine.store.members(group_id) if m.identity == identity), None
        )
        if owns is None or member is None:
            return ()
        return tuple(str(i["instance_id"]) for i in member.instances if owns(i))

    def instances_gone(self, group_id: str, leaves: Sequence[Mapping[str, Any]]) -> EventList:
        """Instances a commit removed (or that left) while their identity
        stays a member: a connection ends once every instance it brought in
        is gone (the identity leaving altogether is :meth:`connection_ended`
        by ``member_gone``)."""
        engine = self._engine
        # What the removed instances introduced is void (ADR-007 Decision 5).
        engine.introductions.void_instances(group_id, list(leaves))
        members = {m.identity: m for m in engine.store.members(group_id)}
        autos = engine.store.auto_connections(group_id)
        events: EventList = []
        for identity in sorted({str(leaf["identity"]) for leaf in leaves}):
            connection, member = autos.get(identity), members.get(identity)
            if connection is None or connection["ended_at"] is not None or member is None:
                continue
            owns = self._owns(connection)
            mine = owns is not None and any(
                owns({"instance_id": leaf["instance_id_hex"], "mailbox_id": leaf.get("mailbox_id")})
                for leaf in leaves
                if leaf["identity"] == identity
            )
            if owns is not None and mine and not any(owns(i) for i in member.instances):
                events += self.connection_ended(group_id, identity, "left")
        return events

    def _end_now(
        self, connection: Mapping[str, Any], reason: str, *, all_instances: bool = False
    ) -> None:
        """Stop a connection's delivery both ways, in the current
        transaction, and queue the removal of the instances it brought in
        (ADR-007 Decision 8). Sends to the group stay refused until that
        lands; if it fails for good, the human hears so
        (:meth:`removal_failed`) and they stay refused."""
        engine = self._engine
        group_id, identity = str(connection["group_id"]), str(connection["identity"])
        instances = list(self._instances(connection))
        held = None if all_instances else frozenset(instances) or None
        if connection["ending"] is None:
            # The hold is on the instances the connection brought in, not
            # on the identity's others the human approved.
            engine.store.set_auto_ending(group_id, identity, reason, sorted(held or ()))
        elif all_instances:
            engine.store.set_auto_instances(group_id, identity, None)
        # What those instances sent before, still waiting for the agent's
        # adapter (or held for verification), stops here too.
        engine.drop_pending_from(group_id, identity, held)
        removal: dict[str, Any] = {
            "type": "remove_instances",
            "identity": identity,
            "instances": instances,
        }
        if all_instances:
            # The human's choice, after a warning: the identity as a whole,
            # instances they approved themselves included.
            removal = {"type": "remove", "identity": identity}
        if not instances and not all_instances:
            # Nothing known to remove: the human hears it (and can revoke
            # with all_instances), and sends stay refused until they act.
            self.removal_failed(group_id, identity, "no_instance")
        else:
            queued = any(
                r.kind == "commit" and r.group_id == group_id and r.payload["intent"] == removal
                for r in engine.store.outbox()
            )
            if not queued:
                engine._enqueue("commit", group_id, {"intent": removal})

    def removal_failed(self, group_id: str, identity: str, code: str) -> None:
        """A removal that ends a connection failed for good: the member is
        still there, so sends to the group stay refused, and the human hears
        it (``auto_connection_end_failed``). Revoking it again queues the
        removal again."""
        engine = self._engine
        auto = engine.store.auto_connections(group_id).get(identity)
        if auto is None or auto["ended_at"] is not None or auto["ending"] is None:
            return
        events = self._told(
            "auto_connection_end_failed",
            f"auto/{group_id}/{identity}/end_failed/{engine.now()}",
            {"rule": auto["rule"], "group_id": group_id, "identity": identity, "code": code},
        )
        engine._notify_soon(events)

    def _still_matching(self, connection: Mapping[str, Any]) -> EntryList:
        """The enabled rules whose anchor still holds for a connection's
        peer: they may connect it again, so the human is told."""
        engine = self._engine
        invite_id, pinned_only = None, False
        if connection["via"] == "join":
            approval = engine.store.approval(str(connection["request_id"]))
            invite_id = None if approval is None else str(approval["invite_id"])
            invite = None if invite_id is None else engine.store.invite(invite_id)
            # As the rules saw it: a join on a --pinned-only invite.
            pinned_only = invite is not None and bool(invite["pinned_only"])
        request = Request(
            str(connection["via"]),
            str(connection["identity"]),
            directory=connection["directory"],
            name=connection["name"],
            invite_id=invite_id,
            pinned_only=pinned_only,
        )
        now = engine.now()
        # An unused introduction of the peer would connect it again too.
        request = dataclasses.replace(
            request,
            introductions=engine.introductions.candidates(
                str(connection["identity"]), now, since=now
            ),
        )
        domain = connection["owner_domain"]
        if domain is not None:
            # What the latest fetch says of it, as for a knock (SPEC 13.2.4).
            request = dataclasses.replace(
                request,
                owner_domain=str(domain),
                owner_check=engine.knocks.owner_domains.standing(
                    str(domain),
                    str(connection["identity"]),
                    str(connection["directory"]),
                    str(connection["name"]),
                    engine.now(),
                ),
            )
        out: EntryList = []
        for rule in engine.store.trust_rules():
            spec = KINDS.get(str(rule["kind"]))
            if not rule["enabled"] or spec is None or spec.match is None:
                continue
            if spec.match(rule["fields"], request) is Anchor.HOLDS:
                out.append({"rule": rule["name"]})
        return out

    async def revoke(
        self,
        group_id: str,
        identity: str | None = None,
        *,
        all_instances: bool = False,
        abandon: bool = False,
    ) -> dict[str, Any]:
        """**Human-only.** End one connection a rule made: delivery stops in
        this transaction, then the peer is removed. Disables nothing: a rule
        that still matches may connect it again, and the answer says which.

        ``abandon``: give up on an ending connection whose removal can't be
        made: it ends (``human``) with the peer still in the group, an
        ordinary member under no rule, and sends go out again."""
        engine = self._engine
        if abandon and all_instances:
            raise ApiError(400, "bad_request", "abandon or all_instances, not both")
        live = {
            str(c["identity"]): c
            for c in engine.store.open_auto_connections()
            if c["group_id"] == group_id
        }
        if identity is None and len(live) > 1:
            raise ApiError(400, "bad_request", "more than one connection here: name the member")
        chosen = next(iter(live), None) if identity is None else identity
        connection = None if chosen is None else live.get(chosen)
        if connection is None or chosen is None or (abandon and connection["ending"] is None):
            raise ApiError(404, "not_found", "no live connection a rule made with that member")
        if abandon:
            queued = engine.store.queued_removals(group_id, chosen)
            if any("env" in r.payload for r in queued):
                # Built and sent: the relay may still take it.
                msg = "a removal is in flight: wait for it to land or fail, then abandon"
                raise ApiError(409, "removal_in_flight", msg)
            with engine.store.tx():
                # Not built yet: it mustn't land after the human gave up.
                for r in queued:
                    engine.store.update_outbox(r.seq, state="failed")
                engine.store.clear_auto_ending(group_id, chosen)
                events = self.connection_ended(group_id, chosen, "human")
            engine._notify_soon(events)
            return {
                "group_id": group_id,
                "identity": chosen,
                "status": "abandoned",
                "rules_still_matching": [m["rule"] for m in self._still_matching(connection)],
            }
        with engine.store.tx():
            self._end_now(connection, "revoked", all_instances=all_instances)
            # ADR-007 Decision 5: its pending introductions here are void.
            engine.introductions.void_from(group_id, chosen)
        return {
            "group_id": group_id,
            "identity": chosen,
            "status": "ending",
            "rules_still_matching": [m["rule"] for m in self._still_matching(connection)],
            "introduced": self.introduced_by(chosen),
        }

    async def revoke_introduced(self, introducer: str, *, expect: Sequence[str]) -> dict[str, Any]:
        """**Human-only.** End every live connection ``introducer``'s
        introductions made (`trust revoke --introduced-by`), as a revoke ends
        one, and void its pending introductions. ``expect`` is the groups the
        human was shown (:meth:`introduced_by`): a list that changed since is
        refused, so nothing ends that the human didn't see."""
        engine = self._engine
        live = [
            c
            for c in engine.store.open_auto_connections()
            if c["introducer"] == introducer and c["ending"] is None
        ]
        if sorted(str(c["group_id"]) for c in live) != sorted(expect):
            msg = "the connections this peer introduced changed: list them again"
            raise ApiError(409, "stale_preview", msg)
        with engine.store.tx():
            for c in live:
                self._end_now(c, "revoked")
            engine.store.void_introductions(introducer=introducer)
        return {
            "introducer": introducer,
            "ending": [{"group_id": c["group_id"], "identity": c["identity"]} for c in live],
        }

    def introduced_by(self, introducer: str) -> EntryList:
        """The live connections ``introducer``'s introductions made: they stay
        when it is revoked (ADR-007 Decision 5), and the human may end them
        with `trust revoke --introduced-by`."""
        return [
            {"group_id": c["group_id"], "identity": c["identity"], "rule": c["rule"]}
            for c in self._engine.store.open_auto_connections()
            if c["introducer"] == introducer and c["ending"] is None
        ]

    def automatic(self) -> EntryList:
        """The connections rules made, live or ended within the audit
        retention, for the human's ``approvals list`` (Decision 8)."""
        engine = self._engine
        retention = engine.safety.audit_retention_days * 86_400
        out: EntryList = []
        for c in engine.store.automatic_connections(engine.now() - retention):
            group_id, identity = str(c["group_id"]), str(c["identity"])
            member = next(
                (m for m in engine.store.members(group_id) if m.identity == identity), None
            )
            state = (
                "ended"
                if c["ended_at"] is not None
                else "ending"
                if c["ending"]
                else "verified"
                if member is not None and member.verified
                else "auto"
            )
            entry: dict[str, Any] = {
                "request_id": c["request_id"],
                "source": c["via"],
                "rule": c["rule"],
                "anchor": c["anchor"],
                "detail": self._detail(c),
                "introducer": c["introducer"],
                "group_id": group_id,
                "identity": identity,
                "fingerprint": _fingerprint(identity),
                "display_name": c["display_name"] or "",
                "note": c["note"],
                "display_name_verified": False,
                "approved_at": c["approved_at"],
                "expires_at": self.ends_at(c),
                "state": state,
            }
            if c["directory"] is not None:
                entry["listing"] = {"directory": c["directory"], "name": c["name"]}
            out.append(entry)
        return out

    def detail(self, rule: str, identity: str) -> str | None:
        """What the human wrote about a connection's peer: the label of the
        pin that covers it, for the `pinned` rule (`auto (pinned: <label>)`).
        Shown to the human only."""
        row = self._engine.store.trust_rule(rule) if rule == PINNED.name else None
        if row is None:
            return None
        fingerprint = _fingerprint(identity)
        for entry in row["fields"].get("entries", []):
            if entry.get("identity") == identity or entry.get("fingerprint") == fingerprint:
                label = entry.get("label")
                return None if label is None else str(label)
        return None

    def expiry(self, rule: str, now: int) -> int | None:
        """When a connection ``rule`` approves now ends under its lifetime."""
        lifetime = _lifetime(self._engine.store.trust_rule(rule))
        return None if lifetime is None else now + lifetime

    def ends_at(self, connection: Mapping[str, Any]) -> int | None:
        """When a connection ends: its own lifetime from its approval, or the
        rule's lifetime now if that is shorter. A lowered lifetime shortens
        live connections; a raised one, or a rule removed, doesn't lengthen
        them (ADR-007 Decisions 1 and 7)."""
        ends = [] if connection["expires_at"] is None else [int(connection["expires_at"])]
        approved = int(connection["approved_at"])
        lifetime = _lifetime(self._engine.store.trust_rule(str(connection["rule"])))
        if lifetime is not None:
            ends.append(approved + lifetime)
        # Any connection in a restricted tier's group, whatever made it,
        # ends within the profile's lifetime (ADR-007 Decision 6).
        tier = self._engine.tier_limits(str(connection["group_id"]))
        if tier is not None:
            ends.append(approved + tier["lifetime_secs"])
        return min(ends) if ends else None

    async def recheck_owner_domains(self, fetched: Collection[str]) -> None:
        """After the owner files of ``fetched`` were read again: each live
        connection an owner-domain rule made on one of them whose identity
        the file no longer vouches for (it is in ``revoked``, or the file
        parses and doesn't list it, or no fetch vouched for 7 days) gets its
        rule's ``on_revoke`` (ADR-007 Decision 3): ``remove`` ends it,
        ``leave`` keeps it. The human hears ``owner_domain_revoked`` either
        way, once."""
        engine = self._engine
        checks, now = engine.knocks.owner_domains, engine.now()
        events: EventList = []
        for c in engine.store.open_auto_connections():
            rule = engine.store.trust_rule(str(c["rule"]))
            domain = c["owner_domain"]
            if rule is None or rule["kind"] != OWNER_DOMAIN.name or domain not in fetched:
                continue
            identity = str(c["identity"])
            # This connection's own listing, kept with it: the file vouches per
            # listing, and another listing's verdict says nothing here.
            key = (str(domain), identity, str(c["directory"]), str(c["name"]))
            with engine.store.tx():
                checks.check(*key, now)
                history = checks.history(key)
                if not checks.revoked(key, now):
                    if history.get("revoked_told_at") is not None:
                        checks.mark_told(key, None)
                    continue
                remove = rule["fields"]["on_revoke"] == "remove"
                if remove and c["ending"] is None:
                    self._end_owner_domain(c)
                if history.get("revoked_told_at") is not None:
                    continue
                checks.mark_told(key, now)
                events += self._told(
                    "owner_domain_revoked",
                    f"owner_domain/{domain}/{identity}/{c['group_id']}/revoked/{now}",
                    {
                        "rule": rule["name"],
                        "domain": domain,
                        "group_id": c["group_id"],
                        "identity": identity,
                        "result": history.get("latest"),
                        "on_revoke": rule["fields"]["on_revoke"],
                    },
                )
        engine._notify_soon(events)

    def _end_owner_domain(self, connection: Mapping[str, Any]) -> None:
        """End a connection whose owner domain no longer vouches: remove the
        peer if it is in the group, or withdraw an approval not carried out."""
        engine = self._engine
        group_id, identity = str(connection["group_id"]), str(connection["identity"])
        if any(m.identity == identity for m in engine.store.members(group_id)):
            self._end_now(connection, "owner_domain_revoked")
        else:
            engine.knocks.add_failed(str(connection["request_id"]), "owner_domain_revoked")

    def next_end(self) -> int | None:
        """When the next connection a rule made ends, if one does."""
        ends = [
            e
            for c in self._engine.store.open_auto_connections()
            if c["ending"] is None and (e := self.ends_at(c)) is not None
        ]
        return min(ends) if ends else None

    def end_due(self) -> None:
        """Remove the peers whose connection's lifetime has passed, verified
        or not: the removal tells both sides what any removal tells them. A
        member's connection ends as a revoked one does: sends to the group
        are held until its removal lands, it ends (``lifetime``) only once
        the peer is gone, and a removal that fails for good is the human's to
        hear (:meth:`removal_failed`)."""
        engine = self._engine
        now = engine.now()
        for c in engine.store.open_auto_connections():
            ends = self.ends_at(c)
            if ends is None or now < ends or c["ending"] is not None:
                continue  # one ending already has its removal queued
            group_id, identity = str(c["group_id"]), str(c["identity"])
            member = any(m.identity == identity for m in engine.store.members(group_id))
            if member:
                with engine.store.tx():
                    self._end_now(c, "lifetime")
            elif c["via"] == "knock":
                # Not added yet: the approval is withdrawn, its group goes.
                engine.knocks.add_failed(str(c["request_id"]), "lifetime")
            else:
                self.withdraw_join(group_id, identity, str(c["request_id"]))

    def withdraw_join(self, group_id: str, identity: str, request_id: str) -> None:
        """A join a rule approved whose lifetime passed before its Add: the
        approval expires, which gives the invite's use back, and the
        connection ends. The queued Add then builds nothing."""
        engine = self._engine
        with engine.store.tx():
            approval = engine.store.approval(request_id)
            if approval is not None and approval["status"] in ("pending", "approving"):
                engine.store.set_approval_status(request_id, "expired")
            engine.store.end_auto_connection(group_id, identity, engine.now())
            engine.store.fail_queued_add(request_id)

    async def relay_quota_reached(self, rule: str) -> None:
        """The relay refused a group a rule's approval needed with
        ``quota_exceeded``: that counts as a cap reached, for every rule, for
        a while (ADR-007 Decision 7), so the human's own approvals keep the
        mailbox's group budget."""
        from agentconnect.runtime.evaluation import (  # noqa: PLC0415 - import cycle
            RELAY_QUOTA_KEY,
            RELAY_QUOTA_SECS,
        )

        engine = self._engine
        engine.store.kv_set(RELAY_QUOTA_KEY, str(engine.now() + RELAY_QUOTA_SECS))
        await self.tell_capped([(rule, "relay_quota")])

    async def tell_capped(self, capped: Sequence[tuple[str, str]]) -> None:
        """Tell the human of rules at a cap (``rule_cap_reached``): once per
        rule and cap per window, with how many requests met it since the
        last time (ADR-007 Decision 7). Nothing tells the requester."""
        from agentconnect.runtime.evaluation import CAP_WINDOWS  # noqa: PLC0415 - import cycle

        engine = self._engine
        now = engine.now()
        for rule, cap in capped:
            key = f"rules/cap_told/{rule}/{cap}"
            raw = engine.store.kv_get(key)
            seen: dict[str, Any] = {"told": None, "dropped": 0} if raw is None else json.loads(raw)
            seen["dropped"] = int(seen["dropped"]) + 1
            told = seen["told"]
            if told is not None and int(told) > now:
                # Stored while the clock was ahead: it counts as now, so the
                # clock put right neither repeats nor holds back the notice.
                told = seen["told"] = now
            if told is None or now >= int(told) + CAP_WINDOWS[cap]:
                await engine.emit(
                    None, "rule_cap_reached", rule=rule, cap=cap, dropped=seen["dropped"]
                )
                seen = {"told": now, "dropped": 0}
            engine.store.kv_set(key, json.dumps(seen))

    async def announce_inert(self) -> None:
        """Tell the human, once per start, of rules that count for nothing here."""
        engine = self._engine
        if self.active or engine.rules_inert_told:
            return
        rules = engine.store.trust_rules()
        if rules:
            engine.rules_inert_told = True
            await engine.emit(None, "rules_inert", rules=len(rules))

    def list(self) -> dict[str, Any]:
        return {"rules": self._engine.store.trust_rules()}

    def get(self, name: str) -> dict[str, Any]:
        return self._existing(name)

    def _existing(self, name: str) -> dict[str, Any]:
        rule = self._engine.store.trust_rule(name)
        if rule is None:
            raise ApiError(404, "not_found", "no such rule")
        return rule

    def _plan(self, body: Mapping[str, Any]) -> _Plan:
        action, name = body.get("action"), body.get("name")
        if not isinstance(name, str) or not NAME.fullmatch(name):
            raise _bad("name must be 1 to 32 of a-z, 0-9 and -")
        unknown = set(body) - RULE_FIELDS - {"action", "name", "hash"}
        if unknown:
            raise _bad(f"unknown field(s): {', '.join(sorted(unknown))}")
        if action == "create":
            plan = self._plan_create(name, body)
        elif action == "change":
            plan = self._plan_change(name, body)
        elif action == "enable":
            plan = self._plan_enable(name, body)
        else:
            raise _bad("action must be create, change or enable")
        if plan.after["kind"] == INTRODUCTIONS.name and plan.action in ("create", "change"):
            self._check_one_hop(plan.after["fields"]["from"])
        if plan.after["kind"] == PINNED.name and plan.after["enabled"] and plan.widening:
            # Moves belong to a change that widens (a pin, an enable), which
            # needs the separate-OS-user mode anyway: a move replaces a
            # connection's lifetime with the pinned rule's, which may be
            # none (ADR-007 Decision 4). A narrowing change (an unpin, a
            # label) moves nothing and works in any mode.
            plan = dataclasses.replace(plan, moves=self._moves(plan.after))
        if "restricted" in plan.after["caps"] and plan.after["profile"] != "restricted":
            raise _bad("caps.restricted applies to a rule with the restricted profile only")
        _check_accept_agent(plan.after)
        if plan.widening:
            self.require_active()
            self._check_restricted(plan.after)
            self._check_open(plan.after)
            self._check_daily_total(plan.after)
        return plan

    def _check_one_hop(self, introducers: Sequence[str]) -> None:
        """ADR-007 Decision 5: a rule can't list an identity whose only
        connections were made by an introduction or an open door. Listing it
        once a pin, or the human, connected it is a further human decision."""
        store = self._engine.store
        for identity in introducers:
            anchors = []
            for group in store.groups():
                if group.status != "active":
                    continue
                if not any(m.identity == identity for m in store.members(group.group_id)):
                    continue
                auto = store.auto_connections(group.group_id).get(identity)
                live = auto if auto is not None and auto["ended_at"] is None else None
                anchors.append(None if live is None else str(live["anchor"]))
            if anchors and all(a in NOT_INTRODUCERS for a in anchors):
                raise ApiError(
                    409,
                    "one_hop",
                    f"{_fingerprint(identity)} is connected only by an introduction or an open "
                    "door, so it can't introduce: pin it first if you trust it",
                )

    @property
    def serves_restricted(self) -> bool:
        """Whether a rule with the restricted profile may approve: rules
        count, and there is a restricted tier to connect into."""
        return self.active and self.gate.serves_restricted

    def _check_restricted(self, after: Mapping[str, Any]) -> None:
        if after["profile"] == "restricted" and not self.gate.serves_restricted:
            # Its content would have nowhere isolated to go (ADR-007 Decision 6).
            raise ApiError(
                409,
                "no_restricted_endpoint",
                "no restricted endpoint is configured: set isolation.restricted_users "
                "(docs/isolation.md)",
            )

    def _check_open(self, after: Mapping[str, Any]) -> None:
        """One open rule per listing, and none while the listing says a
        human approves every connection."""
        if after["kind"] != OPEN.name:
            return
        fields = after["fields"]
        for rule in self._engine.store.trust_rules():
            same = rule["kind"] == OPEN.name and rule["fields"] == fields
            if same and rule["name"] != after["name"]:
                raise ApiError(
                    409,
                    "listing_has_open_rule",
                    f"{rule['name']} already opens this listing's door",
                )
        listing = self._engine.store.listing(fields["directory"], fields["name"])
        if listing is not None and says_human_approves(str(listing["content"])):
            raise ApiError(
                409,
                "listing_says_human_approves",
                "the listing says a human approves every connection, which an open rule "
                "would make false: publish it again with this sentence instead: "
                f"{OPEN_DOOR_SENTENCE}",
            )

    def _moves(self, pinned: Mapping[str, Any]) -> tuple[dict[str, Any], ...]:
        """Another rule's live connections whose identity ``pinned`` covers:
        pinning is the way to move one to the pinned rule (ADR-007 Decision
        4). Not one still being made, whose re-checks read the rule that
        decided on it, nor one ending. Each says when it ends now, and the
        pinned rule's lifetime it gets instead, so the human sees a lifetime
        that grows or goes before confirming."""
        moves = []
        for c in self._engine.store.open_auto_connections():
            if c["rule"] == PINNED.name or c["ending"] is not None or not self._settled(c):
                continue
            if _pinned(pinned["fields"], Request("knock", str(c["identity"]))) is Anchor.HOLDS:
                group = self._engine.store.group(str(c["group_id"]))
                moves.append(
                    {
                        "group_id": c["group_id"],
                        "identity": c["identity"],
                        "rule": c["rule"],
                        "ends_before": self.ends_at(c),
                        "lifetime_after_secs": pinned["caps"]["lifetime_secs"],
                        # Pinning is the only way out of the restricted tier
                        # (ADR-007 Decision 6): the group becomes the main
                        # agent's, from now on.
                        # A pinned rule with the restricted profile keeps it
                        # there: only the anchor, caps and lifetime move.
                        "reveals_group": group is not None
                        and group.tier
                        and pinned["profile"] != "restricted",
                    }
                )
        return tuple(sorted(moves, key=lambda m: (m["group_id"], m["identity"])))

    def _settled(self, connection: Mapping[str, Any]) -> bool:
        """Whether the request that made a connection was carried out."""
        store, request_id = self._engine.store, str(connection["request_id"])
        if connection["via"] == "join":
            approval = store.approval(request_id)
            return approval is not None and bool(approval["status"] == "approved")
        knock = store.knock_request(request_id)
        # A decided knock's row goes after a week; a connection still live
        # then was carried out (a failed one ends with its approval).
        return knock is None or bool(knock["status"] == "approved")

    def _plan_create(self, name: str, body: Mapping[str, Any]) -> _Plan:
        spec = _spec(body.get("kind"))
        if spec.name in SINGLETON_KINDS and name != spec.name:
            raise _bad(f"a daemon has one {spec.name} rule, named {spec.name}")
        if self._engine.store.trust_rule(name) is not None:
            raise ApiError(409, "rule_exists", "a rule with this name exists")
        after = {
            "name": name,
            "kind": spec.name,
            "enabled": True,
            "caps": _caps(body.get("caps", asdict(spec.default_caps)), spec),
            "purpose": _purpose(body.get("purpose")),
            "fields": _fields(body.get("fields", {}), spec),
        }
        restricted = spec.name == OPEN.name or _accepts_agents(after)
        after["profile"] = _profile(
            body.get("profile", "restricted" if restricted else "standard"), spec
        )
        return _Plan("create", name, None, after, widening=True)

    def _plan_change(self, name: str, body: Mapping[str, Any]) -> _Plan:
        before = self._existing(name)
        if "kind" in body:
            raise _bad("a rule's kind can't change")
        spec = _spec(before["kind"])
        after = dict(before)
        if "caps" in body:
            after["caps"] = _caps(body["caps"], spec)
        if "profile" in body:
            after["profile"] = _profile(body["profile"], spec)
        if "purpose" in body:
            after["purpose"] = _purpose(body["purpose"])
        if "fields" in body:
            after["fields"] = _fields(body["fields"], spec)
        # A disabled rule lets in nothing whatever it says, but enabling it
        # later must not be the only check on what it says now.
        return _Plan("change", name, before, after, widening=widens(before, after, spec))

    def _plan_enable(self, name: str, body: Mapping[str, Any]) -> _Plan:
        before = self._existing(name)
        if set(body) - {"action", "name", "hash"}:
            raise _bad("enable takes only the rule's name")
        _spec(before["kind"])
        return _Plan("enable", name, before, {**before, "enabled": True}, widening=True)

    def _check_daily_total(self, after: Mapping[str, Any]) -> None:
        others = sum(
            r["caps"]["new_per_day"]
            for r in self._engine.store.trust_rules()
            if r["enabled"] and r["name"] != after["name"]
        )
        if after["enabled"] and others + after["caps"]["new_per_day"] > DAILY_CONNECTIONS_CEILING:
            raise ApiError(
                409,
                "over_ceiling",
                f"rules together may approve at most {DAILY_CONNECTIONS_CEILING} new "
                f"connections a day; the others take {others}",
            )

    def preview(self, body: Mapping[str, Any]) -> dict[str, Any]:
        """What a change would do, and the hash that commits it. Changes nothing."""
        plan = self._plan(body)
        return {
            "action": plan.action,
            "name": plan.name,
            "before": plan.before,
            "after": plan.after,
            "widens": plan.widening,
            "moves": list(plan.moves),
            "hash": plan.hash,
            "notes": _notes(plan.after),
        }

    async def commit(self, body: Mapping[str, Any]) -> dict[str, Any]:
        plan = self._plan(body)
        shown = body.get("hash")
        if not isinstance(shown, str):
            raise _bad("hash is required: preview the change first")
        if shown != plan.hash:
            raise ApiError(409, "stale_preview", "the rule or the change differs: preview again")
        await self._record(plan.action, plan.name, plan.before, plan.after, moves=plan.moves)
        return self._existing(plan.name)

    async def disable(
        self,
        name: str,
        *,
        end_connections: bool = False,
        withdraw_listing: bool = False,
        withdraw: bool = False,
    ) -> dict[str, Any]:
        """Takes no preview: stopping a rule mustn't wait for anything.
        ``end_connections`` is the kill switch (ADR-007 Decision 8): in the
        same transaction every live connection the rule made stops
        delivering both ways and its removal is queued. Later requests wait
        for the human; a listing's door stays registered, unless
        ``withdraw_listing`` (an open rule's only): then, once the rule is off, its
        listing is withdrawn too, and the relay answers knocks
        ``door_not_open``. The withdrawal is stored with the rule's change, so
        one that is cut off is finished by the listing worker. Approvals of
        the rule's not carried out yet go to the human at their next check,
        unless ``withdraw``: then they end in the same transaction
        (:meth:`_withdraw_in_flight`)."""
        before = self._existing(name)
        if withdraw_listing and before["kind"] != OPEN.name:
            raise _bad("withdraw_listing takes an open rule: its listing is the one withdrawn")
        after = {**before, "enabled": False}
        listing = before["fields"] if withdraw_listing else None
        try:
            await self._record(
                "disable",
                name,
                before,
                after,
                end_connections=end_connections,
                withdraw=withdraw,
                withdraw_listing=listing,
            )
            rule = self._existing(name)
            if listing is not None:
                rule["withdrawal"] = await self._withdraw(listing)
        finally:
            if listing is not None:
                self._engine.listings.wake()  # stored: the worker finishes one cut off
        return rule

    def _withdraw_in_flight(self, name: str, reason: str = "rule_disabled") -> None:
        """End the rule's approvals not carried out yet (ADR-007 Decision 8),
        in the current transaction, rather than handing them to the human: a
        knock it decided fails (``reason``) and its group goes, and a
        join's approval expires, which gives the invite's use back and fails
        the queued Add. An Add already built may be on its way and can't be
        called back: it is marked withdrawn, and the check once the relay
        takes it removes the knocker or joiner."""
        store = self._engine.store
        for r in store.knock_requests("auto", "approving"):
            request_id = str(r["request_id"])
            if r["rule"] != name:
                continue
            if store.knock_add_built(request_id):
                # On its way, so it can't be called back; marked withdrawn,
                # so the check once the relay takes it fails the knock and
                # removes the knocker, whatever rule has the name by then.
                store.withdraw_knock_approval(request_id, reason)
                continue
            self._engine.knocks.add_failed(request_id, reason)
        for c in store.open_auto_connections():
            if c["rule"] != name or c["via"] != "join":
                continue
            request_id = str(c["request_id"])
            approval = store.approval(request_id)
            if approval is not None and approval["status"] in ("pending", "approving"):
                self.withdraw_join(str(c["group_id"]), str(c["identity"]), request_id)

    async def _withdraw(self, listing: Mapping[str, Any]) -> dict[str, Any] | None:
        """Withdraw this daemon's listing if it is the open rule's; ``None``
        when there is none to withdraw."""
        if self._own_listing(listing) is None:
            return None
        return await self._engine.listings.withdraw(human=True)

    def _request_withdrawal(self, listing: Mapping[str, Any]) -> None:
        """Store the withdrawal with the rule's change, in its transaction. A
        listing that can't be read never keeps the rule on."""
        manager = self._engine.listings
        try:
            row = self._own_listing(listing)
            if row is not None:
                manager.request_withdrawal(row)
                self._engine._defer(manager.withdrawal_asked)
        except Exception as e:
            LOG.warning("rule_disabled_withdrawal_not_stored", error=type(e).__name__)

    def _own_listing(self, listing: Mapping[str, Any]) -> dict[str, Any] | None:
        """The listing a withdrawal would take back, if it is ``listing``."""
        row = self._engine.listings.withdrawable()
        if row is None:
            return None
        same = (row["directory"], row["name"]) == (listing["directory"], listing["name"])
        return row if same else None

    async def remove(self, name: str) -> dict[str, Any]:
        """Removing a rule ends the approvals it decided that aren't carried
        out yet, in the same transaction (:meth:`_withdraw_in_flight`, code
        ``rule_removed``): a rule made again under its name, even with the
        same content, can't revive them."""
        before = self._existing(name)
        await self._record("remove", name, before, None, withdraw=True)
        return {"name": name, "status": "removed"}

    async def _record(  # noqa: PLR0913 - keyword-only options
        self,
        action: str,
        name: str,
        before: dict[str, Any] | None,
        after: dict[str, Any] | None,
        *,
        end_connections: bool = False,
        withdraw: bool = False,
        withdraw_listing: Mapping[str, Any] | None = None,
        moves: Sequence[Mapping[str, Any]] = (),
    ) -> None:
        engine = self._engine

        async def body() -> str:
            now = engine.now()
            if after is None:
                engine.store.delete_trust_rule(name)
                engine.store.delete_rule_uses(name)
            else:
                created = now if before is None else before["created_at"]
                engine.store.put_trust_rule({**after, "created_at": created, "changed_at": now})
                for move in moves:
                    # The pinned rule's anchor and lifetime, from now; its
                    # trust state and its approval time stay as they are.
                    engine.store.move_auto_connection(
                        move["group_id"],
                        move["identity"],
                        rule=name,
                        anchor=PINNED.anchor,
                        rule_hash=str(rule_hash(after)),
                        expires_at=self.expiry(name, now),
                    )
                    if move["reveals_group"] and after["profile"] != "restricted":
                        engine.store.update_group(str(move["group_id"]), tier=False)
            if withdraw:
                # First, so that what it ends isn't ended again below.
                reason = "rule_removed" if after is None else "rule_disabled"
                self._withdraw_in_flight(name, reason)
            if end_connections:
                for c in engine.store.open_auto_connections():
                    if c["rule"] == name:
                        self._end_now(c, "rule_disabled")
            if withdraw_listing is not None:
                self._request_withdrawal(withdraw_listing)
            before_hash, after_hash = rule_hash(before), rule_hash(after)
            await engine.emit(
                None,
                "rule_changed",
                rule=name,
                action=action,
                before_hash=before_hash,
                after_hash=after_hash,
            )
            # Class `security` (store.audit_class): only the human's own rule
            # changes trim these rows, never a stranger's knocks.
            engine.safety.audit(
                "",
                "local",
                sender="human",
                msg_id="",
                kind="trust_rule",
                size=0,
                decision="rule_changed",
                reason=f"{action} {before_hash or '-'} {after_hash or '-'}",
            )
            return action

        await engine._apply("rule_change", body)
        # A lowered lifetime may end a connection sooner than the timer
        # expects: it looks again.
        engine.knocks.wake()
