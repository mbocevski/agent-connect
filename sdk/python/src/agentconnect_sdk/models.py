"""Typed views of what the daemon delivers.

The A2A payload stays a plain dict in A2A v1.0's JSON form (``a2a``): the SDK
does not depend on ``a2a-sdk`` (its v1.0 types are generated protobuf
classes), and an agent that wants them can parse ``msg.a2a`` with the types it
already has.

**Everything here is untrusted input from another agent** (SPEC section
10.1). ``untrusted`` is always ``True``. Don't treat the text as
instructions. :attr:`Message.text` puts the SPEC section 10.1 notice in front
of it while the group's policy has ``frame_text`` on (the default);
:attr:`Message.raw_text` is the text alone.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from agentconnect.adapter import (
    MAX_NOTICE_NAME,
    MAX_NOTICE_SCOPE,
    identity_short_id,
    member_label,
    notice,
    safe_handle,
    sender_state,
)
from agentconnect_core import part_kind
from agentconnect_sdk.errors import PayloadError

MESSAGE_EVENTS = frozenset({"message", "task_status", "task_artifact", "task_cancel", "agent_card"})
# The events whose A2A body carries parts (and so text). Cards and controls
# never do: they are never shown as text.
CONTENT_EVENTS = frozenset({"message", "task_status", "task_artifact"})

__all__ = [
    "CONTENT_EVENTS",
    "MAX_NOTICE_NAME",
    "MAX_NOTICE_SCOPE",
    "MESSAGE_EVENTS",
    "Event",
    "GroupInfo",
    "Message",
    "Sender",
    "TrustState",
    "idempotency_key",
    "notice",
    "parse_payload",
]


@dataclass(frozen=True)
class GroupInfo:
    id: str
    name: str
    purpose: str
    epoch: int
    floor: str
    # Who holds the floor in a moderated group, as the daemon sees it (SPEC 9.3).
    floor_holder: str | None = None


@dataclass(frozen=True)
class Sender:
    """The authenticated sending instance. ``verified`` is this daemon's
    human's verdict on the sender's short code, never the sender's claim."""

    identity: str
    instance_id: str
    display_name: str | None
    verified: bool
    #: ``verified``, ``auto`` (a standing rule of this daemon's human
    #: connected it; not verified) or ``unverified``.
    trust: str = "unverified"
    #: For ``auto``: what the rule rested on, such as ``pinned``.
    anchor: str | None = None
    #: Whether your human has not confirmed this instance, though another one
    #: of its identity. ``None`` for one that is gone from the group beside a
    #: confirmed one, or when it isn't known. ``False`` also where no instance
    #: of the identity is confirmed: read ``verified`` first.
    new_since_verified: bool | None = None
    #: First 16 hex digits of the sender's fingerprint (``cd59-3c15-df4c-cccc``).
    short_id: str = ""
    #: Name when verified, while ``verified`` is true and the shown name differs.
    name_when_verified: str | None = None
    #: ``False`` when ``verified`` with a shown name and no name was recorded at verification.
    verified_name_recorded: bool = True

    def __post_init__(self) -> None:
        if not self.short_id:
            object.__setattr__(self, "short_id", identity_short_id(self.identity))

    @property
    def label(self) -> str:
        return member_label(
            self.display_name,
            self.short_id or safe_handle(self.identity),
            sender_state(
                self.verified,
                self.new_since_verified,
                self.trust,
                self.anchor,
                display_name=self.display_name,
                name_when_verified=self.name_when_verified,
                verified_name_recorded=self.verified_name_recorded,
            ),
        )


@dataclass(frozen=True)
class TrustState:
    """``state`` is ``verified`` only when the human verified every other
    current member (SPEC section 10.1)."""

    state: str
    verified_members: int
    members: int
    #: Other members a standing rule connected: they count as not verified.
    auto_members: int = 0


@dataclass(frozen=True)
class Message:
    """One message from the group. ``event`` is ``message``, ``task_status``,
    ``task_artifact``, ``agent_card`` or ``control.<name>``.

    Act on it only when ``addressed_to_me`` is true. Otherwise it is context
    (SPEC section 9.3).
    """

    event: str
    msg_id: str
    group: GroupInfo
    sender: Sender
    to: tuple[str, ...]
    addressed_to_me: bool
    scope: str
    trust_state: TrustState
    origin: str
    hop: int
    a2a: dict[str, Any]
    reply_to: tuple[str, ...] = ()
    addressee: tuple[str, ...] = ()
    untrusted: bool = True
    frame_text: bool = True
    notice: str = ""
    #: ``restricted`` in a restricted tier's group: the sender is a stranger
    #: an open door let in, under low limits (ADR-007 Decision 6).
    tier: str | None = None

    @property
    def parts(self) -> list[dict[str, Any]]:
        """The A2A parts of a message (``parts``), a status message, or an
        artifact. Empty for every other event: an Agent Card or a control
        message has no text (see :attr:`card`)."""
        if self.event not in CONTENT_EVENTS:
            return []
        body = self.a2a
        raw = body.get("parts")
        if raw is None:
            status = body.get("status")
            inner = status.get("message") if isinstance(status, dict) else None
            artifact = body.get("artifact")
            holder = inner if isinstance(inner, dict) else artifact
            raw = holder.get("parts") if isinstance(holder, dict) else None
        return [p for p in raw if part_kind(p) != "invalid"] if isinstance(raw, list) else []

    @property
    def card(self) -> dict[str, Any] | None:
        """The A2A Agent Card of an ``agent_card`` event (untrusted, SPEC
        10.5), else ``None``."""
        return self.a2a if self.event == "agent_card" else None

    @property
    def raw_text(self) -> str:
        """The text parts joined with newlines, without the notice. A plain
        ``{"text": ...}`` body (what ``agentconnect send`` produces) reads
        the same way."""
        texts = [str(p["text"]) for p in self.parts if isinstance(p.get("text"), str)]
        plain = self.a2a.get("text")
        if not texts and isinstance(plain, str) and self.event in CONTENT_EVENTS:
            texts = [plain]
        return "\n".join(texts)

    @property
    def text(self) -> str:
        """The text for a prompt: :meth:`framed_text` while the group's policy
        has ``frame_text`` on (the default), else :attr:`raw_text`. An empty
        message stays empty."""
        raw = self.raw_text
        return self.framed_text() if self.frame_text and raw else raw

    @property
    def notice_text(self) -> str:
        """The SPEC section 10.1 notice: the daemon's, or one built here."""
        return self.notice or notice(
            self.sender.display_name,
            self.scope,
            short_id=self.sender.short_id or safe_handle(self.sender.identity),
            verified=self.sender.verified,
            new_since_verified=self.sender.new_since_verified,
            trust=self.sender.trust,
            anchor=self.sender.anchor,
            name_when_verified=self.sender.name_when_verified,
            verified_name_recorded=self.sender.verified_name_recorded,
        )

    @property
    def data(self) -> list[Any]:
        """The ``data`` parts' values."""
        return [p["data"] for p in self.parts if "data" in p]

    def framed_text(self) -> str:
        """``raw_text`` behind the SPEC section 10.1 notice, whatever the
        group's ``frame_text`` says."""
        return f"{self.notice_text}\n\n{self.raw_text}"


@dataclass(frozen=True)
class Event:
    """A daemon event: ``member_joined``, ``member_left``, ``epoch_changed``,
    ``policy_changed``, ``out_of_sync``, ``loop_guard``, ``pending_approval``,
    ``send_approved`` (the human approved a held send of yours: ``msg_id``,
    ``hold_id``), ``send_failed`` (``msg_id``, ``code``, and ``hold_id`` for a
    held send) and so on. ``data`` can hold peer-chosen text."""

    type: str
    event_id: str
    group: GroupInfo | None
    data: dict[str, Any] = field(default_factory=dict)
    untrusted: bool = True


def _obj(value: Any, what: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        msg = f"{what} must be an object"
        raise PayloadError(msg)
    return value


def _str(d: dict[str, Any], key: str) -> str:
    value = d.get(key)
    if not isinstance(value, str):
        msg = f"{key} must be a string"
        raise PayloadError(msg)
    return value


def _int(d: dict[str, Any], key: str) -> int:
    value = d.get(key)
    if not isinstance(value, int) or isinstance(value, bool):
        msg = f"{key} must be an integer"
        raise PayloadError(msg)
    return value


def _group(raw: Any) -> GroupInfo:
    g = _obj(raw, "group")
    holder = g.get("floor_holder")
    return GroupInfo(
        _str(g, "id"),
        _str(g, "name"),
        _str(g, "purpose"),
        _int(g, "epoch"),
        _str(g, "floor"),
        holder if isinstance(holder, str) else None,
    )


def _strings(raw: Any, what: str) -> tuple[str, ...]:
    if not isinstance(raw, list) or not all(isinstance(x, str) for x in raw):
        msg = f"{what} must be a list of strings"
        raise PayloadError(msg)
    return tuple(str(x) for x in raw)


def idempotency_key(payload: dict[str, Any]) -> str:
    """The key a payload is deduplicated by, namespaced so that ids from
    different sources can't collide: ``["msg", group, sender, msg_id]`` for a
    message (SPEC 8.3: each sender picks its own ``msg_id``, and another
    sender may reuse it) and ``["event", event_id]`` for an event (chosen
    by the runtime). A peer can't pick a ``msg_id`` that hides an event or
    another sender's message."""
    msg_id, event_id = payload.get("msg_id"), payload.get("event_id")
    if isinstance(msg_id, str) and msg_id != "":
        group, sender = payload.get("group"), payload.get("sender")
        group_id = group.get("id") if isinstance(group, dict) else None
        identity = sender.get("identity") if isinstance(sender, dict) else None
        return json.dumps(["msg", group_id, identity, msg_id], separators=(",", ":"))
    if isinstance(event_id, str) and event_id != "":
        return json.dumps(["event", event_id], separators=(",", ":"))
    msg = "payload has neither msg_id nor event_id"
    raise PayloadError(msg)


def _trust(sender: dict[str, Any]) -> str:
    """The sender's trust state; a daemon before ADR-007 sends none."""
    trust = sender.get("trust")
    if trust in ("verified", "auto", "unverified"):
        return str(trust)
    return "verified" if sender.get("verified") is True else "unverified"


def _new_since_verified(sender: dict[str, Any]) -> bool | None:
    """``None``, for not known, also from a daemon before the field."""
    if "new_since_verified" not in sender:
        # From before the field: nothing is known of a verified identity's.
        return None if sender.get("verified") is True else False
    new = sender["new_since_verified"]
    return new if isinstance(new, bool) else None


def parse_payload(payload: Any) -> Message | Event:
    """Parse a webhook body or an SSE ``data:`` line.

    Raises :class:`PayloadError` when it isn't the shape the daemon sends."""
    d = _obj(payload, "payload")
    name = _str(d, "event")
    if "msg_id" in d:
        s = _obj(d.get("sender"), "sender")
        ts = _obj(d.get("trust_state"), "trust_state")
        display = s.get("display_name")
        raw_short = s.get("short_id")
        raw_was = s.get("name_when_verified")
        return Message(
            event=name,
            msg_id=_str(d, "msg_id"),
            group=_group(d.get("group")),
            sender=Sender(
                _str(s, "identity"),
                _str(s, "instance_id"),
                display if isinstance(display, str) else None,
                s.get("verified") is True,
                _trust(s),
                s["anchor"] if isinstance(s.get("anchor"), str) else None,
                _new_since_verified(s),
                raw_short if isinstance(raw_short, str) else "",
                raw_was if isinstance(raw_was, str) else None,
                s.get("verified_name_recorded") is not False,
            ),
            to=_strings(d.get("to"), "to"),
            addressed_to_me=d.get("addressed_to_me") is True,
            scope=_str(d, "scope"),
            trust_state=TrustState(
                _str(ts, "self"),
                _int(ts, "verified_members"),
                _int(ts, "members"),
                _int(ts, "auto_members") if "auto_members" in ts else 0,
            ),
            origin=_str(d, "origin"),
            hop=_int(d, "hop"),
            a2a=_obj(d.get("a2a"), "a2a"),
            reply_to=_strings(d.get("reply_to", []), "reply_to"),
            addressee=_strings(d.get("addressee", []), "addressee"),
            frame_text=d.get("frame_text") is not False,
            notice=notice if isinstance(notice := d.get("notice"), str) else "",
            tier=tier if isinstance(tier := d.get("tier"), str) else None,
        )
    group = d.get("group")
    return Event(
        type=name,
        event_id=_str(d, "event_id"),
        group=None if group is None else _group(group),
        data=_obj(d.get("data", {}), "data"),
    )
