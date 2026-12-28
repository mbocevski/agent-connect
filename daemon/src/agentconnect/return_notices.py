"""What ``agentconnect events`` tells the human below the events about this
device's way back into a group that it lost track of (docs/groups.md, "Membership
events"). Identities and names come from peers: every value is cleaned."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from agentconnect.cli_support import clean

# Why a way back that was asked for doesn't come, by `reason`.
_NO_WAY_BACK = {
    "no_answer": "No member has let this device back in for a day. It keeps asking, and comes "
    "back as soon as one does. Messages to the group wait until then.",
    "given_up": "No member has let this device back in for 30 days. It has stopped asking, and "
    "the messages that waited were not sent.",
    "not_member": "The relay says that this device isn't in the group any more. The messages "
    "that waited were not sent.",
    "old_member": "This device can't ask for a way back: a member's version is too old for "
    "it. The messages that waited were not sent.",
    "no_room": "This device can't ask for a way back any more: it has changed its key too "
    "often since the others last confirmed it. The messages that waited were not sent.",
    "not_possible": "This device can't ask for a way back. The messages that waited were not sent.",
}


def _asking(kind: object, data: Mapping[str, Any]) -> list[str]:
    if kind == "resync_requested":
        return [
            "This device lost track of the group and asked the members for a way back. Messages "
            "to the group wait until one of them lets it in again. You don't have to do anything."
        ]
    reason = data.get("reason")
    lines = [_NO_WAY_BACK.get(str(reason), _NO_WAY_BACK["not_possible"])]
    members = data.get("members")
    if reason == "old_member" and isinstance(members, list) and members:
        lines.append(f"Ask them to update first: {', '.join(clean(m) for m in members)}.")
    if reason == "not_member":
        lines.append("A new invite from a member you trust brings it back.")
    elif data.get("owner") is True:
        lines.append(
            "You own this group, so only another device of yours can remove this one and invite "
            "it again. Without one, start a new group."
        )
    else:
        lines.append(
            "Another way back: ask an admin you trust to remove this device from the group and "
            "to send you a new invite."
        )
    return lines


def _entries(value: object) -> list[Mapping[str, Any]]:
    return [v for v in value if isinstance(v, Mapping)] if isinstance(value, list) else []


def _person(who: Mapping[str, Any]) -> str:
    name = who.get("display_name")
    identity = clean(who.get("identity"))
    return f"{clean(name)} ({identity})" if name else identity


def _people(value: object) -> str:
    """Each once, however many devices of theirs are listed."""
    return ", ".join(dict.fromkeys(_person(w) for w in _entries(value)))


def _fields(value: object) -> str:
    return ", ".join(clean(f) for f in value) if isinstance(value, list) else ""


def _changed(data: Mapping[str, Any]) -> list[str]:
    changes = data.get("changes")
    if not isinstance(changes, Mapping):
        return []
    lines = []
    before, after = changes.get("owner_before"), data.get("owner_after")
    if before != after:
        lines.append(f"The owner is now {clean(after)}. It was {clean(before)}.")
    for key, what in (
        ("joined", "New in the group"),
        ("gone", "Not in the group any more"),
        ("devices", "Members with a device that is new to this one"),
    ):
        if people := _people(changes.get(key)):
            lines.append(f"{what}: {people}.")
    if fields := _fields(changes.get("policy")):
        lines.append(f"Changed in the group's policy: {fields}.")
    if fields := _fields(changes.get("lost")):
        lines.append(f"What you had changed there may be lost, so look at it again: {fields}.")
    return lines


def _returned(event: Mapping[str, Any], data: Mapping[str, Any]) -> list[str]:
    group = clean(event.get("group_id"))
    by = data.get("answered_by")
    who = f" {_person(by)} let it in." if isinstance(by, Mapping) else ""
    lines = [f"This device lost track of the group and is back in it.{who}"]
    lines += _changed(data)
    if data.get("confirmed") is not True:
        lines.append(
            "Nobody has confirmed yet that it is the real group, so what you and your agent "
            "send there waits."
        )
        if "wait" in (data.get("ways") or []):
            lines.append("The other members' devices can confirm it by themselves.")
        elif hint := data.get("hint"):
            lines.append(f"You can {clean(hint)}.")
    lines.append("Nobody in it shows as verified any more: compare short codes again.")
    closed = _entries(data.get("invites_closed"))
    if closed:
        ids = ", ".join(clean(i.get("invite_id")) for i in closed)
        lines.append(f"Your invites to it are closed, and their links don't work any more: {ids}.")
        ended = sum(n for i in closed if isinstance(n := i.get("requests"), int))
        if ended:
            lines.append(f"With them ended {ended} request(s) to join.")
        lines.append(f"`agentconnect invite create --group {group}` makes a new one.")
    return lines


#: The events that these lines are for.
RETURN = ("resync_requested", "resync_unanswered", "group_resynced")


def way_back(event: Mapping[str, Any], data: Mapping[str, Any]) -> list[str]:
    """The lines below ``event``, one of `RETURN`."""
    if event.get("type") == "group_resynced":
        return _returned(event, data)
    return _asking(event.get("type"), data)
