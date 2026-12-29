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
    "old_member": "This device can't ask for a way back: not every member's device is ready to "
    "answer. The messages that waited were not sent.",
    "no_room": "This device can't ask for a way back any more: it has changed its key too "
    "often since the others last confirmed it. The messages that waited were not sent.",
    "not_possible": "This device can't ask for a way back. The messages that waited were not sent.",
}


def _asking(event: Mapping[str, Any], data: Mapping[str, Any]) -> list[str]:
    if event.get("type") == "resync_requested":
        return [
            "This device lost track of the group and asked the members for a way back. Messages "
            "to the group wait until one of them lets it in again. You don't have to do anything."
        ]
    reason = data.get("reason")
    lines = [_NO_WAY_BACK.get(str(reason), _NO_WAY_BACK["not_possible"])]
    members = data.get("members")
    if reason == "old_member" and isinstance(members, list) and members:
        lines.append(f"Ask them to update first: {', '.join(clean(m) for m in members)}.")
        if data.get("owner") is not True:
            group = clean(event.get("group_id"))
            lines.append(
                "If one of them owns the group, they then also have to run "
                f"`agentconnect group succession present {group}`."
            )
    if reason == "not_possible" and members:
        lines.append(
            "If another device of yours runs an older version, update that first: it may be why."
        )
    if reason in {"no_answer", "given_up"}:
        group = clean(event.get("group_id"))
        lines.append(f"To ask the members again now: `agentconnect resync {group}`.")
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


def _elsewhere(data: Mapping[str, Any]) -> str:
    """What is left if no answer leads into the real group. An owner can't be let
    in again by anybody else, and whoever was being removed isn't one to ask."""
    if "new_group" in (data.get("ways") or []):
        return "start a new group"
    but = _people(data.get("removing"))
    return "leave the group and ask a member you trust, outside the group, for a new invite" + (
        f" (not {but}, whom you were removing)" if but else ""
    )


def _returned(event: Mapping[str, Any], data: Mapping[str, Any]) -> list[str]:
    group = clean(event.get("group_id"))
    by = data.get("answered_by")
    who = f" {_person(by)} let it in." if isinstance(by, Mapping) else ""
    lines = [f"This device lost track of the group and is back in it.{who}"]
    lines += _changed(data)
    if data.get("answered_again") is True:
        lines.append(
            "It is the same member as before you had this device ask again. If you don't trust "
            f"that, {_elsewhere(data)}."
        )
    if data.get("confirmed") is not True:
        lines.append(
            "Nobody has confirmed yet that it is the real group, so what you and your agent "
            "send there waits."
        )
        if "wait" in (data.get("ways") or []):
            lines.append("The other members' devices can confirm it by themselves.")
        elif hint := data.get("hint"):
            lines.append(f"You can {clean(hint)}.")
        lines.append(f"`agentconnect resync {group} --confirm` shows what to look at first.")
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


def unconfirmed(view: Mapping[str, Any], gid: str, owner: object) -> list[str]:
    """The group that this device came back to, as `resync` shows it: who let it
    in, what is different, and the ways out that there are."""
    ways = view.get("ways") or []
    by = view.get("answered_by")
    lines = [
        "This device lost track of the group and came back to it. Nobody has confirmed yet that "
        "it is the real group, so what you and your agent send there waits."
    ]
    if isinstance(by, Mapping):
        lines.append(f"Let in by: {_person(by)}.")
    lines += _changed({**view, "owner_after": owner})
    if removing := _people(view.get("removing")):
        lines.append(f"You were removing: {removing}. That goes on once the group is confirmed.")
    if "wait" in ways:
        lines.append("You can wait: the other members' devices can confirm it by themselves.")
    if "confirm" in ways:
        lines.append(f"You can {clean(view.get('hint'))}.")
        lines.append(f"  `agentconnect resync {gid} --confirm`")
    if "ask_again" in ways:
        lines.append("If you think that it isn't the real group, ask for another way back:")
        lines.append(f"  `agentconnect resync {gid}`")
    if ways:
        lines.append(f"If that doesn't help, {_elsewhere(view)}.")
    if "leave" in ways:
        lines.append(f"  `agentconnect leave {gid}`, and if nobody completes that,")
        lines.append(f"  `agentconnect end-leave {gid}`")
    return lines


def to_account_for(view: Mapping[str, Any], gid: str) -> tuple[list[str], list[tuple[str, str]]]:
    """What has to be done before the person can confirm the group: the lines for
    those to compare codes with, and those who are gone, of whom the person has to
    say that they left (their identity, and what to call them)."""
    codes: list[str] = []
    gone: list[tuple[str, str]] = []
    for who in _entries(view.get("to_account_for")):
        if who.get("in_group") is not True:
            gone.append((str(who.get("identity")), _person(who)))
        elif who.get("codes_count") is True:
            command = f"agentconnect verify {gid} {clean(who.get('identity'))}"
            codes.append(f"Compare short codes with {_person(who)}: `{command}`")
    return codes, gone


#: The events that these lines are for.
RETURN = ("resync_requested", "resync_unanswered", "group_resynced")


def way_back(event: Mapping[str, Any], data: Mapping[str, Any]) -> list[str]:
    """The lines below ``event``, one of `RETURN`."""
    if event.get("type") == "group_resynced":
        return _returned(event, data)
    return _asking(event, data)
