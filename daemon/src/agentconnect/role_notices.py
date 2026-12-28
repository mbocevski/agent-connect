"""What ``agentconnect events`` tells the human below the events about who
holds a role, about a removal that failed, about a revoked connection that is
still held, about a member that has sent nothing
(docs/groups.md, "Departed roles" and "Membership events"), about a change that
waits, may have failed, landed late or isn't seen to be followed, about a message
that was never sent or that a rejoin leaves unread, about a request from a device
that claims to be the human's own, and about devices that aren't verified any
more. Identities and names come from peers: every value is cleaned."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from agentconnect.cli_support import clean, when

#: What each value of ``seen`` says of a role holder's instances.
SEEN = {
    "new": "none of its instances was in the group when this node last saw it",
    "known": "its instances were there before, which doesn't prove that it never left",
    "mixed": "some of its instances were there before, some are new",
    "unknown": "this node can't tell whether its instances were there before",
    "absent": "not in the group: it gets the role back if it joins again",
}
CHECK = (
    "Check everyone on this list: an admin who was removed and added again can "
    "still hold the role, and shows as known if it came back with the same instance."
)
UNREAD = (
    "Messages sent to the group while this instance was out can't be read here. "
    "If something was important, ask the others."
)
UNKNOWN_OUTCOME = (
    "The removal may have landed all the same: this node lost sync with the group, "
    "or only the relay says that it was refused. Look at the group as another "
    "member sees it."
)
#: The codes of a change that ended because this node lost the group's state.
LOST_SYNC = ("out_of_sync", "rejoined")
#: What each ``intent`` of a change is, in words. A removal has an event of its
#: own (``removal_failed``).
CHANGES = {
    "add": "adding a member",
    "policy": "changing the group's policy",
    "role": "changing a member's role",
    "owner": "handing the group to a new owner",
    "drop_roles": "taking away the roles of members that left",
    "update": "renewing this node's key",
    "proposals": "taking in that members leave",
    "present": "showing that the owner is there",
    "withdraw_votes": "withdrawing this node's votes",
    "succession": "replacing the owner",
}


def notice(event: Mapping[str, Any]) -> list[str]:
    """The lines below ``event``: none for one that isn't explained."""
    data = event.get("data")
    if not isinstance(data, Mapping):
        return []
    match event.get("type"):
        case "pending_approval":
            lines = [clean(data["warning"])] if data.get("warning") else []
        case "roles_held":
            lines = [
                "This is a new instance of yours. Who holds a role in the group:",
                *_holders(event, data),
            ]
        case "group_rejoined":
            lines = [UNREAD]
            if data.get("roles"):
                lines += ["Who holds a role in the group:", *_holders(event, data)]
        case "removal_failed":
            lines = _removal(data)
        case "member_silent":
            lines = _silent(event, data)
        case "succession_vote_void":
            lines = _void(event, data)
        case "devices_unverified":
            lines = _unverified(event, data)
        case "verified_by_device":
            lines = _by_device(event, data)
        case "held_dropped":
            lines = [
                f"Dropped {clean(data.get('count'))} message(s) of devices that are gone from "
                "the group: more waited than can be held for you."
            ]
        case kind:
            waits = kind == "resync_waits"
            lines = _waits_for_owner(event) if waits else _unanswered(kind, data)
    return lines


def _holders(event: Mapping[str, Any], data: Mapping[str, Any]) -> list[str]:
    lines = []
    for holder in data.get("roles") or []:
        roles = ", ".join(clean(r) for r in holder.get("roles") or [])
        seen = holder.get("seen")
        what = SEEN.get(seen, "")
        lines.append(f"  {clean(holder.get('identity'))}  {roles}  {clean(seen)}: {what}")
    group = clean(event.get("group_id"))
    return [
        *lines,
        CHECK,
        f"The owner takes a role away with `agentconnect group role {group} <identity> member`,"
        f" or `agentconnect group policy {group} --moderator none` for the floor moderator.",
    ]


def _silent(event: Mapping[str, Any], data: Mapping[str, Any]) -> list[str]:
    group, whom = clean(event.get("group_id")), clean(data.get("identity"))
    instance = clean(data.get("instance_id"))
    return [
        f"You added instance {instance} of {whom} a day ago or more, and nothing has",
        "arrived from it yet, not even the message its software sends by itself. It may be",
        "offline, the relay may hold back what it sends, or its software may not have taken",
        "the group up. Ask whoever runs it: if the group isn't there, remove that instance",
        f"(`agentconnect remove {group} {whom} --instance {instance}`) and send a new invite.",
    ]


def _waits_for_owner(event: Mapping[str, Any]) -> list[str]:
    group = clean(event.get("group_id"))
    return [
        "A device that loses track of this group can't come back into it by itself yet: that",
        "needs one more change to the group, made on this node. This node doesn't make it by",
        "itself, because every change by the owner ends the votes for a new one. If no such",
        f"vote should go on, run `agentconnect group succession present {group}`. It changes",
        "nothing else. Any other change you make here does it too.",
    ]


def _devices(named: Any) -> list[tuple[str, str]]:
    """The ``{identity, instance_id}`` of an event's list."""
    listed = named if isinstance(named, list) else []
    of = [d for d in listed if isinstance(d, Mapping)]
    return [(clean(d.get("identity")), clean(d.get("instance_id"))) for d in of]


def _compare(group: str, devices: list[tuple[str, str]]) -> list[str]:
    return [f"  `agentconnect verify {group} {who} --instance {one}`" for who, one in devices]


def _unverified(event: Mapping[str, Any], data: Mapping[str, Any]) -> list[str]:
    group = clean(event.get("group_id"))
    lines = []
    if removed := _devices(data.get("removed")):
        lines.append(f"{clean(data.get('by'))} removed:")
        lines += [f"  {who} instance {one}" for who, one in removed]
    if others := _devices(data.get("devices")):
        lines.append("What a removed device let in doesn't count as verified any more:")
        lines += [f"  {who} instance {one}" for who, one in others]
    if returned := _devices(data.get("returned")):
        lines.append("Removed and added again in one change, so not verified any more:")
        lines += [f"  {who} instance {one}" for who, one in returned]
    if not others and not returned:
        return []
    return [
        *lines,
        "They are still in the group. Ask whoever they belong to, then compare codes with each",
        "or remove it (`agentconnect remove`):",
        *_compare(group, others + returned),
    ]


def _by_device(event: Mapping[str, Any], data: Mapping[str, Any]) -> list[str]:
    group = clean(event.get("group_id"))
    lines = [clean(data["reason"])] if data.get("reason") else []
    members = data.get("members")
    for m in members if isinstance(members, list) else []:
        if not isinstance(m, Mapping):
            continue
        who = clean(m.get("identity"))
        for name, what in (("confirmed", "verified"), ("unconfirmed", "NOT VERIFIED")):
            ids = m.get(name)
            for one in ids if isinstance(ids, list) else []:
                lines.append(f"  {who} instance {clean(one)}  {what}")
    own = data.get("own")
    for one in own if isinstance(own, list) else []:
        lines.append(f"  your own identity, instance {clean(one)}  verified")
    each = data.get("compare_each")
    if isinstance(each, list) and each:
        lines.append(f"Compare with every instance (`agentconnect groups show {group}`):")
        lines += [f"  {clean(who)}" for who in each]
    return lines


def _void(event: Mapping[str, Any], data: Mapping[str, Any]) -> list[str]:
    group, whom = clean(event.get("group_id")), clean(data.get("new_owner"))
    return [
        f"Your vote for {whom} as the new owner no longer counts: the owner's software",
        "has made a change to the group, which ends every vote. It may have done so by",
        "itself. If the owner's device is lost all the same, and you are still an admin",
        "and succession is still on, vote again:",
        f"`agentconnect group succession vote {group} --new {whom}`.",
    ]


def _unseen(data: Mapping[str, Any]) -> list[str]:
    since = data.get("since")
    date = when(since) if isinstance(since, int) else "?"
    lines = [
        f"This node has made {clean(data.get('changes'))} change(s) to the group since {date},",
        "counting the key updates it makes by itself, and hasn't seen the others follow them.",
        "In a quiet group that can be normal: they may be offline, or have had nothing to",
        "send. The relay may also be holding the changes back. This node can't tell which.",
        "If you removed someone, they may still be able to read what the others send,",
        "until the others follow.",
        "Ask the others another way, not through this group, whether they see your latest",
        "change. If they do, have one or two of them send something: that settles this. If",
        "they are online and don't see it, start a new group through another relay.",
    ]
    if data.get("at_limit") is True:
        lines += [
            "This node can't keep track of more changes. You can still make them, a removal",
            "too. But if it loses sync with the group, it may not get back without an invite.",
            "It doesn't renew its key in the group any more until members are heard.",
        ]
    else:
        lines += [
            "It keeps an old key for each of these changes. There are many by now, so it renews",
            "its key in the group only about once a week.",
        ]
    return lines


def _removal(data: Mapping[str, Any]) -> list[str]:
    named = data.get("instances")
    whom = clean(data.get("identity"))
    if named:
        whom = f"{len(named)} instance(s) of {whom}"
    code = clean(data.get("code"))
    still = []
    if data.get("still_member") is True:
        still = [f"As this node sees the group, {whom} is STILL A MEMBER."]
        if named:
            still = [f"As this node sees the group, at least one of the {whom} is STILL IN IT."]
    if data.get("outcome") == "failed":
        return [f"The removal of {whom} failed ({code}).", *still]
    return [
        f"Whether the removal of {whom} went through is unknown ({code}).",
        *still,
        UNKNOWN_OUTCOME,
    ]


def _still_held(data: Mapping[str, Any]) -> list[str]:
    if data.get("hint"):
        return [clean(data["hint"])]
    code = clean(data.get("code"))
    revoke = (
        f"agentconnect trust revoke {clean(data.get('group_id'))} {clean(data.get('identity'))}"
    )
    if code == "no_instance":
        why = "This node doesn't know which device the rule connected, so it removed none."
        again = f"To remove the member with every device: `{revoke} --all-instances`."
    else:
        why = f"The removal of the member that a rule connected failed ({code})."
        again = (
            f"To try again: `{revoke} --all-instances` if you revoked every device of the "
            f"member, or else `{revoke}`."
        )
    return [
        why,
        "The member is still held, and nothing is sent to the group until you act.",
        again,
        f"To let them go on as an ordinary member: `{revoke} --abandon`.",
    ]


def _failed_change(data: Mapping[str, Any]) -> list[str]:
    intent = data.get("intent")
    what = CHANGES.get(intent) if isinstance(intent, str) else None
    if what is None:
        return []
    look = "Look at the group as another member sees it before you rely on either."
    if data.get("code") in LOST_SYNC:
        # The commit is dropped: nothing will tell whether it landed.
        return [
            f"Whether this took effect is unknown: {what}. This node lost sync with the "
            "group before it knew.",
            look,
        ]
    lines = [
        f"Not done, as far as this node knows: {what}. The relay didn't confirm it, and it "
        "may have taken effect all the same.",
        look,
    ]
    if intent != "succession":  # which tells its own success
        lines.append("If this node sees it take effect later, `change_landed` says so.")
    return lines


# What was said to be over, and isn't.
_AFTER_ALL = {
    "auto_connection_resumed": [
        "This connection had not ended after all: the member is still in the group."
    ],
    "change_landed": ["This change was reported as failed. It has taken effect after all."],
}


def _unanswered(kind: object, data: Mapping[str, Any]) -> list[str]:
    if kind == "send_failed" and data.get("sent") is False:
        return ["This message was never sent: nobody has it."]
    if kind == "commit_failed" and data.get("outcome") == "unknown":
        return _failed_change(data)
    if kind == "auto_connection_end_failed":
        return _still_held(data)
    if kind == "changes_unseen":
        return _unseen(data)
    if kind in _WAITS:
        return _waiting(kind, data)
    return _AFTER_ALL.get(str(kind), [])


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


def _unconfirmed(data: Mapping[str, Any]) -> list[str]:
    ways = data.get("ways")
    ways = ways if isinstance(ways, list) else []
    lines = [
        "This device lost track of the group and came back to it. Nobody has confirmed yet "
        "that it is the real group, so what you and your agent send there waits.",
    ]
    if "confirm" not in ways:
        lines.append(
            "Short codes don't help here: the devices of those who are left are ones that you "
            "were removing, or were let in by one."
        )
        if "wait" in ways:
            lines.append("The members who are there can still confirm it by themselves.")
    else:
        if "wait" not in ways:
            lines.append("The members who are there can't confirm it by themselves: it takes you.")
        lines.append(f"You can {clean(data.get('hint'))}.")
    if "leave" in ways:
        lines.append("Or leave the group.")
    if "new_group" in ways:
        lines.append("Or start a new group: you own this one, so you can't just leave it.")
    if data.get("others_wait") is True:
        lines.append(
            "Don't leave it for long: what the other members' agents send may be waiting for you."
        )
    return lines


_ASKING = ("resync_requested", "resync_unanswered")
_WAITS = ("change_waiting", "messages_waiting", "group_unconfirmed", *_ASKING)


def _waiting(kind: object, data: Mapping[str, Any]) -> list[str]:
    if kind in _ASKING:
        return _asking(kind, data)
    if kind == "group_unconfirmed":
        return _unconfirmed(data)
    if kind == "messages_waiting" and data.get("reason") == "removal_first":
        return [
            "What you and your agent send to this group is waiting and has not been sent.",
            "This device came back to the group, and somebody you were removing is still in it. "
            "The removal goes first. If it fails, the rest waits until you remove them "
            "again, no longer want them removed, or leave the group.",
        ]
    if kind == "messages_waiting":
        return [
            "What you and your agent send to this group, and changes to it, are waiting and "
            "have not been sent.",
            "This device lost track of the group and came back to it. Until it is "
            "confirmed that this is the real group, nothing goes out. Then it goes in order.",
        ]
    if not data.get("messages_waiting"):
        return [
            "This change has not taken effect in 10 minutes: this node is offline, or "
            "the relay gives no final answer. It is still being tried."
        ]
    return [
        "Messages to this group are waiting and have not been sent: the relay has given "
        "no final answer to a change that goes before them.",
        "They go out in order once it does, or once this node gives the change up. If it "
        "lasts, reach the members another way and ask whoever runs the relay.",
    ]
