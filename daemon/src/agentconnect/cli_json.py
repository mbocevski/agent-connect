"""The ``--json`` output shapes of the CLI: the contract in one place.

``daemon/tests/test_cli_commands.py`` checks real output against these
shapes, and ``scripts/gen_reference.py`` renders them into ``docs/cli.md``.
Change a shape here (and the command) and the docs follow with
``just docs-gen``. Notation: :mod:`agentconnect.shapes`.
"""

from __future__ import annotations

from typing import Any

from agentconnect.shapes import Opt

SAS: dict[str, Any] = {"decimal": "str", "emoji": "str", "emoji_names": ["str"]}

GROUP_VIEW: dict[str, Any] = {
    "group_id": "str",
    "name": "str",
    "purpose": "str",
    "status": "str",
    "epoch": "int",
    "out_of_sync": "bool",
    "out_of_sync_reason": Opt("str"),
    "stale": "bool",
    "require_verified": "bool",
    "trust_state": {
        "self": "str",
        "verified_members": "int",
        "auto_members": "int",
        "members": "int",
    },
    "verified_summary": "str",
    "close_pending": "bool",
    "paused": Opt({"by": "str", "reason": "str", "since": Opt("int")}),
    "leaving": Opt({"since": "int", "blocked": "bool", "seconds_left": Opt("int")}),
    "mismatch_leave": Opt({"state": "str", "until": "int"}),
    "own_key": Opt(
        {"renewed_at": Opt("int"), "overdue": "bool", "weekly": "bool", "paused": Opt("str")}
    ),
    "changes_unseen": Opt(
        {
            "changes": "int",
            "since": "int",
            "not_heard?": [{"identity": "str", "instance_id": "str"}],
        }
    ),
    "policy_summary": {
        "invite": Opt("str"),
        "remove": Opt("str"),
        "max_members": Opt("int"),
        "max_agent_turns": Opt("int"),
        "freshness": Opt("object"),
    },
    "floor": {
        "mode": Opt("str"),
        "pinned": "bool",
        "moderator": Opt("str"),
        "effective_moderator": Opt("str"),
        "holder": Opt("str"),
    },
    "pending_leaves": [{"identity": "str", "instance_id": "str"}],
    "succession_unsealed_by": Opt([{"identity": "str", "instance_id": "str"}]),
    "members": [
        {
            "identity": "str",
            "fingerprint": "str",
            "short_id": "str",
            "display_name": Opt("str"),
            "display_name_verified": "bool",
            "role": "str",
            "verified": "bool",
            "trust": "str",
            "anchor": Opt("str"),
            "state": "str",
            "name_when_verified?": "str",
            "verified_name_recorded?": "bool",
            "last_known_name?": "str",
            "previous_display_name?": "str",
            "self": "bool",
            "instances": [
                {
                    "instance_id": "str",
                    "leaf_index": "int",
                    "joined_epoch": "int",
                    "self": "bool",
                    "verified": "bool",
                    "added_by": Opt({"identity": "str", "instance_id": "str"}),
                    "new_since_verified": Opt("bool"),
                }
            ],
        }
    ],
    "pending_approvals": "int",
    "hint": Opt("str"),
}

HELD: dict[str, Any] = {
    "hold_id": "str",
    "group_id": "str",
    "direction": "str",
    "sender": "str",
    "instance": "str",
    "msg_id": "str",
    "kind": "str",
    "size": "int",
    "task_id": Opt("str"),
    "created_at": "int",
    "expires_at": "int",
    "clock_unsure?": "bool",
    "group_ended?": "bool",
    "reason?": "str",
    "display_name?": Opt("str"),
    "short_id?": "str",
    "self?": "bool",
    "verified?": "bool",
    "trust?": "str",
    "anchor?": Opt("str"),
    "new_since_verified?": Opt("bool"),
    "device_gone?": "bool",
    "name_when_verified?": "str",
    "verified_name_recorded?": "bool",
}
# The runtime's listing (`GET /v0/listing`, `listing status`).
LISTING: dict[str, Any] = {
    "directory": "str",
    "name": "str",
    "url": "str",
    "state": "str",
    "seq": "int",
    "published_at": Opt("int"),
    "identity": "str",
    "fingerprint": "str",
    "door": Opt({"expires_at": "int", "renews_at": Opt("int"), "expiring": "bool"}),
    "doors_open": "int",
    "token": {"expires_at": "int", "warn_at": "int"},
    "owner_domain": Opt("str"),
    "owner_state": Opt("str"),
    "last_error": Opt({"code": "str", "at": "int"}),
    "retrying": Opt({"since": "int", "code": Opt("str")}),
    # The human token only: knocks waiting for approval, and dropped since start.
    "pending_knocks?": "int",
    "knocks_dropped?": "int",
}
# Knocking (docs/discovery.md): what a knock names and what its owner file said.
KNOCK_LISTING: dict[str, Any] = {
    "directory": "str",
    "name": "str",
    "identity": "str",
    "fingerprint": "str",
}
KNOCK_OWNER: dict[str, Any] = {"domain": Opt("str"), "state": "str"}
KNOCK_INSPECT: dict[str, Any] = {
    "listing": {
        "url": "str",
        "directory": "str",
        "name": "str",
        "identity": "str",
        "fingerprint": "str",
        "short_id": "str",
        "display_name": "str",
        "description": "str",
        "version": "str",
        "organization": Opt("str"),
        "skills": [{"name": "str", "description": "str", "tags": ["str"]}],
        "sha256": "str",
        "token_expires_at": "int",
    },
    "owner": {**KNOCK_OWNER, "fetch": Opt("str"), "checked_at": Opt("int")},
    "door": {"expires_at": "int"},
    "untrusted": "bool",
    "notice": "str",
    "warnings": [{"code": "str", "message": "str"}],
}
KNOCK_SUMMARY: dict[str, Any] = {
    "knock_id": "str",
    "status": "str",
    "gives_up_at": "int",
    "listing": KNOCK_LISTING,
    "owner": KNOCK_OWNER,
    "owner_domain": Opt("str"),
}
CLAIM: dict[str, Any] = {"owner_domain": Opt("str")}
KNOCKS: dict[str, Any] = {
    "knock_id": "str",
    "directory": "str",
    "name": "str",
    "fingerprint": "str",
    "owner_state": "str",
    "display_name": "str",
    "description": "str",
    "status": "str",
    "created_at": "int",
    "gives_up_at": "int",
    "group_id": Opt("str"),
}
# A pending approval (`GET /v0/approvals`, human token): a join, or a knock
# with the knock's fields.
APPROVAL: dict[str, Any] = {
    "kind": "str",
    "request_id": "str",
    "group_id": Opt("str"),
    "identity": "str",
    "display_name": "str",
    "received_at": "int",
    "display_name_verified": "bool",
    "fingerprint": "str",
    "short_id": "str",
    "identity_requests?": "int",
    "instance_id?": Opt("str"),
    "mailbox_id?": "str",
    "listing?": {"directory": "str", "name": "str"},
    "note?": Opt("str"),
    "note_verified?": "bool",
    "ts?": "int",
    "lapses_at?": "int",
    "known?": {"groups": "int", "verified_in": ["str"]},
    "earlier_knocks?": {"rejected": "int", "lapsed": "int"},
    "owner_domain?": "str",
    "owner_domain_check?": Opt("str"),
    "device_key?": Opt("str"),
    "claims?": "str",
    "warning?": "str",
}
HELD_DECISION: dict[str, Any] = {"hold_id": "str", "group_id": "str", "status": "str"}
SAFETY: dict[str, Any] = {
    "group_id": "str",
    "settings": "object",
    "overrides": "object",
    "no_effect?": ["str"],
}

# Label (the command, plus a qualifier where one command has several
# outcomes) to the shape of its stdout with ``--json``.
#: One pin of the `pinned` rule (ADR-007 Decision 4): an identity or a fingerprint.
PIN: dict[str, Any] = {
    "identity?": "str",
    "fingerprint?": "str",
    "label": Opt("str"),
    "no_effect?": "bool",
}
#: A connection `trust pin` moved from another rule.
MOVE: dict[str, Any] = {
    "group_id": "str",
    "identity": "str",
    "rule": "str",
    "ends_before": Opt("int"),
    "lifetime_after_secs": Opt("int"),
    "reveals_group": "bool",
}
RULE: dict[str, Any] = {
    "name": "str",
    "kind": "str",
    "enabled": "bool",
    "created_at": "int",
    "changed_at": "int",
    "caps": {
        "new_per_hour": "int",
        "new_per_day": "int",
        "open_at_once": "int",
        "lifetime_secs": Opt("int"),
    },
    "profile": "str",
    "purpose": Opt("str"),
    "fields": "object",
    "no_effect?": ["str"],
    "unknown_here?": ["str"],
}

#: A connection a standing rule made (``trust connections``; ADR-007 Decision 8).
AUTOMATIC = {
    "request_id": "str",
    "source": "str",
    "rule": "str",
    "anchor": "str",
    "detail": Opt("str"),
    "introducer": Opt("str"),
    "group_id": "str",
    "identity": "str",
    "fingerprint": "str",
    "short_id": "str",
    "display_name": "str",
    "note": Opt("str"),
    "display_name_verified": "bool",
    "listing?": {"directory": "str", "name": "str"},
    "approved_at": "int",
    "expires_at": Opt("int"),
    "state": "str",
    "name_when_verified?": "str",
    "verified_name_recorded?": "bool",
}

SCHEMAS: dict[str, Any] = {
    "group create": {"group_id": "str", "name": "str", "purpose": "str"},
    "group policy": {
        "group_id": "str",
        "status": "str",
        "waiting?": "bool",
        "changes": "object",
        "warning?": "str",
    },
    "group role": {
        "group_id": "str",
        "identity": "str",
        "role": "str",
        "status": "str",
        "waiting?": "bool",
    },
    "group transfer": {
        "group_id": "str",
        "identity": "str",
        "keep_admin": "bool",
        "status": "str",
        "waiting?": "bool",
    },
    "group succession status": {
        "group_id": "str",
        "succession": Opt({"quorum": "int"}),
        "round": "int",
        "owner": "str",
        "votes": [{"voter": "str", "old_owner": "str", "new_owner": "str", "expires_at": "int"}],
        "commit_due": Opt("int"),
    },
    "group succession vote": {
        "group_id": "str",
        "old_owner": "str",
        "new_owner": "str",
        "round": "int",
        "expires_at": "int",
        "notice": "str",
    },
    "group succession withdraw": {"group_id": "str", "status": "str", "waiting?": "bool"},
    "group succession present": {"group_id": "str", "status": "str", "waiting?": "bool"},
    "group floor": {"group_id": "str", "holder": Opt("str"), "status": "str", "msg_id": "str"},
    "group adapters": {"group_id": "str", "adapters": Opt(["str"]), "delivers_to": ["str"]},
    "group resume": {"group_id": "str", "msg_id": "str", "was_paused": "bool"},
    "invite create": {
        "url": "str",
        "invite_id": "str",
        "group_id": "str",
        "expires_at": "int",
        "max_uses": "int",
        "require_verified": "bool",
        "replica": "bool",
        "instance": Opt("str"),
        "pinned_only": "bool",
        "no_fallback": "bool",
        "reminder": "str",
    },
    "invite revoke": {"revoked?": "str", "revoking?": "str"},
    "identity export": {
        "file": "str",
        "identity": "str",
        "fingerprint": "str",
        "code": "str",
        "warning": "str",
    },
    "identity import": {
        "identity": "str",
        "fingerprint": "str",
        "instance_id": "str",
        "device_key": "str",
        "data_dir": "str",
        "next": "str",
    },
    "accept (approved)": {
        "status": "str",
        "invite_id": "str",
        "inviter_name": "str",
        **GROUP_VIEW,
    },
    "accept (still pending)": {
        "status": "str",
        "invite_id": "str",
        "name": "str",
        "purpose": "str",
        "inviter_name": "str",
        "group_id": "null",
    },
    "groups list": {
        "groups": [
            {
                "group_id": "str",
                "name": "str",
                "status": "str",
                "epoch": "int",
                "members": "int",
                "out_of_sync": "bool",
                "stale": "bool",
            }
        ]
    },
    "groups show": GROUP_VIEW,
    "approvals list": {
        "scope": "str",
        "approvals": [
            {
                "kind": "str",
                "request_id": "str",
                "group_id": Opt("str"),
                "group_name": Opt("str"),
                "display_name": "str",
                "display_name_verified": "bool",
                "identity": "str",
                "fingerprint": "str",
                "short_id": "str",
                "received_at": "int",
                "device_key?": Opt("str"),
                "claims?": "str",
                "warning?": "str",
                "identity_requests?": "int",
                "instance_id?": Opt("str"),
                "mailbox_id?": "str",
                "listing?": {"directory": "str", "name": "str"},
                "note?": Opt("str"),
                "note_verified?": "bool",
                "lapses_at?": "int",
                "known?": {"groups": "int", "verified_in": ["str"]},
                "earlier_knocks?": {"rejected": "int", "lapsed": "int"},
            }
        ],
        "messages": [HELD],
    },
    "approvals approve": {"request_id": "str", "status": "str", "group_id": "str"},
    "approvals approve (knock)": {
        "request_id": "str",
        "kind": "str",
        "status": "str",
        "group_id": "str",
        "listing": {"directory": "str", "name": "str"},
    },
    "approvals approve (held message)": HELD_DECISION,
    "approvals reject": {"request_id": "str", "status": "str"},
    "approvals reject (held message)": HELD_DECISION,
    "safety show": SAFETY,
    "safety set": {**SAFETY, "unknown_here?": ["str"]},
    "remove": {
        "group_id": "str",
        "identity": "str",
        "status": "str",
        "waiting?": "bool",
        "instances?": ["str"],
        "let_in": [{"identity": "str", "instance_id": "str"}],
    },
    "audit": {
        "audit": [
            {
                "seq": "int",
                "group_id": "str",
                "at": "int",
                "direction": "str",
                "sender": "str",
                "msg_id": "str",
                "kind": "str",
                "size": "int",
                "decision": "str",
                "reason": "str",
                "names?": {"old": Opt("str"), "new": Opt("str"), "ignored?": "str"},
            }
        ],
        "suppressed": [
            {
                "group_id": "str",
                "sender": "str",
                "decision": "str",
                "count": "int",
                "first_at": "int",
                "last_at": "int",
            }
        ],
    },
    "transcript": {
        "transcript": [
            {
                "seq": "int",
                "group_id": "str",
                "at": "int",
                "direction": "str",
                "sender": "str",
                "msg_id": "str",
                "kind": "str",
                "inner": "object",
            }
        ],
        "untrusted": "bool",
    },
    "verify (verified)": {
        "outcome": "str",
        "group_id": "str",
        "verified": ["str"],
        "run": "str",
        "sas": SAS,
        "labels": {"self": "str", "peer": "str"},
        "devices": ["str"],
    },
    "verify (mismatch)": {
        "outcome": "str",
        "group_id": "str",
        "status": "str",
        "ownership_transfer": Opt(
            {"new_owner": "str", "new_owner_name": Opt("str"), "confirmed": "bool"}
        ),
        "ownership_transfer_unknown?": "bool",
        "hint?": "str",
        "mismatch_leave": Opt({"state": "str", "until": "int"}),
    },
    "unverify": {"group_id": "str", "identity": "str", "instance": Opt("str"), "verified": "bool"},
    "confirm-device": {"group_id": "str", "instance": "str", "verified": "bool"},
    "leave": {"group_id": "str", "status": "str", "waiting?": "bool"},
    "end-leave": {"group_id": "str", "status": "str"},
    "resync": {"group_id": "str", "status": "str", "connected?": "bool"},
    "removals": {
        "group_id": "str",
        "removals": [
            {
                "identity": "str",
                "short_id": "str",
                "display_name": Opt("str"),
                "mailbox_id": Opt("str"),
                "instance_id": Opt("str"),
            }
        ],
    },
    "withdraw-removal": {
        "group_id": "str",
        "identity": "str",
        "status": "str",
        "succession_waits": "bool",
    },
    "stay": {"group_id": "str", "status": "str"},
    "send": {
        "msg_id": "str",
        "group_id": "str",
        "hint": Opt("str"),
        "to?": ["str"],
        "triggers?": ["str"],
    },
    "close": {"msg_id": "str", "group_id": "str"},
    "listing publish": {
        "directory": "str",
        "name": "str",
        "url": "str",
        "identity": "str",
        "fingerprint": "str",
        "seq": "int",
        "state": "str",
        "door_expires_at": Opt("int"),
        "renews_at": Opt("int"),
        "token_expires_at": "int",
        "owner_domain": Opt("str"),
        "owner_state": Opt("str"),
        "warnings": [{"code": "str", "message": "str"}],
    },
    "listing withdraw": {
        "directory": "str",
        "name": "str",
        "seq": "int",
        "state": "str",
        "doors_closed": "int",
        "doors_close_pending": "int",
        "forced": "bool",
    },
    "listing status": {"listing": Opt(LISTING)},
    "trust pin": {"rule": RULE, "moved": [MOVE]},
    "trust unpin": {"rule": Opt(RULE)},
    "trust list": {"pins": [PIN]},
    "trust block": {
        "identity": "str",
        "rejected": "int",
        "withdrawn": "int",
        "groups": ["str"],
    },
    "trust unblock": {"identity": "str"},
    "trust blocked": {
        "blocks": [
            {
                "identity": "str",
                "fingerprint": "str",
                "blocked_at": Opt("int"),
                "paused_until": Opt("int"),
                "rejected": "int",
                "lapsed": "int",
            }
        ]
    },
    "trust rule list": {"rules": [RULE]},
    "trust rule show": RULE,
    "trust rule enable": RULE,
    "trust rule disable": {**RULE, "withdrawal?": Opt("object")},
    "trust rule remove": {"name": "str", "status": "str"},
    "trust rule change": RULE,
    "trust rule add owner-domain": RULE,
    "trust rule add open": {**RULE, "notes": ["str"]},
    "trust claim-domain": CLAIM,
    "trust rule add introductions": RULE,
    "trust allow-agent-introductions": {"group_id": "str", "agent_may_introduce": "bool"},
    "trust revoke --introduced-by": {
        "introducer": "str",
        "ending": [{"group_id": "str", "identity": "str"}],
    },
    "introduce": {
        "intro_id": "str",
        "group_id": "str",
        "recipient": "str",
        "introduced": "str",
        "expires_at": "int",
        "stale?": "bool",
        "warning?": "str",
    },
    "trust connections": {"connections": [AUTOMATIC]},
    "trust revoke": {
        "group_id": "str",
        "identity": "str",
        "status": "str",
        "rules_still_matching": ["str"],
        "may_still_land?": "bool",
        "introduced?": [{"group_id": "str", "identity": "str", "rule": "str"}],
    },
    "knock (joined)": {
        "status": "str",
        "knock_id": "str",
        "group_id": "str",
        "listing": KNOCK_LISTING,
        "owner": KNOCK_OWNER,
        "hint": "str",
    },
    "knock (sent)": {
        "status": "str",
        "knock_id": "str",
        "gives_up_at": "int",
        "listing": KNOCK_LISTING,
        "owner": KNOCK_OWNER,
        "group_id": "null",
    },
    "knocks": {"knocks": [KNOCKS], "untrusted": "bool"},
    "events (one object per line)": {
        "seq": "int",
        "group_id": Opt("str"),
        "type": "str",
        "data": "object",
        "at": "int",
        "event_id": "str",
    },
}

# What the less obvious values mean, rendered under the shape.
NOTES: dict[str, str] = {
    "accept (approved)": (
        "`status` is `joined`. The rest is the `groups show` object. There is no short code "
        "here: compare it with `agentconnect verify` (SPEC 11)."
    ),
    "accept (still pending)": "`status` is `pending`: the wait ended before the inviter approved.",
    "groups show": (
        "There is no group-wide short code: each pair of members compares its own with "
        "`agentconnect verify` (SPEC 11). `hint` is set "
        "while the group is unverified: relay it to the human, don't act on it. "
        "`leaving` is set while this instance leaves the group; `blocked` means it is the "
        "owner's last instance, which must hand ownership over first; "
        "`seconds_left` is how long the daemon must still run until the leave ends here "
        "without a commit, `null` if it doesn't, as for the owner. Each member lists "
        "its `instances`; `self` marks this one."
    ),
    "approvals list": (
        "`scope` is `human`, or `agent` when only the agent token is at hand (an agent's "
        "user in the separate-OS-user mode): then the list holds only the agent's own held "
        "sends, whatever waits for the human. `messages` are the messages the safety policy "
        "holds: `direction` is `in` (from `sender`) or `out` (your agent's). `claims` and "
        "`warning` are there for a join by a device that claims to be you (`own_identity`), "
        "or to belong to the group's owner (`group_owner`) or an admin (`group_admin`), and "
        "say what to check."
    ),
    "approvals approve": "`status` is `approving`.",
    "approvals approve (knock)": (
        "`status` is `approving`: the new group exists, and the knocker joins it once "
        "its Add and Welcome went out."
    ),
    "approvals approve (held message)": "`status` is `approved`.",
    "approvals reject": "`status` is `rejected`.",
    "approvals reject (held message)": "`status` is `rejected`.",
    "safety show": (
        "`settings` is what applies (its `senders` holds per-member limits); "
        "`overrides` is what this group sets over the `[policy]` defaults. `no_effect` names "
        "senders whose limits apply to nobody, because no identity can read like that."
    ),
    "remove": (
        "`status` is `removing`: the commit is queued. `instances` is there with `--instance`. "
        "`let_in` lists the devices that those removed let in, directly or through others. Those "
        "of the same identity, let in without anybody else in between, aren't verified any more "
        "once the removal lands. The others keep the state they have."
    ),
    "audit": (
        "`decision` is `deliver`, `deliver_as_context`, `hold_for_approval`, `drop`, "
        "`approved`, `rejected`, `cancelled` or `expired`. There is never a body, but for a "
        "name card's `names`: the member's name before and after it, and `ignored` if the "
        "card's isn't shown because another device of the member has a full card. "
        "`suppressed` counts, per group, sender and decision, the security rows that "
        "fell between a sender's oldest and newest half of its share: they are not kept."
    ),
    "verify (verified)": (
        "`outcome` is `verified`; `verified` lists the identity compared with, `run` the SAS "
        "run whose code (`sas`) and instance labels (`labels`) both humans read. The "
        "instance that `labels.peer` begins is marked, and of the member's others those in "
        "`devices`, of which you said that their human knows them."
    ),
    "confirm-device": "`verified` is `true`: the device counts as verified, at this one only.",
    "unverify": (
        "`verified` is `false`. `instance` is the one named with --instance, or null for "
        "every instance of the member."
    ),
    "verify (mismatch)": (
        "`outcome` is `mismatch` and `status` is `left`. When `confirmed` is "
        "false, or the view was forked, the members must recreate the group "
        "(SPEC 11). `ownership_transfer_unknown` (`true`) and `hint`, which says how to "
        "check, are there only when the daemon was gone before the hand-over could be read."
    ),
    "leave": "`status` is `left` or `leaving`.",
    "end-leave": "`status` is `left`.",
    "resync": (
        "`status` is `asking`, or `confirmed` with --confirm. If `connected` is false, the "
        "members are asked once the relay is connected."
    ),
    "removals": "`mailbox_id` is null if every device of the member is to go.",
    "withdraw-removal": "`status` is `withdrawn`.",
    "stay": "`status` is `staying`.",
    "listing publish": (
        "`state` is `published`. `owner_state` is what the directory reported, for "
        "information only. A directory that didn't answer is `publish_retrying` (exit 1): "
        "the daemon keeps sending the same signed listing."
    ),
    "listing withdraw": (
        "`state` is `withdrawn`, or `withdrawn_locally` with `forced` true after "
        "`--force`: recorded here only, and the directory may still list it. Until the "
        "directory takes the withdrawal the command fails with `withdraw_pending` "
        "(exit 1); the doors are closed already and the daemon keeps sending it."
    ),
    "listing status": (
        "`listing` is `null` when the runtime has never had a listing. With the human "
        "token it adds `pending_knocks` and `knocks_dropped` (since the runtime started)."
    ),
    "knock (joined)": (
        "The owner's human approved: `group_id` is the new group. `owner.state` is this "
        "daemon's own check of the owner domain. Compare the short code with the owner "
        "(`agentconnect verify`) before trusting the group."
    ),
    "knock (sent)": (
        "`--wait 0`, or the wait ended first: the knock waits until `gives_up_at`. With "
        "no answer by then the command fails with `no_answer` (exit 1), which never says "
        "why: the owner may be offline or busy, or chose not to answer."
    ),
    "knocks": (
        "`status` is `queued`, `sent`, `joined` (with `group_id`), `lapsed` (no answer) "
        "or `failed`. `display_name` and `description` are the listing's card text, "
        "written by its owner: `untrusted`."
        " An `owner_state` of `unchecked_since_update` was recorded by an earlier version, and the"
        " domain hasn't answered a check since"
        " ([discovery.md](discovery.md#owner-states-from-an-earlier-version))."
    ),
}
