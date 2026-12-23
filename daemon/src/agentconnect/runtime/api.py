"""The local control API: small JSON over HTTP/1.1.

Transport: a Unix socket in the data directory (mode 0600) by default, or
``127.0.0.1:<port>`` when configured. The server is a minimal asyncio
HTTP/1.1 implementation (one request per connection, ``Content-Length``
bodies only, 1 MiB cap), so the daemon needs no web framework.

Authentication: ``Authorization: Bearer <token>``. There are two tokens,
each in a 0600 file in the data directory:

* ``api-token`` (scope ``agent``): everything an agent integration may do;
* ``human-token`` (scope ``human``): additionally approving JoinRequests,
  knocks and held messages, marking members verified, removing members,
  creating a replica invite (ADR-005: provisioning a replica is the human's),
  changing or reading the group's safety policy, audit log and transcript,
  and publishing a listing (SPEC 13.2.2: an agent can't put itself into a
  public directory; withdrawing is allowed to either token). Knocks this
  runtime received, and the events about them, are the human's only.

Approval and verification are human decisions (SPEC §6.2, §11). An agent
that could approve joins or mark the SAS as compared would defeat both
checks, so those endpoints refuse the agent token. Hand only ``api-token``
to agent tooling. (Both files are readable by the same OS user; the split
keeps agent integrations from holding the human capability by default, it is
not a sandbox.)

Separate-OS-user mode (:mod:`agentconnect.isolation`): the socket is opened
to an agent group, every connection's peer UID is checked against an
allowlist, and the human token is accepted only from the daemon's own UID or
a configured human UID.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import re
import ssl
import stat
from collections import Counter
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

from agentconnect import log
from agentconnect.api_tls import ensure_certificate, server_context
from agentconnect.cli_json import (
    APPROVAL,
    CLAIM,
    HELD,
    KNOCK_INSPECT,
    KNOCK_SUMMARY,
    KNOCKS,
    LISTING,
)
from agentconnect.cli_json import RULE as _RULE
from agentconnect.clock import Clock, SystemClock
from agentconnect.deliveries import DeliveryQueue
from agentconnect.isolation import PeerGate
from agentconnect.runtime.agent import AgentApi, a2a_text
from agentconnect.runtime.engine import Engine
from agentconnect.runtime.errors import ApiError, error_reply
from agentconnect.shapes import Opt
from agentconnect.sockets import bind_path, prepare_bind_dir
from agentconnect.sse import SseAdapter, Subscription
from agentconnect.tasks import cancel_and_wait
from agentconnect.tokens import API_TOKEN_FILE, HUMAN_TOKEN_FILE, RESTRICTED_TOKEN_FILE, TokenDigest

LOG = log.get("agentconnect.api")

MAX_BODY = 1 << 20
MAX_HEADER = 16 << 10
HEADER_TIMEOUT = 2.0  # seconds to send the request line and the headers
RENEW_RETRY_SECS = 3600.0  # a failed certificate renewal is tried again after this
READ_TIMEOUT = 10.0  # seconds to send a whole request
# Connections whose request line and headers haven't all arrived (no token
# checked yet), in all and per peer UID where the socket reports one (the
# separate-OS-user mode). A connection whose headers arrived is never
# closed to make room. Past a limit, a new connection closes an unfinished
# one that has waited EVICT_AFTER seconds: of its own UID at that UID's
# limit, else of the UID holding the most; one that has sent nothing first,
# then the oldest (503 busy). So idle or half-sent connections can't keep
# out a request that has a token, and requests that arrive together (an
# SDK's parallel calls) don't push each other out. Past a hard limit,
# waiting doesn't count, and the oldest one that sent part of a request
# and stalled goes first. On TCP there is no UID: only the totals apply.
MAX_PENDING = 32
MAX_PENDING_PER_PEER = 8
MAX_PENDING_HARD = 128
MAX_PENDING_PER_PEER_HARD = 64
EVICT_AFTER = 0.5
# Requests in progress at most once their token is checked, per token: the
# agent token's (long polls included) can't take the human token's. Only
# the human's own tools hold the human token (in the separate-OS-user mode
# only the human's UIDs may use it), so only they can use up its 16.
MAX_AGENT_REQUESTS = 48
MAX_HUMAN_REQUESTS = 16
# The restricted tier's token has its own: a stranger's agent can't use up
# the main agent's requests, nor the main agent the tier's.
MAX_RESTRICTED_REQUESTS = 16
# Event streams (GET /v0/events as SSE) per peer UID in the
# separate-OS-user mode: one agent user can't hold every agent request.
MAX_STREAMS_PER_PEER = 16
SCOPE = "_scope"  # handler parameter carrying the request's token scope
#: The restricted tier's socket, in isolation.restricted_dir (ADR-007 Decision 6).
RESTRICTED_SOCKET = "agentconnect.sock"
ACCEPT = "_accept"  # ... the Accept header
LAST_EVENT_ID = "_last_event_id"  # ... the Last-Event-ID header

STATUS_TEXT = {
    200: "OK",
    400: "Bad Request",
    401: "Unauthorized",
    408: "Request Timeout",
    403: "Forbidden",
    404: "Not Found",
    405: "Method Not Allowed",
    409: "Conflict",
    410: "Gone",
    413: "Payload Too Large",
    422: "Unprocessable Content",
    429: "Too Many Requests",
    500: "Internal Server Error",
    502: "Bad Gateway",
    503: "Service Unavailable",
}


async def _close(writer: asyncio.StreamWriter) -> None:
    """Close and wait, so no transport outlives the server that made it."""
    writer.close()
    with contextlib.suppress(ConnectionError, OSError):
        await writer.wait_closed()


class SseStream:
    """A handler result that keeps the connection open and writes SSE frames
    until the client goes away (``text/event-stream``, see :mod:`sse`)."""

    def __init__(self, hub: SseAdapter, sub: Subscription, peer: int | None = None) -> None:
        self.hub, self.sub, self.peer = hub, sub, peer
        self._stop = asyncio.Event()

    def stop(self) -> None:
        """End the stream (the daemon is shutting down)."""
        self._stop.set()

    async def run(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writer.write(
            b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\n"
            b"cache-control: no-cache\r\nconnection: close\r\n\r\n: connected\n\n"
        )
        gone = asyncio.ensure_future(reader.read(1))  # EOF: the client left
        stopped = asyncio.ensure_future(self._stop.wait())
        try:
            await writer.drain()
            while not gone.done() and not stopped.done():
                if self.sub.overflowed and self.sub.queue.empty():
                    break  # too slow: the client resumes with Last-Event-ID
                get = asyncio.ensure_future(self.sub.queue.get())
                await asyncio.wait({get, gone, stopped}, return_when=asyncio.FIRST_COMPLETED)
                if not get.done():
                    get.cancel()
                    break
                writer.write(get.result().frame())
                await writer.drain()
        except ConnectionError:
            pass
        finally:
            self.hub.unsubscribe(self.sub)
            gone.cancel()
            stopped.cancel()
            await _close(writer)


MAX_POLL_SECS = 60  # the longest one GET /v0/deliveries waits
MAX_POLLS = 4  # GET /v0/deliveries waiting at once, per token


class DeliveryPoll:
    """A handler result that waits for deliveries (``GET /v0/deliveries``)
    while watching the connection: a caller that goes away leases nothing,
    and a stopping server answers at once (empty)."""

    def __init__(
        self,
        queue: DeliveryQueue,
        stopping: asyncio.Event,
        done: Callable[[], None],
        **take: Any,
    ) -> None:
        self.queue, self.stopping, self.done, self.take = queue, stopping, done, take

    async def run(self, reader: asyncio.StreamReader) -> dict[str, Any] | None:
        """The answer, or ``None`` if the caller left first."""
        gone = asyncio.ensure_future(reader.read(1))  # EOF: the client left
        taking = asyncio.ensure_future(self.queue.take(stop=self.stopping, **self.take))
        try:
            await asyncio.wait({gone, taking}, return_when=asyncio.FIRST_COMPLETED)
            if not taking.done():
                return None
            batch = taking.result()
            if gone.done():
                self.queue.release(batch.lease, [t.delivery_id for t in batch.items])
                return None
        finally:
            self.done()
            gone.cancel()
            await cancel_and_wait(taking)
        return {
            "deliveries": [
                {"delivery_id": str(t.delivery_id), "message": t.payload} for t in batch.items
            ],
            "lease": batch.lease,
            "more": batch.more,
            "untrusted": True,
        }


@dataclass
class Connection:
    """One connection's request: which token's requests it counts as."""

    agent: bool = False
    human: bool = False
    tier: bool = False  # counts as a restricted-token request
    # Came in on the restricted tier's socket: only its token is taken there.
    restricted: bool = False


@dataclass(eq=False)
class Pending:
    """A connection whose request line and headers haven't all arrived."""

    peer: int | None  # its UID, where the socket reports one
    task: asyncio.Task[Any] | None  # the task serving it
    writer: asyncio.StreamWriter
    since: float  # loop time it was accepted
    started: bool = False  # it has sent a byte


Handler = Callable[[dict[str, str], dict[str, Any]], Awaitable[Any]]


class Route:
    def __init__(
        self,
        method: str,
        pattern: str,
        handler: Handler,
        human: bool = False,
        restricted: bool = False,
    ) -> None:
        self.restricted = restricted
        self.method = method
        self.regex = re.compile(
            "^" + re.sub(r"{(\w+)}", r"(?P<\1>[A-Za-z0-9_:.-]+)", pattern) + "$"
        )
        self.handler = handler
        self.human = human


@dataclass(frozen=True)
class RouteSpec:
    """One route: where it is served, who may call it and what it takes and
    returns. The table below is the only place routes are declared; the server
    is built from it and ``docs/api.md`` is generated from it
    (``scripts/gen_reference.py``)."""

    method: str
    path: str  # `{name}` segments become handler parameters
    handler: str  # name of the ApiServer method that serves it
    summary: str
    request: Any = None  # shape of the JSON body (None: no body); see shapes.py
    response: Any = None  # shape of the JSON answer
    query: str = ""  # query parameters, described in words
    human: bool = False  # True: the human token only
    # The restricted tier's agent may call it too, for its groups (ADR-007
    # Decision 6). Its token reaches no other route.
    restricted: bool = False


_GROUP_INFO: dict[str, Any] = {
    "group_id": "str",
    "name": "str",
    "purpose": "str",
    "status": "str",
    "epoch": "int",
    "policy": "object",
    "out_of_sync": "bool",
    "out_of_sync_reason": Opt("str"),
    "stale": "bool",
    "adapters": Opt(["str"]),
    "delivers_to": ["str"],
    "delivery_held": "bool",
    "trust_state": {
        "self": "str",
        "verified_members": "int",
        "auto_members": "int",
        "members": "int",
    },
    "leaving": Opt({"since": "int", "blocked": "bool"}),
    "mismatch_leave": Opt({"state": "str", "until": "int"}),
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
    "members": [
        {
            "identity": "str",
            "fingerprint": "str",
            "display_name": Opt("str"),
            "display_name_verified": "bool",
            "role": "str",
            "verified": "bool",
            "trust": "str",
            "anchor": Opt("str"),
            "instances": [
                {
                    "instance_id": "str",
                    "mailbox_id": "str",
                    "leaf_index": "int",
                    "joined_epoch": "int",
                    "self": "bool",
                }
            ],
            "instances_since_verified": Opt(["str"]),
            "self": "bool",
            "listed_as?": {
                "directory": "str",
                "name": "str",
                "owner_domain": Opt("str"),
                "owner_state": "str",
            },
        }
    ],
    "agent_cards": "object",
    "origin?": {"kind": "str", "directory": "str", "name": "str"},
}

_HELD: dict[str, Any] = HELD

_SAS_RUN: dict[str, Any] = {
    "run": "str",
    "group_id": "str",
    "peer": "str",
    "peer_name": Opt("str"),
    "epoch": Opt("int"),
    "state": "str",
    "unpaired": "bool",
    "peer_started": "bool",
    "reason": Opt("str"),
    "warning": "bool",
    "committer": Opt("str"),
    "next": Opt("str"),
    "warnings": "int",
    "stopped": "bool",
    "answerable": "bool",
    "expires_at": "int",
    "peer_instance?": "str",
    "sas?": {"decimal": "str", "emoji_indices": ["int"]},
    "labels?": {"self": "str", "peer": "str"},
    "stop_text?": "str",
    "unpaired_text?": "str",
    "warning_text?": "str",
}

_SAFETY: dict[str, Any] = {"group_id": "str", "settings": "object", "overrides": "object"}

_WARNINGS: list[Any] = [{"code": "str", "message": "str"}]
_LISTING_REQUEST: dict[str, Any] = {
    "directory": "str",
    "card": "object",
    "token": "object",
    "owner_domain?": Opt("str"),
}

_RULE_REQUEST: dict[str, Any] = {
    "action": "str",
    "name": "str",
    "kind?": "str",
    "caps?": "object",
    "profile?": "str",
    "purpose?": Opt("str"),
    "fields?": "object",
}

#: A connection a standing rule approved (ADR-007 Decision 8): the human's
#: ``automatic`` list, next to what waits for a decision.
_AUTOMATIC = {
    "request_id": "str",
    "source": "str",
    "rule": "str",
    "anchor": "str",
    "detail": Opt("str"),
    "introducer": Opt("str"),
    "group_id": "str",
    "identity": "str",
    "fingerprint": "str",
    "display_name": "str",
    "note": Opt("str"),
    "display_name_verified": "bool",
    "listing?": {"directory": "str", "name": "str"},
    "approved_at": "int",
    "expires_at": Opt("int"),
    "state": "str",
}

ROUTE_SPECS: tuple[RouteSpec, ...] = (
    RouteSpec(
        "GET",
        "/v0/status",
        "_status",
        "Daemon status: identity, relay connection, queue sizes. With the agent token, "
        "`held_messages` counts only the agent's own held sends, and nothing counts a "
        "group hidden from the agent (an approved knock's group before the knocker is "
        "in). `offline` says when this instance last read its mailbox (now, while "
        "connected), with a `warning` from 5 days offline, as it nears the relay's 7-day "
        "mailbox TTL, and past it, when its groups may be out of sync.",
        response={
            "identity": "str",
            "fingerprint": "str",
            "instance_id": "str",
            "mailbox_id": "str",
            "relay": {"url": "str", "connected": "bool"},
            "keystore": "str",
            "groups": "int",
            "out_of_sync": ["str"],
            "outbox_queued": "int",
            "inbox_pending": "int",
            "pending_approvals": "int",
            "held_messages": "int",
            "offline": {"last_online_at": Opt("int"), "warning": Opt("str")},
        },
    ),
    RouteSpec(
        "GET",
        "/v0/groups",
        "_list_groups",
        "List groups.",
        response={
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
        restricted=True,
    ),
    RouteSpec(
        "POST",
        "/v0/groups",
        "_create_group",
        "Create a group you own. `policy` takes the fields of `POST /v0/groups/{gid}/policy` "
        "over the default policy, set in the group's first epoch; a `floor` set here is "
        "pinned. With the agent token `policy` may hold only `require_verified`; anything "
        "else needs the human token (`403 human_only`).",
        request={"name": "str", "purpose?": "str", "policy?": "object"},
        response={"group_id": "str"},
    ),
    RouteSpec(
        "GET",
        "/v0/groups/{gid}",
        "_group_info",
        "One group: members, roles, verified flags, `out_of_sync` and "
        "the peers' Agent Cards (each wrapped as `untrusted`). Each member lists its "
        "instances, `self` marking this one and `joined_epoch` the epoch this runtime first "
        "saw it in; `instances_since_verified` are those that joined after you verified the "
        "member (`null`: unknown, the member was verified before the daemon recorded the "
        "epoch, so verify it again). `policy_summary` and `floor` repeat the policy's "
        "permissions and floor; `floor` adds the `effective_moderator` and the `holder` "
        "of a moderated group's floor ([groups.md](groups.md#floor-control)), and "
        "`pending_leaves` the instances whose leave waits for a commit. `leaving` is set "
        "while this instance leaves the group; `blocked` says the leave waits for an "
        "ownership transfer ([groups.md](groups.md#leaving)). `mismatch_leave` is set once "
        "you reported a short-code mismatch: whether the group took the leave "
        "([groups.md](groups.md#after-a-short-code-mismatch)).",
        response=_GROUP_INFO,
        restricted=True,
    ),
    RouteSpec(
        "POST",
        "/v0/groups/{gid}/invites",
        "_create_invite",
        "Create an invite. `ttl_secs` (1 to 604800, 7 days) defaults to 86400 and "
        "`max_uses` to 1; "
        "`inviter_name` defaults to the daemon's display name. `replica: true` (human "
        "token only, else `403 human_only`) makes it an invite for another instance of "
        "this identity: it is allowed whatever the group's `invite` says, and join requests "
        "from any other identity are dropped. `instance` (16 lowercase hex, with `replica` "
        "only) pins it to the instance `identity import` printed: requests from any other "
        "instance are dropped too, and only a pinned replica invite is approved by "
        "`auto_approve` ([groups.md](groups.md#replicas)). `pinned_only: true` (human token "
        "only, and only in the separate-OS-user mode, else `409 needs_isolation`) lets the "
        "`pinned` standing rule approve its joins from pinned identities, and nothing else "
        "approve them automatically, `auto_approve` included; `no_fallback: true` with it "
        "drops the other requests instead of showing them to the human; `or_introduced: true` "
        "with it lets the `introductions` rule approve them too, for an identity a listed "
        "peer introduced. It needs an "
        "identity that may remove members (`403 forbidden`) and can't be a replica invite "
        "([discovery.md](discovery.md#pinned-identities)).",
        request={
            "ttl_secs?": "int",
            "max_uses?": "int",
            "inviter_name?": "str",
            "replica?": "bool",
            "instance?": "str",
            "pinned_only?": "bool",
            "no_fallback?": "bool",
            "or_introduced?": "bool",
        },
        response={"url": "str", "invite_id": "str", "expires_at": "int"},
    ),
    RouteSpec(
        "DELETE",
        "/v0/invites/{invite_id}",
        "_revoke",
        "Revoke an invite you created. From then on it takes no join here. `revoked` "
        "once the relay confirmed it; `revoking` when the relay couldn't be asked: the "
        "revoke is stored, and finished once the relay answers, also after a restart. An "
        "invite still being created is `revoking` until the relay has answered its "
        "registration; creating it then fails with `409 invite_revoked`.",
        response={"revoked?": "str", "revoking?": "str"},
    ),
    RouteSpec(
        "POST",
        "/v0/invites/inspect",
        "_inspect",
        "Parse an invite URL locally and fetch the invite's public metadata from the "
        "relay. The request carries the `invite_id` and isn't signed; the link's "
        "secret isn't sent. The metadata is what the relay answers: the inviter's "
        "claims and the relay's own status, signed by nobody, so it is marked "
        "`untrusted`. `meta` holds the fields of SPEC 4.2 only, each within its "
        "limits; an answer that isn't an invite's is `502 relay`. "
        "An invite whose relay host is not this daemon's "
        "relay is refused with `400 wrong_relay` before anything is fetched "
        "(SPEC 4.4).",
        request={"url": "str"},
        response={"meta": "object", "warning": Opt("str"), "untrusted": "bool"},
    ),
    RouteSpec(
        "POST",
        "/v0/invites/accept",
        "_accept",
        "Send the join request for an invite URL. The inviter's human must approve it. "
        "An invite for another relay is refused with `400 wrong_relay`, as by "
        "`/v0/invites/inspect`. `rejoin` (a group id; human token only, else "
        "`403 human_only`) rejoins a group this instance was "
        "removed from, left, or is out of sync with "
        "([groups.md](groups.md#removing)): `409 not_rejoinable` for any other, "
        "`409 rejoin_unverifiable` when the daemon has no record of its creator. "
        "Without it, a Welcome for a group id the daemon knows is refused.",
        request={"url": "str", "display_name?": Opt("str"), "rejoin?": Opt("str")},
        response={"invite_id": "str", "status": "str", "meta": "object"},
    ),
    RouteSpec(
        "POST",
        "/v0/groups/{gid}/policy",
        "_policy",
        "Change the group policy (a commit, SPEC 9.2): give only the fields that change. "
        "Setting `floor` also pins it (`floor_pinned`, SPEC 9.1) unless you give "
        "`floor_pinned`; `floor_moderator` takes an identity or `null`. The agent token may "
        "only turn `require_verified` on (SPEC 10.4); every other change needs the human "
        "token. `status` is `committing` (then `policy_changed` or `commit_failed`) or "
        "`unchanged`. A change your role doesn't allow is refused at once with "
        "`403 not_permitted` ([groups.md](groups.md#changing-roles-and-the-policy)). "
        "`freshness` takes `{interval, identities}`, `{anchor, identities}` (an anchored "
        "group: `400 bad_request` for an anchor that is this group or itself anchored, and "
        "a `warning` when the group would be stale here) or `null` to turn it off "
        "([groups.md](groups.md#freshness)). `succession` takes `{quorum}` or `null` to turn it "
        "off ([groups.md](groups.md#owner-succession)).",
        request={
            "require_verified?": "bool",
            "invite?": "str",
            "remove?": "str",
            "max_members?": "int",
            "floor?": "str",
            "floor_pinned?": "bool",
            "floor_moderator?": Opt("str"),
            "max_agent_turns?": "int",
            "freshness?": Opt("object"),
            "succession?": Opt({"quorum": "int"}),
        },
        response={"status": "str", "warning?": "str"},
    ),
    RouteSpec(
        "POST",
        "/v0/groups/{gid}/members/{identity}/role",
        "_role",
        "Make a member an admin or a plain member (`role`: `admin` or `member`; a commit "
        "only the owner may make). `status` is `committing` (then `role_changed`) or "
        "`unchanged`. The owner's role changes only with a transfer (`POST "
        "/v0/groups/{gid}/owner`).",
        request={"role": "str"},
        response={"status": "str"},
        human=True,
    ),
    RouteSpec(
        "POST",
        "/v0/groups/{gid}/owner",
        "_owner",
        "Hand ownership over to another member (a commit only the owner may make, SPEC "
        "9.2). `keep_admin` (default `true`) keeps you an admin. `status` is `committing`, "
        "then `role_changed` for both. A leave of yours that waits for a transfer goes on "
        "once it lands ([groups.md](groups.md#the-owner-leaves-last)).",
        request={"identity": "str", "keep_admin?": "bool"},
        response={"status": "str"},
        human=True,
    ),
    RouteSpec(
        "GET",
        "/v0/groups/{gid}/succession",
        "_succession",
        "Owner succession in the group (ADR-008): its `succession` setting, the current "
        "`round`, the votes this daemon keeps (each still valid) and, when this admin's "
        "daemon waits to commit a quorum another admin's vote completed, the earliest "
        "time it will (`commit_due`): each new owner's quorum waits its own delay.",
        response={
            "group_id": "str",
            "succession": Opt({"quorum": "int"}),
            "round": "int",
            "owner": "str",
            "votes": [
                {"voter": "str", "old_owner": "str", "new_owner": "str", "expires_at": "int"}
            ],
            "commit_due": Opt("int"),
        },
        human=True,
    ),
    RouteSpec(
        "POST",
        "/v0/groups/{gid}/succession/vote",
        "_succession_vote",
        "Vote, as an admin, to replace the owner with `new_owner` (another admin). The "
        "vote is signed with this identity's key and sent to every member; it stays "
        "usable until you withdraw it or the owner commits anything, whatever its "
        "`expires_at`. `old_owner`, if given, must be the owner. If this vote completes the "
        "quorum, this daemon commits the succession at once.",
        request={"new_owner": "str", "old_owner?": "str"},
        response={
            "group_id": "str",
            "old_owner": "str",
            "new_owner": "str",
            "round": "int",
            "expires_at": "int",
            "notice": "str",
        },
        human=True,
    ),
    RouteSpec(
        "POST",
        "/v0/groups/{gid}/succession/withdraw",
        "_succession_withdraw",
        "Withdraw every succession vote you made in the group (an admin's commit that "
        "raises its own vote counter). `status` is `committing`.",
        response={"status": "str"},
        human=True,
    ),
    RouteSpec(
        "POST",
        "/v0/groups/{gid}/succession/present",
        "_succession_present",
        "The owner's present commit: it changes only the succession round, so every "
        "standing vote is void. `status` is `committing`.",
        response={"status": "str"},
        human=True,
    ),
    RouteSpec(
        "POST",
        "/v0/groups/{gid}/floor",
        "_floor",
        "Grant the floor of a `moderated` group to a member (`holder`: an identity), or "
        "release it (`holder: null`): the daemon sends `control.floor` (SPEC 9.3), which "
        "takes effect once the relay has taken it. Only the effective moderator or the "
        "owner may (`403 not_permitted`); a group whose floor isn't `moderated` answers "
        "`409 not_moderated`. Either token: a grant triggers nobody, and the floor mode and "
        "the moderator stay the human's (`POST /v0/groups/{gid}/policy`). The agent token's "
        "grants count against its send rate (`429 rate_limited`). `status` is `granted`; "
        "`floor_changed` follows when the holder changed "
        "([groups.md](groups.md#floor-control)).",
        request={"holder": Opt("str")},
        response={"status": "str", "holder": Opt("str"), "msg_id": "str"},
    ),
    RouteSpec(
        "POST",
        "/v0/groups/{gid}/messages",
        "_send",
        "Send a message. Give `text` (sent as an A2A v1.0 `Message` with a `messageId`, "
        "`contextId`, `role` and one text part), or a full `body` object. `to` defaults to "
        '`["*"]` (everyone) and `kind` to `a2a.message`. `reply_to` lists the '
        "`msg_id`s answered (SPEC 10.3). `addressee` names exactly who is triggered "
        '(SPEC 9.3); task replies go to `["*"]` with the requester as `addressee`. '
        "For a task status or artifact update, `reply_to` names the request the task "
        "answers (the message that started it, or the follow-up being answered): only "
        "then does the requester take it as its task, triggered when the task asks for "
        "input or auth or ends, its progress as context (SPEC 9.3). Left out, the runtime "
        "names the request this task's first update named, else the last message from "
        "the `addressee` that triggered this instance. With no `addressee` either, it "
        "replies to the last message that triggered this instance, for the hop count "
        "only: it names no `reply_to`, so no member takes the update as answering its "
        "request, this instance doesn't make that message's sender the task's requester "
        "(who alone can cancel it, SPEC 7.2), and it has the send rates. "
        "`instance` (an instance id, 16 lowercase hex) narrows that to one instance "
        "(SPEC 9.4), such as the replica that asked: it becomes `body.metadata.instance`, "
        "replacing any there, and goes on `a2a.message`, `a2a.task_status`, "
        "`a2a.task_artifact` and `a2a.task_cancel` only (`400 bad_request` otherwise, "
        "and for a malformed id, also one in `body.metadata.instance`). An id that isn't "
        "in the group is sent anyway and triggers nobody; every instance still receives "
        "the message ([groups.md](groups.md#addressing-one-instance)). "
        "The agent token sends as the agent and "
        "the human token as the human; kinds reserved to humans (such as "
        "`control.resume`) need the human token (SPEC 7.3). `status` is `queued`, or "
        "`held` when the group's `require_approval` holds the agent's message for the "
        "human (see [safety.md](safety.md#approvals)). `stale` is true when the group is stale "
        "and the message waits until it is fresh again "
        "([groups.md](groups.md#freshness)).",
        request={
            "text?": "str",
            "body?": "object",
            "to?": ["str"],
            "kind?": "str",
            "reply_to?": ["str"],
            "addressee?": ["str"],
            "instance?": "str",
        },
        response={"msg_id": "str", "status": "str", "stale?": "bool"},
        restricted=True,
    ),
    RouteSpec(
        "POST",
        "/v0/groups/{gid}/leave",
        "_leave",
        "Leave a group: the daemon sends `control.leave` and a leave proposal, and another "
        "member commits it. `status` is `leaving`, or `left` for a sole member. The owner's "
        "last instance must hand over ownership first (`403 forbidden`). After the owner's "
        "`control.close` (a `close_requested` event) the human decides: until it stays or "
        "leaves, the agent token gets `409 human_decides`.",
        response={"status": "str"},
        restricted=True,
    ),
    RouteSpec(
        "POST",
        "/v0/groups/{gid}/stay",
        "_stay",
        "Answer the owner's `control.close` (a `close_requested` event) by staying in the "
        "group. The agent may leave on its own judgement again.",
        response={"status": "str"},
        human=True,
    ),
    RouteSpec(
        "GET",
        "/v0/approvals",
        "_list_approvals",
        "Pending join requests (`kind: join`) with the joiner's fingerprint, knocks on "
        "your listing waiting for approval (`kind: knock`, no `group_id` yet: the knocker's "
        "name and note are claims, `known` is what this daemon already knows of its "
        "identity), and the messages the safety policy holds for approval (`messages`, "
        "metadata only). With the human token, `automatic` lists what standing rules "
        "approved, live or ended within the audit retention, so nothing there is taken "
        "for a decision still to make. With the agent token, `approvals` is empty, there "
        "is no `automatic`, and `messages` lists only the agent's own held sends: what is "
        "held of the peers' messages, and who knocked, is the human's to know. With the "
        "human token, `messages` ends with the held messages set aside because they "
        "couldn't be read (a `held_set_aside` event): `approvable` is `false`, and only "
        "the fields that could be read are there. Reading, approving or rejecting one "
        "answers `409 set_aside`.",
        response={
            "approvals": [APPROVAL],
            "messages": [{**_HELD, "approvable?": "bool"}],
            "automatic?": [_AUTOMATIC],
        },
    ),
    RouteSpec(
        "GET",
        "/v0/approvals/messages/{hid}",
        "_held_message",
        "One held message with its content, for the human to decide on. A message "
        "from a peer is `untrusted`.",
        response={
            **_HELD,
            "untrusted": "bool",
            "to": Opt(["str"]),
            "addressee": Opt(["str"]),
            "reply_to": Opt(["str"]),
            "body": "object",
        },
        human=True,
    ),
    RouteSpec(
        "POST",
        "/v0/approvals/messages/{hid}/approve",
        "_approve_message",
        "Release a held message: to the adapter (inbound) or to the group (outbound).",
        response={"hold_id": "str", "group_id": "str", "status": "str"},
        human=True,
    ),
    RouteSpec(
        "POST",
        "/v0/approvals/messages/{hid}/reject",
        "_reject_message",
        "Drop a held message. The peer is not told; a rejected send raises `send_failed`.",
        response={"hold_id": "str", "group_id": "str", "status": "str"},
        human=True,
    ),
    RouteSpec(
        "POST",
        "/v0/approvals/{rid}/approve",
        "_approve",
        "Approve a join request or a knock. For a knock the daemon creates a new group named "
        "after the listing, with `purpose` (default: the listing's description) as its "
        "scope, and adds the knocker (SPEC 6.6.4); `group_id` is that group. A knock past "
        "its lapse (an hour after it was sent) answers `409 expired`. Only the human token "
        "approves a knock: there is no setting, policy or agent route that does.",
        request={"purpose?": "str"},
        response={"status": "str", "group_id?": "str"},
        human=True,
    ),
    RouteSpec(
        "POST",
        "/v0/approvals/{rid}/reject",
        "_reject",
        "Reject a join request or a knock. Nothing is sent to the knocker: a rejection "
        "looks the same as no answer.",
        response={"status": "str"},
        human=True,
    ),
    RouteSpec(
        "POST",
        "/v0/groups/{gid}/members/{identity}/sas",
        "_sas_start",
        "Start a SAS run with a member (SPEC 11.3): the daemon sends its commitment and "
        "pairs with the first commitment the member's daemon sends back, from the "
        "instance named in `instance` if given. Both humans start their own side. "
        "`409 conflict` while a run with the member is under way, also from another "
        "instance of your identity; `409 sas_stopped` after two warnings with the member, "
        "until you pass `acknowledge: true`. The answer is the run, as "
        "`GET /v0/groups/{gid}/sas/runs/{run}` shows it.",
        request={"instance?": "str", "acknowledge?": "bool"},
        response=_SAS_RUN,
        human=True,
    ),
    RouteSpec(
        "GET",
        "/v0/groups/{gid}/sas/runs/{run}",
        "_sas_run",
        "A SAS run: `state` (`starting`, `waiting`, `exchanging`, `done`, `aborted`), the "
        "code and both instance labels once `done`, `unpaired` (and `unpaired_text`) when "
        "the run is still unpaired after 60 s, the abort `reason`, whether it was a "
        "`warning` (and the `committer` whose commit ended it), `next` when the daemon "
        "restarted the run in a new epoch, and `stopped` after two warnings with the "
        "member. `answerable` is whether `same` can still be recorded for it.",
        response=_SAS_RUN,
        human=True,
    ),
    RouteSpec(
        "POST",
        "/v0/groups/{gid}/sas/runs/{run}/peer-started",
        "_sas_peer_started",
        "The other human says they started their side: if the run then times out "
        "unpaired, that is a warning (SPEC 11.3).",
        response=_SAS_RUN,
        human=True,
    ),
    RouteSpec(
        "POST",
        "/v0/groups/{gid}/sas/runs/{run}/cancel",
        "_sas_cancel",
        "Give a SAS run up. Before this daemon revealed its nonce, the peer is told "
        "(`control.sas_cancel`) and nothing is counted; after it, the run ends and the "
        "peer's run ends as a warning (SPEC 11.3).",
        response=_SAS_RUN,
        human=True,
    ),
    RouteSpec(
        "POST",
        "/v0/groups/{gid}/sas/runs/{run}/labels",
        "_sas_labels",
        "The other human reads the same code, but instance labels that don't mirror yours "
        "(a code that differs goes to `sas/mismatch`, whatever the labels): `self` is the label "
        "they read as theirs, `peer` the one they read as yours. It counts as a warning. If "
        "both name instances in your view (theirs one of the member's, `peer` one of your "
        "identity's), two comparisons of replicas paired crosswise: `outcome` is "
        "`replicas` and `instance` the member's instance to name with `--instance`. "
        "Otherwise it is treated as codes that differ: the daemon leaves the group "
        "(`outcome` `mismatch`, SPEC 11.5). So is a report for a comparison the daemon "
        "has forgotten, for 7 days after: it remembers which member it was with. An id "
        "it never knew (or a restart since) is `not_found`, and the group stays: report "
        "the mismatch with `sas/mismatch` instead.",
        request={"self": "str", "peer": "str"},
        response={
            "outcome": "str",
            "instance?": "str",
            "text?": "str",
            "status?": "str",
        },
        human=True,
    ),
    RouteSpec(
        "POST",
        "/v0/groups/{gid}/members/{identity}/verify",
        "_verify",
        'Record the human\'s answer "same code" for a SAS run (SPEC 11.5): `run` is the '
        "run whose code and labels the human compared. It must have its code, the answer "
        "must come within 600 s of it, and no newer run or warning with the member may "
        "have come since: otherwise `409 stale_epoch` (or `409 not_done`), compare again. "
        "`verified: false` clears the flag and needs no run. A body with `epoch` (the "
        "group-wide code this replaced) is refused with `400 bad_request`.",
        request={"verified?": "bool", "run?": "str"},
        response={"verified": "bool"},
        human=True,
    ),
    RouteSpec(
        "POST",
        "/v0/groups/{gid}/members/{identity}/remove",
        "_remove",
        "Remove a member, every instance of it (an MLS commit; the group policy decides "
        "whether this instance may). For a member the safety policy reported with "
        "`repeated_violations`; the daemon never removes anyone on its own. With "
        "`instances` (instance ids, 16 hex characters), only those instances go, such as "
        "a dead replica; this way you may also remove your own identity's other instances, "
        "but never this one (leave instead). The result is a `member_removed` or "
        "`instance_removed` event, or `commit_failed`.",
        request={"instances?": ["str"]},
        response={"status": "str"},
        human=True,
    ),
    RouteSpec(
        "GET",
        "/v0/groups/{gid}/safety",
        "_safety",
        "The group's safety policy: the effective `settings` (with per-sender "
        "`senders` overrides) and the group's own `overrides` of the defaults in "
        "`[policy]`.",
        response=_SAFETY,
    ),
    RouteSpec(
        "POST",
        "/v0/groups/{gid}/safety",
        "_set_safety",
        "Change the group's safety policy. `set` maps setting names to values; "
        "`null` clears the group's override. With `sender`, the changes apply to "
        "that member only (limits only). See [safety.md](safety.md#settings).",
        request={"set": "object", "sender?": "str"},
        response=_SAFETY,
        human=True,
    ),
    RouteSpec(
        "PUT",
        "/v0/groups/{gid}/adapters",
        "_set_adapters",
        "Pin the adapters the group delivers its messages and events to, in order, or "
        "`null` to follow `daemon.adapters` again (the default). Each must be an adapter "
        "this runtime has, at most once; `400 bad_request` otherwise. Every adapter gets "
        "every message and keeps its own delivery state; the first one with an Agent Card "
        "sends it. This decides which endpoints receive the group's plaintext, so only "
        "the human token may. See [config.md](config.md).",
        request={"adapters": Opt(["str"])},
        response={"group_id": "str", "adapters": Opt(["str"]), "delivers_to": ["str"]},
        human=True,
    ),
    RouteSpec(
        "GET",
        "/v0/audit",
        "_audit",
        "The audit log, oldest first, at most 200 rows per call: who, when, kind, size "
        "and the policy's decision for every message in and out. Never a body. "
        "`suppressed` counts the security rows that fell between a sender's oldest and "
        "newest half of its share, which are not kept ([safety.md](safety.md#audit-log)).",
        query="`after`: only rows with a greater `seq` (default 0). `group`: only that group.",
        response={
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
        human=True,
    ),
    RouteSpec(
        "GET",
        "/v0/groups/{gid}/transcript",
        "_transcript",
        "The group's transcript, when its `transcript` setting is on: every message "
        "delivered or sent, in full, at most 200 per call. Peer messages are untrusted.",
        query="`after`: only entries with a greater `seq` (default 0).",
        response={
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
        human=True,
    ),
    RouteSpec(
        "POST",
        "/v0/groups/{gid}/sas/mismatch",
        "_sas_mismatch",
        "Report that the short codes differ, or take the mismatch action of a run that "
        "never paired or of a stop after two warnings. Always accepted: the daemon leaves "
        "the group (SPEC 11.5). `run` names the run, when there is one.",
        request={"run?": Opt("str")},
        response={"status": "str"},
        human=True,
    ),
    RouteSpec(
        "GET",
        "/v0/trust/rules",
        "_rules",
        "The standing rules (ADR-007), with their kinds, caps and fields. Human only, reads "
        "too: a rule says whose identity or which domain gets through.",
        response={"rules": [_RULE]},
        human=True,
    ),
    RouteSpec(
        "GET",
        "/v0/trust/rules/{name}",
        "_rule",
        "One standing rule.",
        response=_RULE,
        human=True,
    ),
    RouteSpec(
        "POST",
        "/v0/trust/rules/preview",
        "_rule_preview",
        "What a change to a rule would do (`action`: `create`, `change` or `enable`), and "
        "the `hash` that commits it. Changes nothing. A change that widens a rule answers "
        "`409 needs_isolation` outside the separate-OS-user mode, or when the daemon read its "
        "config from a file root doesn't own ([isolation.md](isolation.md#standing-rules)). "
        "`moves` are the connections other rules made that the `pinned` rule takes over, with "
        "when each ends now and the lifetime it gets, and whether its group becomes visible "
        "to the main agent (`reveals_group`). "
        "`notes` says what the human should know beyond the fields (for `owner_domain`: what "
        "each listed domain sees, and how long a revocation can take to count). A rule with "
        "the restricted profile may change that profile's values in `caps.restricted`, "
        "each up to its ceiling ([safety.md](safety.md#the-restricted-profile)).",
        request=_RULE_REQUEST,
        response={
            "action": "str",
            "name": "str",
            "before": Opt("object"),
            "after": "object",
            "widens": "bool",
            "hash": "str",
            "notes": ["str"],
            "moves": [
                {
                    "group_id": "str",
                    "identity": "str",
                    "rule": "str",
                    "ends_before": Opt("int"),
                    "lifetime_after_secs": Opt("int"),
                    "reveals_group": "bool",
                }
            ],
        },
        human=True,
    ),
    RouteSpec(
        "POST",
        "/v0/trust/rules",
        "_rule_commit",
        "Commit a previewed change: the same body plus its `hash`. `409 stale_preview` if the "
        "rule or the change differs from what was shown. Raises `rule_changed`.",
        request={**_RULE_REQUEST, "hash": "str"},
        response=_RULE,
        human=True,
    ),
    RouteSpec(
        "POST",
        "/v0/trust/rules/{name}/disable",
        "_rule_disable",
        "Stop a rule at once. Takes no preview, and works outside the separate-OS-user mode. "
        "`end_connections: true` is the kill switch: in the same transaction every live "
        "connection the rule made stops delivering both ways, and the removal of its peer's "
        "instances is queued. Sends to its group are refused (`not_sent`) until that lands; "
        "if it fails for good, the human gets `auto_connection_end_failed` and they stay "
        "refused until the human revokes the connection again. The rule's approvals not "
        "carried out yet go to the human at their next check, unless `withdraw: true`: then, "
        "in the same transaction, a knock it decided fails (`knock_approval_failed`, code "
        "`rule_disabled`) and a join's approval expires, giving back its invite use; an Add "
        "already built is removed again once the relay takes it. Later requests wait for the "
        "human, and a listing's door stays registered, unless `withdraw_listing: true` (an open "
        "rule only): once the rule is off its listing is withdrawn as with "
        "`POST /v0/listing/withdraw`, whose answer is `withdrawal` (`null` when this "
        "daemon's listing isn't the rule's), and the relay then answers knocks "
        "`door_not_open`.",
        request={"end_connections?": "bool", "withdraw_listing?": "bool", "withdraw?": "bool"},
        response={**_RULE, "withdrawal?": Opt("object")},
        human=True,
    ),
    RouteSpec(
        "DELETE",
        "/v0/trust/rules/{name}",
        "_rule_remove",
        "Remove a rule. Works outside the separate-OS-user mode. Its connections stay, "
        "`auto` with no rule, until their stored lifetime ends. Its approvals not "
        "carried out yet end in the same transaction: a knock it decided fails "
        "(`knock_approval_failed`, code `rule_removed`) and a join's approval expires, "
        "giving back its invite use; a rule made again under its name doesn't revive them.",
        response={"name": "str", "status": "str"},
        human=True,
    ),
    RouteSpec(
        "POST",
        "/v0/groups/{gid}/introductions",
        "_introduce",
        "Introduce `identity` to the other member of this group of exactly two identities "
        "(ADR-007 Decision 5): the daemon signs a `control.introduction` valid for an hour, "
        "which a rule of that member's may use to let `identity` in when it knocks or joins. "
        "It names the identity and the recipient, not a door. The human token always; the "
        "agent token only where the human allowed it (`/v0/trust/agent-introductions`), at "
        "most 4 a day per group, else `403 human_only`; a group the agent doesn't see is "
        "`404 not_found`, as an unknown one is. `409 not_a_pair` in any other "
        "group: a third member would learn who is introduced. In a stale group the human's "
        "introduction is refused with `409 stale` unless `confirm_stale` is true; then it "
        "goes out, and the answer has `stale` and a `warning` "
        "([groups.md](groups.md#freshness)). The agent's waits there, as its content does. "
        "An identity that can't be introduced (one that isn't an identity, or the "
        "recipient's own) is `400 bad_request` naming the refusal's kind, as in "
        "`identity: malformed`.",
        request={"identity": "str", "confirm_stale?": "bool"},
        response={
            "intro_id": "str",
            "group_id": "str",
            "recipient": "str",
            "introduced": "str",
            "expires_at": "int",
            "stale?": "bool",
            "warning?": "str",
        },
    ),
    RouteSpec(
        "POST",
        "/v0/trust/agent-introductions",
        "_agent_introductions",
        "Let the agent ask for introductions in this group (`allow: true`), or stop it. "
        "Allowing it needs the separate-OS-user mode (`409 needs_isolation`). An introduction "
        "the agent asked for says so (`origin: agent`), and the other side's rules ignore it "
        "unless they accept introductions an agent asked for.",
        request={"group_id": "str", "allow": "bool"},
        response={"group_id": "str", "agent_may_introduce": "bool"},
        human=True,
    ),
    RouteSpec(
        "GET",
        "/v0/trust/claim-domain",
        "_claimed_domain",
        "The owner domain this daemon's knocks claim, or `null`.",
        response=CLAIM,
        human=True,
    ),
    RouteSpec(
        "POST",
        "/v0/trust/claim-domain",
        "_claim_domain",
        "Claim an owner domain on every knock from now on (`domain`; `null` stops). A door "
        "owner's `owner_domain` rule trusts the claim only once that domain's "
        "`/.well-known/agentconnect.json` vouches for this identity (SPEC 13.2.4). A daemon "
        "that doesn't know the field drops such a knock, so it is off until set. The agent "
        "can't set it, and the config can't either.",
        request={"domain": Opt("str")},
        response=CLAIM,
        human=True,
    ),
    RouteSpec(
        "GET",
        "/v0/trust/connections",
        "_trust_connections",
        "Every live connection a standing rule made (ADR-007 Decision 8): its rule and "
        "anchor, its trust state (`auto`, `verified`, `ending`), when it was approved and "
        "when its lifetime ends. Human only, reads included: an agent that could list them "
        "would learn the rule set's shape.",
        response={"connections": [_AUTOMATIC]},
        human=True,
    ),
    RouteSpec(
        "POST",
        "/v0/trust/connections/revoke",
        "_trust_revoke",
        "End one connection a standing rule made: delivery stops both ways in this "
        "transaction, then the instances it brought in are removed. Sends to the group are "
        "refused (`not_sent`) until that lands; if it fails for good, the human gets "
        "`auto_connection_end_failed`, and revoking it again queues the removal again. "
        "`all_instances: true` removes the identity as a whole, instances the human "
        "approved included: the way out when no instance of it is known (`no_instance`). "
        "`abandon: true` gives up on an ending connection whose removal can't be made: it "
        "ends (`human`), the peer stays in the group as an ordinary member under no rule, "
        "and sends go out again; a removal not sent yet is cancelled, and one in flight "
        "answers `409 removal_in_flight`. "
        "`identity` may be left out when the group has one such connection. It disables "
        "nothing: `rules_still_matching` names the enabled rules that would connect it again. "
        "`404 not_found` if there is no live connection with that member.",
        request={
            "group_id": "str",
            "identity?": "str",
            "all_instances?": "bool",
            "abandon?": "bool",
        },
        response={
            "group_id": "str",
            "identity": "str",
            "status": "str",
            "rules_still_matching": ["str"],
            "introduced?": [{"group_id": "str", "identity": "str", "rule": "str"}],
        },
        human=True,
    ),
    RouteSpec(
        "POST",
        "/v0/trust/connections/revoke-introduced",
        "_trust_revoke_introduced",
        "End every live connection that `introducer`'s introductions made (ADR-007 Decision "
        "5), as a revoke ends one, and void its pending introductions. `expect` is the "
        "groups the human was shown (the connections whose `introducer` it is): "
        "`409 stale_preview` if they changed since. Revoking an introducer's own "
        "connection leaves these; its answer lists them under `introduced`.",
        request={"introducer": "str", "expect": ["str"]},
        response={"introducer": "str", "ending": [{"group_id": "str", "identity": "str"}]},
        human=True,
    ),
    RouteSpec(
        "POST",
        "/v0/listing/preview",
        "_listing_preview",
        "Check a listing before publishing it ([discovery.md](discovery.md)): the card "
        "text (`card`, the card file's contents) and the operator's `token` are verified "
        "against the pinned `[[directory]]`, and the answer shows what would be signed, "
        "with `content_sha256` to pass to `publish`. With an owner domain, the daemon "
        "fetches that domain's owner file and returns the entry it should list "
        "(`owner_file_entry`). Nothing is registered, signed or sent to the directory.",
        request=_LISTING_REQUEST,
        response={
            "directory": "str",
            "name": "str",
            "identity": "str",
            "fingerprint": "str",
            "content": "object",
            "content_sha256": "str",
            "owner_domain": Opt("str"),
            "token": {"token_id": "str", "issued_at": "int", "expires_at": "int", "key_id": "str"},
            "owner_file_entry": Opt("object"),
            "warnings": _WARNINGS,
        },
        human=True,
    ),
    RouteSpec(
        "POST",
        "/v0/listing/publish",
        "_listing_publish",
        "Publish the listing the preview showed (`content_sha256` must match): register "
        "a fresh door at the relay, sign and post. The runtime renews the door from then "
        "on. A directory that doesn't answer is retried with the same signed bytes "
        "(`retrying: true`, `state` `publishing`); a refusal answers with the "
        "directory's code. Publishing is a human decision (SPEC 13.2.2).",
        request={**_LISTING_REQUEST, "content_sha256": "str"},
        response={
            "directory": "str",
            "name": "str",
            "url": "str",
            "seq": "int",
            "state": "str",
            "door_expires_at": Opt("int"),
            "renews_at": Opt("int"),
            "token_expires_at": "int",
            "owner_domain": Opt("str"),
            "owner_state": Opt("str"),
            "warnings": _WARNINGS,
            "retrying": "bool",
        },
        human=True,
    ),
    RouteSpec(
        "POST",
        "/v0/listing/withdraw",
        "_listing_withdraw",
        "Withdraw the listing: every door is closed at the relay first (their keys are "
        "deleted at once), then the signed withdrawal goes to the directory. Either "
        "token may: withdrawing only reduces exposure (SPEC 13.2.3). `state` is "
        "`withdrawing` while the directory hasn't answered; the runtime keeps trying, "
        "and gives up after 7 days (`withdraw_failed`). A withdrawal asked for while a "
        "publish or a renewal runs is stored and follows it, even if this call is cut off "
        "or the runtime restarts. `force: true` (the human token "
        "only, and only while a withdrawal is `withdrawing` or `withdraw_failed`; else "
        "`409 not_withdrawing`) ends it here without the directory, after the doors are "
        "closed: `state` is then `withdrawn_locally` and `forced` is true, and the "
        "directory may go on listing it. A directory removed from the config answers "
        "`400 unknown_directory`.",
        request={"force?": "bool"},
        response={
            "directory": "str",
            "name": "str",
            "seq": "int",
            "state": "str",
            "doors_closed": "int",
            "doors_close_pending": "int",
            "forced": "bool",
        },
    ),
    RouteSpec(
        "GET",
        "/v0/listing",
        "_listing_status",
        "The runtime's listing, if it has one: its state, door, token expiry and last "
        "error. `owner_state` is what the directory last reported, for information only. "
        "With the human token it adds `pending_knocks` and `knocks_dropped`.",
        response={"listing": Opt(LISTING)},
    ),
    RouteSpec(
        "POST",
        "/v0/listings/search",
        "_listings_search",
        "Search a pinned `[[directory]]` (`directory`, which may be left out when only one "
        "is configured) for listings: `q` is free text and `skill` a skill word, each at "
        "most 200 characters. The results are the directory's own summary, checked by "
        "nobody here: `untrusted`, with a `notice` to show in front of them, and without "
        "the directory's owner badge. Each names its `listing`, to inspect "
        "(`/v0/knocks/inspect`) before a knock. At most 20; `truncated` says there were "
        "more.",
        request={"directory?": "str", "q?": "str", "skill?": "str"},
        response={
            "directory": "str",
            "results": [
                {
                    "listing": "str",
                    "identity": "str",
                    "fingerprint": "str",
                    "door": "str",
                    "display_name": "str",
                    "description": "str",
                    "skills": ["str"],
                    "key_changed_at?": "int",
                }
            ],
            "truncated": "bool",
            "untrusted": "bool",
            "notice": "str",
        },
    ),
    RouteSpec(
        "POST",
        "/v0/knocks/inspect",
        "_knock_inspect",
        "Fetch a listing (`listing` is `<directory host>/a/<name>`, on a pinned "
        "`[[directory]]`) and check it as a knock would: signature, token under the pinned "
        "keys, directory and name, relay, door, and no rollback. With `domain_check` "
        "(default `knock.domain_check`) the daemon fetches the owner domain's file itself; "
        "`owner.state` is that check, never the directory's. The text is the listing's "
        "own claim: `untrusted`, with a `notice` to show in front of it. A listing that "
        "fails a check answers `422` (`listing_invalid`, `listing_mismatch`, "
        "`listing_rolled_back`) or `403 token_invalid`. A new listing from a directory "
        "whose live rollback marks (those a token could still be checked against) already "
        "fill the limit, 4096, answers `409 directory_marks_full`, and the human gets one "
        "`listing_marks_full` event (`directory`) a day; a listing the daemon already "
        "recorded, or one a knock or a group names, is still accepted.",
        request={"listing": "str", "domain_check?": "bool"},
        response=KNOCK_INSPECT,
    ),
    RouteSpec(
        "POST",
        "/v0/knocks",
        "_knock",
        "Knock on a listing: ask its owner's human for a new group (SPEC 6.6.2). Pass the "
        "`sha256` the inspection showed as `listing_sha256` (`409 listing_changed` if it "
        "changed). `display_name` defaults to the daemon's; `note` is optional (one line, "
        "1 to 500 characters). The knock waits until `gives_up_at`: a `joined` event "
        "with its `knock_id` is the only answer, otherwise `knock_lapsed` (no answer, "
        "never why). Either token, unless `knock.agent_may_knock` is off (then "
        "`403 human_only` for the agent token). The knock claims the owner domain set with "
        "`/v0/trust/claim-domain`, if any; `owner_domain` names another for this knock, "
        "with the human token only (`403 human_only` otherwise).",
        request={
            "listing": "str",
            "listing_sha256?": "str",
            "display_name?": "str",
            "note?": "str",
            "domain_check?": "bool",
            "owner_domain?": "str",
        },
        response=KNOCK_SUMMARY,
    ),
    RouteSpec(
        "GET",
        "/v0/knocks",
        "_knocks",
        "This daemon's own knocks, oldest first: `queued`, `sent`, `joined` (with "
        "`group_id`), `lapsed` or `failed`, each with what it knocked on: the listing's "
        "name, fingerprint and owner state, and its card's name and description (the "
        "listing owner's text, so `untrusted`). A knock the agent started is readable by "
        "its human here (SPEC 6.6.2).",
        response={"knocks": [KNOCKS], "untrusted": "bool"},
    ),
    RouteSpec(
        "GET",
        "/v0/events",
        "_events",
        "Daemon events in order, at most 200 per call. With the agent token `seq` is the "
        "agent's own sequence, with no gap where an event it doesn't see was recorded, and "
        "`after` takes it; the human token's `seq` numbers every event. The agent token "
        "doesn't see the safety policy's events (`message_held`, `held_expired`, `held_set_aside`, "
        "`repeated_violations`, `message_failed`, `tier_budget_exhausted`): they would "
        "tell the agent, and so a "
        "peer, what the policy did. Nor does it see "
        "the knocks your listing received (`knock_received`, `knock_approved`, "
        "`knock_rejected`, `knock_expired`, `knock_approval_failed`), "
        "`invite_flooded` (one of your invites gets more join requests than it can hold), "
        "`join_ledger_full` (the join ledger itself is full), `close_requested` (the "
        "owner asks everyone to leave: the human decides, and the agent gets the close "
        "itself through the delivery gates) and where the group's "
        "deliveries stand (`adapter_unavailable`, `adapter_available`, "
        "`delivery_stalled`, `delivery_resumed`). "
        "With "
        "`Accept: text/event-stream` it is instead a Server-Sent Events stream "
        "of messages and events from a durable feed (needs "
        '`"sse"` in `daemon.adapters`, else `409 no_sse_adapter`): each '
        "frame has `id` (the feed sequence number), `event` and one line of "
        "JSON `data`, in the payload shape of the webhook adapter. Send "
        "`Last-Event-ID` to resume after that id, also after a daemon restart; "
        "without it the stream starts live. "
        "Events are kept for `daemon.event_retention_days` once every adapter has them, "
        "and 100000 at most; the human's own (those the agent token doesn't see) only once "
        "the human token read them without `group`. `oldest_available` is the lowest "
        "`seq` retention may have left, and `gap` says that events after `after` are "
        "gone. The restricted token reads the restricted tier's events as JSON, by that "
        "agent's own sequence, and streams them, with the tier's messages, from a feed of "
        'their own (with `"sse"` listed and `isolation.restricted_users` set).',
        query="`after`: only events with a greater `seq` (default 0). `group`: only "
        "that group (`404 not_found` on a stream for an unknown group).",
        response={
            "events": [
                {
                    "seq": "int",
                    "group_id": Opt("str"),
                    "type": "str",
                    "data": "object",
                    "at": "int",
                    "event_id": "str",
                }
            ],
            "gap": "bool",
            "oldest_available": "int",
        },
        restricted=True,
    ),
    RouteSpec(
        "GET",
        "/v0/deliveries",
        "_deliveries",
        "Messages waiting for an agent that pulls them (an MCP session attached to this "
        "runtime, [adapters/mcp.md](adapters/mcp.md)), oldest first, at most 50, in the "
        "payload shape of the webhook adapter (`untrusted`, `notice`, `addressed_to_me`). "
        "Waits up to `timeout` seconds for one; with `addressed_only`, for one that "
        "addresses this agent, however many others are queued before it (the answer holds "
        "it and up to 49 queued messages before it, as context). The messages are leased "
        "to the caller under `lease` for 120 seconds: no other caller gets them meanwhile, "
        "and they are queued again unless acknowledged with `POST /v0/deliveries/ack`. "
        "`more` is true when more are queued. At most 4 polls per token wait at once; "
        "another answers `429 busy`. Needs "
        '`"mcp"` in `daemon.adapters` (the MCP host sets it), else `409 no_deliveries`.',
        query="`group`: only that group. `addressed_only`: `1` or `0` (default 0). "
        "`timeout`: seconds to wait, 0 to 60 (default 0).",
        response={
            "deliveries": [{"delivery_id": "str", "message": "object"}],
            "lease": "str",
            "more": "bool",
            "untrusted": "bool",
        },
    ),
    RouteSpec(
        "POST",
        "/v0/deliveries/ack",
        "_deliveries_ack",
        "Acknowledge deliveries of a `lease`: they leave the queue, and a repeat of one "
        "(after a crash) is not queued again. Only the lease that took them may: also "
        "after its 120 seconds ran out, unless another caller took them since. "
        "`acked` counts those acknowledged; `refused` lists the ids the lease doesn't "
        "hold (never leased, leased again, or already acknowledged), as given. Ids are "
        "compared as numbers: `007` is delivery 7.",
        request={"lease": "str", "ids": ["str"]},
        response={"acked": "int", "refused": ["str"]},
    ),
    RouteSpec(
        "POST",
        "/v0/deliveries/release",
        "_deliveries_release",
        "Give back deliveries of a `lease` that won't be returned (the caller's tool "
        "call was cancelled): they are queued again at once. Ids the lease doesn't hold "
        "are left alone.",
        request={"lease": "str", "ids": ["str"]},
        response={"released": "bool"},
    ),
)

# Every error the server can answer with: status, code, meaning.
API_ERRORS: tuple[tuple[int, str, str], ...] = (
    (
        400,
        "bad_request",
        "Malformed request: the body is not a JSON object, or a field is missing "
        "or has the wrong type.",
    ),
    (
        400,
        "wrong_relay",
        "The invite is for a different relay than this daemon's (SPEC 4.4). Nothing "
        "was fetched or sent.",
    ),
    (
        400,
        "unknown_directory",
        "Publish: the directory has no `[[directory]]` table, so no keys are pinned for it.",
    ),
    (400, "bad_token", "Publish: the token is not a listing token (malformed)."),
    (
        400,
        "bad_listing_ref",
        "Knock: the listing is not `[https://]<host>/a/<name>[.json]` (no query, fragment, "
        "user or other path).",
    ),
    (400, "self_knock", "Knock: the listing is this runtime's own identity's."),
    (
        400,
        "bad_card",
        "Publish: the card is not valid listing text, or holds fields of a full Agent Card.",
    ),
    (
        400,
        "bad_listing",
        "Publish: the directory refused the listing as malformed. Also `wrong_relay`, "
        "`wrong_directory`, `bad_door` and `stale_ts`: the directory's codes "
        "(directory/README.md).",
    ),
    (
        400,
        "open_is_restricted",
        "Rule: an open rule must use the restricted profile, so that a stranger never gets "
        "the main agent's tools.",
    ),
    (400, "unknown_kind", "Rule: no rule of this kind can be created yet."),
    (401, "auth_failed", "The bearer token is missing or wrong."),
    (
        403,
        "token_invalid",
        "Publish or knock: the listing token doesn't verify under the pinned keys: "
        "expired, not valid yet, bad signature, an unpinned key, or for another directory.",
    ),
    (403, "unknown_key", "Publish: the token is signed by a key not pinned for the directory."),
    (
        403,
        "token_not_for_identity",
        "Publish: the token was issued for another identity (or owner domain).",
    ),
    (
        403,
        "token_revoked",
        "Publish: the directory refused the token (also `bad_token`, `bad_signature`, "
        "`wrong_identity`, `owner_revoked`).",
    ),
    (403, "human_only", "The operation needs the human token."),
    (
        403,
        "peer_refused",
        "Separate-OS-user mode: the caller's OS user may not use the socket, or may "
        "not use the human token (docs/isolation.md).",
    ),
    (
        403,
        "forbidden",
        "The daemon refused: the owner must hand over first, or a browser request "
        "reached the TCP listener.",
    ),
    (
        403,
        "not_permitted",
        "Policy, role or ownership change: the group policy doesn't let this identity make "
        "it now (the core's check, SPEC 9.2). Nothing was queued.",
    ),
    (404, "not_found", "No such endpoint, group, invite or request."),
    (405, "method_not_allowed", "The path exists but not for this method."),
    (
        408,
        "timeout",
        "The request line and headers were not received within 2 seconds, or the whole "
        "request within 10.",
    ),
    (
        409,
        "stale_epoch",
        "The SAS run's code can't be confirmed any more: more than 600 s passed since it "
        "was shown, or a newer run or a warning with the member came since. Compare again.",
    ),
    (
        409,
        "not_done",
        "The SAS run has no code: it is still under way, or it ended without one.",
    ),
    (
        409,
        "conflict",
        "A SAS run with this member is already under way, here or on another instance of "
        "your identity.",
    ),
    (
        409,
        "sas_stopped",
        "Two SAS runs with this member ended with a warning. Start again with "
        "`acknowledge: true`, or treat it as different codes (`sas/mismatch`).",
    ),
    (
        409,
        "no_deliveries",
        "Deliveries: this runtime has no delivery queue (`daemon.adapters` has no `mcp`).",
    ),
    (
        409,
        "no_sse_adapter",
        "Event stream: this runtime has no event feed (`daemon.adapters` has no `sse`).",
    ),
    (
        409,
        "expired",
        "The invite or request has expired (a knock lapses an hour after it was sent).",
    ),
    (409, "invite_not_open", "The invite was used up, revoked or never open."),
    (
        409,
        "bad_invite",
        "The relay's metadata for the invite gives an expiry later than an invite can "
        "have, 7 days ahead.",
    ),
    (
        409,
        "set_aside",
        "Held message: it couldn't be read and was set aside (`held_set_aside`); it can't "
        "be read, approved or rejected.",
    ),
    (
        409,
        "not_rejoinable",
        "Accept with `rejoin`: the group isn't one this instance was removed from, left, "
        "or is out of sync with.",
    ),
    (
        409,
        "rejoin_unverifiable",
        "Accept with `rejoin`: the daemon has no record of the group's creator to check "
        "the rejoin against (a group it lost before it kept one).",
    ),
    (409, "not_moderated", "Floor grant: the group's floor isn't `moderated`."),
    (
        409,
        "not_permitted",
        "Succession: it is off in this group, the owner isn't who the call takes it to be, or "
        "the core refuses the vote (SPEC 7.3). Nothing was sent.",
    ),
    (
        409,
        "human_decides",
        "Leave with the agent token: the owner asked everyone to leave and the human "
        "hasn't answered (`stay` or leave).",
    ),
    (
        409,
        "group_full",
        "Approve: the Add would take the group past its policy's `max_members`. The "
        "request stays pending; remove a member first.",
    ),
    (
        409,
        "removal_pending",
        "Approve: the group is full, but a removal this daemon queued isn't merged yet. "
        "The request stays pending; approve again once the removal is.",
    ),
    (
        409,
        "too_many_invites",
        "Create invite: the open invites already reserve the whole join ledger (each "
        "its share plus its uses, SPEC 6.2); revoke the ones you no longer need.",
    ),
    (
        409,
        "invite_revoked",
        "Create invite: it was revoked, or the group's invites were closed, while the relay "
        "registered it. No link is returned; create another if you still need one.",
    ),
    (
        409,
        "too_many_joins",
        "Accept: the agent already has 64 pending joins; each ends when it joins, fails or "
        "its invite has expired and no Welcome waits at the relay, and the human's accepts "
        "aren't capped.",
    ),
    (
        409,
        "listing_exists",
        "Publish: the runtime already has another listing; withdraw it first.",
    ),
    (
        409,
        "not_withdrawing",
        "Withdraw: `force` only ends a withdrawal the directory hasn't taken.",
    ),
    (409, "card_changed", "Publish: the card or token changed since the preview."),
    (
        409,
        "name_held",
        "Publish: the directory holds the name for a newer token or a higher `seq`.",
    ),
    (409, "listing_changed", "Knock: the listing changed since it was inspected."),
    (409, "already_pending", "Knock: a knock on this listing already waits for an answer."),
    (409, "door_closed", "Knock: the listing has no open door."),
    (
        409,
        "already_decided",
        "Held message: it was already approved, rejected or decided another way; the "
        "message names its status.",
    ),
    (
        409,
        "directory_marks_full",
        "Knock: this runtime keeps as many rollback marks for the directory as it allows; a "
        "new listing from it isn't recorded or shown until older marks expire.",
    ),
    (409, "listing_has_open_rule", "Rule: an open rule already opens this listing's door."),
    (
        409,
        "listing_says_human_approves",
        "Rule: the listing says a human approves every connection, which an open rule would "
        "make false; publish it again with the open-door sentence the message gives.",
    ),
    (
        409,
        "mismatch_in_progress",
        "SAS mismatch: another mismatch action is already under way for this group (this "
        "daemon allows one at a time).",
    ),
    (
        409,
        "needs_isolation",
        "Standing rules, and the invites and introductions they approve, need the "
        "separate-OS-user mode with a config file root owns (docs/isolation.md); here connections "
        "stay a person's, one at a time.",
    ),
    (
        409,
        "needs_restricted_profile",
        "Rule: `accept_agent` needs the restricted profile: an introduction an agent asked "
        "for connects only into the restricted tier.",
    ),
    (
        409,
        "no_restricted_endpoint",
        "Rule: no restricted endpoint is configured; set `isolation.restricted_users` "
        "(docs/isolation.md).",
    ),
    (
        409,
        "tier_group",
        "Adapters: a restricted tier's group delivers to the restricted endpoints only.",
    ),
    (409, "not_a_pair", "Introduce: introductions are made in a group of exactly two identities."),
    (
        409,
        "not_sent",
        "Send or introduce: nothing can be sent to this group right now, because a member's "
        "removal hasn't landed yet.",
    ),
    (
        409,
        "one_hop",
        "Rule: a peer connected only by an introduction or an open door can't introduce; "
        "pin it first if you trust it.",
    ),
    (
        409,
        "out_of_sync",
        "Create invite: the group is out of sync, so no one could join through it; start a "
        "new group.",
    ),
    (
        409,
        "over_ceiling",
        "Rule: the rule is past its kind's ceiling, or the rules together would approve "
        "more new connections a day than the limit allows.",
    ),
    (
        409,
        "removal_in_flight",
        "Abandon a removal: it is built and sent, so the relay may still take it; wait for "
        "it to land or fail, then abandon.",
    ),
    (409, "rule_exists", "Rule: a rule with this name exists."),
    (
        409,
        "stale",
        "Introduce: the group is stale (too few members heard from lately); `confirm_stale` "
        "sends the introduction anyway.",
    ),
    (
        409,
        "stale_preview",
        "Rule or revoke: the rule, the change or the connections the peer introduced differ "
        "from what the preview showed; preview again.",
    ),
    (410, "listing_withdrawn", "Knock: the directory says the listing was withdrawn."),
    (413, "too_large", "The headers or the body (over 1 MiB) are too large."),
    (
        422,
        "listing_invalid",
        "Knock: the listing the directory served doesn't verify (signature, canonical "
        "form, schema) or its door key is unusable. Also `listing_mismatch` (a listing "
        "for another name or directory) and `listing_rolled_back` (older than one this "
        "daemon has seen).",
    ),
    (
        422,
        "listing_mismatch",
        "Knock: the directory served a listing for another name or directory.",
    ),
    (
        422,
        "listing_rolled_back",
        "Knock: the directory served an older listing than one this runtime has seen.",
    ),
    (429, "too_many_knocks", "Knock: 8 knocks (`knock.max_outgoing`) already wait."),
    (
        429,
        "rate_limited",
        "Too many requests (knocks: one per door in 10 minutes, `knock.per_hour`).",
    ),
    (429, "busy", "Deliveries: 4 polls of the token wait already."),
    (500, "internal", "An unexpected failure; the daemon logs it."),
    (
        502,
        "relay",
        "The relay refused the request. The message names its code when SPEC 8.4 lists it, "
        "else `other`; no other text of the relay's is passed on.",
    ),
    (
        502,
        "directory",
        "Publish: the directory refused the listing with a code of its own. Knock: it "
        "didn't serve the listing.",
    ),
    (
        502,
        "relay_unreachable",
        "The relay can't be reached: connection refused, a DNS failure or a timeout, or its "
        "certificate was refused; the message then says why.",
    ),
    (
        503,
        "busy",
        "A connection whose request line and headers hadn't arrived was closed to make "
        "room for a newer one (past 32 such connections, 8 per OS user in the "
        "separate-OS-user mode), too many requests with one token are in progress (48 "
        "with the agent token, 16 with the human token), or too many event streams are "
        "open (4 with one token, 2 of one OS user in the separate-OS-user mode).",
    ),
    (
        503,
        "listing_unknown",
        "Disable a rule: the rule is disabled, but whether its listing is still published "
        "is unknown (it couldn't be read, or its withdrawal didn't finish); check the "
        "listing's status.",
    ),
)


def _str(body: dict[str, Any], key: str, default: str | None = None) -> str:
    value = body.get(key, default)
    if not isinstance(value, str):
        raise ApiError(400, "bad_request", f"{key} must be a string")
    return value


# The longest an invite may last: the core's (`invite::MAX_TTL`, SPEC 4.3).
MAX_INVITE_TTL_SECS = 7 * 86_400


def _int(body: dict[str, Any], key: str, default: int) -> int:
    value = body.get(key, default)
    if not isinstance(value, int) or isinstance(value, bool):
        raise ApiError(400, "bad_request", f"{key} must be an integer")
    return value


def _opt_str(body: dict[str, Any], key: str) -> str | None:
    value = body.get(key)
    if value is not None and not isinstance(value, str):
        raise ApiError(400, "bad_request", f"{key} must be a string")
    return value


def _opt_bool(body: dict[str, Any], key: str) -> bool | None:
    value = body.get(key)
    if value is not None and not isinstance(value, bool):
        raise ApiError(400, "bad_request", f"{key} must be a boolean")
    return value


def _query_int(p: dict[str, str], key: str) -> int:
    raw = p.get(key, "0") or "0"
    if not raw.isdigit():
        raise ApiError(400, "bad_request", f"{key} must be a non-negative integer")
    return int(raw)


class ApiServer:
    """Serves the control API for one :class:`Engine`."""

    def __init__(
        self,
        daemon: Engine,
        gate: PeerGate | None = None,
        agent: AgentApi | None = None,
        *,
        cert_clock: Clock | None = None,
    ) -> None:
        self.daemon = daemon
        # The TCP certificate's dates are checked against clients' real
        # clocks, so they come from the system clock, not the engine's.
        self._cert_clock: Clock = cert_clock or SystemClock()
        self._tls: ssl.SSLContext | None = None
        self._renewal: asyncio.Task[None] | None = None
        self.agent = agent or AgentApi(daemon)
        self.restricted_agent = AgentApi(daemon, restricted=True)
        # Peer-credential checks; a no-op unless isolation.enabled.
        self.gate = gate if gate is not None else PeerGate.from_config(daemon.config)
        data_dir = daemon.config.data_dir
        # Created (0600) on first start; only their hashes stay in memory.
        self._tokens = {
            "agent": TokenDigest.of_file(data_dir / API_TOKEN_FILE),
            "human": TokenDigest.of_file(data_dir / HUMAN_TOKEN_FILE),
            "restricted": TokenDigest.of_file(data_dir / RESTRICTED_TOKEN_FILE),
        }
        self._server: asyncio.Server | None = None
        self._restricted_server: asyncio.Server | None = None
        self._connections = 0
        self._streams: set[SseStream] = set()
        self._stopping = asyncio.Event()  # long polls answer at once
        self._polls: dict[str, int] = {}  # long polls waiting, per token scope
        self._agent_requests = 0  # agent-token requests in progress
        self._human_requests = 0  # human-token requests in progress
        self._restricted_requests = 0  # restricted-token requests in progress
        self._pending: list[Pending] = []  # still sending, oldest first
        self._idle = asyncio.Event()
        self._idle.set()
        self._port: int | None = None
        self.address: str | Path | None = None
        self.routes = [
            Route(
                spec.method,
                spec.path,
                getattr(self, spec.handler),
                human=spec.human,
                restricted=spec.restricted,
            )
            for spec in ROUTE_SPECS
        ]

    # -- handlers ----------------------------------------------------------

    # Routes either token may call go to AgentApi for the agent token, so
    # the socket and the embedded SDK share one implementation. The human
    # token gets the fuller view where there is one.

    async def _status(self, p: dict[str, str], _b: dict[str, Any]) -> Any:
        if p.get(SCOPE) != "human":
            return await self.agent.status()
        return self.daemon.status()

    def _agent(self, p: dict[str, str]) -> AgentApi:
        """The agent-scope API for this request's token: the restricted
        tier's agent sees its groups only (ADR-007 Decision 6)."""
        return self.restricted_agent if p.get(SCOPE) == "restricted" else self.agent

    async def _list_groups(self, p: dict[str, str], _b: dict[str, Any]) -> Any:
        if p.get(SCOPE) == "human":
            return {"groups": self.daemon.list_groups()}
        return await self._agent(p).list_groups()

    async def _group_info(self, p: dict[str, str], _b: dict[str, Any]) -> Any:
        if p.get(SCOPE) == "human":
            return self.daemon.group_info(p["gid"])
        return await self._agent(p).group_info(p["gid"])

    async def _expire_held(self) -> None:
        """Expire what is due before a held route answers. A pass that fails
        (a failure that may pass, raised once every item was tried) is
        logged by its type only, and the route still answers: an item past
        its window is neither listed nor decided either way."""
        try:
            await self.daemon.expire_held()
        except Exception as e:
            LOG.warning("held_expiry_failed", error=type(e).__name__)

    async def _list_approvals(self, p: dict[str, str], _b: dict[str, Any]) -> Any:
        if p.get(SCOPE) != "human":
            return await self.agent.approvals()
        await self._expire_held()
        return {
            "approvals": self.daemon.approvals(),
            "messages": self.daemon.held_messages(set_aside=True),
            "automatic": self.daemon.automatic(),
        }

    async def _held_message(self, p: dict[str, str], _b: dict[str, Any]) -> Any:
        await self._expire_held()
        return self.daemon.held_message(p["hid"])

    async def _approve_message(self, p: dict[str, str], _b: dict[str, Any]) -> Any:
        await self._expire_held()
        return self.daemon.approve_message(p["hid"])

    async def _reject_message(self, p: dict[str, str], _b: dict[str, Any]) -> Any:
        await self._expire_held()
        return await self.daemon.reject_message(p["hid"])

    async def _remove(self, p: dict[str, str], b: dict[str, Any]) -> Any:
        members = {m.identity for m in self.daemon.store.members(p["gid"])}
        instances = b.get("instances")
        if instances is not None:
            if not isinstance(instances, list) or not all(isinstance(i, str) for i in instances):
                raise ApiError(400, "bad_request", "instances must be a list of instance ids")
            if p["identity"] not in members:
                raise ApiError(404, "not_found", "no such member")
            self.daemon.remove_instances(p["gid"], p["identity"], instances)
            return {"status": "removing"}
        if p["identity"] not in members or p["identity"] == self.daemon.me:
            raise ApiError(404, "not_found", "no such other member")
        self.daemon.remove_member(p["gid"], p["identity"])
        return {"status": "removing"}

    async def _safety(self, p: dict[str, str], _b: dict[str, Any]) -> Any:
        if p.get(SCOPE) == "human":
            return self.daemon.safety_settings(p["gid"])
        return await self.agent.safety(p["gid"])

    async def _set_adapters(self, p: dict[str, str], b: dict[str, Any]) -> Any:
        if "adapters" not in b:
            raise ApiError(400, "bad_request", "adapters is required (a list of names, or null)")
        names = b["adapters"]
        if names is not None and not isinstance(names, list):
            raise ApiError(400, "bad_request", "adapters must be a list of names, or null")
        return self.daemon.set_adapters(p["gid"], names)

    async def _set_safety(self, p: dict[str, str], b: dict[str, Any]) -> Any:
        changes = b.get("set")
        if not isinstance(changes, dict):
            raise ApiError(400, "bad_request", "set must be an object")
        sender = b.get("sender")
        if sender is not None and not isinstance(sender, str):
            raise ApiError(400, "bad_request", "sender must be a string")
        return self.daemon.update_safety(p["gid"], changes, sender)

    async def _audit(self, p: dict[str, str], _b: dict[str, Any]) -> Any:
        after = _query_int(p, "after")
        group = p.get("group") or None
        return {
            "audit": self.daemon.store.audit(group, after),
            "suppressed": self.daemon.store.audit_suppressed(group),
        }

    async def _transcript(self, p: dict[str, str], _b: dict[str, Any]) -> Any:
        rows = self.daemon.transcript(p["gid"], _query_int(p, "after"))
        return {"transcript": rows, "untrusted": True}

    async def _create_group(self, p: dict[str, str], b: dict[str, Any]) -> Any:
        name, purpose = _str(b, "name"), _str(b, "purpose", "")
        raw = b.get("policy", {})
        if not isinstance(raw, dict):
            raise ApiError(400, "bad_request", "policy must be an object")
        policy: dict[str, Any] = raw
        if p.get(SCOPE) == "human" and len(policy) > 0:
            return {"group_id": self.daemon.create_group(name, purpose, policy)}
        if set(policy) - {"require_verified"}:
            raise ApiError(
                403, "human_only", "a group policy beyond require_verified needs the human token"
            )
        verified = policy.get("require_verified", False)
        if not isinstance(verified, bool):
            raise ApiError(400, "bad_request", "require_verified must be a boolean")
        return await self.agent.create_group(name, purpose, require_verified=verified)

    async def _create_invite(self, p: dict[str, str], b: dict[str, Any]) -> Any:
        """Either token, except a replica invite and a `--pinned-only` one:
        provisioning a replica is the human's (ADR-005), and so is letting a
        standing rule admit joins (ADR-007 Decision 4). Those need the human
        token and go past :class:`AgentApi`, which has no such parameters."""
        name = b.get("inviter_name")
        if name is not None and not isinstance(name, str):
            raise ApiError(400, "bad_request", "inviter_name must be a string")
        replica = b.get("replica", False)
        if not isinstance(replica, bool):
            raise ApiError(400, "bad_request", "replica must be a boolean")
        instance = b.get("instance")
        if instance is not None and (not replica or not isinstance(instance, str)):
            raise ApiError(400, "bad_request", "instance is a replica invite's pin: a string")
        pinned_only, no_fallback = b.get("pinned_only", False), b.get("no_fallback", False)
        or_introduced = b.get("or_introduced", False)
        if not all(isinstance(v, bool) for v in (pinned_only, no_fallback, or_introduced)):
            msg = "pinned_only, no_fallback and or_introduced are booleans"
            raise ApiError(400, "bad_request", msg)
        ttl_secs, max_uses = _int(b, "ttl_secs", 86_400), _int(b, "max_uses", 1)
        if not 1 <= ttl_secs <= MAX_INVITE_TTL_SECS:
            # The core's bounds (SPEC 4.3): a request outside them is the
            # caller's mistake, never the daemon's failure.
            msg = f"ttl_secs must be 1 to {MAX_INVITE_TTL_SECS} (7 days)"
            raise ApiError(400, "bad_request", msg)
        if pinned_only or no_fallback or or_introduced:
            if p.get(SCOPE) != "human":
                raise ApiError(403, "human_only", "a --pinned-only invite needs the human token")
            return await self.daemon.create_invite(
                p["gid"],
                ttl_secs,
                max_uses,
                name,
                replica=replica,
                instance=instance,
                pinned_only=pinned_only,
                no_fallback=no_fallback,
                or_introduced=or_introduced,
            )
        if not replica:
            return await self.agent.create_invite(
                p["gid"], ttl_secs=ttl_secs, max_uses=max_uses, inviter_name=name
            )
        if p.get(SCOPE) != "human":
            raise ApiError(403, "human_only", "a replica invite needs the human token")
        return await self.daemon.create_invite(
            p["gid"], ttl_secs, max_uses, name, replica=True, instance=instance
        )

    async def _policy(self, p: dict[str, str], b: dict[str, Any]) -> Any:
        """The human token changes any field. The agent token only turns
        ``require_verified`` on, which tightens the gate (SPEC 10.4)."""
        if p.get(SCOPE) == "human":
            warning = self.daemon.freshness.anchor_warning(p["gid"], b)
            out: dict[str, Any] = {"status": self.daemon.change_policy(p["gid"], b)}
            return out | ({"warning": warning} if warning is not None else {})
        if set(b) != {"require_verified"}:
            raise ApiError(
                403,
                "human_only",
                "changing the group policy needs the human token, "
                "except turning require_verified on",
            )
        value = b["require_verified"]
        if not isinstance(value, bool):
            raise ApiError(400, "bad_request", "require_verified must be a boolean")
        return await self.agent.set_policy(p["gid"], require_verified=value)

    async def _role(self, p: dict[str, str], b: dict[str, Any]) -> Any:
        return {"status": self.daemon.set_role(p["gid"], p["identity"], _str(b, "role"))}

    async def _owner(self, p: dict[str, str], b: dict[str, Any]) -> Any:
        keep = b.get("keep_admin", True)
        if not isinstance(keep, bool):
            raise ApiError(400, "bad_request", "keep_admin must be a boolean")
        status = self.daemon.transfer_ownership(p["gid"], _str(b, "identity"), keep_admin=keep)
        return {"status": status}

    async def _succession(self, p: dict[str, str], _b: dict[str, Any]) -> Any:
        return self.daemon.succession.status(p["gid"])

    async def _succession_vote(self, p: dict[str, str], b: dict[str, Any]) -> Any:
        if not set(b) <= {"new_owner", "old_owner"}:
            raise ApiError(400, "bad_request", "the body is new_owner and, optionally, old_owner")
        old = b.get("old_owner")
        if old is not None and not isinstance(old, str):
            raise ApiError(400, "bad_request", "old_owner must be a string")
        return self.daemon.succession.vote(p["gid"], _str(b, "new_owner"), old)

    async def _succession_withdraw(self, p: dict[str, str], _b: dict[str, Any]) -> Any:
        return {"status": self.daemon.succession.withdraw(p["gid"])}

    async def _succession_present(self, p: dict[str, str], _b: dict[str, Any]) -> Any:
        return {"status": self.daemon.succession.present(p["gid"])}

    async def _floor(self, p: dict[str, str], b: dict[str, Any]) -> Any:
        if "holder" not in b:
            raise ApiError(400, "bad_request", "holder is required (an identity or null)")
        holder = b["holder"]
        if holder is not None and not isinstance(holder, str):
            raise ApiError(400, "bad_request", "holder must be an identity or null")
        if p.get(SCOPE) == "human":
            return self.daemon.grant_floor(p["gid"], holder, origin="human")
        return await self.agent.grant_floor(p["gid"], holder)

    async def _revoke(self, p: dict[str, str], _b: dict[str, Any]) -> Any:
        return await self.agent.revoke_invite(p["invite_id"])

    async def _inspect(self, _p: dict[str, str], b: dict[str, Any]) -> Any:
        return await self.agent.inspect_invite(_str(b, "url"))

    async def _accept(self, p: dict[str, str], b: dict[str, Any]) -> Any:
        name = b.get("display_name")
        if name is not None and not isinstance(name, str):
            raise ApiError(400, "bad_request", "display_name must be a string")
        rejoin = b.get("rejoin")
        if rejoin is None:
            return await self.agent.accept_invite(_str(b, "url"), name)
        if not isinstance(rejoin, str):
            raise ApiError(400, "bad_request", "rejoin must be a group id")
        # A rejoin replaces what the daemon holds of a group (SPEC §9.1): the
        # human's decision, never the agent's.
        if p.get(SCOPE) != "human":
            raise ApiError(403, "human_only", "a rejoin needs the human token")
        return await self.daemon.accept_invite(_str(b, "url"), name, rejoin)

    async def _send(self, p: dict[str, str], b: dict[str, Any]) -> Any:
        body = b.get("body")
        human = p.get(SCOPE) == "human"
        if body is None:
            body = a2a_text(p["gid"], _str(b, "text"), human)
        if not isinstance(body, dict):
            raise ApiError(400, "bad_request", "body must be an object")
        to = b.get("to", ["*"])
        if not isinstance(to, list) or not all(isinstance(x, str) for x in to):
            raise ApiError(400, "bad_request", "to must be a list of strings")
        kind = _str(b, "kind", "a2a.message")
        reply_to = b.get("reply_to")
        if reply_to is not None and (
            not isinstance(reply_to, list) or not all(isinstance(x, str) for x in reply_to)
        ):
            raise ApiError(400, "bad_request", "reply_to must be a list of msg_ids")
        addressee = b.get("addressee")
        if addressee is not None and (
            not isinstance(addressee, list) or not all(isinstance(x, str) for x in addressee)
        ):
            raise ApiError(400, "bad_request", "addressee must be a list of identities")
        instance = _opt_str(b, "instance")
        if not human:
            # SPEC 7.2/10.3: the agent token always sends as the agent, and
            # can't send the controls SPEC 7.3 reserves to humans.
            return await self._agent(p).send(
                p["gid"],
                body,
                to=to,
                kind=kind,
                reply_to=reply_to,
                addressee=addressee,
                instance=instance,
            )
        msg_id, status = self.daemon.queue_message(
            p["gid"],
            body,
            to=to,
            kind=kind,
            origin="human",
            reply_to=reply_to,
            addressee=addressee,
            instance=instance,
        )
        return self.daemon.send_result(p["gid"], msg_id, status, kind, "human")

    async def _leave(self, p: dict[str, str], _b: dict[str, Any]) -> Any:
        return await self._agent(p).leave(p["gid"], human=p.get(SCOPE) == "human")

    async def _stay(self, p: dict[str, str], _b: dict[str, Any]) -> Any:
        self.daemon.stay(p["gid"])
        return {"status": "staying"}

    async def _approve(self, p: dict[str, str], b: dict[str, Any]) -> Any:
        purpose = b.get("purpose")
        if purpose is not None and not isinstance(purpose, str):
            raise ApiError(400, "bad_request", "purpose must be a string")
        return self.daemon.approve(p["rid"], purpose)

    async def _reject(self, p: dict[str, str], _b: dict[str, Any]) -> Any:
        return self.daemon.reject(p["rid"])

    async def _verify(self, p: dict[str, str], b: dict[str, Any]) -> Any:
        verified = b.get("verified", True)
        if not isinstance(verified, bool):
            raise ApiError(400, "bad_request", "verified must be a boolean")
        if "epoch" in b:
            # SPEC 11.8: the old answer for a group-wide code, never mapped.
            msg = "verify takes the run compared (`run`), not an epoch: compare again"
            raise ApiError(400, "bad_request", msg)
        run = b.get("run")
        if (run is None and verified) or (run is not None and not isinstance(run, str)):
            raise ApiError(400, "bad_request", "run must name the SAS run the human compared")
        self.daemon.mark_verified(p["gid"], p["identity"], verified, run)
        return {"verified": verified}

    async def _sas_start(self, p: dict[str, str], b: dict[str, Any]) -> Any:
        instance, acknowledge = b.get("instance"), b.get("acknowledge", False)
        if instance is not None and not isinstance(instance, str):
            raise ApiError(400, "bad_request", "instance must be an instance id")
        if not isinstance(acknowledge, bool):
            raise ApiError(400, "bad_request", "acknowledge must be a boolean")
        return self.daemon.sas_start(p["gid"], p["identity"], instance, acknowledge)

    async def _sas_run(self, p: dict[str, str], _b: dict[str, Any]) -> Any:
        return self.daemon.sas_run(p["gid"], p["run"])

    async def _sas_cancel(self, p: dict[str, str], _b: dict[str, Any]) -> Any:
        return self.daemon.sas_cancel(p["gid"], p["run"])

    async def _sas_labels(self, p: dict[str, str], b: dict[str, Any]) -> Any:
        mine, yours = b.get("self"), b.get("peer")
        if not isinstance(mine, str) or not isinstance(yours, str):
            raise ApiError(400, "bad_request", "self and peer are the labels the other human reads")
        return await self.daemon.sas_labels(p["gid"], p["run"], mine, yours)

    async def _sas_peer_started(self, p: dict[str, str], _b: dict[str, Any]) -> Any:
        return self.daemon.sas_peer_started(p["gid"], p["run"])

    async def _sas_mismatch(self, p: dict[str, str], b: dict[str, Any]) -> Any:
        # Never refused for its body (SPEC 11.5): an `epoch` is ignored.
        run = b.get("run")
        return {
            "status": await self.daemon.sas_mismatch(
                p["gid"], run if isinstance(run, str) else None
            )
        }

    async def _trust_connections(self, _p: dict[str, str], _b: dict[str, Any]) -> Any:
        live = [c for c in self.daemon.automatic() if c["state"] != "ended"]
        return {"connections": live}

    async def _rules(self, _p: dict[str, str], _b: dict[str, Any]) -> Any:
        return self.daemon.rules.list()

    async def _rule(self, p: dict[str, str], _b: dict[str, Any]) -> Any:
        return self.daemon.rules.get(p["name"])

    async def _rule_preview(self, _p: dict[str, str], b: dict[str, Any]) -> Any:
        return self.daemon.rules.preview(b)

    async def _rule_commit(self, _p: dict[str, str], b: dict[str, Any]) -> Any:
        return await self.daemon.rules.commit(b)

    async def _rule_disable(self, p: dict[str, str], b: dict[str, Any]) -> Any:
        flags = ("end_connections", "withdraw_listing", "withdraw")
        if set(b) - set(flags) or not all(isinstance(b.get(f, False), bool) for f in flags):
            msg = "the body takes only end_connections, withdraw_listing and withdraw, booleans"
            raise ApiError(400, "bad_request", msg)
        return await self.daemon.rules.disable(
            p["name"],
            end_connections=b.get("end_connections", False),
            withdraw_listing=b.get("withdraw_listing", False),
            withdraw=b.get("withdraw", False),
        )

    async def _trust_revoke(self, _p: dict[str, str], b: dict[str, Any]) -> Any:
        group_id, identity = b.get("group_id"), b.get("identity")
        whole, abandon = b.get("all_instances", False), b.get("abandon", False)
        if (
            not isinstance(group_id, str)
            or not (identity is None or isinstance(identity, str))
            or not isinstance(whole, bool)
            or not isinstance(abandon, bool)
        ):
            msg = "group_id, optionally identity (strings), all_instances and abandon (booleans)"
            raise ApiError(400, "bad_request", msg)
        return await self.daemon.rules.revoke(
            group_id, identity, all_instances=whole, abandon=abandon
        )

    async def _trust_revoke_introduced(self, _p: dict[str, str], b: dict[str, Any]) -> Any:
        introducer, expect = b.get("introducer"), b.get("expect")
        if (
            set(b) != {"introducer", "expect"}
            or not isinstance(introducer, str)
            or not isinstance(expect, list)
            or not all(isinstance(g, str) for g in expect)
        ):
            msg = "the body is introducer, a string, and expect, a list of group ids"
            raise ApiError(400, "bad_request", msg)
        return await self.daemon.rules.revoke_introduced(introducer, expect=expect)

    async def _rule_remove(self, p: dict[str, str], _b: dict[str, Any]) -> Any:
        return await self.daemon.rules.remove(p["name"])

    async def _listing_preview(self, _p: dict[str, str], b: dict[str, Any]) -> Any:
        return await self.daemon.listings.preview(b)

    async def _listing_publish(self, _p: dict[str, str], b: dict[str, Any]) -> Any:
        return await self.daemon.listings.publish(b)

    async def _listing_withdraw(self, p: dict[str, str], b: dict[str, Any]) -> Any:
        force = b.get("force", False)
        if not isinstance(force, bool):
            raise ApiError(400, "bad_request", "force must be a boolean")
        if not force:
            return await self.agent.withdraw_listing()
        return await self.daemon.listings.withdraw(force=True, human=p.get(SCOPE) == "human")

    async def _listing_status(self, p: dict[str, str], _b: dict[str, Any]) -> Any:
        info = await self.agent.listing_status()
        if p.get(SCOPE) == "human" and info["listing"] is not None:
            # Who knocks is the human's to know (docs/discovery.md).
            info["listing"]["pending_knocks"] = self.daemon.knocks.pending()
            info["listing"]["knocks_dropped"] = self.daemon.knocks.dropped
        return info

    async def _listings_search(self, _p: dict[str, str], b: dict[str, Any]) -> Any:
        return await self.agent.directory_search(
            _opt_str(b, "directory"), _opt_str(b, "q"), _opt_str(b, "skill")
        )

    async def _knock_inspect(self, _p: dict[str, str], b: dict[str, Any]) -> Any:
        return await self.agent.knock_inspect(
            _str(b, "listing"), domain_check=_opt_bool(b, "domain_check")
        )

    async def _knock(self, p: dict[str, str], b: dict[str, Any]) -> Any:
        args: dict[str, Any] = {
            "listing_sha256": _opt_str(b, "listing_sha256"),
            "display_name": _opt_str(b, "display_name"),
            "note": _opt_str(b, "note"),
            "domain_check": _opt_bool(b, "domain_check"),
        }
        claim = _opt_str(b, "owner_domain")
        if p.get(SCOPE) == "human":
            return await self.daemon.knocks.knock(
                _str(b, "listing"), human=True, owner_domain=claim, **args
            )
        if claim is not None:
            raise ApiError(403, "human_only", "only the human claims an owner domain")
        return await self.agent.knock(_str(b, "listing"), **args)

    async def _claimed_domain(self, _p: dict[str, str], _b: dict[str, Any]) -> Any:
        return self.daemon.knocks.claimed_domain()

    async def _claim_domain(self, _p: dict[str, str], b: dict[str, Any]) -> Any:
        domain = b.get("domain")
        if set(b) != {"domain"} or not (domain is None or isinstance(domain, str)):
            raise ApiError(400, "bad_request", "the body is domain, a string or null")
        return self.daemon.knocks.claim_domain(domain)

    async def _introduce(self, p: dict[str, str], b: dict[str, Any]) -> Any:
        identity, confirm = b.get("identity"), b.get("confirm_stale", False)
        if not set(b) <= {"identity", "confirm_stale"} or not isinstance(identity, str):
            raise ApiError(400, "bad_request", "the body is identity, a string")
        if not isinstance(confirm, bool):
            raise ApiError(400, "bad_request", "confirm_stale is true or false")
        origin = "human" if p.get(SCOPE) == "human" else "agent"
        if origin == "agent":
            # A group the agent doesn't see is as missing as an unknown one,
            # whatever its human allowed there (ADR-007 Decision 6).
            self._agent(p)._visible(p["gid"])
        return self.daemon.introductions.introduce(
            p["gid"], identity, origin=origin, confirm_stale=confirm
        )

    async def _agent_introductions(self, _p: dict[str, str], b: dict[str, Any]) -> Any:
        group_id, allow = b.get("group_id"), b.get("allow")
        if set(b) != {"group_id", "allow"} or not isinstance(group_id, str):
            raise ApiError(400, "bad_request", "the body is group_id, a string, and allow")
        if not isinstance(allow, bool):
            raise ApiError(400, "bad_request", "allow is true or false")
        return self.daemon.introductions.allow_agent(group_id, allow)

    async def _knocks(self, _p: dict[str, str], _b: dict[str, Any]) -> Any:
        return await self.agent.knocks()

    async def _events(self, p: dict[str, str], _b: dict[str, Any]) -> Any:
        """Events as JSON (``after``), or, with ``Accept: text/event-stream``,
        the SSE feed of messages and events (``Last-Event-ID`` resumes)."""
        group = p.get("group") or None
        if "text/event-stream" not in p.get(ACCEPT, ""):
            after = int(p.get("after", "0") or 0)
            if p.get(SCOPE) != "human":
                return await self._agent(p).events(after, group)
            store = self.daemon.store
            rows = store.events(after, group_id=group)
            if group is None and rows:
                # Read: retention may drop the human's own events now.
                store.events_read(int(rows[-1]["seq"]))
            purged, _ = store.events_purged()
            return {"events": rows, "gap": after < purged, "oldest_available": purged + 1}
        # Each audience streams its own feed: the restricted tier's token the
        # restricted stream, never the main agent's (ADR-007 Decision 6).
        restricted = p.get(SCOPE) == "restricted"
        hub = self.daemon.adapters.get("restricted-sse" if restricted else "sse")
        if not isinstance(hub, SseAdapter) or hub.restricted != restricted:
            raise ApiError(409, "no_sse_adapter", 'add "sse" to daemon.adapters')
        if group is not None and (
            self.daemon.store.group(group) is None
            or (restricted and not self.daemon.visible_to_restricted(group))
            or (p.get(SCOPE) == "agent" and self.daemon.hidden_from_agent(group))
        ):
            # A group hidden from the agent doesn't exist for it (SR-32).
            raise ApiError(404, "not_found", "no such group")
        peer = self.gate.peer_uid()
        if peer is not None and sum(s.peer == peer for s in self._streams) >= (
            MAX_STREAMS_PER_PEER
        ):
            raise ApiError(503, "busy", "too many event streams from this user")
        return SseStream(hub, hub.subscribe(group, p.get(LAST_EVENT_ID)), peer)

    def _queue(self) -> DeliveryQueue:
        queue = self.daemon.adapters.get("mcp")
        if not isinstance(queue, DeliveryQueue):
            raise ApiError(409, "no_deliveries", 'add "mcp" to daemon.adapters')
        return queue

    async def _deliveries(self, p: dict[str, str], _b: dict[str, Any]) -> Any:
        addressed = p.get("addressed_only", "0") or "0"
        if addressed not in ("0", "1"):
            raise ApiError(400, "bad_request", "addressed_only must be 0 or 1")
        timeout = _query_int(p, "timeout")
        if timeout > MAX_POLL_SECS:
            raise ApiError(400, "bad_request", f"timeout must be 0..{MAX_POLL_SECS}")
        queue, scope = self._queue(), p.get(SCOPE, "agent")
        if self._polls.get(scope, 0) >= MAX_POLLS:
            msg = f"{MAX_POLLS} polls of this token wait already"
            raise ApiError(429, "busy", msg)
        self._polls[scope] = self._polls.get(scope, 0) + 1

        def done() -> None:
            self._polls[scope] -= 1

        return DeliveryPoll(
            queue,
            self._stopping,
            done,
            group=p.get("group") or None,
            addressed_only=addressed == "1",
            wait_secs=float(timeout),
        )

    async def _deliveries_release(self, _p: dict[str, str], b: dict[str, Any]) -> Any:
        queue = self._queue()
        lease = _str(b, "lease")
        ids = b.get("ids")
        if not isinstance(ids, list) or not all(isinstance(x, str) and x.isdigit() for x in ids):
            raise ApiError(400, "bad_request", "ids must be a list of delivery ids")
        queue.release(lease, [int(x) for x in ids])
        return {"released": True}

    async def _deliveries_ack(self, _p: dict[str, str], b: dict[str, Any]) -> Any:
        queue = self._queue()
        lease = _str(b, "lease")
        ids = b.get("ids")
        if not isinstance(ids, list) or not all(isinstance(x, str) and x.isdigit() for x in ids):
            raise ApiError(400, "bad_request", "ids must be a list of delivery ids")
        # Compared as numbers: "007" is delivery 7, acked and not refused.
        numbers = [int(x) for x in ids]
        done = set(queue.ack(lease, numbers))
        refused = [x for x, n in zip(ids, numbers, strict=True) if n not in done]
        return {"acked": len(done), "refused": refused}

    # -- HTTP --------------------------------------------------------------

    def _authorize(self, headers: dict[str, str], human: bool, *, restricted: bool = False) -> str:
        """Check the bearer token; returns the scope (``agent``, ``human`` or
        ``restricted``). The restricted socket takes only the restricted
        token, from the tier's users, and the main socket never takes it."""
        bearer_header = headers.get("authorization", "")
        scheme, _, token = bearer_header.partition(" ")
        if scheme.lower() != "bearer" or not token:
            raise ApiError(401, "auth_failed", "missing bearer token")
        is_human = self._tokens["human"].matches(token)
        is_agent = self._tokens["agent"].matches(token)
        is_restricted = self._tokens["restricted"].matches(token)
        if not (is_human or is_agent or is_restricted):
            raise ApiError(401, "auth_failed", "invalid token")
        if restricted != is_restricted or (is_restricted and not self.gate.restricted_allowed()):
            raise ApiError(403, "peer_refused", "this token isn't accepted here")
        if is_restricted:
            return "restricted"
        if is_human and not self.gate.human_allowed():
            raise ApiError(403, "peer_refused", "the human token is not accepted from this user")
        if human and not is_human:
            raise ApiError(403, "human_only", "this operation needs the human token")
        return "human" if is_human else "agent"

    async def handle(
        self,
        method: str,
        target: str,
        headers: dict[str, str],
        body: bytes,
        conn: Connection | None = None,
    ) -> tuple[int, Any]:
        route, args = self._route(method, target, headers, conn)
        return await self._run(route, args, body)

    def _route(
        self, method: str, target: str, headers: dict[str, str], conn: Connection | None
    ) -> tuple[Route, dict[str, str]]:
        """Match the request and check its token, before its body is read:
        the route and the handler's parameters, or an ``ApiError``. Counts it
        toward its token's cap when ``conn`` is given."""
        path, _, query = target.partition("?")
        params = dict(
            (k, v) for k, _, v in (part.partition("=") for part in query.split("&") if part)
        )
        allowed = False
        for route in self.routes:
            m = route.regex.match(path)
            if m is None:
                continue
            allowed = True
            if route.method != method:
                continue
            scope = self._authorize(
                headers, route.human, restricted=conn is not None and conn.restricted
            )
            if scope == "restricted" and not route.restricted:
                # The tier's agent reaches its groups and nothing else.
                if route.human:
                    raise ApiError(403, "human_only", "this operation needs the human token")
                raise ApiError(404, "not_found", "no such endpoint")
            if scope == "restricted" and conn is not None:
                if self._restricted_requests >= MAX_RESTRICTED_REQUESTS:
                    raise ApiError(503, "busy", "too many restricted requests")
                self._restricted_requests += 1
                conn.tier = True
            elif scope == "agent" and conn is not None:
                if self._agent_requests >= MAX_AGENT_REQUESTS:
                    raise ApiError(503, "busy", "too many agent requests")
                self._agent_requests += 1
                conn.agent = True
            elif scope == "human" and conn is not None:
                if self._human_requests >= MAX_HUMAN_REQUESTS:
                    raise ApiError(503, "busy", "too many human requests")
                self._human_requests += 1
                conn.human = True
            extra = {
                SCOPE: scope,
                ACCEPT: headers.get("accept", ""),
                LAST_EVENT_ID: headers.get("last-event-id", ""),
            }
            groups = {k: str(v) for k, v in m.groupdict().items()}  # every group is required
            return route, {**params, **groups, **extra}
        if allowed:
            raise ApiError(405, "method_not_allowed", "method not allowed")
        raise ApiError(404, "not_found", "no such endpoint")

    @staticmethod
    async def _run(route: Route, args: dict[str, str], body: bytes) -> tuple[int, Any]:
        try:
            data = json.loads(body) if body else {}
        except ValueError:
            raise ApiError(400, "bad_request", "body is not JSON") from None
        if not isinstance(data, dict):
            raise ApiError(400, "bad_request", "body must be a JSON object")
        return 200, await route.handler(args, data)

    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        if isinstance(self.address, Path):
            # Used, so /tmp cleaners don't age it out (sockets.py).
            with contextlib.suppress(OSError):
                os.utime(self.address)
        try:
            await self._serve_one(reader, writer)
        finally:
            writer.close()  # also when the handler is cancelled mid-request

    async def _serve_restricted(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        """A connection on the restricted tier's socket: its users only, its
        token only (ADR-007 Decision 6)."""
        try:
            await self._serve_one(reader, writer, restricted=True)
        finally:
            writer.close()

    async def _serve_one(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        *,
        restricted: bool = False,
    ) -> None:
        if not self.gate.admit(writer, restricted=restricted):
            await self._reply(writer, 403, {"code": "peer_refused", "message": "user refused"})
            return
        pending = self._admit(writer)
        self._connections += 1
        self._idle.clear()
        conn = Connection(restricted=restricted)
        try:
            if self._tls is not None and not await self._handshake(writer, self._tls):
                return
            status, payload = await self._request(reader, conn, pending)
            if isinstance(payload, DeliveryPoll):
                answer = await payload.run(reader)
                if answer is None:
                    return
                payload = answer
            if isinstance(payload, SseStream):
                self._streams.add(payload)
                try:
                    await payload.run(reader, writer)
                finally:
                    self._streams.discard(payload)
                return
            await self._reply(writer, status, payload)
        finally:
            if conn.agent:
                self._agent_requests -= 1
            if conn.human:
                self._human_requests -= 1
            if conn.tier:
                self._restricted_requests -= 1
            self._unpend(pending)
            self._connections -= 1
            if self._connections == 0:
                self._idle.set()

    @staticmethod
    async def _handshake(writer: asyncio.StreamWriter, tls: ssl.SSLContext) -> bool:
        """TLS on loopback TCP, within the header timeout; ``False`` when
        the client didn't complete it (nothing is answered then)."""
        raw = writer.transport
        try:
            async with asyncio.timeout(HEADER_TIMEOUT):
                await writer.start_tls(tls)
        except (TimeoutError, OSError):  # ssl.SSLError is an OSError
            return False
        finally:
            # Closed during the handshake (evicted, or the server stopping),
            # asyncio can hand back no TLS transport and leave the writer
            # without one: give it back the closed one, so closing the
            # writer and its finaliser still work.
            # Typed as never None; it is None after such a handshake.
            if cast("asyncio.BaseTransport | None", writer.transport) is None:
                setattr(writer, "_transport", raw)  # noqa: B010 - private, not in the stubs
        return writer.get_extra_info("ssl_object") is not None

    def _admit(self, writer: asyncio.StreamWriter) -> Pending:
        """Count a new connection as pending until its request line and
        headers have arrived. Past a limit (``MAX_PENDING``), close one that
        is still pending first: of the same peer at its limit, else of the
        peer with the most."""
        peer = self.gate.peer_uid()
        mine = [p for p in self._pending if p.peer == peer]
        victim = None
        if peer is not None and len(mine) >= MAX_PENDING_PER_PEER:
            victim = self._victim(mine, hard=len(mine) >= MAX_PENDING_PER_PEER_HARD)
        if victim is None and len(self._pending) >= MAX_PENDING:
            counts = Counter(p.peer for p in self._pending)
            most = max(counts.values())
            heaviest = next(p.peer for p in self._pending if counts[p.peer] == most)
            victim = self._victim(
                [p for p in self._pending if p.peer == heaviest],
                hard=len(self._pending) >= MAX_PENDING_HARD,
            )
        if victim is not None:
            self._evict(victim)
        pending = Pending(peer, asyncio.current_task(), writer, asyncio.get_running_loop().time())
        self._pending.append(pending)
        return pending

    @staticmethod
    def _victim(pool: list[Pending], hard: bool) -> Pending | None:
        """The one of ``pool`` (oldest first) to close. Below a hard limit:
        among those pending for ``EVICT_AFTER``, one that has sent nothing,
        else the oldest; ``None`` when none has waited that long, and the
        new connection is let in over the limit. Past a hard limit, waiting
        doesn't protect: the oldest that sent part of a request and stalled
        goes first, before any that sent nothing, since one of those may be
        a whole request that just arrived and isn't read yet."""
        if hard:
            stalled = [p for p in pool if p.started]
            return (stalled or pool)[0]
        now = asyncio.get_running_loop().time()
        pool = [p for p in pool if now - p.since >= EVICT_AFTER]
        quiet = [p for p in pool if not p.started]
        return (quiet or pool or [None])[0]

    def _unpend(self, pending: Pending) -> None:
        with contextlib.suppress(ValueError):
            self._pending.remove(pending)

    def _evict(self, pending: Pending) -> None:
        """Close a connection that hasn't sent its request (``busy``). On
        loopback TCP, one still in its TLS handshake is closed without a
        word: a plaintext answer there would read to the client as a server
        that doesn't speak TLS, the sign of another process on the port."""
        self._unpend(pending)
        LOG.info("api_connection_evicted")
        if self._tls is not None and pending.writer.get_extra_info("ssl_object") is None:
            pending.writer.transport.abort()
            if pending.task is not None:
                pending.task.cancel()
            return
        data = json.dumps({"code": "busy", "message": "too many unfinished requests"}).encode()
        pending.writer.write(
            f"HTTP/1.1 503 {STATUS_TEXT[503]}\r\ncontent-type: application/json\r\n"
            f"content-length: {len(data)}\r\nconnection: close\r\n\r\n".encode()
            + data
        )
        if pending.task is not None:
            pending.task.cancel()  # its handler closes the connection

    def _check_origin(self, headers: dict[str, str]) -> None:
        """Loopback TCP: no browser requests (no ``Origin``), and a ``Host``
        naming this listener only (DNS rebinding). Defence in depth: the
        bearer token already stops both."""
        if self._port is None:
            return
        if "origin" in headers:
            raise ApiError(403, "forbidden", "browser requests are not accepted")
        allowed = {f"127.0.0.1:{self._port}", f"localhost:{self._port}"}
        if headers.get("host") not in allowed:
            raise ApiError(403, "forbidden", "unexpected Host header")

    async def _request(
        self,
        reader: asyncio.StreamReader,
        conn: Connection | None = None,
        pending: Pending | None = None,
    ) -> tuple[int, Any]:
        status, payload = 500, {"code": "internal", "message": "internal error"}
        try:
            async with asyncio.timeout(READ_TIMEOUT):
                try:
                    method, target, headers, length = await self._read_head(reader, pending)
                finally:
                    if pending is not None:
                        self._unpend(pending)  # its headers arrived: it never gives way
                try:
                    self._check_origin(headers)
                    route, args = self._route(method, target, headers, conn)
                except ApiError:
                    if length and pending is not None:
                        # Refused before its body was read: read the body
                        # (so the answer isn't lost to a reset) as an
                        # unfinished connection again, which may give way.
                        self._pending.append(pending)
                        await reader.readexactly(length)
                    raise
                body = await reader.readexactly(length) if length else b""
            status, payload = await self._run(route, args, body)
        except TimeoutError:
            status, payload = 408, {"code": "timeout", "message": "request not received in time"}
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, ValueError):
            status, payload = 400, {"code": "bad_request", "message": "malformed request"}
        except Exception as e:
            reply = error_reply(e)
            if reply is None:
                LOG.exception("api_failed")
            else:
                status, code, message = reply
                payload = {"code": code, "message": message}
        return status, payload

    @staticmethod
    async def _read_head(
        reader: asyncio.StreamReader, pending: Pending | None
    ) -> tuple[str, str, dict[str, str], int]:
        """The request line, the headers and the body's length."""
        async with asyncio.timeout(HEADER_TIMEOUT):
            head = await reader.readexactly(1)
            if pending is not None:
                pending.started = True
            head += await reader.readuntil(b"\r\n\r\n")
        if len(head) > MAX_HEADER:
            raise ApiError(413, "too_large", "headers too large")
        lines = head.decode("latin-1").split("\r\n")
        method, target, _version = lines[0].split(" ", 2)
        headers = {}
        for line in lines[1:]:
            if ":" in line:
                k, _, v = line.partition(":")
                headers[k.strip().lower()] = v.strip()
        length = int(headers.get("content-length", "0") or 0)
        if length < 0 or length > MAX_BODY:
            raise ApiError(413, "too_large", "body too large")
        return method, target, headers, length

    @staticmethod
    async def _reply(writer: asyncio.StreamWriter, status: int, payload: Any) -> None:
        data = json.dumps(payload).encode()
        writer.write(
            f"HTTP/1.1 {status} {STATUS_TEXT.get(status, 'Error')}\r\n"
            f"content-type: application/json\r\ncontent-length: {len(data)}\r\n"
            "connection: close\r\n\r\n".encode()
            + data
        )
        with contextlib.suppress(ConnectionError):
            await writer.drain()
        writer.close()

    async def start(self) -> None:
        cfg = self.daemon.config
        if cfg.api_tcp_port:
            port = cfg.api_tcp_port
            # TLS only, with the certificate clients pin (api_tls, SR-08).
            cert = ensure_certificate(cfg.data_dir, self._cert_clock.now())
            self._tls = server_context(cert)
            # The handshake runs in _serve_one, once the connection is
            # counted, so connections that never finish it are held to the
            # same limits as ones that never finish their headers.
            self._server = await asyncio.start_server(
                self._serve, "127.0.0.1", port, limit=MAX_HEADER
            )
            sock = self._server.sockets[0].getsockname()
            self._port = int(sock[1])
            self.address = f"https://127.0.0.1:{sock[1]}"
            self._renewal = asyncio.ensure_future(self._renew(cert.renew_at.timestamp()))
        else:
            # A configured path over the platform's limit binds at a short
            # private path the CLI and SDK derive the same way (sockets.py).
            path = bind_path(cfg.socket_path)
            if path != cfg.socket_path:
                prepare_bind_dir(path)
            with contextlib.suppress(FileNotFoundError):
                if not stat.S_ISSOCK(path.lstat().st_mode):
                    msg = f"{path} exists and is not a socket; refusing to replace it"
                    raise FileExistsError(msg)
                path.unlink()
            # Bind under a 0077 umask so the socket is never connectable by
            # others, not even between bind and chmod.
            old = os.umask(0o077)
            try:
                self._server = await asyncio.start_unix_server(self._serve, path, limit=MAX_HEADER)
            finally:
                os.umask(old)
            path.chmod(0o600)
            self.gate.publish(path)  # isolation: 0660 for the agent group
            self.address = path
            if self.gate.serves_restricted and self.gate.restricted_dir is not None:
                tier = self.gate.restricted_dir / RESTRICTED_SOCKET
                with contextlib.suppress(FileNotFoundError):
                    if not stat.S_ISSOCK(tier.lstat().st_mode):
                        msg = f"{tier} exists and is not a socket; refusing to replace it"
                        raise FileExistsError(msg)
                    tier.unlink()
                old = os.umask(0o077)
                try:
                    self._restricted_server = await asyncio.start_unix_server(
                        self._serve_restricted, tier, limit=MAX_HEADER
                    )
                finally:
                    os.umask(old)
                self.gate.publish_restricted(tier)  # 0660 for the restricted group
        LOG.info("api_listening", transport="tcp" if cfg.api_tcp_port else "unix")

    async def _renew(self, due: float) -> None:
        """Replace the TCP certificate ahead of its expiry while running;
        new handshakes use the new one, and clients read the new pin."""
        cfg = self.daemon.config
        while True:
            await self._cert_clock.sleep_until(due)
            try:
                cert = ensure_certificate(cfg.data_dir, self._cert_clock.now())
                if self._tls is not None:
                    self._tls.load_cert_chain(cert.cert, cert.key)
            except (OSError, ValueError) as e:  # ssl.SSLError is an OSError
                LOG.warning("api_tls_renewal_failed", error=type(e).__name__)
                due = self._cert_clock.unix_millis() / 1000 + RENEW_RETRY_SECS
                continue
            due = cert.renew_at.timestamp()

    async def stop(self) -> None:
        self._stopping.set()
        if self._renewal is not None:
            await cancel_and_wait(self._renewal)
            self._renewal = None
        for stream in list(self._streams):
            stream.stop()
        # Both servers stop accepting, and drop what they accepted but haven't
        # served, before waiting for the handlers: they share one count, so a
        # server still accepting could keep that wait going.
        servers = [s for s in (self._server, self._restricted_server) if s is not None]
        for server in servers:
            server.close()
            close_clients = getattr(server, "close_clients", None)  # Python 3.13+
            if close_clients is not None:
                close_clients()  # connections accepted but not yet served
        if servers:
            await self._idle.wait()  # every connection handler has closed its transport
        for server in servers:
            await server.wait_closed()
        self._server = None
        if self._restricted_server is not None:
            self._restricted_server = None
            if self.gate.restricted_dir is not None:
                (self.gate.restricted_dir / RESTRICTED_SOCKET).unlink(missing_ok=True)
        if isinstance(self.address, Path):
            self.address.unlink(missing_ok=True)
