# Local control API

The daemon (`agentconnectd`) serves a small JSON API to local tools: the
`agentconnect` CLI, agent adapters and the SDK. It is not exposed to the
network. The code is `runtime/src/api_server/`.

This page records the transport, authentication, routes and errors. The
route list and the error table are generated from the code (see
[CONTRIBUTING.md](../CONTRIBUTING.md#generated-reference)).

## Transport

HTTP/1.1 with JSON bodies, one request per connection, `Content-Length`
bodies only, at most 1 MiB. By default the daemon listens on a Unix socket in
its data directory (`agentconnectd.sock`, mode 0600). With `api.tcp_port` set
(see [config.md](config.md)) it listens on `https://127.0.0.1:<port>` instead,
over TLS only ([below](#tls-on-loopback-tcp)), and then refuses requests that
carry an `Origin` header or a `Host` other than `127.0.0.1:<port>` or
`localhost:<port>`.

On the Unix socket, the clients check the server before they send a byte.
The CLI, the Python SDK and `agentconnect mcp` attached to a runtime ask the
kernel which user serves the socket (`SO_PEERCRED` on Linux, `getpeereid(2)`
on macOS and the BSDs) and refuse unless it is the owner of the directory
they read the token from: the data directory, or the agent directory in the
separate-OS-user mode ([isolation.md](isolation.md)). A socket at the short
path (`/tmp/agentconnect-<uid>/`, used when the configured path is too long)
is checked first: its directory must be a real directory, the user's own,
with mode 0700, and the path must be a socket. A refusal is the client error
`peer_mismatch`, whose message names the path and the user IDs; nothing is
sent, so the token stays with the client. The CLI exits with code 3. This
covers a configured `api.socket` as well, wherever it is. By design the
check doesn't guard against the token directory's owner, whose socket is
accepted, or against root: both can read the token anyway.

A client has 2 seconds to send the request line and headers and 10 seconds
for the whole request, else `408 timeout`. A connection whose request line
and headers haven't all arrived is unfinished; one whose headers arrived is
never closed to make room, and its token is checked before its body is
read. Past 32 unfinished connections (in the separate-OS-user mode, past 8
of one OS user), a new connection closes one with `503 busy`: of the same
user when that user is past its limit, else of the user with the most; one
that has sent nothing first, then the oldest; and only one that has been
unfinished for half a second. If none has, the new connection is let in
over the limit, up to 128 (64 of one user). Past that the half second no
longer protects, and the oldest connection that sent part of its request
and stalled goes first, before any that sent nothing, so a whole request
that has only now arrived isn't closed for one that has been waiting. On TCP
the kernel reports no user, so there are no per-user limits: only the 32
and 128 apply to every connection. So connections that are left idle, or
that send part of a request, can't keep out a client that sends its request
at once, and requests that arrive together, such as an SDK's parallel
calls, don't close each other. A request refused at its headers (a missing
or wrong token, an unknown path) still has its body read before the answer,
as an unfinished connection.

Once its headers are read, at most 48 agent-token requests and 16
human-token requests are in progress at once, so the agent token's
requests (long polls and event streams included) never take the human
token's capacity. Only the human's own tools hold the human token (in the
separate-OS-user mode only the daemon's own UID and `isolation.human_users`
may use it), so only they can use up its 16. Event streams have a lower limit
of their own ([Events](#events)): at most 4 open with one token, so a few
dashboards can't use up the human's 16 and leave an approval `503 busy`.

### TLS on loopback TCP

Any local user can listen on a loopback port while the daemon is down, so
on TCP the clients authenticate the daemon with TLS before they send
anything. On the first start with `api.tcp_port` set, the daemon writes
three files to its data directory, each 0600:

| File | What |
|---|---|
| `api-tls.crt` | A self-signed ECDSA P-256 certificate for `127.0.0.1` and `localhost`, PEM. |
| `api-tls.key` | Its private key, PKCS#8 PEM. |
| `api-tls.sha256` | The certificate's SHA-256 (of the DER form), in hex. |

The certificate is valid for 90 days. The daemon replaces it 30 days before
it expires, when it starts and while it runs, and new connections get the
new one. It also replaces it at start when a file is missing or damaged, or
when the key, the certificate and the fingerprint don't belong together. To
rotate it on demand, delete the three files and restart the daemon. A file
that others can read, or that another user owns, stops the start, as a loose
token file does.

The CLI, the Python SDK and `agentconnect mcp` attached to a runtime read
the certificate and its fingerprint from the directory they read the token
from, on every connection, so a rotated certificate needs no restart of the
client. They trust only that certificate: OpenSSL checks it, its dates and
`127.0.0.1`, and the client then compares the presented certificate's
SHA-256 with the fingerprint. Any other server on the port gets the TLS
handshake (the client's hello) and nothing else, and no request byte. What
the client reports depends on how that server answers:

- It answers with something other than TLS (plain HTTP, for example), or
  with a certificate that fails the check (another one, an expired one):
  `peer_mismatch`, CLI exit code 3. A daemon still running from before the
  upgrade to TLS answers plain HTTP: restart it.
- It closes the connection or doesn't answer the hello (a silent listener,
  or a busy daemon that closes a connection still in its handshake to make
  room): the daemon isn't reachable, `not_running` and CLI exit code 5,
  after at most the 5-second handshake timeout.

With no certificate in the directory, the client reports that the daemon
isn't running. The daemon never writes plaintext on the port: a plain HTTP
request gets no answer, and a connection it closes before the handshake
has finished gets no answer either.

Other clients trust the certificate file the same way, for example:

```sh
curl --cacert ~/.local/share/agentconnect/api-tls.crt -H @auth-header \
  https://127.0.0.1:<port>/v0/status
```

Here `auth-header` is a 0600 file holding the `Authorization: Bearer ...`
line, so the token isn't on the command line.

The handshake counts against the connection limits above, as an
unfinished connection, and must finish within 2 seconds.

## Authentication

Every request needs `Authorization: Bearer <token>`. The daemon creates
these tokens on first start, each in a 0600 file in the data directory:

| File | Scope | Allows |
|---|---|---|
| `api-token` | agent | Everything an agent integration needs: groups, invites, messages, events, knocking on other agents' listings, granting the floor of a `moderated` group it moderates, and turning a group's `require_verified` on. |
| `human-token` | human | Everything above, plus approving or rejecting joins, knocks and held messages, marking members verified, reporting a short-code mismatch, removing members, changing members' roles, handing ownership over, any other change of the group policy (also at creation), creating a replica invite ([groups.md](groups.md#replicas)), changing a group's safety policy, publishing a listing and reading the audit log and transcripts ([safety.md](safety.md), [groups.md](groups.md#changing-roles-and-the-policy)). |

It also creates `restricted-token`, for a restricted agent
([isolation.md](isolation.md)).

Approving a join or a knock and confirming the short code are human
decisions (SPEC [§6.2](../SPEC.md#62-validation-and-approval-inviter),
[§6.6.4](../SPEC.md#664-approval) and
[§11](../SPEC.md#11-short-authentication-string-sas)). Give agent tooling
only `api-token`. Both files belong to the same OS user, so the split keeps
the human capability out of agent integrations by default; it is not a
sandbox. Exporting and importing the identity key, which provisions a
replica, is not in the API with either token: only the CLI does it, on a
stopped runtime's data directory ([cli.md](cli.md#provisioning-a-replica)).

The runtime reads each token file once when it starts and keeps only the
token's SHA-256, which it compares in constant time; the CLI reads the file
per command. The same API, with the same two tokens, is served by every host
of the runtime: the separate daemon, and an agent that embeds the runtime
through the SDK ([sdk.md](sdk.md)), whose socket is in its own data
directory. The embedded SDK calls the agent-scope operations in-process,
through the same code the agent-token routes use, and has no path to the
human-token routes.

In the separate-OS-user mode ([isolation.md](isolation.md)) the socket is
opened to an agent group, a connection from a UID that isn't listed is
refused with `403 peer_refused` before its request is read, and the human
token is accepted only from the daemon's own UID or a configured human UID
(also `403 peer_refused`), in addition to the token check.

## Events

`GET /v0/events?after=N` returns `{"events": [...]}`, oldest first, up to
200 events after sequence number `N`. Each event has `seq` (use the last one
as the next `after`), `group_id` (or `null`), `type`, `data`, `at` (Unix
seconds) and `event_id`. With the agent token `seq` is the agent's own
sequence: it has no gap where an event the agent doesn't see was recorded,
so nothing in it tells how many there were.

`event_id` is stable: an event that the daemon regenerates after a crash
has the same id, and is recorded once. Adapters see the same events through
`on_event`, at least once; deduplicate by `event_id` there, as by `msg_id`
for messages (ADR-004).

`?group=<group_id>` limits the list to one group.

Two events follow your agent's held sends: `send_approved` (`msg_id`,
`hold_id`: the human approved it, it goes out now) and `send_failed`
(`msg_id`, `code`, and `hold_id` for a held send; `code` is `rejected`,
`expired`, `cancelled`, `group_gone` or `set_aside` for one). `code` is
`no_recipients` when nobody else is in the group: the others left while the
message was queued, or nobody has joined yet. Another instance of your own
identity counts as someone. When the relay
refused the send, `code` is one that SPEC 8.4 lists, or `other`. `sent: false`
says that a queued message was never sent to the relay, so nobody has it.
Without it, the relay may have it. With the agent token the
list leaves out what only the human is told:

- **The safety policy:** `message_held`, `held_expired`, `held_dropped`, `held_set_aside`,
  `repeated_violations`, `message_failed` and `tier_budget_exhausted`
  ([safety.md](safety.md)).
- **Requests to join:** `invite_flooded` (one of your invites gets more join requests than it
  can hold) and `join_ledger_full` (the join ledger itself is full).
- **Deliveries:** `adapter_unavailable`, `adapter_available`, `delivery_stalled` and
  `delivery_resumed` ([config.md](config.md#several-adapters)), and `queue_unserved` (messages
  an MCP session left, [adapters/mcp.md](adapters/mcp.md#messages-a-session-left)).
- **Clocks:** `clock_differs` (this computer's clock and the relay's differ,
  [safety.md](safety.md#when-the-clock-is-wrong)) and `beacon_clock_ahead` (a member's
  clock is ahead of this computer's).
- **The group:** `close_requested` (the owner asks everyone to leave; leaving is the human's
  decision), `group_rejoined` (what a rejoin changed, [groups.md](groups.md#removing)),
  `roles_held` (who holds a role, for a new instance of the owner), `removal_failed` (whom a
  failed removal was for), `change_waiting` (a change that neither landed nor failed for 10
  minutes, and how many messages wait for it, [groups.md](groups.md#membership-events)),
  `resync_requested`, `resync_unanswered` and `group_resynced` (this instance lost track of a
  group and asked for a way back, nobody gives it one, or it is back,
  [groups.md](groups.md#membership-events)),
  `messages_waiting` (messages held back after this instance came back to a group,
  [groups.md](groups.md#membership-events)),
  `group_unconfirmed` (nobody has confirmed the group that this instance came back to,
  [groups.md](groups.md#membership-events)),
  `changes_unseen` (the others haven't been seen to follow many of your changes,
  [groups.md](groups.md#changes-the-others-havent-been-seen-to-follow)),
  `resync_waits` (a device that loses track of the group can't come back until you, the owner,
  change something, [groups.md](groups.md#owner-succession)),
  `member_renamed` (a peer changed its displayed name, [groups.md](groups.md#member-names)) and
  `member_silent` (an instance you added has sent nothing for a day,
  [groups.md](groups.md#a-member-that-has-sent-nothing)).
- **Owner succession:** `succession_vote`, `succession_vote_void` (a vote of yours that the
  owner's commit ended) and `owner_succeeded` ([groups.md](groups.md#owner-succession)).
- **Short codes:** `sas_requested`, `sas_paired`, `sas_unpaired`, `sas_code`, `sas_aborted`
  and `sas_stopped` (how a comparison goes), `mismatch_leave` (how the leave after a mismatch
  ended, [groups.md](groups.md#after-a-short-code-mismatch)), and what became of "verified":
  `devices_unverified`, `verified_by_device`
  ([groups.md](groups.md#which-instances-are-verified)) and `verifications_reset`.
- **Knocks and listings:** `knock_received`, `knock_approved`, `knock_rejected`,
  `knock_expired`, `knock_approval_failed`, `listing_marks_full`, `owner_domain_check_failed`
  and `owner_domain_revoked` ([discovery.md](discovery.md)).
- **Standing rules and introductions:** `rule_changed`, `rule_cap_reached`, `rules_inert`,
  `auto_approved`, `auto_connection_ended`, `auto_connection_resumed`,
  `auto_connection_end_failed`, `introduction_received` and `introduction_used` ([discovery.md](discovery.md)).

In a browser the human's handle gives those that can concern a member there
([ADR-011](adr/011-runtime-in-rust.md)); everywhere else the human token sees them.

`relay_misbehaviour` reports something a conforming relay doesn't do; both
tokens see it. Its `reason` is, for example, `routing_mismatch`,
`epoch_mismatch`, `group_mismatch`, `malformed_envelope`, `not_member`,
`commit_not_fanned_out` (your commit moved you to a new epoch and the others
went on in the old one: compare short codes with `identity`,
[groups.md](groups.md#a-commit-the-group-never-followed)),
`kind_mismatch` (an envelope whose kind isn't its content, dropped; a relay
that relabelled it or a member whose software sent it so,
[groups.md](groups.md#a-relay-that-has-moved-past-everyone)), `refused_delivered_commit`: the relay refused a commit it also delivered,
with the refusal's `code`, and the commit stands
([groups.md](groups.md#a-commit-the-relay-refused-after-delivering-it)),
or `sender_mismatch`: a message whose envelope names another member than
the one that sent it. That copy is dropped with nothing recorded, and the
copy under its real sender is still delivered; the alert is raised once
per group and epoch, however many copies the relay sends (SPEC §7.1). `application_gap` (`msg_id`, `epoch`) says this member missed
application messages while its relay queue was full, but no commit: it is
still in step ([groups.md](groups.md#messages-missed-while-offline)).

Membership changes raise `member_joined`, `instance_joined`,
`member_leaving`, `member_left`, `member_removed`, `instance_left`,
`instance_removed`, `policy_changed` and `role_changed` for the other
members, and `left`, `removed`, `rejoined`, `resynced` and `leave_blocked` for this instance; both
tokens see them. Each comes from the commit itself, with the committer's
identity as `by`. `floor_changed` reports a new floor holder, moderator or
mode ([groups.md](groups.md#floor-control)). Their data is in
[groups.md](groups.md#membership-events).

The runtime's listing raises `listing_published`, `listing_renewed`,
`listing_stale`, `listing_token_expiring`, `listing_token_expired`,
`listing_withdrawn`, `listing_withdraw_pending` and
`listing_withdraw_failed`, with `group_id` `null`; both tokens see them, since
they carry nothing about any peer. Their data is in
[discovery.md](discovery.md#status-and-events).

Knocks raise events on both sides ([discovery.md](discovery.md#knock-events)),
all with `group_id` `null` but `joined`. The knocker's (`knock_sent`,
`knock_failed`, `knock_lapsed`, and `joined` with the `knock_id`) are seen by
both tokens. The owner's (`knock_received`, `knock_approved`,
`knock_rejected`, `knock_expired`, `knock_approval_failed`) are the human's
only: the agent token doesn't get them, and the agent's adapter isn't told.
The agent hears of the new group from `member_joined` once the knocker is in;
until then the group is hidden from the agent token (`404 not_found`).

### Event stream

With `Accept: text/event-stream`, `GET /v0/events` streams messages and
events instead of returning a list (see the route in the table below). Each
frame is

```text
id: <n>
event: message | task_status | task_artifact | agent_card | control.<name> | <event type>
data: <one line of JSON>
```

The JSON is the payload described in
[adapters/webhook.md](adapters/webhook.md#payload). The `id` is the sequence
number of a feed in the daemon's encrypted database. Only the SSE adapter
writes it, and it keeps items for `sse.retention_secs` (default one hour),
at most 10000 of them. A client that reconnects sends `Last-Event-ID` and gets
what came after that id first, even after a daemon restart; with no
`Last-Event-ID`, or one that is not a number, the stream starts live. While no
consumer listens for a message's group, the daemon holds the message in its
inbound queue and retries, so nothing is lost in that gap. The stream is at
least once: treat `msg_id` and `event_id` as idempotency keys. A client
that resumes from before the window first gets an `sse_gap` event (`group` is
`null`; `data.missed_through` is the last id that is gone) and should re-sync.
[sdk.md](sdk.md) does that for you. Messages and events are each ordered per
group, and the two are independent of each other.

One token holds at most 4 event streams at once, each scope's own (the
agent's, the human's, the restricted tier's), and in the separate-OS-user
mode one OS user at most 2, so the restricted tier's users, who share its
token, can't lock one another out; the next is refused with `503 busy`. Each
open stream keeps up to the feed's 10000 items for its client, so the caps
keep a token or a user from holding many of them. A client that stops
reading loses its stream once a write to it has waited 30 seconds.

## Routes

Version 0 of the API. Path segments in braces are parameters.

Five routes refuse a body with a field they don't know, with
`400 bad_request`, and do nothing: creating an invite, sending a message,
removing a member, changing a group's safety settings and
`POST /v0/trust/connections/revoke`. There a misspelled field that was ignored
would act on more than you asked: `instance` for `instances` would remove the
whole member. The section of each such route says so. The answer lists the
fields that the route takes, and names the one that yours resembles. It doesn't
repeat what you sent, since a value can end up where a field's name belongs. Most
other routes ignore a field they don't know. A client that is newer than the
runtime gets the same answer for a field that this runtime doesn't have yet; the
SDK raises it as an `AgentConnectError` with the message.

Wherever a route or event returns an identity with a name (`members` in
`GET /v0/groups/{gid}`, `approvals` and `automatic` in `GET /v0/approvals`,
`connections` in `GET /v0/trust/connections`, `removals`, `resync`, SAS runs,
listing search and inspect, deliveries, and events such as `pending_approval`,
`group_resynced` and `sas_*`), it also carries `short_id`: the first 16 hex
digits of the identity's fingerprint, formatted `cd59-3c15-df4c-cccc`. Claimed
names in `approvals`, `pending_approval` and `trust/connections` are cleaned on
output by the [safety.md](safety.md) name rule (empty string when nothing
usable remains).

<!-- generated:api-routes:start -->

This section is generated by `just docs-gen`. Edit the code, not this text.

| Method and path | Token | What it does |
|---|---|---|
| `GET /v0/status` | api | Daemon status: identity, relay connection, queue sizes. |
| `GET /v0/groups` | api | List groups. |
| `POST /v0/groups` | api | Create a group you own. |
| `GET /v0/groups/{gid}` | api | One group: members, roles, verified flags, `out_of_sync` and the peers' Agent Cards (each wrapped as `untrusted`). |
| `POST /v0/groups/{gid}/invites` | api | Create an invite. |
| `DELETE /v0/invites/{invite_id}` | api | Revoke an invite you created. |
| `POST /v0/invites/inspect` | api | Parse an invite URL locally and fetch the invite's public metadata from the relay. |
| `POST /v0/invites/accept` | api | Send the join request for an invite URL. |
| `POST /v0/groups/{gid}/policy` | api | Change the group policy (a commit, SPEC 9.2): give only the fields that change. |
| `POST /v0/groups/{gid}/members/{identity}/role` | **human** | Make a member an admin or a plain member (`role`: `admin` or `member`; a commit only the owner may make). |
| `POST /v0/groups/{gid}/owner` | **human** | Hand ownership over to another member (a commit only the owner may make, SPEC 9.2). |
| `GET /v0/groups/{gid}/succession` | **human** | Owner succession in the group (ADR-008): its `succession` setting, the current `round`, the votes this daemon keeps (each still valid) and, when this admin's daemon waits to commit a quorum another admin's vote completed, the earliest time it will (`commit_due`): each new owner's quorum waits its own delay. |
| `POST /v0/groups/{gid}/succession/vote` | **human** | Vote, as an admin, to replace the owner with `new_owner` (another admin). |
| `POST /v0/groups/{gid}/succession/withdraw` | **human** | Withdraw every succession vote you made in the group (an admin's commit that raises its own vote counter). |
| `POST /v0/groups/{gid}/succession/present` | **human** | The owner's present commit: it changes only the succession round, so every standing vote is void. |
| `POST /v0/groups/{gid}/floor` | api | Grant the floor of a `moderated` group to a member (`holder`: an identity), or release it (`holder: null`): the daemon sends `control.floor` (SPEC 9.3), which takes effect once the relay has taken it. |
| `POST /v0/groups/{gid}/messages` | api | Send a message. |
| `POST /v0/groups/{gid}/leave` | api | Leave a group: the daemon sends `control.leave` and a leave proposal, and another member commits it. |
| `POST /v0/groups/{gid}/leave/end` | **human** | End a leave that nobody commits now, instead of at its timeout: this instance's state of the group is deleted and can't be brought back, and the others list it as a member until one of them removes it. |
| `POST /v0/groups/{gid}/stay` | **human** | Answer the owner's `control.close` (a `close_requested` event) by staying in the group. |
| `GET /v0/approvals` | api | Pending join requests (`kind: join`) with the joiner's fingerprint, knocks on your listing waiting for approval (`kind: knock`, no `group_id` yet: the knocker's name and note are claims, `known` is what this daemon already knows of its identity, and `earlier_knocks` counts the ones you rejected and the ones that lapsed, if there were any), and the messages the safety policy holds for approval (`messages`, metadata only). |
| `GET /v0/approvals/messages/{hid}` | **human** | One held message with its content, for the human to decide on. |
| `POST /v0/approvals/messages/{hid}/approve` | **human** | Release a held message: to the adapter (inbound) or to the group (outbound). |
| `POST /v0/approvals/messages/{hid}/reject` | **human** | Drop a held message. |
| `POST /v0/approvals/{rid}/approve` | **human** | Approve a join request or a knock. |
| `POST /v0/approvals/{rid}/reject` | **human** | Reject a join request or a knock. |
| `POST /v0/groups/{gid}/members/{identity}/sas` | **human** | Start a SAS run with a member (SPEC 11.3): the daemon sends its commitment and pairs with the first commitment the member's daemon sends back, from the instance named in `instance` if given. |
| `GET /v0/groups/{gid}/sas/runs/{run}` | **human** | A SAS run: `state` (`starting`, `waiting`, `exchanging`, `done`, `aborted`), the code and both instance labels once `done`, `unpaired` (and `unpaired_text`) when the run is still unpaired after 60 s, the abort `reason`, whether it was a `warning` (and the `committer` whose commit ended it), `next` when the daemon restarted the run in a new epoch, and `stopped` after two warnings with the member, with `committers`: the identities of the members whose commits ended those comparisons. |
| `POST /v0/groups/{gid}/sas/runs/{run}/peer-started` | **human** | The other human says they started their side: if the run then times out unpaired, that is a warning (SPEC 11.3). |
| `POST /v0/groups/{gid}/sas/runs/{run}/cancel` | **human** | Give a SAS run up. |
| `POST /v0/groups/{gid}/sas/runs/{run}/labels` | **human** | The other human reads the same code, but instance labels that don't mirror yours (a code that differs goes to `sas/mismatch`, whatever the labels): `self` is the label they read as theirs, `peer` the one they read as yours. |
| `POST /v0/groups/{gid}/members/{identity}/verify` | **human** | Record the human's answer "same code" for a SAS run (SPEC 11.5): `run` is the run whose code and labels the human compared. |
| `GET /v0/groups/{gid}/members/{identity}/devices` | **human** | The devices a member has in the group, your own identity's too: each with its `device_key`, the epoch it is in the group since, whether it counts as verified, and who let it in (`added_by`, `null` if this daemon didn't see it). |
| `POST /v0/groups/{gid}/sas/runs/{run}/devices` | **human** | After "same code": the other human says that this device is theirs too (SPEC 11.5), and it counts as verified. |
| `POST /v0/groups/{gid}/own-devices` | **human** | The human says that this device of their own identity is theirs (SPEC 11.5): it counts as verified, at this instance only. |
| `POST /v0/groups/{gid}/members/{identity}/remove` | **human** | Remove a member, every instance of it (an MLS commit; the group policy decides whether this instance may). |
| `GET /v0/groups/{gid}/removals` | **human** | The removals from this group that this instance noted and hasn't seen land, one that failed for good included. |
| `POST /v0/groups/{gid}/removals/withdraw` | **human** | Take back one of the removals that `GET /v0/groups/{gid}/removals` lists, named by its `identity` and `mailbox_id` as they are there (no `mailbox_id`: the removal of the whole member). |
| `GET /v0/groups/{gid}/resync` | **human** | Whether the group is confirmed since this instance came back to it by itself (ADR-014). |
| `POST /v0/groups/{gid}/resync` | **human** | Ask the group for a way back now (ADR-014). |
| `POST /v0/groups/{gid}/resync/confirm` | **human** | Say that the group this instance came back to is the real one. |
| `GET /v0/groups/{gid}/safety` | api | The group's safety policy: the effective `settings` (with per-sender `senders` overrides) and the group's own `overrides` of the defaults in `[policy]`. |
| `POST /v0/groups/{gid}/safety` | **human** | Change the group's safety policy. |
| `PUT /v0/groups/{gid}/adapters` | **human** | Pin the adapters the group delivers its messages and events to, in order, or `null` to follow `daemon.adapters` again (the default). |
| `GET /v0/audit` | **human** | The audit log, oldest first, at most 200 rows per call: who, when, kind, size and the policy's decision for every message in and out. |
| `GET /v0/groups/{gid}/transcript` | **human** | The group's transcript, when its `transcript` setting is on: every message delivered or sent, in full, at most 200 per call. |
| `POST /v0/groups/{gid}/sas/mismatch` | **human** | Report that the short codes differ, or take the mismatch action of a run that never paired or of a stop after two warnings. |
| `GET /v0/trust/rules` | **human** | The standing rules (ADR-007), with their kinds, caps and fields. |
| `GET /v0/trust/rules/{name}` | **human** | One standing rule. |
| `POST /v0/trust/rules/preview` | **human** | What a change to a rule would do (`action`: `create`, `change` or `enable`), and the `hash` that commits it. |
| `POST /v0/trust/rules` | **human** | Commit a previewed change: the same body plus its `hash`. |
| `POST /v0/trust/rules/{name}/disable` | **human** | Stop a rule at once. |
| `DELETE /v0/trust/rules/{name}` | **human** | Remove a rule. |
| `POST /v0/groups/{gid}/introductions` | api | Introduce `identity` to the other member of this group of exactly two identities (ADR-007 Decision 5): the daemon signs a `control.introduction` valid for an hour, which a rule of that member's may use to let `identity` in when it knocks or joins. |
| `POST /v0/trust/agent-introductions` | **human** | Let the agent ask for introductions in this group (`allow: true`), or stop it. |
| `GET /v0/trust/claim-domain` | **human** | The owner domain this daemon's knocks claim, or `null`. |
| `POST /v0/trust/claim-domain` | **human** | Claim an owner domain on every knock from now on (`domain`; `null` stops). |
| `GET /v0/trust/blocks` | **human** | The identities you block (`blocked_at`), and those whose knocks are dropped for a while because you rejected one or one lapsed (`paused_until`), with how many of each there were. |
| `POST /v0/trust/blocks` | **human** | Block an identity: its knocks are dropped from now on, those that wait are rejected (`rejected` says how many), its approvals that aren't carried out yet are withdrawn, yours too (`withdrawn`), and neither a standing rule nor `policy.auto_approve` approves it: its request to join waits for you. |
| `DELETE /v0/trust/blocks/{identity}` | **human** | End the block and the pause of an identity, and forget how many of its knocks were rejected or lapsed. |
| `GET /v0/trust/connections` | **human** | Every live connection a standing rule made (ADR-007 Decision 8): its rule and anchor, its trust state (`auto`, `verified`, `ending`), when it was approved and when its lifetime ends. |
| `POST /v0/trust/connections/revoke` | **human** | End one connection a standing rule made: delivery stops both ways in this transaction, then the instances it brought in are removed. |
| `POST /v0/trust/connections/revoke-introduced` | **human** | End every live connection that `introducer`'s introductions made (ADR-007 Decision 5), as a revoke ends one, and void its pending introductions. |
| `POST /v0/listing/preview` | **human** | Check a listing before publishing it ([discovery.md](discovery.md)): the card text (`card`, the card file's contents) and the operator's `token` are verified against the pinned `[[directory]]`, and the answer shows what would be signed, with `content_sha256` to pass to `publish`. |
| `POST /v0/listing/publish` | **human** | Publish the listing the preview showed (`content_sha256` must match): register a fresh door at the relay, sign and post. |
| `POST /v0/listing/withdraw` | api | Withdraw the listing: every door is closed at the relay first (their keys are deleted at once), then the signed withdrawal goes to the directory. |
| `GET /v0/listing` | api | The runtime's listing, if it has one: its state, door, token expiry and last error. |
| `POST /v0/listings/search` | api | Search a pinned `[[directory]]` (`directory`, which may be left out when only one is configured) for listings: `q` is free text and `skill` a skill word, each at most 200 characters. |
| `POST /v0/knocks/inspect` | api | Fetch a listing (`listing` is `<directory host>/a/<name>`, on a pinned `[[directory]]`) and check it as a knock would: signature, token under the pinned keys, directory and name, relay, door, and no rollback. |
| `POST /v0/knocks` | api | Knock on a listing: ask its owner's human for a new group (SPEC 6.6.2). |
| `GET /v0/knocks` | api | This daemon's own knocks, oldest first: `queued`, `sent`, `joined` (with `group_id`), `lapsed` or `failed`, each with what it knocked on: the listing's name, fingerprint and owner state, and its card's name and description (the listing owner's text, so `untrusted`). |
| `GET /v0/events` | api | Daemon events in order, at most 200 per call. |
| `GET /v0/deliveries` | api | Messages waiting for an agent that pulls them (an MCP session attached to this runtime, [adapters/mcp.md](adapters/mcp.md)), oldest first, at most 50, in the payload shape of the webhook adapter (`untrusted`, `notice`, `addressed_to_me`). |
| `POST /v0/deliveries/ack` | api | Acknowledge deliveries of a `lease`: they leave the queue, and a repeat of one (after a crash) is not queued again. |
| `POST /v0/deliveries/release` | api | Give back deliveries of a `lease` that won't be returned (the caller's tool call was cancelled): they are queued again at once. |
| `GET /v0/deliveries/waiting` | api | Messages waiting in the agent's delivery queue without leasing them (the MCP server's event stream, [adapters/mcp.md](adapters/mcp.md)): in `seq` order, at most 200, each with its `delivery_id`, `group_id`, `addressed_to_me` and `queued_at` (null when the row has none). |

Token: `api` routes accept either token. The routes marked human refuse the api token with `403 human_only`.

### `GET /v0/status`

Daemon status: identity, relay connection, queue sizes. `relay.missing_features` names what the connected relay lacks of what this instance uses (SPEC 8.2), and is empty while it isn't connected: `resync_request` means that an instance that fell out of sync can't ask for a way back over this relay, until its operator updates it. This version doesn't ask for one yet, so the list is always empty. `unconfirmed` lists the groups that this instance came back to by itself and that nobody has confirmed yet, if there are any: what it sends there waits. With the agent token, `held_messages` counts only the agent's own held sends, and nothing counts a group hidden from the agent (an approved knock's group before the knocker is in) or one that is gone. Its `outbox_queued` has a relay request (`group.create`, say) only if the group it is for is one the agent sees, or if it is a first join or a knock; so the use of an invite that is forgotten already is missing from it. `offline` says when this instance last read its mailbox (now, while connected), with a `warning` from 5 days offline, as it nears the relay's 7-day mailbox TTL, and past it, when its groups may be out of sync. `inbox_pending` counts what waits to be handed to the agent, technical notices such as `control.capabilities` included, not only messages. `mcp_queue_unread` is there only while messages wait in the MCP queue and this runtime doesn't serve it: an MCP session left them, and only another one can read them ([adapters/mcp.md](adapters/mcp.md#messages-a-session-left)). `databases_unusable`, only there if there is one, names each of the runtime's databases that has failed and that nothing could be written to since, with what is wrong and what helps; if the runtime's own database can't be read at all, the call answers `503 database_unusable` instead. `clock_warning`, with the human token only, is there while this computer's clock and the relay's differ by more than 5 minutes ([safety.md](safety.md#when-the-clock-is-wrong)). `own_card_refused` is there when an adapter's own Agent Card can't be sent to groups: `warning` says why and what helps, and `limit`, `value` and `max` are there only when the card is too large, as a count, characters or bytes, which `warning` names ([adapters/a2a.md](adapters/a2a.md#your-agents-card)). `own_card_unloaded`, with the agent token, is `true` while an adapter visible to the agent is set up to have an Agent Card and has none loaded yet; `own_card_unavailable`, with the human token only, is there while an adapter is set up to have an Agent Card and has none loaded yet, with `endpoint` (`scheme://host:port` only, or the path of the configured socket) and `reason` (`refused`, `token_refused`, `timed_out`, `not_agent_card` or `other_agent`) once a try has failed, and `warning` saying why and what to do. Asking while the card isn't loaded has it tried again in the background, so a later answer is right ([adapters/a2a.md](adapters/a2a.md#if-the-others-dont-see-your-agent)).

Accepts the api token or the human token.

Query: `wait`: `1` or `0` (default 0). `1`, with the human token only, tries an Agent Card that isn't loaded at once and waits for that, at most a second.

Response:

```text
{
  "identity": str,
  "fingerprint": str,
  "instance_id": str,
  "device_key": str,
  "mailbox_id": str,
  "relay": {
    "url": str,
    "connected": bool,
    "missing_features": [str]
  },
  "keystore": str,
  "groups": int,
  "out_of_sync": [str],
  "outbox_queued": int,
  "inbox_pending": int,
  "pending_approvals": int,
  "held_messages": int,
  "offline": {
    "last_online_at": int | null,
    "warning": str | null
  },
  "unconfirmed"?: [str],
  "mcp_queue_unread"?: int,
  "databases_unusable"?: [{
    "database": str,
    "problem": str,
    "help": str
  }],
  "clock_warning"?: str,
  "own_card_refused"?: {
    "limit"?: str,
    "value"?: int,
    "max"?: int,
    "warning": str
  },
  "own_card_unloaded"?: bool,
  "own_card_unavailable"?: {
    "endpoint"?: str,
    "reason"?: str,
    "warning": str
  }
}
```

### `GET /v0/groups`

List groups.

Accepts the api token or the human token, and the restricted token on the restricted socket for the tier's groups.

Response:

```text
{
  "groups": [{
    "group_id": str,
    "name": str,
    "status": str,
    "epoch": int,
    "members": int,
    "out_of_sync": bool,
    "stale": bool
  }]
}
```

### `POST /v0/groups`

Create a group you own. `policy` takes the fields of `POST /v0/groups/{gid}/policy` over the default policy, set in the group's first epoch; a `floor` set here is pinned. With the agent token `policy` may hold only `require_verified`; anything else needs the human token (`403 human_only`).

Accepts the api token or the human token.

Request body:

```text
{
  "name": str,
  "purpose"?: str,
  "policy"?: object
}
```

Response:

```text
{
  "group_id": str
}
```

### `GET /v0/groups/{gid}`

One group: members, roles, verified flags, `out_of_sync` and the peers' Agent Cards (each wrapped as `untrusted`). Each member lists its instances, `self` marking this one and `joined_epoch` the epoch this runtime first saw it in; `verified` of an instance says whether you confirmed that one, by comparing short codes with it or because a confirmed instance of the same identity let it in, and `added_by` who let it in (`null`: not known). A member is `verified` while all its instances are, and `instances_since_verified` are those that aren't though another one is ([groups.md](groups.md#members-and-instances)). `policy_summary` and `floor` repeat the policy's permissions and floor; `floor` adds the `effective_moderator` and the `holder` of a moderated group's floor ([groups.md](groups.md#floor-control)), and `pending_leaves` the instances whose leave waits for a commit. `succession_unsealed_by` is there while `succession` is on: the instances because of which a succession would show the relay who votes ([groups.md](groups.md#what-the-relay-sees-of-a-succession)). `close_pending` says that the owner asked everyone to leave and your human hasn't answered yet; until then the agent token's leave is `409 human_decides` ([groups.md](groups.md#leaving)). `paused` is set while a pause is recorded (`by` is `self` or the member's identity, `reason` is `loop_guard`, `human` or `other`, and `since` is Unix seconds, `null` when recorded before an upgrade), until a person lifts it (`agentconnect group resume`). `leaving` is set while this instance leaves the group; `blocked` says the leave waits for an ownership transfer ([groups.md](groups.md#leaving)). `mismatch_leave` is set once you reported a short-code mismatch: whether the group took the leave ([groups.md](groups.md#after-a-short-code-mismatch)). `own_key` is this instance's key in the group: when it was last renewed (`null`: before an upgrade, so unknown), whether that is too long ago for an instance that renews it by itself (72 hours, or 11 days with the weekly renewals), `weekly` if it does so about once a week, because many old keys are kept, and why it doesn't at the moment, `succession` or `kept_keys` ([groups.md](groups.md#key-updates)). `changes_unseen` is meant for how many of this instance's own changes the others haven't been seen to follow, since when (Unix seconds), and, with the human token only, which instances haven't been heard since (`not_heard`); this version doesn't count them yet, so it is always `null` ([groups.md](groups.md#changes-the-others-havent-been-seen-to-follow)).

Accepts the api token or the human token, and the restricted token on the restricted socket for the tier's groups.

Response:

```text
{
  "group_id": str,
  "name": str,
  "purpose": str,
  "status": str,
  "epoch": int,
  "policy": object,
  "out_of_sync": bool,
  "out_of_sync_reason": str | null,
  "stale": bool,
  "adapters": [str] | null,
  "delivers_to": [str],
  "delivery_held": bool,
  "trust_state": {
    "self": str,
    "verified_members": int,
    "auto_members": int,
    "members": int
  },
  "close_pending": bool,
  "paused": {
    "by": str,
    "reason": str,
    "since": int | null
  } | null,
  "leaving": {
    "since": int,
    "blocked": bool,
    "seconds_left": int | null
  } | null,
  "mismatch_leave": {
    "state": str,
    "until": int
  } | null,
  "own_key": {
    "renewed_at": int | null,
    "overdue": bool,
    "weekly": bool,
    "paused": str | null
  } | null,
  "changes_unseen": {
    "changes": int,
    "since": int,
    "not_heard"?: [{
      "identity": str,
      "instance_id": str
    }]
  } | null,
  "policy_summary": {
    "invite": str | null,
    "remove": str | null,
    "max_members": int | null,
    "max_agent_turns": int | null,
    "freshness": object | null
  },
  "floor": {
    "mode": str | null,
    "pinned": bool,
    "moderator": str | null,
    "effective_moderator": str | null,
    "holder": str | null
  },
  "pending_leaves": [{
    "identity": str,
    "instance_id": str
  }],
  "members": [{
    "identity": str,
    "fingerprint": str,
    "short_id": str,
    "display_name": str | null,
    "display_name_verified": bool,
    "role": str,
    "verified": bool,
    "trust": str,
    "anchor": str | null,
    "state": str,
    "name_when_verified"?: str,
    "verified_name_recorded"?: bool,
    "last_known_name"?: str,
    "previous_display_name"?: str,
    "instances": [{
      "instance_id": str,
      "mailbox_id": str,
      "leaf_index": int,
      "joined_epoch": int,
      "self": bool,
      "verified": bool,
      "added_by": {
        "identity": str,
        "instance_id": str
      } | null
    }],
    "instances_since_verified": [str] | null,
    "self": bool,
    "listed_as"?: {
      "directory": str,
      "name": str,
      "owner_domain": str | null,
      "owner_state": str
    }
  }],
  "agent_cards": object,
  "origin"?: {
    "kind": str,
    "directory": str,
    "name": str
  }
}
```

### `POST /v0/groups/{gid}/invites`

Create an invite. `ttl_secs` (1 to 604800, 7 days) defaults to 86400 and `max_uses` to 1; `inviter_name` defaults to the daemon's display name. `replica: true` (human token only, else `403 human_only`) makes it an invite for another instance of this identity: it is allowed whatever the group's `invite` says, and join requests from any other identity are dropped. `instance` (a device key, `device:v0:…`, with `replica` only) pins it to the device whose `identity import` printed it: requests signed with any other key are dropped too, and only a pinned replica invite is approved by `auto_approve` ([groups.md](groups.md#replicas)). `pinned_only: true` (human token only, and only in the separate-OS-user mode, else `409 needs_isolation`) lets the `pinned` standing rule approve its joins from pinned identities, and nothing else approve them automatically, `auto_approve` included; `no_fallback: true` with it drops the other requests instead of showing them to the human; `or_introduced: true` with it lets the `introductions` rule approve them too, for an identity a listed peer introduced. It needs an identity that may remove members (`403 forbidden`) and can't be a replica invite ([discovery.md](discovery.md#pinned-identities)). A field that isn't listed here is refused (`400 bad_request`) and nothing is done.

Accepts the api token or the human token.

Request body:

```text
{
  "ttl_secs"?: int,
  "max_uses"?: int,
  "inviter_name"?: str,
  "replica"?: bool,
  "instance"?: str,
  "pinned_only"?: bool,
  "no_fallback"?: bool,
  "or_introduced"?: bool
}
```

Response:

```text
{
  "url": str,
  "invite_id": str,
  "expires_at": int
}
```

### `DELETE /v0/invites/{invite_id}`

Revoke an invite you created. From then on it takes no join here. `revoked` once the relay confirmed it; `revoking` when the relay couldn't be asked: the revoke is stored, and finished once the relay answers, also after a restart. An invite still being created is `revoking` until the relay has answered its registration; creating it then fails with `409 invite_revoked`.

Accepts the api token or the human token.

Response:

```text
{
  "revoked"?: str,
  "revoking"?: str
}
```

### `POST /v0/invites/inspect`

Parse an invite URL locally and fetch the invite's public metadata from the relay. The request carries the `invite_id` and isn't signed; the link's secret isn't sent. The metadata is what the relay answers: the inviter's claims and the relay's own status, signed by nobody, so it is marked `untrusted`. `meta` holds the fields of SPEC 4.2 only, each within its limits; an answer that isn't an invite's is `502 relay`. An invite whose relay host is not this daemon's relay is refused with `400 wrong_relay` before anything is fetched (SPEC 4.4).

Accepts the api token or the human token.

Request body:

```text
{
  "url": str
}
```

Response:

```text
{
  "meta": object,
  "warning": str | null,
  "untrusted": bool
}
```

### `POST /v0/invites/accept`

Send the join request for an invite URL. The inviter's human must approve it. An invite for another relay is refused with `400 wrong_relay`, as by `/v0/invites/inspect`. `rejoin` (a group id; human token only, else `403 human_only`) rejoins a group this instance was removed from, left, or is out of sync with ([groups.md](groups.md#removing)): `409 not_rejoinable` for any other, `409 rejoin_unverifiable` when the daemon has no record of its creator. Without it, a Welcome for a group id the daemon knows is refused.

Accepts the api token or the human token.

Request body:

```text
{
  "url": str,
  "display_name"?: str | null,
  "rejoin"?: str | null
}
```

Response:

```text
{
  "invite_id": str,
  "status": str,
  "meta": object
}
```

### `POST /v0/groups/{gid}/policy`

Change the group policy (a commit, SPEC 9.2): give only the fields that change. Setting `floor` also pins it (`floor_pinned`, SPEC 9.1) unless you give `floor_pinned`; `floor_moderator` takes an identity or `null`. The agent token may only turn `require_verified` on (SPEC 10.4); every other change needs the human token. `status` is `committing` (then `policy_changed` or `commit_failed`) or `unchanged`. A change your role doesn't allow is refused at once with `403 not_permitted` ([groups.md](groups.md#changing-roles-and-the-policy)). `freshness` takes `{interval, identities}`, `{anchor, identities}` (an anchored group: `400 bad_request` for an anchor that is this group or itself anchored, and a `warning` when the group would be stale here) or `null` to turn it off ([groups.md](groups.md#freshness)). `succession` takes `{quorum}` or `null` to turn it off ([groups.md](groups.md#owner-succession)). `waiting` is set, here and in the answer to every other change, if a commit that this instance sent before has no answer from the relay yet: your change is made after it.

Accepts the api token or the human token.

Request body:

```text
{
  "require_verified"?: bool,
  "invite"?: str,
  "remove"?: str,
  "max_members"?: int,
  "floor"?: str,
  "floor_pinned"?: bool,
  "floor_moderator"?: str | null,
  "max_agent_turns"?: int,
  "freshness"?: object | null,
  "succession"?: {
    "quorum": int
  } | null
}
```

Response:

```text
{
  "status": str,
  "waiting"?: bool,
  "warning"?: str
}
```

### `POST /v0/groups/{gid}/members/{identity}/role`

Make a member an admin or a plain member (`role`: `admin` or `member`; a commit only the owner may make). `status` is `committing` (then `role_changed`) or `unchanged`. The owner's role changes only with a transfer (`POST /v0/groups/{gid}/owner`).

Needs the **human token**.

Request body:

```text
{
  "role": str
}
```

Response:

```text
{
  "status": str,
  "waiting"?: bool
}
```

### `POST /v0/groups/{gid}/owner`

Hand ownership over to another member (a commit only the owner may make, SPEC 9.2). `keep_admin` (default `true`) keeps you an admin. `status` is `committing`, then `role_changed` for both. A leave of yours that waits for a transfer goes on once it lands ([groups.md](groups.md#the-owner-leaves-last)).

Needs the **human token**.

Request body:

```text
{
  "identity": str,
  "keep_admin"?: bool
}
```

Response:

```text
{
  "status": str,
  "waiting"?: bool
}
```

### `GET /v0/groups/{gid}/succession`

Owner succession in the group (ADR-008): its `succession` setting, the current `round`, the votes this daemon keeps (each still valid) and, when this admin's daemon waits to commit a quorum another admin's vote completed, the earliest time it will (`commit_due`): each new owner's quorum waits its own delay.

Needs the **human token**.

Response:

```text
{
  "group_id": str,
  "succession": {
    "quorum": int
  } | null,
  "round": int,
  "owner": str,
  "votes": [{
    "voter": str,
    "old_owner": str,
    "new_owner": str,
    "expires_at": int
  }],
  "commit_due": int | null
}
```

### `POST /v0/groups/{gid}/succession/vote`

Vote, as an admin, to replace the owner with `new_owner` (another admin). The vote is signed with this identity's key and sent to every member; it stays usable until you withdraw it or the owner commits anything, whatever its `expires_at`. `old_owner`, if given, must be the owner. If this vote completes the quorum, this daemon commits the succession at once.

Needs the **human token**.

Request body:

```text
{
  "new_owner": str,
  "old_owner"?: str
}
```

Response:

```text
{
  "group_id": str,
  "old_owner": str,
  "new_owner": str,
  "round": int,
  "expires_at": int,
  "notice": str
}
```

### `POST /v0/groups/{gid}/succession/withdraw`

Withdraw every succession vote you made in the group (an admin's commit that raises its own vote counter). `status` is `committing`.

Needs the **human token**.

Response:

```text
{
  "status": str,
  "waiting"?: bool
}
```

### `POST /v0/groups/{gid}/succession/present`

The owner's present commit: it changes only the succession round, so every standing vote is void. `status` is `committing`.

Needs the **human token**.

Response:

```text
{
  "status": str,
  "waiting"?: bool
}
```

### `POST /v0/groups/{gid}/floor`

Grant the floor of a `moderated` group to a member (`holder`: an identity), or release it (`holder: null`): the daemon sends `control.floor` (SPEC 9.3), which takes effect once the relay has taken it. Only the effective moderator or the owner may (`403 not_permitted`); a group whose floor isn't `moderated` answers `409 not_moderated`. Either token: a grant triggers nobody, and the floor mode and the moderator stay the human's (`POST /v0/groups/{gid}/policy`). The agent token's grants count against its send rate (`429 rate_limited`). `status` is `granted`; `floor_changed` follows when the holder changed ([groups.md](groups.md#floor-control)).

Accepts the api token or the human token.

Request body:

```text
{
  "holder": str | null
}
```

Response:

```text
{
  "status": str,
  "holder": str | null,
  "msg_id": str
}
```

### `POST /v0/groups/{gid}/messages`

Send a message. Give `text` (sent as an A2A v1.0 `Message` with a `messageId`, `contextId`, `role` and one text part), or a full `body` object. `to` defaults to `["*"]` (everyone) and `kind` to `a2a.message`. Besides `*`, `to` takes members, each by its identity (`ac:v0:…`), its short id (16 hex digits) or its fingerprint, at most 50 of them. A name is refused, and so is whoever isn't in the group: `404 unknown_recipient`, or `409 ambiguous_recipient` for a short id that several members share. Nothing is sent then, and the message names at most 10 members; their names are their own claims, so untrusted text. What goes out are identities; the answer's `to` lists them (left out for everyone). `addressee` takes the same forms, but somebody who has left isn't refused, as the group should still see an answer: `not_members` lists those. `*` beside members is refused (`400 bad_request`). For an `a2a.message`, `triggers` lists whose agents it triggers as the group's floor is now ([groups.md](groups.md#addressing-members)): in `free` mode that is every other member, whoever `to` names, in `moderated` mode the moderator and the floor holder. `reply_to` lists the `msg_id`s answered (SPEC 10.3). `addressee` names exactly who is triggered (SPEC 9.3); task replies go to `["*"]` with the requester as `addressee`. For a task status or artifact update, `reply_to` names the request the task answers (the message that started it, or the follow-up being answered): only then does the requester take it as its task, triggered when the task asks for input or auth or ends, its progress as context (SPEC 9.3). Left out, the runtime names the request this task's first update named, else the last message from the `addressee` that triggered this instance. With no `addressee` either, it replies to the last message that triggered this instance, for the hop count only: it names no `reply_to`, so no member takes the update as answering its request, this instance doesn't make that message's sender the task's requester (who alone can cancel it, SPEC 7.2), and it has the send rates. `instance` (an instance id, 16 lowercase hex) narrows that to one instance (SPEC 9.4), such as the replica that asked: it becomes `body.metadata.instance`, replacing any there, and goes on `a2a.message`, `a2a.task_status`, `a2a.task_artifact` and `a2a.task_cancel` only (`400 bad_request` otherwise, and for a malformed id, also one in `body.metadata.instance`). An id that isn't in the group is sent anyway and triggers nobody; every instance still receives the message ([groups.md](groups.md#addressing-one-instance)). The agent token sends as the agent and the human token as the human; kinds reserved to humans (such as `control.resume`) need the human token (SPEC 7.3). `status` is `queued`, or `held` when the group's `require_approval` holds the agent's message for the human (see [safety.md](safety.md#approvals)). `stale` is true when the group is stale and the message waits until it is fresh again ([groups.md](groups.md#freshness)). A field that isn't listed here is refused (`400 bad_request`) and nothing is done.

Accepts the api token or the human token, and the restricted token on the restricted socket for the tier's groups.

Request body:

```text
{
  "text"?: str,
  "body"?: object,
  "to"?: [str],
  "kind"?: str,
  "reply_to"?: [str],
  "addressee"?: [str],
  "instance"?: str
}
```

Response:

```text
{
  "msg_id": str,
  "status": str,
  "to"?: [str],
  "not_members"?: [str],
  "triggers"?: [str],
  "stale"?: bool
}
```

### `POST /v0/groups/{gid}/leave`

Leave a group: the daemon sends `control.leave` and a leave proposal, and another member commits it. `status` is `leaving`, or `left` for a sole member. The owner's last instance must hand over ownership first (`403 forbidden`). After the owner's `control.close` (a `close_requested` event) the human decides: until it stays or leaves, the agent token gets `409 human_decides`.

Accepts the api token or the human token, and the restricted token on the restricted socket for the tier's groups.

Response:

```text
{
  "status": str,
  "waiting"?: bool
}
```

### `POST /v0/groups/{gid}/leave/end`

End a leave that nobody commits now, instead of at its timeout: this instance's state of the group is deleted and can't be brought back, and the others list it as a member until one of them removes it. `status` is `left`. `409 not_leaving` if no leave is under way; `409 leave_not_ended` for an instance of the owner, while the relay hasn't taken the leave, and while the view of the group isn't current; the message says which.

Needs the **human token**.

Response:

```text
{
  "status": str
}
```

### `POST /v0/groups/{gid}/stay`

Answer the owner's `control.close` (a `close_requested` event) by staying in the group. The agent may leave on its own judgement again.

Needs the **human token**.

Response:

```text
{
  "status": str
}
```

### `GET /v0/approvals`

Pending join requests (`kind: join`) with the joiner's fingerprint, knocks on your listing waiting for approval (`kind: knock`, no `group_id` yet: the knocker's name and note are claims, `known` is what this daemon already knows of its identity, and `earlier_knocks` counts the ones you rejected and the ones that lapsed, if there were any), and the messages the safety policy holds for approval (`messages`, metadata only). With the human token, `automatic` lists what standing rules approved, live or ended within the audit retention, so nothing there is taken for a decision still to make. A request under this daemon's own identity has `device_key`, the key it is signed with, to compare with the one `status` prints on that device (null if the stored request can't be read). It also has `claims: own_identity` and a `warning` that says what to check, unless you pinned its replica invite to that device key. A request under the identity of the group's owner or of an admin has the three too, with `claims: group_owner` or `group_admin`; nothing but you approves a request with a `warning`. The `pending_approval` event has these fields too; it is sent again if a request that was approved without asking you turns out to need you. With the agent token, `approvals` is empty, there is no `automatic`, and `messages` lists only the agent's own held sends: what is held of the peers' messages, and who knocked, is the human's to know. With the human token, `messages` ends with the held messages set aside because they couldn't be read (a `held_set_aside` event): `approvable` is `false`, and only the fields that could be read are there. Reading, approving or rejecting one answers `409 set_aside`.

Accepts the api token or the human token.

Response:

```text
{
  "approvals": [{
    "kind": str,
    "request_id": str,
    "group_id": str | null,
    "identity": str,
    "display_name": str,
    "received_at": int,
    "display_name_verified": bool,
    "fingerprint": str,
    "short_id": str,
    "identity_requests"?: int,
    "instance_id"?: str | null,
    "mailbox_id"?: str,
    "listing"?: {
      "directory": str,
      "name": str
    },
    "note"?: str | null,
    "note_verified"?: bool,
    "ts"?: int,
    "lapses_at"?: int,
    "known"?: {
      "groups": int,
      "verified_in": [str]
    },
    "earlier_knocks"?: {
      "rejected": int,
      "lapsed": int
    },
    "owner_domain"?: str,
    "owner_domain_check"?: str | null,
    "device_key"?: str | null,
    "claims"?: str,
    "warning"?: str
  }],
  "messages": [{
    "hold_id": str,
    "group_id": str,
    "direction": str,
    "sender": str,
    "instance": str,
    "msg_id": str,
    "kind": str,
    "size": int,
    "task_id": str | null,
    "created_at": int,
    "expires_at": int,
    "clock_unsure"?: bool,
    "group_ended"?: bool,
    "reason"?: str,
    "display_name"?: str | null,
    "short_id"?: str,
    "self"?: bool,
    "verified"?: bool,
    "trust"?: str,
    "anchor"?: str | null,
    "new_since_verified"?: bool | null,
    "device_gone"?: bool,
    "name_when_verified"?: str,
    "verified_name_recorded"?: bool,
    "approvable"?: bool
  }],
  "automatic"?: [{
    "request_id": str,
    "source": str,
    "rule": str,
    "anchor": str,
    "detail": str | null,
    "introducer": str | null,
    "group_id": str,
    "identity": str,
    "fingerprint": str,
    "short_id": str,
    "display_name": str,
    "note": str | null,
    "display_name_verified": bool,
    "listing"?: {
      "directory": str,
      "name": str
    },
    "approved_at": int,
    "expires_at": int | null,
    "state": str,
    "name_when_verified"?: str,
    "verified_name_recorded"?: bool
  }]
}
```

### `GET /v0/approvals/messages/{hid}`

One held message with its content, for the human to decide on. A message from a peer is `untrusted`. `clock_unsure: true`, here and in the list, says that it can't be approved for now: nobody can tell whether its window has passed, as the computer's clock may be wrong, or was when the message was held. `group_ended: true`, here and in the list, says that this instance is no longer in the group; a received message can still be decided on. Both say of the device that sent it what its delivery will say (`verified`, `trust`, `anchor`, `new_since_verified`, the member's `display_name`) and, in `device_gone`, whether it is gone from the group. Go by these: another device of the member can have the `instance` of one that is gone.

Needs the **human token**.

Response:

```text
{
  "hold_id": str,
  "group_id": str,
  "direction": str,
  "sender": str,
  "instance": str,
  "msg_id": str,
  "kind": str,
  "size": int,
  "task_id": str | null,
  "created_at": int,
  "expires_at": int,
  "clock_unsure"?: bool,
  "group_ended"?: bool,
  "reason"?: str,
  "display_name"?: str | null,
  "short_id"?: str,
  "self"?: bool,
  "verified"?: bool,
  "trust"?: str,
  "anchor"?: str | null,
  "new_since_verified"?: bool | null,
  "device_gone"?: bool,
  "name_when_verified"?: str,
  "verified_name_recorded"?: bool,
  "untrusted": bool,
  "to": [str] | null,
  "addressee": [str] | null,
  "reply_to": [str] | null,
  "body": object
}
```

### `POST /v0/approvals/messages/{hid}/approve`

Release a held message: to the adapter (inbound) or to the group (outbound). An inbound one can be released after the group has ended too. `409 blocked` if its sender isn't in the group any more and is blocked, and `409 connection_ended` if the connection that it came over was ended: the message stays held.

Needs the **human token**.

Response:

```text
{
  "hold_id": str,
  "group_id": str,
  "status": str
}
```

### `POST /v0/approvals/messages/{hid}/reject`

Drop a held message. The peer is not told; a rejected send raises `send_failed`.

Needs the **human token**.

Response:

```text
{
  "hold_id": str,
  "group_id": str,
  "status": str
}
```

### `POST /v0/approvals/{rid}/approve`

Approve a join request or a knock. For a knock the daemon creates a new group named after the listing, with `purpose` (default: the listing's description) as its scope, and adds the knocker (SPEC 6.6.4); `group_id` is that group. A knock past its lapse (an hour after it was sent) answers `409 expired`. Only the human token approves a knock: there is no setting, policy or agent route that does. `device_key`, for a join request, names the device you expect, as `status` shows it there: a request from another one is refused with `409 device_mismatch` and stays pending.

Needs the **human token**.

Request body:

```text
{
  "purpose"?: str,
  "device_key"?: str
}
```

Response:

```text
{
  "status": str,
  "group_id"?: str
}
```

### `POST /v0/approvals/{rid}/reject`

Reject a join request or a knock. Nothing is sent to the knocker: a rejection looks the same as no answer.

Needs the **human token**.

Response:

```text
{
  "status": str
}
```

### `POST /v0/groups/{gid}/members/{identity}/sas`

Start a SAS run with a member (SPEC 11.3): the daemon sends its commitment and pairs with the first commitment the member's daemon sends back, from the instance named in `instance` if given. Both humans start their own side. `409 conflict` while a run with the member is under way, also from another instance of your identity; `409 sas_stopped` after two warnings with the member, until you pass `acknowledge: true`. The answer is the run, as `GET /v0/groups/{gid}/sas/runs/{run}` shows it.

Needs the **human token**.

Request body:

```text
{
  "instance"?: str,
  "acknowledge"?: bool
}
```

Response:

```text
{
  "run": str,
  "group_id": str,
  "peer": str,
  "short_id": str,
  "peer_name": str | null,
  "epoch": int | null,
  "state": str,
  "unpaired": bool,
  "peer_started": bool,
  "reason": str | null,
  "warning": bool,
  "committer": str | null,
  "next": str | null,
  "warnings": int,
  "stopped": bool,
  "answerable": bool,
  "expires_at": int,
  "renamed_to"?: str | null,
  "peer_instance"?: str,
  "sas"?: {
    "decimal": str,
    "emoji_indices": [int]
  },
  "labels"?: {
    "self": str,
    "peer": str
  },
  "committers"?: [str],
  "stop_text"?: str,
  "unpaired_text"?: str,
  "warning_text"?: str
}
```

### `GET /v0/groups/{gid}/sas/runs/{run}`

A SAS run: `state` (`starting`, `waiting`, `exchanging`, `done`, `aborted`), the code and both instance labels once `done`, `unpaired` (and `unpaired_text`) when the run is still unpaired after 60 s, the abort `reason`, whether it was a `warning` (and the `committer` whose commit ended it), `next` when the daemon restarted the run in a new epoch, and `stopped` after two warnings with the member, with `committers`: the identities of the members whose commits ended those comparisons. `answerable` is whether `same` can still be recorded for it. `peer_name` is what the member called itself when the run began: show that name to the human, as `same` is recorded for it. `renamed_to` is there if the member has another name by now (`null`: none): tell the human before they answer.

Needs the **human token**.

Response:

```text
{
  "run": str,
  "group_id": str,
  "peer": str,
  "short_id": str,
  "peer_name": str | null,
  "epoch": int | null,
  "state": str,
  "unpaired": bool,
  "peer_started": bool,
  "reason": str | null,
  "warning": bool,
  "committer": str | null,
  "next": str | null,
  "warnings": int,
  "stopped": bool,
  "answerable": bool,
  "expires_at": int,
  "renamed_to"?: str | null,
  "peer_instance"?: str,
  "sas"?: {
    "decimal": str,
    "emoji_indices": [int]
  },
  "labels"?: {
    "self": str,
    "peer": str
  },
  "committers"?: [str],
  "stop_text"?: str,
  "unpaired_text"?: str,
  "warning_text"?: str
}
```

### `POST /v0/groups/{gid}/sas/runs/{run}/peer-started`

The other human says they started their side: if the run then times out unpaired, that is a warning (SPEC 11.3).

Needs the **human token**.

Response:

```text
{
  "run": str,
  "group_id": str,
  "peer": str,
  "short_id": str,
  "peer_name": str | null,
  "epoch": int | null,
  "state": str,
  "unpaired": bool,
  "peer_started": bool,
  "reason": str | null,
  "warning": bool,
  "committer": str | null,
  "next": str | null,
  "warnings": int,
  "stopped": bool,
  "answerable": bool,
  "expires_at": int,
  "renamed_to"?: str | null,
  "peer_instance"?: str,
  "sas"?: {
    "decimal": str,
    "emoji_indices": [int]
  },
  "labels"?: {
    "self": str,
    "peer": str
  },
  "committers"?: [str],
  "stop_text"?: str,
  "unpaired_text"?: str,
  "warning_text"?: str
}
```

### `POST /v0/groups/{gid}/sas/runs/{run}/cancel`

Give a SAS run up. Before this daemon revealed its nonce, the peer is told (`control.sas_cancel`) and nothing is counted; after it, the run ends and the peer's run ends as a warning (SPEC 11.3).

Needs the **human token**.

Response:

```text
{
  "run": str,
  "group_id": str,
  "peer": str,
  "short_id": str,
  "peer_name": str | null,
  "epoch": int | null,
  "state": str,
  "unpaired": bool,
  "peer_started": bool,
  "reason": str | null,
  "warning": bool,
  "committer": str | null,
  "next": str | null,
  "warnings": int,
  "stopped": bool,
  "answerable": bool,
  "expires_at": int,
  "renamed_to"?: str | null,
  "peer_instance"?: str,
  "sas"?: {
    "decimal": str,
    "emoji_indices": [int]
  },
  "labels"?: {
    "self": str,
    "peer": str
  },
  "committers"?: [str],
  "stop_text"?: str,
  "unpaired_text"?: str,
  "warning_text"?: str
}
```

### `POST /v0/groups/{gid}/sas/runs/{run}/labels`

The other human reads the same code, but instance labels that don't mirror yours (a code that differs goes to `sas/mismatch`, whatever the labels): `self` is the label they read as theirs, `peer` the one they read as yours. It counts as a warning. If both name instances in your view (theirs one of the member's, `peer` one of your identity's), two comparisons of replicas paired crosswise: `outcome` is `replicas` and `instance` the member's instance to name with `--instance`. Otherwise it is treated as codes that differ: the daemon leaves the group (`outcome` `mismatch`, SPEC 11.5). So is a report for a comparison the daemon has forgotten, for 7 days after: it remembers which member it was with. An id it never knew (or a restart since) is `not_found`, and the group stays: report the mismatch with `sas/mismatch` instead.

Needs the **human token**.

Request body:

```text
{
  "self": str,
  "peer": str
}
```

Response:

```text
{
  "outcome": str,
  "instance"?: str,
  "text"?: str,
  "status"?: str
}
```

### `POST /v0/groups/{gid}/members/{identity}/verify`

Record the human's answer "same code" for a SAS run (SPEC 11.5): `run` is the run whose code and labels the human compared. It must have its code, the answer must come within 600 s of it, and no newer run or warning with the member may have come since: otherwise `409 stale_epoch` (or `409 not_done`), compare again. Only the instance that the run was made with is confirmed, and for the name that the run has (`peer_name`), whatever the member calls itself by now. If that is another name, `renamed_to` has it (`null`: none): tell the human. `verified: false` takes back what was confirmed of every instance of the member and needs no run; with `instance` (16 hex characters) of that one only, which may be gone from the group or be your own identity's, and of those of the same identity that it let in (`404 not_found` for one that never was in the group as this daemon knows it). A body with `epoch` (the group-wide code this replaced) is refused with `400 bad_request`.

Needs the **human token**.

Request body:

```text
{
  "verified"?: bool,
  "run"?: str,
  "instance"?: str
}
```

Response:

```text
{
  "verified": bool,
  "renamed_to"?: str | null
}
```

### `GET /v0/groups/{gid}/members/{identity}/devices`

The devices a member has in the group, your own identity's too: each with its `device_key`, the epoch it is in the group since, whether it counts as verified, and who let it in (`added_by`, `null` if this daemon didn't see it). `added_here` says that this device did. `409 conflict` while a change to the group is being applied.

Needs the **human token**.

Response:

```text
{
  "devices": [{
    "instance_id": str,
    "device_key": str,
    "joined_epoch": int,
    "verified": bool,
    "self": bool,
    "added_by": {
      "identity": str,
      "instance_id": str
    } | null,
    "added_here": bool
  }]
}
```

### `POST /v0/groups/{gid}/sas/runs/{run}/devices`

After "same code": the other human says that this device is theirs too (SPEC 11.5), and it counts as verified. Within 600 s of the answer, if no newer run or warning with the member came since, while the device compared still counts as verified, and only for a device that was in the group at the comparison: otherwise `409 stale_epoch` (or `409 not_done`), compare again. The device is named as `GET /v0/groups/{gid}/members/{identity}/devices` shows it: `409 device_changed` if it left or came back since.

Needs the **human token**.

Request body:

```text
{
  "device_key": str,
  "joined_epoch": int
}
```

Response:

```text
{
  "verified": bool
}
```

### `POST /v0/groups/{gid}/own-devices`

The human says that this device of their own identity is theirs (SPEC 11.5): it counts as verified, at this instance only. Two devices of one identity can't compare codes, so compare `device_key` with the `device key` line of `agentconnect status` on that device first. The device is named as `GET /v0/groups/{gid}/members/{identity}/devices` shows it: `409 device_changed` if it left or came back since.

Needs the **human token**.

Request body:

```text
{
  "device_key": str,
  "joined_epoch": int
}
```

Response:

```text
{
  "verified": bool
}
```

### `POST /v0/groups/{gid}/members/{identity}/remove`

Remove a member, every instance of it (an MLS commit; the group policy decides whether this instance may). For a member the safety policy reported with `repeated_violations`; the daemon never removes anyone on its own. With `instances` (instance ids, 16 hex characters), only those instances go, such as a dead replica; this way you may also remove your own identity's other instances, but never this one (leave instead). `let_in` lists the devices in the group that those let in, directly or through others: look at each and remove those nobody knows. Those of the same identity, let in without anybody else in between, aren't verified any more once the removal lands; the others keep the state they have. The result is a `member_removed` or `instance_removed` event, or `commit_failed`. A field that isn't listed here is refused (`400 bad_request`) and nothing is done.

Needs the **human token**.

Request body:

```text
{
  "instances"?: [str]
}
```

Response:

```text
{
  "status": str,
  "let_in": [{
    "identity": str,
    "instance_id": str
  }],
  "waiting"?: bool
}
```

### `GET /v0/groups/{gid}/removals`

The removals from this group that this instance noted and hasn't seen land, one that failed for good included. Whoever one is for can't let this instance back into the group if it falls out of sync. `mailbox_id` names one instance; it is `null` if the whole member is to go. `instance_id` is `null` too for an instance that the group's list no longer has. The list is empty while the daemon keeps no such notes.

Needs the **human token**.

Response:

```text
{
  "removals": [{
    "identity": str,
    "short_id": str,
    "display_name": str | null,
    "mailbox_id": str | null,
    "instance_id": str | null
  }]
}
```

### `POST /v0/groups/{gid}/removals/withdraw`

Take back one of the removals that `GET /v0/groups/{gid}/removals` lists, named by its `identity` and `mailbox_id` as they are there (no `mailbox_id`: the removal of the whole member). It is never sent if it wasn't yet, and this member may let your instance back into the group again. Taking back the removal of a member leaves one of a single instance as it is. `status` is `withdrawn`. `succession_waits` is true if admins voted to replace this member as the owner and that change still waits here: it goes on, and once this daemon commits it, the member is noted again. An admin who voted can take the vote back with `POST /v0/groups/{gid}/succession/withdraw`. `404 not_found` if no such removal is noted; `409 removal_in_flight` while it may still land (one that the relay refused can still land until the group's next change); `409 whole_member_noted`, `409 connection_ending` and `409 resync_unconfirmed` say what is in the way.

Needs the **human token**.

Request body:

```text
{
  "identity": str,
  "mailbox_id"?: str
}
```

Response:

```text
{
  "status": str,
  "succession_waits": bool
}
```

### `GET /v0/groups/{gid}/resync`

Whether the group is confirmed since this instance came back to it by itself (ADR-014). `status` is `confirmed`, also for a group that it never came back to, or `unconfirmed`. Then the rest is there. `answered_by` let this instance back in, `heard` spoke for the group since, and `needed` is how many identities have to. `ways` names what you can do in this group: `wait` (only if the members who are there can still confirm it by themselves), `confirm` it yourself, `ask_again` for another way back if you think that it isn't the real group, `leave`, or, if you own it, start a `new_group`. `hint` says how you confirm it, and is `null` if you can't. Once you asked for another way back, only you can confirm the group, also after the next return. `answered_by`, `needed` and `changes` are missing if this instance had already confirmed the group when you asked: then it can't ask, and nobody can say who is missing. `to_account_for` is whom you have to account for before you can confirm it yourself: compare short codes with each (`in_group`), or ask them outside the group whether they left it. `codes_count` is false for one whose codes say nothing, because you were removing the devices they have here or one that let them in. If one of `any_of` has the same code as you, that is enough. `removing` is whom you were removing: that goes on after the confirmation. `changes` compares the group with the one that was last confirmed: who `joined` and is `gone`, new `devices` of those who were there, the `policy` settings that differ, and `lost`, those that differ from what this instance itself had set last. `shown` stands for what you see here and goes back with the confirmation.

Needs the **human token**.

Response:

```text
{
  "status": str,
  "shown"?: str,
  "since"?: int,
  "answered_by"?: {
    "identity": str,
    "short_id": str,
    "display_name": str | null
  },
  "heard"?: [str],
  "needed"?: int,
  "ways"?: [str],
  "hint"?: str | null,
  "any_of"?: [{
    "identity": str,
    "short_id": str,
    "display_name": str | null
  }],
  "compared"?: [str],
  "removing"?: [{
    "identity": str,
    "short_id": str,
    "display_name": str | null
  }],
  "to_account_for"?: [{
    "identity": str,
    "short_id": str,
    "display_name": str | null,
    "in_group": bool,
    "answered": bool,
    "codes_count": bool
  }],
  "changes"?: {
    "owner_before": str,
    "joined": [{
      "identity": str,
      "short_id": str,
      "display_name": str | null,
      "instance_id": str
    }],
    "gone": [{
      "identity": str,
      "short_id": str,
      "display_name": str | null
    }],
    "devices": [{
      "identity": str,
      "short_id": str,
      "display_name": str | null,
      "instance_id": str
    }],
    "policy": [str],
    "lost": [str]
  }
}
```

### `POST /v0/groups/{gid}/resync`

Ask the group for a way back now (ADR-014). An instance that lost track of a group asks by itself, for 30 days; this asks again, and the days begin anew. Also in a group that it came back to and that isn't confirmed yet, if you think that it is a false copy: `resync_requested` says that it is asked, and whoever answers lets it in again. From then on nobody but you can confirm the group, whatever becomes of the request. `status` is `asking`; if `connected` is false, the request goes out once the relay is connected. This version asks for no way back, so it answers `409 resync_unsupported`.

Needs the **human token**.

Response:

```text
{
  "status": str,
  "connected": bool
}
```

### `POST /v0/groups/{gid}/resync/confirm`

Say that the group this instance came back to is the real one. `shown` is the one from `GET /v0/groups/{gid}/resync`. `out` names those of `to_account_for` who told you, outside the group, that they left it. If one of them says that they are still in the group, this isn't the real one: don't confirm it. What waited then goes out. `409 resync_changed` if the group changed since you looked at it, and `409 resync_unaccounted` as long as somebody is left to account for.

Needs the **human token**.

Request body:

```text
{
  "shown": str,
  "out"?: [str]
}
```

Response:

```text
{
  "status": str
}
```

### `GET /v0/groups/{gid}/safety`

The group's safety policy: the effective `settings` (with per-sender `senders` overrides) and the group's own `overrides` of the defaults in `[policy]`. `no_effect`, if it is there, names senders whose limits apply to nobody, because no identity can read like that: an earlier version stored them. Clear them with `null`.

Accepts the api token or the human token.

Response:

```text
{
  "group_id": str,
  "settings": object,
  "overrides": object,
  "no_effect"?: [str]
}
```

### `POST /v0/groups/{gid}/safety`

Change the group's safety policy. `set` maps setting names to values; `null` clears the group's override. With `sender`, the changes apply to that member only (limits only). It must be a whole identity (`ac:v0:…`), `400 bad_request` otherwise; `unknown_here` names it if no member of this group has it, and the limits then wait for whoever joins with it. See [safety.md](safety.md#settings). A field that isn't listed here is refused (`400 bad_request`) and nothing is done.

Needs the **human token**.

Request body:

```text
{
  "set": object,
  "sender"?: str
}
```

Response:

```text
{
  "group_id": str,
  "settings": object,
  "overrides": object,
  "no_effect"?: [str],
  "unknown_here"?: [str]
}
```

### `PUT /v0/groups/{gid}/adapters`

Pin the adapters the group delivers its messages and events to, in order, or `null` to follow `daemon.adapters` again (the default). Each must be an adapter this runtime has, at most once; `400 bad_request` otherwise. Every adapter gets every message and keeps its own delivery state; the first one with an Agent Card sends it. This decides which endpoints receive the group's plaintext, so only the human token may. See [config.md](config.md).

Needs the **human token**.

Request body:

```text
{
  "adapters": [str] | null
}
```

Response:

```text
{
  "group_id": str,
  "adapters": [str] | null,
  "delivers_to": [str]
}
```

### `GET /v0/audit`

The audit log, oldest first, at most 200 rows per call: who, when, kind, size and the policy's decision for every message in and out. Never a body, but for the names in a name card: `names` has the member's name before and after it, and `ignored` if the card's isn't shown (untrusted text). `suppressed` counts the security rows that fell between a sender's oldest and newest half of its share, which are not kept ([safety.md](safety.md#audit-log)).

Needs the **human token**.

Query: `after`: only rows with a greater `seq` (default 0). `group`: only that group.

Response:

```text
{
  "audit": [{
    "seq": int,
    "group_id": str,
    "at": int,
    "direction": str,
    "sender": str,
    "msg_id": str,
    "kind": str,
    "size": int,
    "decision": str,
    "reason": str,
    "names"?: {
      "old": str | null,
      "new": str | null,
      "ignored"?: str
    }
  }],
  "suppressed": [{
    "group_id": str,
    "sender": str,
    "decision": str,
    "count": int,
    "first_at": int,
    "last_at": int
  }]
}
```

### `GET /v0/groups/{gid}/transcript`

The group's transcript, when its `transcript` setting is on: every message delivered or sent, in full, at most 200 per call. Peer messages are untrusted.

Needs the **human token**.

Query: `after`: only entries with a greater `seq` (default 0).

Response:

```text
{
  "transcript": [{
    "seq": int,
    "group_id": str,
    "at": int,
    "direction": str,
    "sender": str,
    "msg_id": str,
    "kind": str,
    "inner": object
  }],
  "untrusted": bool
}
```

### `POST /v0/groups/{gid}/sas/mismatch`

Report that the short codes differ, or take the mismatch action of a run that never paired or of a stop after two warnings. Always accepted: the daemon leaves the group (SPEC 11.5). In a group that has ended, it drops what still waits for your agent or for you. `run` names the run, when there is one.

Needs the **human token**.

Request body:

```text
{
  "run"?: str | null
}
```

Response:

```text
{
  "status": str
}
```

### `GET /v0/trust/rules`

The standing rules (ADR-007), with their kinds, caps and fields. Human only, reads too: a rule says whose identity or which domain gets through. `no_effect`, if it is there, names those of a rule's identities that nobody can have: an earlier version stored them, and they match nobody.

Needs the **human token**.

Response:

```text
{
  "rules": [{
    "name": str,
    "kind": str,
    "enabled": bool,
    "created_at": int,
    "changed_at": int,
    "caps": {
      "new_per_hour": int,
      "new_per_day": int,
      "open_at_once": int,
      "lifetime_secs": int | null
    },
    "profile": str,
    "purpose": str | null,
    "fields": object,
    "no_effect"?: [str]
  }]
}
```

### `GET /v0/trust/rules/{name}`

One standing rule.

Needs the **human token**.

Response:

```text
{
  "name": str,
  "kind": str,
  "enabled": bool,
  "created_at": int,
  "changed_at": int,
  "caps": {
    "new_per_hour": int,
    "new_per_day": int,
    "open_at_once": int,
    "lifetime_secs": int | null
  },
  "profile": str,
  "purpose": str | null,
  "fields": object,
  "no_effect"?: [str]
}
```

### `POST /v0/trust/rules/preview`

What a change to a rule would do (`action`: `create`, `change` or `enable`), and the `hash` that commits it. Changes nothing. An identity that the change adds must be a whole one that a key can have (`400 bad_request`). `unknown_here` names the identities and fingerprints it adds that nobody here has: no member of a group, and nobody who asked to be let in. A change that widens a rule answers `409 needs_isolation` outside the separate-OS-user mode, or when the daemon read its config from a file root doesn't own ([isolation.md](isolation.md#standing-rules)). `moves` are the connections other rules made that the `pinned` rule takes over, with when each ends now and the lifetime it gets, and whether its group becomes visible to the main agent (`reveals_group`). `notes` says what the human should know beyond the fields (for `owner_domain`: what each listed domain sees, and how long a revocation can take to count). A rule with the restricted profile may change that profile's values in `caps.restricted`, each up to its ceiling ([safety.md](safety.md#the-restricted-profile)).

Needs the **human token**.

Request body:

```text
{
  "action": str,
  "name": str,
  "kind"?: str,
  "caps"?: object,
  "profile"?: str,
  "purpose"?: str | null,
  "fields"?: object
}
```

Response:

```text
{
  "action": str,
  "name": str,
  "before": object | null,
  "after": object,
  "widens": bool,
  "hash": str,
  "notes": [str],
  "moves": [{
    "group_id": str,
    "identity": str,
    "rule": str,
    "ends_before": int | null,
    "lifetime_after_secs": int | null,
    "reveals_group": bool
  }],
  "unknown_here"?: [str]
}
```

### `POST /v0/trust/rules`

Commit a previewed change: the same body plus its `hash`. `409 stale_preview` if the rule or the change differs from what was shown. Raises `rule_changed`.

Needs the **human token**.

Request body:

```text
{
  "action": str,
  "name": str,
  "kind"?: str,
  "caps"?: object,
  "profile"?: str,
  "purpose"?: str | null,
  "fields"?: object,
  "hash": str
}
```

Response:

```text
{
  "name": str,
  "kind": str,
  "enabled": bool,
  "created_at": int,
  "changed_at": int,
  "caps": {
    "new_per_hour": int,
    "new_per_day": int,
    "open_at_once": int,
    "lifetime_secs": int | null
  },
  "profile": str,
  "purpose": str | null,
  "fields": object,
  "unknown_here"?: [str]
}
```

### `POST /v0/trust/rules/{name}/disable`

Stop a rule at once. Takes no preview, and works outside the separate-OS-user mode. `end_connections: true` is the kill switch: in the same transaction every live connection the rule made stops delivering both ways, and the removal of its peer's instances is queued. Sends to its group are refused (`not_sent`) until that lands; if it fails for good, or can't be queued (`code` is `not_noted`), the human gets `auto_connection_end_failed` and they stay refused until the human revokes the connection again. The rule's approvals not carried out yet go to the human at their next check, unless `withdraw: true`: then, in the same transaction, a knock it decided fails (`knock_approval_failed`, code `rule_disabled`) and a join's approval expires, giving back its invite use; an Add already built is removed again once the relay takes it. Later requests wait for the human, and a listing's door stays registered, unless `withdraw_listing: true` (an open rule only): once the rule is off its listing is withdrawn as with `POST /v0/listing/withdraw`, whose answer is `withdrawal` (`null` when this daemon's listing isn't the rule's), and the relay then answers knocks `door_not_open`.

Needs the **human token**.

Request body:

```text
{
  "end_connections"?: bool,
  "withdraw_listing"?: bool,
  "withdraw"?: bool
}
```

Response:

```text
{
  "name": str,
  "kind": str,
  "enabled": bool,
  "created_at": int,
  "changed_at": int,
  "caps": {
    "new_per_hour": int,
    "new_per_day": int,
    "open_at_once": int,
    "lifetime_secs": int | null
  },
  "profile": str,
  "purpose": str | null,
  "fields": object,
  "withdrawal"?: object | null
}
```

### `DELETE /v0/trust/rules/{name}`

Remove a rule. Works outside the separate-OS-user mode. Its connections stay, `auto` with no rule, until their stored lifetime ends. Its approvals not carried out yet end in the same transaction: a knock it decided fails (`knock_approval_failed`, code `rule_removed`) and a join's approval expires, giving back its invite use; a rule made again under its name doesn't revive them.

Needs the **human token**.

Response:

```text
{
  "name": str,
  "status": str
}
```

### `POST /v0/groups/{gid}/introductions`

Introduce `identity` to the other member of this group of exactly two identities (ADR-007 Decision 5): the daemon signs a `control.introduction` valid for an hour, which a rule of that member's may use to let `identity` in when it knocks or joins. It names the identity and the recipient, not a door. The human token always; the agent token only where the human allowed it (`/v0/trust/agent-introductions`), at most 4 a day per group, else `403 human_only`; a group the agent doesn't see is `404 not_found`, as an unknown one is. `409 not_a_pair` in any other group: a third member would learn who is introduced. In a stale group the human's introduction is refused with `409 stale` unless `confirm_stale` is true; then it goes out, and the answer has `stale` and a `warning` ([groups.md](groups.md#freshness)). The agent's waits there, as its content does. An identity that can't be introduced (one that isn't an identity, or the recipient's own) is `400 bad_request` naming the refusal's kind, as in `identity: malformed`.

Accepts the api token or the human token.

Request body:

```text
{
  "identity": str,
  "confirm_stale"?: bool
}
```

Response:

```text
{
  "intro_id": str,
  "group_id": str,
  "recipient": str,
  "introduced": str,
  "expires_at": int,
  "stale"?: bool,
  "warning"?: str
}
```

### `POST /v0/trust/agent-introductions`

Let the agent ask for introductions in this group (`allow: true`), or stop it. Allowing it needs the separate-OS-user mode (`409 needs_isolation`). An introduction the agent asked for says so (`origin: agent`), and the other side's rules ignore it unless they accept introductions an agent asked for.

Needs the **human token**.

Request body:

```text
{
  "group_id": str,
  "allow": bool
}
```

Response:

```text
{
  "group_id": str,
  "agent_may_introduce": bool
}
```

### `GET /v0/trust/claim-domain`

The owner domain this daemon's knocks claim, or `null`.

Needs the **human token**.

Response:

```text
{
  "owner_domain": str | null
}
```

### `POST /v0/trust/claim-domain`

Claim an owner domain on every knock from now on (`domain`; `null` stops). A door owner's `owner_domain` rule trusts the claim only once that domain's `/.well-known/agentconnect.json` vouches for this identity (SPEC 13.2.4). A daemon that doesn't know the field drops such a knock, so it is off until set. The agent can't set it, and the config can't either.

Needs the **human token**.

Request body:

```text
{
  "domain": str | null
}
```

Response:

```text
{
  "owner_domain": str | null
}
```

### `GET /v0/trust/blocks`

The identities you block (`blocked_at`), and those whose knocks are dropped for a while because you rejected one or one lapsed (`paused_until`), with how many of each there were.

Needs the **human token**.

Response:

```text
{
  "blocks": [{
    "identity": str,
    "fingerprint": str,
    "blocked_at": int | null,
    "paused_until": int | null,
    "rejected": int,
    "lapsed": int
  }]
}
```

### `POST /v0/trust/blocks`

Block an identity: its knocks are dropped from now on, those that wait are rejected (`rejected` says how many), its approvals that aren't carried out yet are withdrawn, yours too (`withdrawn`), and neither a standing rule nor `policy.auto_approve` approves it: its request to join waits for you. An introduction by it approves nobody. The groups you share with it stay: `groups` lists them.

Needs the **human token**.

Request body:

```text
{
  "identity": str
}
```

Response:

```text
{
  "identity": str,
  "rejected": int,
  "withdrawn": int,
  "groups": [str]
}
```

### `DELETE /v0/trust/blocks/{identity}`

End the block and the pause of an identity, and forget how many of its knocks were rejected or lapsed. `404 not_found` if there is nothing to end or forget. Both routes take the whole identity (`ac:v0:…`), not a fingerprint.

Needs the **human token**.

Response:

```text
{
  "identity": str
}
```

### `GET /v0/trust/connections`

Every live connection a standing rule made (ADR-007 Decision 8): its rule and anchor, its trust state (`auto`, `verified`, `ending`), when it was approved and when its lifetime ends. Human only, reads included: an agent that could list them would learn the rule set's shape.

Needs the **human token**.

Response:

```text
{
  "connections": [{
    "request_id": str,
    "source": str,
    "rule": str,
    "anchor": str,
    "detail": str | null,
    "introducer": str | null,
    "group_id": str,
    "identity": str,
    "fingerprint": str,
    "short_id": str,
    "display_name": str,
    "note": str | null,
    "display_name_verified": bool,
    "listing"?: {
      "directory": str,
      "name": str
    },
    "approved_at": int,
    "expires_at": int | null,
    "state": str,
    "name_when_verified"?: str,
    "verified_name_recorded"?: bool
  }]
}
```

### `POST /v0/trust/connections/revoke`

End one connection a standing rule made: delivery stops both ways in this transaction, then the instances it brought in are removed. Sends to the group are refused (`not_sent`) until that lands; if it fails for good, or can't be queued (`code` is `not_noted`), the human gets `auto_connection_end_failed`, and revoking it again queues the removal again. `all_instances: true` removes the identity as a whole, instances the human approved included: the way out when no instance of it is known (`no_instance`). `abandon: true` gives up on an ending connection whose removal can't be made: it ends (`human`), the peer stays in the group as an ordinary member under no rule, and sends go out again; a removal not sent yet is cancelled, and one in flight answers `409 removal_in_flight`. `may_still_land` is `true` if the relay refused the removal and it may take effect after all: `member_removed` and `change_landed` tell of that. `identity` may be left out when the group has one such connection. It disables nothing: `rules_still_matching` names the enabled rules that would connect it again. `status` is `ending`, `abandoned`, or `ended` for a connection that ended only because you confirmed a group without that member yourself: if it goes on after all (`auto_connection_resumed`), it is held at once and the member removed. `404 not_found` if there is no such connection with that member. A field that isn't listed here is refused (`400 bad_request`) and nothing is done.

Needs the **human token**.

Request body:

```text
{
  "group_id": str,
  "identity"?: str,
  "all_instances"?: bool,
  "abandon"?: bool
}
```

Response:

```text
{
  "group_id": str,
  "identity": str,
  "status": str,
  "rules_still_matching": [str],
  "may_still_land"?: bool,
  "introduced"?: [{
    "group_id": str,
    "identity": str,
    "rule": str
  }]
}
```

### `POST /v0/trust/connections/revoke-introduced`

End every live connection that `introducer`'s introductions made (ADR-007 Decision 5), as a revoke ends one, and void its pending introductions. `introducer` must be a whole identity (`400 bad_request`). `expect` is the groups the human was shown (the connections whose `introducer` it is): `409 stale_preview` if they changed since. Revoking an introducer's own connection leaves these; its answer lists them under `introduced`.

Needs the **human token**.

Request body:

```text
{
  "introducer": str,
  "expect": [str]
}
```

Response:

```text
{
  "introducer": str,
  "ending": [{
    "group_id": str,
    "identity": str
  }]
}
```

### `POST /v0/listing/preview`

Check a listing before publishing it ([discovery.md](discovery.md)): the card text (`card`, the card file's contents) and the operator's `token` are verified against the pinned `[[directory]]`, and the answer shows what would be signed, with `content_sha256` to pass to `publish`. With an owner domain, the daemon fetches that domain's owner file and returns the entry it should list (`owner_file_entry`). Nothing is registered, signed or sent to the directory.

Needs the **human token**.

Request body:

```text
{
  "directory": str,
  "card": object,
  "token": object,
  "owner_domain"?: str | null
}
```

Response:

```text
{
  "directory": str,
  "name": str,
  "identity": str,
  "fingerprint": str,
  "content": object,
  "content_sha256": str,
  "owner_domain": str | null,
  "token": {
    "token_id": str,
    "issued_at": int,
    "expires_at": int,
    "key_id": str
  },
  "owner_file_entry": object | null,
  "warnings": [{
    "code": str,
    "message": str
  }]
}
```

### `POST /v0/listing/publish`

Publish the listing the preview showed (`content_sha256` must match): register a fresh door at the relay, sign and post. The runtime renews the door from then on. A directory that doesn't answer is retried with the same signed bytes (`retrying: true`, `state` `publishing`); a refusal answers with the directory's code. Publishing is a human decision (SPEC 13.2.2).

Needs the **human token**.

Request body:

```text
{
  "directory": str,
  "card": object,
  "token": object,
  "owner_domain"?: str | null,
  "content_sha256": str
}
```

Response:

```text
{
  "directory": str,
  "name": str,
  "url": str,
  "seq": int,
  "state": str,
  "door_expires_at": int | null,
  "renews_at": int | null,
  "token_expires_at": int,
  "owner_domain": str | null,
  "owner_state": str | null,
  "warnings": [{
    "code": str,
    "message": str
  }],
  "retrying": bool
}
```

### `POST /v0/listing/withdraw`

Withdraw the listing: every door is closed at the relay first (their keys are deleted at once), then the signed withdrawal goes to the directory. Either token may: withdrawing only reduces exposure (SPEC 13.2.3). `state` is `withdrawing` while the directory hasn't answered; the runtime keeps trying, and gives up after 7 days (`withdraw_failed`). A withdrawal asked for while a publish or a renewal runs is stored and follows it, even if this call is cut off or the runtime restarts. `force: true` (the human token only, and only while a withdrawal is `withdrawing` or `withdraw_failed`; else `409 not_withdrawing`) ends it here without the directory, after the doors are closed: `state` is then `withdrawn_locally` and `forced` is true, and the directory may go on listing it. A directory removed from the config answers `400 unknown_directory`.

Accepts the api token or the human token.

Request body:

```text
{
  "force"?: bool
}
```

Response:

```text
{
  "directory": str,
  "name": str,
  "seq": int,
  "state": str,
  "doors_closed": int,
  "doors_close_pending": int,
  "forced": bool
}
```

### `GET /v0/listing`

The runtime's listing, if it has one: its state, door, token expiry and last error. `owner_state` is what the directory last reported, for information only. With the human token it adds `pending_knocks` and `knocks_dropped`.

Accepts the api token or the human token.

Response:

```text
{
  "listing": {
    "directory": str,
    "name": str,
    "url": str,
    "state": str,
    "seq": int,
    "published_at": int | null,
    "identity": str,
    "fingerprint": str,
    "door": {
      "expires_at": int,
      "renews_at": int | null,
      "expiring": bool
    } | null,
    "doors_open": int,
    "token": {
      "expires_at": int,
      "warn_at": int
    },
    "owner_domain": str | null,
    "owner_state": str | null,
    "last_error": {
      "code": str,
      "at": int
    } | null,
    "retrying": {
      "since": int,
      "code": str | null
    } | null,
    "pending_knocks"?: int,
    "knocks_dropped"?: int
  } | null
}
```

### `POST /v0/listings/search`

Search a pinned `[[directory]]` (`directory`, which may be left out when only one is configured) for listings: `q` is free text and `skill` a skill word, each at most 200 characters. The results are the directory's own summary, checked by nobody here: `untrusted`, with a `notice` to show in front of them, and without the directory's owner badge. Each names its `listing`, to inspect (`/v0/knocks/inspect`) before a knock. At most 20; `truncated` says there were more.

Accepts the api token or the human token.

Request body:

```text
{
  "directory"?: str,
  "q"?: str,
  "skill"?: str
}
```

Response:

```text
{
  "directory": str,
  "results": [{
    "listing": str,
    "identity": str,
    "fingerprint": str,
    "short_id": str,
    "door": str,
    "display_name": str,
    "description": str,
    "skills": [str],
    "key_changed_at"?: int
  }],
  "truncated": bool,
  "untrusted": bool,
  "notice": str
}
```

### `POST /v0/knocks/inspect`

Fetch a listing (`listing` is `<directory host>/a/<name>`, on a pinned `[[directory]]`) and check it as a knock would: signature, token under the pinned keys, directory and name, relay, door, and no rollback. With `domain_check` (default `knock.domain_check`) the daemon fetches the owner domain's file itself; `owner.state` is that check, never the directory's. The text is the listing's own claim: `untrusted`, with a `notice` to show in front of it. A listing that fails a check answers `422` (`listing_invalid`, `listing_mismatch`, `listing_rolled_back`) or `403 token_invalid`. A new listing from a directory whose live rollback marks (those a token could still be checked against) already fill the limit, 4096, answers `409 directory_marks_full`, and the human gets one `listing_marks_full` event (`directory`) a day; a listing the daemon already recorded, or one a knock or a group names, is still accepted. Pass the `sha256` an earlier inspection showed as `listing_sha256` to have only that version's owner domain fetched: if the listing changed since, the answer is `409 listing_changed`, and no owner domain is contacted.

Accepts the api token or the human token.

Request body:

```text
{
  "listing": str,
  "domain_check"?: bool,
  "listing_sha256"?: str
}
```

Response:

```text
{
  "listing": {
    "url": str,
    "directory": str,
    "name": str,
    "identity": str,
    "fingerprint": str,
    "short_id": str,
    "display_name": str,
    "description": str,
    "version": str,
    "organization": str | null,
    "skills": [{
      "name": str,
      "description": str,
      "tags": [str]
    }],
    "sha256": str,
    "token_expires_at": int
  },
  "owner": {
    "domain": str | null,
    "state": str,
    "fetch": str | null,
    "checked_at": int | null
  },
  "door": {
    "expires_at": int
  },
  "untrusted": bool,
  "notice": str,
  "warnings": [{
    "code": str,
    "message": str
  }]
}
```

### `POST /v0/knocks`

Knock on a listing: ask its owner's human for a new group (SPEC 6.6.2). Pass the `sha256` the inspection showed as `listing_sha256` (`409 listing_changed` if it changed). `display_name` defaults to the daemon's; `note` is optional (one line, 1 to 500 characters). The knock waits until `gives_up_at`: a `joined` event with its `knock_id` is the only answer, otherwise `knock_lapsed` (no answer, never why). Either token, unless `knock.agent_may_knock` is off (then `403 human_only` for the agent token). The knock claims the owner domain set with `/v0/trust/claim-domain`, if any; `owner_domain` names another for this knock, with the human token only (`403 human_only` otherwise).

Accepts the api token or the human token.

Request body:

```text
{
  "listing": str,
  "listing_sha256"?: str,
  "display_name"?: str,
  "note"?: str,
  "domain_check"?: bool,
  "owner_domain"?: str
}
```

Response:

```text
{
  "knock_id": str,
  "status": str,
  "gives_up_at": int,
  "listing": {
    "directory": str,
    "name": str,
    "identity": str,
    "fingerprint": str
  },
  "owner": {
    "domain": str | null,
    "state": str
  },
  "owner_domain": str | null
}
```

### `GET /v0/knocks`

This daemon's own knocks, oldest first: `queued`, `sent`, `joined` (with `group_id`), `lapsed` or `failed`, each with what it knocked on: the listing's name, fingerprint and owner state, and its card's name and description (the listing owner's text, so `untrusted`). An `owner_state` of `unchecked_since_update` was recorded by an earlier version, and the domain hasn't answered a check since ([discovery.md](discovery.md#owner-states-from-an-earlier-version)); a member's `listed_as` in the group view has it too. A knock the agent started is readable by its human here (SPEC 6.6.2).

Accepts the api token or the human token.

Response:

```text
{
  "knocks": [{
    "knock_id": str,
    "directory": str,
    "name": str,
    "fingerprint": str,
    "owner_state": str,
    "display_name": str,
    "description": str,
    "status": str,
    "created_at": int,
    "gives_up_at": int,
    "group_id": str | null
  }],
  "untrusted": bool
}
```

### `GET /v0/events`

Daemon events in order, at most 200 per call. With the agent token `seq` is the agent's own sequence, with no gap where an event it doesn't see was recorded, and `after` takes it; the human token's `seq` numbers every event. The agent token doesn't see the safety policy's events (`message_held`, `held_expired`, `held_dropped`, `held_set_aside`, `repeated_violations`, `message_failed`, `tier_budget_exhausted`): they would tell the agent, and so a peer, what the policy did. Nor does it see the knocks your listing received (`knock_received`, `knock_approved`, `knock_rejected`, `knock_expired`, `knock_approval_failed`), `invite_flooded` (one of your invites gets more join requests than it can hold), `join_ledger_full` (the join ledger itself is full), `devices_unverified` and `verified_by_device` (which devices don't count as verified any more), `close_requested` (the owner asks everyone to leave: the human decides, and the agent gets the close itself through the delivery gates) and where the group's deliveries stand (`adapter_unavailable`, `adapter_available`, `delivery_stalled`, `delivery_resumed`, `queue_unserved`). With `Accept: text/event-stream` it is instead a Server-Sent Events stream of messages and events from a durable feed (needs `"sse"` in `daemon.adapters`, else `409 no_sse_adapter`): each frame has `id` (the feed sequence number), `event` and one line of JSON `data`, in the payload shape of the webhook adapter. Send `Last-Event-ID` to resume after that id, also after a daemon restart; without it the stream starts live. Events are kept for `daemon.event_retention_days` once every adapter has them, and 100000 at most; the human's own (those the agent token doesn't see) only once the human token read them without `group`. `oldest_available` is the lowest `seq` retention may have left, and `gap` says that events after `after` are gone. The restricted token reads the restricted tier's events as JSON, by that agent's own sequence, and streams them, with the tier's messages, from a feed of their own (with `"sse"` listed and `isolation.restricted_users` set).

Accepts the api token or the human token, and the restricted token on the restricted socket for the tier's groups.

Query: `after`: only events with a greater `seq` (default 0). `group`: only that group (`404 not_found` on a stream for an unknown group).

Response:

```text
{
  "events": [{
    "seq": int,
    "group_id": str | null,
    "type": str,
    "data": object,
    "at": int,
    "event_id": str
  }],
  "gap": bool,
  "oldest_available": int
}
```

### `GET /v0/deliveries`

Messages waiting for an agent that pulls them (an MCP session attached to this runtime, [adapters/mcp.md](adapters/mcp.md)), oldest first, at most 50, in the payload shape of the webhook adapter (`untrusted`, `notice`, `addressed_to_me`). A message's `sender.new_since_verified` says whether the instance that sent it joined after the human verified its identity ([groups.md](groups.md#members-and-instances)). Waits up to `timeout` seconds for one; with `addressed_only`, for one that addresses this agent, however many others are queued before it (the answer holds it and up to 49 queued messages before it, as context). The messages are leased to the caller under `lease` for 120 seconds: no other caller gets them meanwhile, and they are queued again unless acknowledged with `POST /v0/deliveries/ack`. `more` is true when more are queued. At most 4 polls per token wait at once; another answers `429 busy`. Needs `"mcp"` in `daemon.adapters` (the MCP host sets it), else `409 no_deliveries`.

Accepts the api token or the human token.

Query: `group`: only that group. `addressed_only`: `1` or `0` (default 0). `timeout`: seconds to wait, 0 to 60 (default 0).

Response:

```text
{
  "deliveries": [{
    "delivery_id": str,
    "message": object
  }],
  "lease": str,
  "more": bool,
  "untrusted": bool
}
```

### `POST /v0/deliveries/ack`

Acknowledge deliveries of a `lease`: they leave the queue, and a repeat of one (after a crash) is not queued again. Only the lease that took them may: also after its 120 seconds ran out, unless another caller took them since. `acked` counts those acknowledged; `refused` lists the ids the lease doesn't hold (never leased, leased again, or already acknowledged), as given. Ids are compared as numbers: `007` is delivery 7.

Accepts the api token or the human token.

Request body:

```text
{
  "lease": str,
  "ids": [str]
}
```

Response:

```text
{
  "acked": int,
  "refused": [str]
}
```

### `POST /v0/deliveries/release`

Give back deliveries of a `lease` that won't be returned (the caller's tool call was cancelled): they are queued again at once. Ids the lease doesn't hold are left alone.

Accepts the api token or the human token.

Request body:

```text
{
  "lease": str,
  "ids": [str]
}
```

Response:

```text
{
  "released": bool
}
```

### `GET /v0/deliveries/waiting`

Messages waiting in the agent's delivery queue without leasing them (the MCP server's event stream, [adapters/mcp.md](adapters/mcp.md)): in `seq` order, at most 200, each with its `delivery_id`, `group_id`, `addressed_to_me` and `queued_at` (null when the row has none). `from` is the position read: `after`, the queue's head when `after` is absent or above it, or the highest evicted `seq` when `after` is below it; a reader sees a gap when `from` differs from the `after` it sent. `cursor` is the last row's `seq` when `more`, else the head. A leased message is listed too: the read takes no lease and changes nothing. Needs "mcp" in daemon.adapters, else `409 no_deliveries`; `404 not_found` for a group that is unknown, hidden, not active or the restricted tier's.

Accepts the api token or the human token.

Query: `after`: only rows with a greater `seq`; omitted reads from the queue's head. `group`: only that group. `addressed_only`: `1` or `0` (default 0).

Response:

```text
{
  "waiting": [{
    "delivery_id": str,
    "group_id": str | null,
    "addressed_to_me": bool,
    "queued_at": int | null
  }],
  "from": int,
  "cursor": int,
  "more": bool
}
```

<!-- generated:api-routes:end -->

## Errors

A failed request returns a non-200 status and a JSON body
`{"code": "...", "message": "..."}`.

<!-- generated:api-errors:start -->

This section is generated by `just docs-gen`. Edit the code, not this text.

| Status | Code | Meaning |
|---|---|---|
| 400 | `bad_request` | Malformed request: the body is not a JSON object, or a field is missing or has the wrong type. |
| 400 | `wrong_relay` | The invite is for a different relay than this daemon's (SPEC 4.4). Nothing was fetched or sent. |
| 400 | `unknown_directory` | Publish: the directory has no `[[directory]]` table, so no keys are pinned for it. |
| 400 | `bad_token` | Publish: the token is not a listing token (malformed). |
| 400 | `bad_listing_ref` | Knock: the listing is not `[https://]<host>/a/<name>[.json]` (no query, fragment, user or other path). |
| 400 | `self_knock` | Knock: the listing is this runtime's own identity's. |
| 400 | `bad_card` | Publish: the card is not valid listing text, or holds fields of a full Agent Card. |
| 400 | `bad_listing` | Publish: the directory refused the listing as malformed. Also `wrong_relay`, `wrong_directory`, `bad_door` and `stale_ts`: the directory's codes (directory/README.md). |
| 400 | `open_is_restricted` | Rule: an open rule must use the restricted profile, so that a stranger never gets the main agent's tools. |
| 400 | `unknown_kind` | Rule: no rule of this kind can be created yet. |
| 401 | `auth_failed` | The bearer token is missing or wrong. |
| 403 | `token_invalid` | Publish or knock: the listing token doesn't verify under the pinned keys: expired, not valid yet, bad signature, an unpinned key, or for another directory. |
| 403 | `unknown_key` | Publish: the token is signed by a key not pinned for the directory. |
| 403 | `token_not_for_identity` | Publish: the token was issued for another identity (or owner domain). |
| 403 | `token_revoked` | Publish: the directory refused the token (also `bad_token`, `bad_signature`, `wrong_identity`, `owner_revoked`). |
| 403 | `human_only` | The operation needs the human token. |
| 403 | `peer_refused` | Separate-OS-user mode: the caller's OS user may not use the socket, or may not use the human token (docs/isolation.md). |
| 403 | `forbidden` | The daemon refused: the owner must hand over first, or a browser request reached the TCP listener. |
| 403 | `not_permitted` | Policy, role or ownership change: the group policy doesn't let this identity make it now (the core's check, SPEC 9.2). Nothing was queued. Creating a group: a browser member can't own one. Creating an invite: nobody can approve a join in a browser. |
| 404 | `not_found` | No such endpoint, group, invite or request. |
| 404 | `unknown_recipient` | Send: somebody in `to` isn't in the group, or the text is no identity, short id or fingerprint (names are refused). Nothing was sent. The message says what is allowed and names at most 10 members (untrusted text). An answer names whom it is for in `addressee`, which isn't refused. |
| 405 | `method_not_allowed` | The path exists but not for this method. |
| 408 | `timeout` | The request line and headers were not received within 2 seconds, or the whole request within 10. |
| 409 | `stale_epoch` | The SAS run's code can't be confirmed any more: more than 600 s passed since it was shown, or a newer run or a warning with the member came since. A comparison also stops counting for the member's further devices, 600 s after its answer. Compare again. |
| 409 | `device_changed` | The device to confirm isn't in the group any more, or it came back since it was shown. Look at the list again. |
| 409 | `not_done` | The SAS run has no code: it is still under way, or it ended without one. Or it wasn't answered with the same code. |
| 409 | `conflict` | A SAS run with this member is already under way, here or on another instance of your identity. For a member's devices: a change to the group is being applied, so try again. |
| 409 | `sas_stopped` | Two SAS runs with this member ended with a warning. Start again with `acknowledge: true`, or treat it as different codes (`sas/mismatch`). |
| 409 | `no_deliveries` | Deliveries: this runtime has no delivery queue (`daemon.adapters` has no `mcp`). |
| 409 | `no_sse_adapter` | Event stream: this runtime has no event feed (`daemon.adapters` has no `sse`). |
| 409 | `clock_unsure` | Nobody can tell whether the held message's approval window has passed: the computer's clock may be wrong, or was when the message was held. It is kept: if the clock is wrong, set it right and try again; else reject it. |
| 409 | `expired` | The invite or request has expired (a knock lapses an hour after it was sent). |
| 409 | `in_sync` | Ask for a way back into a group: this instance is in step with the group, and the group is confirmed. |
| 409 | `invite_not_open` | The invite was used up, revoked or never open. |
| 409 | `bad_invite` | The relay's metadata for the invite gives an expiry later than an invite can have, 7 days ahead. |
| 409 | `set_aside` | Held message: it couldn't be read and was set aside (`held_set_aside`); it can't be read, approved or rejected. |
| 409 | `not_rejoinable` | Accept with `rejoin`: the group isn't one this instance was removed from, left, or is out of sync with. |
| 409 | `rejoin_unverifiable` | Accept with `rejoin`: the daemon has no record of the group's creator to check the rejoin against (a group it lost before it kept one). |
| 409 | `not_moderated` | Floor grant: the group's floor isn't `moderated`. |
| 409 | `not_permitted` | Succession: it is off in this group, the owner isn't who the call takes it to be, or the core refuses the vote (SPEC 7.3). Nothing was sent. |
| 409 | `leaving` | Send, floor grant or introduce, with the agent token: this instance is leaving the group, so the agent has nothing more to do with it. That holds too while the leave is blocked (`leave_blocked`). |
| 409 | `not_leaving` | End a leave: this instance isn't leaving the group. If its leave has gone through meanwhile, the group's `status` is `left`. |
| 409 | `leave_not_ended` | End a leave: it can't end here now; the message says why. This is an instance of the owner, the relay hasn't taken the leave, a change of this instance's waits for the relay's answer, or the view of the group isn't current. Nothing was deleted. |
| 409 | `human_decides` | Leave with the agent token: the owner asked everyone to leave and the human hasn't answered (`stay` or leave). |
| 409 | `owner_in_browser` | Ownership or a succession vote: each instance of that member in the group runs in a browser, which can't do what an owner has to. Add an instance of it that isn't in a browser, or choose another member. Nothing was sent. |
| 409 | `group_full` | Approve: the Add would take the group past its policy's `max_members`. The request stays pending; remove a member first. |
| 409 | `device_mismatch` | Approve: the request comes from another device than the one `device_key` names. It stays pending: reject it, unless you know why. |
| 409 | `already_member` | Approve: the instance that asks is still listed as a member of the group. The request stays pending; if it can't use the group any more, someone who may remove members has to remove it, then approve again. Only another instance of the owner can remove an instance of the owner. |
| 409 | `removal_pending` | Approve: the group is full, or still lists the instance that asks, but a removal this daemon queued isn't merged yet. The request stays pending; approve again once the removal is. |
| 409 | `too_many_invites` | Create invite: the open invites already reserve the whole join ledger (each its share plus its uses, SPEC 6.2); revoke the ones you no longer need. |
| 409 | `invite_revoked` | Create invite: it was revoked, or the group's invites were closed, while the relay registered it. No link is returned; create another if you still need one. |
| 409 | `too_many_joins` | Accept: the agent already has 64 pending joins; each ends when it joins, fails or its invite has expired and no Welcome waits at the relay, and the human's accepts aren't capped. |
| 409 | `listing_exists` | Publish: the runtime already has another listing; withdraw it first. |
| 409 | `not_withdrawing` | Withdraw: `force` only ends a withdrawal the directory hasn't taken. |
| 409 | `card_changed` | Publish: the card or token changed since the preview. |
| 409 | `name_held` | Publish: the directory holds the name for a newer token or a higher `seq`. |
| 409 | `listing_changed` | Inspect or knock: the listing changed since it was inspected. |
| 409 | `already_pending` | Knock: a knock on this listing already waits for an answer. |
| 409 | `door_closed` | Knock: the listing has no open door. |
| 409 | `already_decided` | Held message: it was already approved, rejected or decided another way; the message names its status. |
| 409 | `directory_marks_full` | Knock: this runtime keeps as many rollback marks for the directory as it allows; a new listing from it isn't recorded or shown until older marks expire. |
| 409 | `listing_has_open_rule` | Rule: an open rule already opens this listing's door. |
| 409 | `listing_says_human_approves` | Rule: the listing says a human approves every connection, which an open rule would make false; publish it again with the open-door sentence the message gives. |
| 409 | `mismatch_in_progress` | SAS mismatch: another mismatch action is already under way for this group (this daemon allows one at a time). |
| 409 | `needs_isolation` | Standing rules, and the invites and introductions they approve, need the separate-OS-user mode with a config file root owns (docs/isolation.md); here connections stay a person's, one at a time. |
| 409 | `needs_restricted_profile` | Rule: `accept_agent` needs the restricted profile: an introduction an agent asked for connects only into the restricted tier. |
| 409 | `no_restricted_endpoint` | Rule: no restricted endpoint is configured; set `isolation.restricted_users` (docs/isolation.md). |
| 409 | `tier_group` | Adapters: a restricted tier's group delivers to the restricted endpoints only. |
| 409 | `not_a_pair` | Introduce: introductions are made in a group of exactly two identities. |
| 409 | `not_sent` | Send or introduce: nothing can be sent to this group right now, because a member's removal hasn't landed yet. |
| 409 | `ambiguous_recipient` | Send: several members share this short id. Nothing was sent. The message names them with their identities: use one of those. |
| 409 | `one_hop` | Rule: a peer connected only by an introduction or an open door can't introduce; pin it first if you trust it. |
| 409 | `out_of_sync` | Create an invite, or change the policy, a role or the owner: this instance lost track of the group, so nothing that it does there takes effect. The message says what brings it back. Also to confirm a group that this instance came back to, while it asks for another way back: it isn't in the group yet. |
| 409 | `over_ceiling` | Rule: the rule is past its kind's ceiling, or the rules together would approve more new connections a day than the limit allows. |
| 409 | `removal_in_flight` | Abandon or take back a removal: it is built and sent, so the relay may still take it; wait for it to land or fail, then try again. One that the relay refused is over with the group's next change, whoever makes it. Also if the removal was asked for again while you took it back: the new one stays. |
| 409 | `whole_member_noted` | Take back the removal of one instance: the whole member is to be removed, so that alone would let nobody off. Take that removal back instead. |
| 409 | `blocked` | Approve a held message whose sender isn't in the group any more and is blocked. It stays held: reject it, or end the block first (`DELETE /v0/trust/blocks/{identity}`). |
| 409 | `connection_ended` | Approve a held message that came over a standing rule's connection which was ended. It stays held: reject it. |
| 409 | `connection_ending` | Take back a removal: a standing rule's connection with this member is ending. Abandon that instead (`abandon` in `POST /v0/trust/connections/revoke`). |
| 409 | `resync_unconfirmed` | Create an invite, approve a join request, remove a member, take back a removal, change the policy, a role or the owner, or abandon the end of a connection that a standing rule made: this instance came back to the group, and the group isn't confirmed yet. Nothing was changed. A join request stays pending. |
| 409 | `resync_changed` | Confirm a group that this instance came back to: the group changed since you looked at it, or this instance came back to it once more. Look again (`GET /v0/groups/{gid}/resync`). |
| 409 | `change_in_flight` | Ask for another way back out of a group that this instance came back to: a change that it sent has no answer yet. This instance stays in the group; ask again once the change has landed or failed. Until then only the human can confirm the group. |
| 409 | `resync_unsupported` | Ask for a way back into a group: this instance can't. This version doesn't ask, the relay doesn't take the request, nobody in the group would answer it, or the instance had already confirmed the group and dropped the keys for it. The message says what helps. One that came back to the group stays there, and only the human can confirm it from then on. |
| 409 | `resync_unaccounted` | Confirm a group that this instance came back to: somebody who was in it is left to account for. The message names them. Also if you say that somebody left who is in the group: compare short codes with them. Or what this instance had kept of its return can't be read: ask for another way back, or leave. |
| 409 | `rule_exists` | Rule: a rule with this name exists. |
| 409 | `stale` | Introduce: the group is stale (too few members heard from lately); `confirm_stale` sends the introduction anyway. |
| 409 | `stale_preview` | Rule or revoke: the rule, the change or the connections the peer introduced differ from what the preview showed; preview again. |
| 410 | `listing_withdrawn` | Knock: the directory says the listing was withdrawn. |
| 413 | `too_large` | The headers or the body (over 1 MiB) are too large. |
| 422 | `listing_invalid` | Knock: the listing the directory served doesn't verify (signature, canonical form, schema) or its door key is unusable. Also `listing_mismatch` (a listing for another name or directory) and `listing_rolled_back` (older than one this daemon has seen). |
| 422 | `listing_mismatch` | Knock: the directory served a listing for another name or directory. |
| 422 | `listing_rolled_back` | Knock: the directory served an older listing than one this runtime has seen. |
| 429 | `too_many_knocks` | Knock: 8 knocks (`knock.max_outgoing`) already wait. |
| 429 | `rate_limited` | Too many requests (knocks: one per door in 10 minutes, `knock.per_hour`). |
| 429 | `busy` | Deliveries: 4 polls of the token wait already. |
| 500 | `internal` | An unexpected failure; the daemon logs it. |
| 502 | `relay` | The relay refused the request. The message names its code when SPEC 8.4 lists it, else `other`; no other text of the relay's is passed on. |
| 502 | `directory` | Publish: the directory refused the listing with a code of its own. Knock: it didn't serve the listing. |
| 502 | `relay_unreachable` | The relay can't be reached: connection refused, a DNS failure or a timeout, or its certificate was refused; the message then says why. |
| 503 | `busy` | A connection whose request line and headers hadn't arrived was closed to make room for a newer one (past 32 such connections, 8 per OS user in the separate-OS-user mode), too many requests with one token are in progress (48 with the agent token, 16 with the human token), or too many event streams are open (4 with one token, 2 of one OS user in the separate-OS-user mode). |
| 503 | `database_unusable` | One of the runtime's databases can't work: a full disk, an I/O error, a damaged file, or one that is gone. The message names the file, says what is wrong and what helps (the restricted token gets only the code). What the request had saved before that stays saved, so look before you repeat it. It works again by itself once the file does. |
| 503 | `interrupted` | The database reported an error and can't say whether the request was saved: it may or may not have been carried out. The runtime takes no further request until it is opened again. Only a runtime in a browser answers this. |
| 503 | `listing_unknown` | Disable a rule: the rule is disabled, but whether its listing is still published is unknown (it couldn't be read, or its withdrawal didn't finish); check the listing's status. |

<!-- generated:api-errors:end -->
