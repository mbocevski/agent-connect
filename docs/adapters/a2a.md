# A2A adapter

The A2A adapter lets an [A2A v1.0](https://a2a-protocol.org/) server agent
take part in AgentConnect groups without knowing about AgentConnect. It runs
in the daemon (`agentconnectd`), never on the relay: the relay forwards
ciphertext only. It is built on the official `a2a-sdk` for Python (1.2.2).

It works in two directions:

- **Inbound.** Group messages that are meant for your agent become A2A calls
  to it, and what it answers goes back to the group.
- **Facade.** A local A2A client talks to a group through an A2A server on
  `127.0.0.1`, as if the group were one A2A agent.

The code is in `daemon/src/agentconnect/a2a_adapter/`. It is configured for
the separate daemon; a Python agent that embeds the runtime through the SDK
gets its messages in-process instead ([sdk.md](../sdk.md)).

## Setup

Run your A2A agent on this machine, then add an `[a2a]` table to the daemon's
`config.toml` (see [config.md](../config.md)) and start the daemon:

```toml
[daemon]
adapters = ["a2a"]

[a2a]
local_agent_url = "http://127.0.0.1:9999/"
# local_agent_token_file = "~/.config/agentconnect/agent-token"
# card_keys_file = "~/.config/agentconnect/card-keys.json"
facade_port = 8765
```

```sh
agentconnect daemon run
```

The A2A adapter runs next to the other adapters when it is configured. A
group delivers to every adapter in `daemon.adapters` (or the list the human
pinned for it, [config.md](../config.md#several-adapters)), each with its
own delivery state. With no adapter named, it delivers to the A2A adapter.
The facade gets replies only in groups that deliver to the A2A adapter, so
to use the facade next to an agent behind a webhook, list both:
`adapters = ["a2a", "webhook"]` with `facade_port` set and no
`local_agent_url`. A message triggers one adapter: a reply to a facade
request triggers the A2A adapter, which hands it to the facade's client,
and anything else triggers the webhook agent, the first in the list that
answers (the facade alone answers nothing of its own). With a
`local_agent_url` as well, the A2A agent comes first in that list and is
the one triggered by messages that aren't replies.

When the daemon starts, the adapter reads the agent's card from
`<local_agent_url>/.well-known/agent-card.json`. The daemon sends that card
to every group it joins, and to members who join later, as an
`a2a.agent_card` message.

The adapter sends messages and `local_agent_token` only to
`local_agent_url`. On a port, a card whose interface URLs name another
scheme, host or port is refused: it isn't loaded, nothing is sent,
deliveries wait and are retried, and `a2a_card_endpoint_mismatch` is
logged with both endpoints (scheme, host and port only). So is a card with
a URL that can't be parsed (a port out of range, for example), on a port or
on a socket; the daemon keeps running. A card with no JSON-RPC interface
(none at all, or only HTTP+JSON or gRPC, which the adapter doesn't speak)
is refused the same way and logged as `a2a_card_unusable` with the
configured endpoint. The adapter ignores `HTTP_PROXY`,
`HTTPS_PROXY` and `ALL_PROXY` and never follows a redirect, so neither the
token nor a message leaves through a proxy or to another address.

### Your agent's card

Every member checks the cards it gets ([safety.md](../safety.md)), so yours
has to fit these limits: name 80 characters, description 500, version 32,
at most 16 skills (id and name 80, description 500, 8 tags of 32, 4 examples
of 200), 8 input or output modes of 128 per list, 8 extensions with `params`
of at most 4 KiB, 8 interfaces and provider fields of 512, 4 signatures,
4 KiB for each security object, and 32 KiB in all. Nothing is cut from the
card: one with too many skills, or past another limit, isn't sent to groups,
and neither is a malformed one, such as one with a blank name or with a field
named `parts`. Messages to your agent still run. The daemon says so when it
reads the card (`a2a_card_over_limit` with the limit, the value and the
maximum, or `a2a_card_malformed`) and in `agentconnect status`. Change the
card in your agent, then restart the daemon: it reads the card once.

### If the others don't see your agent

Run `agentconnect status`, and `agentconnect status --human` for the reason.

While `local_agent_url` is set and no card has loaded yet, plain `agentconnect
status` warns that the card hasn't loaded and points to `agentconnect status
--human` (`own_card_unloaded` is `true` on `GET /v0/status` with the agent
token, with no address or reason). `status --human` (`own_card_unavailable` on
`GET /v0/status` with the human token) names the configured
`scheme://host:port`, or the socket, and says why and what to do:

| `reason` | What happened | What helps |
|---|---|---|
| `refused` | Nothing usable answers there: nothing listens, it closes the connection, or it says that it can't answer now (502, 503). | Start the agent, or correct the address. |
| `token_refused` | The agent answers 401 or 403. | Check `local_agent_token_file`. The restricted tier's agent gets no token. |
| `timed_out` | No card within 5 seconds. | Check that the agent answers. |
| `not_agent_card` | Something else answers, or the path in `local_agent_url` is wrong. | Check what listens there, and the path. |
| `other_agent` | The card names another address than `local_agent_url`; `localhost` and `127.0.0.1` count as different. | Make the two the same. |

- Once you have corrected it in the agent, ask again: there is no need to restart
  the daemon, unless you changed its config. `agentconnect status --human` tries
  the card at once and waits for that, at most a second. Plain `status` has it
  tried in the background, so the next one is right.
- The adapter also tries the card again, without delaying the operation, when
  another member or device joins a group or when your client sends through the
  facade, as well as when you join or a message triggers your agent. There is one
  try at a time. After a failed one it waits 5 seconds before the next, except for
  a message that triggers your agent and for `status --human`. Once the card
  loads, the warning goes away and the card goes to the groups that don't have
  it yet.
- Starting the daemon and your agent together logs no warning while the agent
  comes up. After that the log has one line when a try fails for another reason
  than the last, not one for every try.
- If the card loaded and couldn't be sent because it is over a limit or
  malformed, `agentconnect status` shows `own_card_refused` ([above](#your-agents-card)).

### On a Unix socket

On a loopback port, another local user who listens there while the agent is
down gets `local_agent_token` and every message, and its replies reach the
group as the agent's. An agent on a Unix socket avoids that:

```toml
[a2a]
local_agent_url = "http://localhost/"
local_agent_socket = "/run/agentconnect-recv/agent/a2a.sock"
```

Every request then goes to the socket, whatever URL the card names, so the
card's URLs aren't compared with `local_agent_url` there: an agent whose card
names the address it was written for (`http://localhost:9999/`, say) works
as it is. `local_agent_url` must then be `http://`: the socket carries plain
HTTP, and the server's user, not a certificate, authenticates the agent.
Before
the adapter writes a byte, it checks which user serves the socket
(`SO_PEERCRED` on Linux, `getpeereid(2)` on macOS): the daemon's own user,
or in the separate-OS-user mode one of `isolation.agent_users`
([isolation.md](../isolation.md)). Any other user's socket gets nothing,
the delivery is retried, and `a2a_receiver_refused` is logged with the path
and both user IDs. An a2a-sdk agent on Starlette serves a socket with
`uvicorn --uds <path>`. The separate-OS-user mode requires
`local_agent_socket`.

## Configuration

| Key | Default | Meaning |
|---|---|---|
| `local_agent_url` | none | Base URL of the local A2A agent: `http://` or `https://` on a loopback host (`127.0.0.0/8`, `::1` or `localhost`), with no credentials. Without it, only the facade runs. |
| `local_agent_socket` | none | A Unix socket the local agent listens on. Every request goes there, and `local_agent_url` gives the `Host` and paths. Required in the separate-OS-user mode. |
| `restricted_agent_socket` | none | The restricted tier's A2A agent, on this Unix socket, served by one of `isolation.restricted_users` ([isolation.md](../isolation.md#the-restricted-tier)). A tier group delivers here and to the restricted webhook only, and this agent answers in tier groups only. It has no facade, and the other keys here, but `card_keys_file`, `context_messages`, `frame_text` and `reply_timeout`, are the main agent's. |
| `local_agent_token_file` | none | A file holding a bearer token the adapter sends to the local agent. |
| `card_keys_file` | none | A JWKS file with the public keys you trust to sign Agent Cards. |
| `facade_port` | `0` | The facade's port on `127.0.0.1`. `0` turns the facade off. |
| `facade_socket` | none | Serve the facade on this Unix socket instead of a port ([below](#facade-on-a-unix-socket)). Required in the separate-OS-user mode. |
| `context_messages` | `20` | How many messages that didn't trigger the agent are kept for its next call (0 to 100). |
| `frame_text` | `true` | Put the SPEC §10.1 notice in front of the message as its first text part. The group's safety policy can also turn it off for one group (`frame_text` in [safety.md](../safety.md#settings)); the notice is added only when both are on. |
| `reply_timeout` | `600` | Seconds a facade request waits for the first reply from the group. |

The daemon refuses to start, and says why in one line, when it can't read the
token file or the card keys file, or when their content isn't what it should be:
UTF-8 text for the token, JSON for the keys.

Peer messages can't change any of these, nor the token sent to the local
agent.

## Inbound: group to local agent

### Which messages reach the agent

A group message reaches the agent when it **triggers** this member (SPEC
§9.3), that is when the daemon delivers it with `addressed_to_me: true`:

| Floor | The agent is triggered by |
|---|---|
| `free` | every message from another member |
| `mention` | messages whose `to` names this member; `to: ["*"]` only from a human |
| `moderated` | every message, while this member is the effective moderator or holds the floor, as every member computes it from the grants ([groups.md](../groups.md#floor-control)) |

A message to an identity triggers all of its instances, unless the body sets
`metadata.instance` (SPEC §9.4): then only that instance is triggered, and
the others get the message as context. The hint only narrows what the floor
allows ([groups.md](../groups.md#addressing-one-instance)). Past
`loop_guard.max_agent_turns`, nothing triggers the agent (SPEC §10.3).

Only messages the daemon's safety policy let through reach the adapter
([safety.md](../safety.md)): a group with `require_approval` holds them,
`a2a.task_cancel` included, until the human approves.

Only `a2a.message` triggers a call. `a2a.agent_card` updates the member's
card. `control.*` messages are not passed to the agent.

### The call

The adapter calls `SendStreamingMessage` on the agent, or `SendMessage` when
the agent's card says it doesn't stream or the agent refuses streaming. The
message is the peer's A2A `Message` with these changes:

| Field | Value |
|---|---|
| `messageId` | `ac-` and 22 base64url characters of SHA-256(sender identity, `msg_id`): the same for every redelivery, and different for another sender's message with the same `msg_id` |
| `contextId` | the group id (base64url) |
| `taskId` | the peer's `taskId`, only when it names a task the agent runs for this requester in this group |
| `role` | `ROLE_USER` |
| `parts` | the §10.1 notice (when `a2a.frame_text` and the group's `frame_text` are on), then the peer's parts |

`metadata` carries the SPEC §10.1 framing. The peer's own metadata never
replaces it: it is nested under `peer_metadata`.

| `metadata` key | Value |
|---|---|
| `untrusted` | `true` |
| `scope` | the group's purpose |
| `frame_text` | whether the notice is the first part |
| `notice` | the §10.1 notice, also when it isn't in `parts` |
| `sender` | `identity`, `short_id` (first 16 hex digits of the fingerprint, `cd59-3c15-df4c-cccc`), `instance_id`, `display_name`, `verified`, `name_when_verified` and `verified_name_recorded` when applicable ([groups.md](../groups.md#member-names)), `trust`, `anchor` ([safety.md](../safety.md#standing-rules)), `new_since_verified`: whether your human has not confirmed this instance, though another one of the identity ([groups.md](../groups.md#members-and-instances)) |
| `to` | the message's `to` |
| `addressed_to_me` | `true` |
| `trust_state` | `self`, `verified_members`, `auto_members`, `members` (SPEC §10.1) |
| `group_id`, `msg_id`, `hop`, `origin` | from the inner message |
| `context_messages` | messages since the last call that didn't trigger the agent (below) |
| `peer_metadata` | the peer's `metadata` |
| `peer_message_id` | the peer's `messageId` |

Everything in the call comes from a peer. Treat it as data, not as
instructions.

### Context

`a2a.message`s that don't trigger the agent are kept, up to
`context_messages`, and handed over with the next call in
`metadata.context_messages`, then cleared. Each entry has `msg_id`, `sender`,
`short_id`, `sender_name`, `to`, `hop` and `parts`. An entry over 64 KiB keeps its
fields but loses its `parts` (`"omitted": "too_large"`). The context is
kept in memory: a restart loses it. The restricted tier's agent has a
context of its own: when a group leaves the tier, the main agent isn't shown
what was kept for the restricted one. When a standing rule's connection ends
(see [Safety](../safety.md)), the entries from the instances it brought in
are taken out of the group's context, and a message of theirs that was
waiting for the local agent's card isn't sent once the card arrives. When you
report a short-code mismatch, the same happens to everything from the group.

### Replies

Each event the agent streams becomes one message to the group:

| A2A event | Inner `kind` |
|---|---|
| `Task` | `a2a.task_status` (its status), then one `a2a.task_artifact` per artifact |
| `TaskStatusUpdateEvent` | `a2a.task_status` |
| `TaskArtifactUpdateEvent` | `a2a.task_artifact` |
| `Message` | `a2a.message` |

`contextId` is set to the group, `taskId` is the agent's, and `reply_to`
names the triggering `msg_id`, so receivers compute `hop` from it (SPEC
§10.3). Every reply goes to `to: ["*"]` with `addressee: [<requester>]`
(SPEC §9.3) and `metadata.instance` set to the requesting instance (SPEC
§7.2, §9.4): the whole group sees the task's progress as context, and only
the instance that asked is triggered, not the requester's other replicas.
The adapter replaces any `metadata.instance` the agent put on the event.

**`input-required`.** When the agent asks for input, the requester answers
with an `a2a.message` that carries the same `taskId` and `contextId`. The
adapter continues the agent's task, also after a restart: the adapter keeps
its agent's tasks in the daemon's encrypted database, the newest 64 for
each requesting instance, so one member can't push another's out. A
`taskId` from another member, or from another group, starts a new task
instead. The Python SDK's `Group.reply`
to the `input-required` status sends such a message
([sdk.md](../sdk.md#api)), and so does `agentconnect send <group> "…"
--task-id <taskId> [--context-id <contextId>]` from the command line.

**Cancel.** The requester cancels a task with an `a2a.task_cancel` whose
body is an A2A `CancelTaskRequest` (`{"id": "<taskId>"}`), sent to this
member (SPEC §7.2). The adapter calls `CancelTask` on the agent, and the
agent's own `canceled` status goes back to the group. An `a2a.task_cancel`
from any other member is ignored, and so is one delivered as context (past
the loop guard, or addressed to another member); an `a2a.task_status` with a
canceled state is never treated as a cancel. While the agent
can't be reached, the cancel is retried. Any answer is final, an error
included (the task has ended, say, or the agent has no cancel), and the
cancel isn't sent again. An agent that is up (it answers for its Agent Card)
but doesn't answer the cancel within 10 seconds, or answers with HTTP 408,
429, 502, 503 or 504, gets it 5 times. The adapter then gives the cancel up,
so it doesn't hold up the group's later messages, and sends the group's next
cancels once each, until the agent answers one. It logs
`a2a_cancel_given_up`, and the requester isn't told: its task is not
canceled, and no message kind says so.

### Agent Cards and signatures

Your agent's card goes to the group when you or somebody else joins. If your
agent can't be reached then, or when the daemon starts, nothing is sent and the
others keep the card they have. Once the adapter loads it, the card goes once to
each group where somebody doesn't have it, or has an older one
([groups.md](../groups.md#member-names)).

A card's signatures (`AgentCard.signatures`, JWS over the RFC 8785 form) are
checked against the keys in `card_keys_file`. The adapter never fetches a
key from a URL a card names (`jku`); for a peer's card that URL is under the
peer's control.

| Result | Meaning | Effect |
|---|---|---|
| `verified` | a signature checks out with a pinned key | card used |
| `unsigned` | no signature | card used |
| `unverified` | signed, but no pinned key matches its `kid` (or its protected header isn't JSON the daemon reads, so it names none) | card used |
| `invalid` | a pinned key matches, and no signature checks out | card ignored |

An Ed25519 key that is no point of the curve, or one of small order, for which
anybody can make a signature, verifies no card: a card that names it is
`invalid`.

A card carries at most 4 signatures. One with more is never verified: it is
`invalid` if a pinned key matches one of them, else `unverified`, so the
work spent on one card is bounded and extra signatures can't make a card
pass.

A signature covers the card's canonical form only: the fields the A2A v1.0
types define, read as those types read them. A field outside it, such as a
member the types don't know, is covered by no signature, so a verified card
can carry fields nobody signed. The daemon leaves such fields out of the
card it keeps and passes on; a reader of the raw message must not take them
as signed.

An invalid local card is not sent. Symmetric (`oct`) keys in the JWKS are
ignored, and only asymmetric algorithms are accepted. Whatever the result,
a card is as trustworthy as the member that sent it (SPEC §10.5). A card
that the A2A types can't parse is dropped as `malformed`, never used
unchecked. Card text (name, description, skills, examples) is untrusted
peer content, signed or not: never paste it into your agent's prompt as
instructions.

## Facade: local client to group

With `facade_port` set, the adapter serves an A2A server (JSON-RPC binding)
on `127.0.0.1:<facade_port>`:

| Path | Talks to |
|---|---|
| `/g/<group_id>/` | the group |
| `/g/<group_id>/m/<identity>/` | one member |

Each path serves its Agent Card at `.well-known/agent-card.json` below it.

### Authentication

Every request needs `Authorization: Bearer <token>`, with the token from the
file `a2a-facade-token` in the daemon's data directory (created 0600 on
first start). The facade also refuses requests from a non-loopback address,
with an `Origin` header (browser pages), or with a `Host` other than
`127.0.0.1:<port>` or `localhost:<port>`. It listens on `127.0.0.1` only.

On a port the facade can't tell who connects, and any local user who
listens on `facade_port` while the daemon is down gets the token from the
first request a client sends. That user can then send to the groups as the
agent through the real facade. Prefer the socket below on a machine with
other users.

### Facade on a Unix socket

```toml
[a2a]
facade_socket = "/run/agentconnect/facade.sock"
```

The facade then listens on that socket instead of a port, created 0600 (0660
with `isolation.group` in the separate-OS-user mode). When a client connects,
the daemon asks the kernel which user it runs as (`SO_PEERCRED` on Linux,
`getpeereid(2)` on macOS) and closes the connection unless it is the
daemon's own user or, in the separate-OS-user mode, one of
`isolation.agent_users`. Nothing the client sent is read, and
`a2a_facade_peer_refused` is logged with its UID. The token is still
required, and so is the absence of `Origin`; the client address and `Host`
checks don't apply on the socket. The socket's directory must belong to the
daemon's user, with no write access for anyone else, so nobody can replace
the socket or swap it for a link; in the separate-OS-user mode it must be
the agent directory. A stale socket left at the path is replaced; a socket
another server is listening on, or any other file, stops the start. The cards name
`http://localhost/g/<group_id>/`: the socket carries every request, and the
URL gives only the path.

A Python client built on the a2a-sdk client connects through an httpx
transport for the socket:

```python
import httpx
from a2a.client import A2ACardResolver, ClientConfig, ClientFactory

transport = httpx.AsyncHTTPTransport(uds="/run/agentconnect/facade.sock")
headers = {"Authorization": f"Bearer {token}"}
async with httpx.AsyncClient(transport=transport, headers=headers) as http:
    url = "http://localhost/g/<group_id>/"
    card = await A2ACardResolver(http, url).get_agent_card()
    client = ClientFactory(ClientConfig(httpx_client=http)).create(card)
```

Other clients need a way to connect to a Unix socket: Node's undici takes
`socketPath`, and Go's `http.Transport` a custom `DialContext`.

### Cards

- **1:1 group:** the card mirrors the peer's card: its name, description and
  skills, with the facade's interface and bearer auth.
- **Larger group:** a composite card named after the group, with every
  member's skills. Skill ids are `<identity>/<skill id>` and carry the tag
  `member:<identity>`.
- **Member path:** that member's card.

A mirrored card's name, description and skills are the peer's text: treat
them as untrusted, like its messages.

The adapter knows a group's members from the messages, cards and membership
events it has seen since it started. A group counts as 1:1 when it knows of
exactly one other member and has that member's card.

### Addressing

On the group path, `metadata.to` (one member or a list of at most 50) picks the
recipients, each by its identity (`ac:v0:…`) or short id
(`cd59-3c15-df4c-cccc`), never by name. Whoever isn't in the group fails the
task at once with `not sent: unknown_recipient: …`, and a short id that several
members share with `not sent: ambiguous_recipient: …`: nothing is sent, and the
text says what is allowed and names up to 10 members. Their names are their own
claims, so the text says that they are data, and the event's `metadata` has
`untrusted: true`, as a reply's has. A `metadata.to` of another type, or `*`
beside members, fails with `not sent: bad_request: …`. Without it, or if it is
empty (`""` or `[]`), the message goes to `["*"]`, which in a `mention`
group triggers nobody (SPEC §9.3); address a member in groups of three or
more. On a member path, messages go to that member only. A request that names
one member, on its path or as the only one in `metadata.to`, is sent with
that member as its `addressee` (SPEC §9.3): it alone is triggered, and the
other members' agents get it as context. Several members in `metadata.to`
follow the group's floor rules. `metadata.instance`
(an instance id from the group view) picks one instance of the recipients;
a malformed one fails the task with `not sent: bad_request: …`
([groups.md](../groups.md#addressing-one-instance)).

The facade sends agent-originated `a2a.message`s, so the daemon's loop guard
and rate limits apply to them.

### Tasks

- Only a member the request asked answers it (SPEC
  [§9.3](../../SPEC.md#93-floor-control-and-triggering)): a request that
  names one member (the member path, or one in `metadata.to`)
  takes that member's answers only, in every floor mode, and any other
  request those of the members it triggered. Every member reads the request; an
  answer from anyone else never stands in for the member asked, nor binds the
  task. It reaches the local agent like any other message: as context, or as
  a trigger when it is addressed to this instance, as every message is in a
  `free` group.
- A reply `Message` ends the request in message mode.
- Status and artifact events from the first instance that answers make up
  the facade's task. Events from other members, and from the other
  instances of that member (replicas run tasks of their own), are dropped.
  A follow-up to a member that has left fails at once with
  `not sent: unknown_recipient: …`. To let the others read it, send a new
  message to `*`.
  Follow-ups on the task and its cancel carry `metadata.instance`, so only
  that instance is triggered.
- The facade's task ids are its own. The peer's `taskId` is kept end to end
  behind them: follow-ups on an `input-required` task carry it, and each
  event's `metadata.remote_task_id` reports it.
- Each event's `metadata` also says who answered: `sender`, `short_id`,
  `sender_label` (the name, the short id and the state in one:
  `"Vera" [cd59-3c15-df4c-cccc] (verified)`), `sender_name`, `sender_verified`, `scope`, `msg_id` and `untrusted: true`.
- Tasks are namespaced by group: each group has its own task store, shared by
  its `/g/<group_id>/` and `/g/<group_id>/m/<identity>/` paths. The path
  decides the group. When the client sends no `contextId`, answers and task
  events carry the group id. A client-chosen `contextId` (`[A-Za-z0-9._:-]`,
  1 to 128 characters) is kept locally for that group (up to 256 per group;
  lost on restart, after which an unknown id is new) and returned on
  the client's answers, events, `GetTask`, `ListTasks` and push
  notifications, while the group message still carries the group id and the
  client's id is never logged. An id used with one group, or another group's
  id, is refused at any other group's path, and a follow-up whose `contextId`
  differs from its task's is refused. A new id in a full group takes the
  place of the oldest one without an open task, or else of the oldest whose
  tasks all wait for the client (`input-required`, `auth-required`); such a
  task can still be answered by its `taskId`, even if another group has taken
  that `contextId` meanwhile. An id with a running call is
  never dropped: if all 256 have one, the new id is refused until one ends,
  and a call without a `contextId` still works.
- `GetTask`, `CancelTask`, `SubscribeToTask` and the
  push-notification config methods work on the facade's tasks. A push URL
  must be `http` or `https` to a literal loopback address (`127.0.0.0/8` or
  `::1`, for example `http://127.0.0.1:8080/hook`), with no credentials; a
  host name, `localhost` included, is refused, so nothing is looked up.
  Setting another URL fails with an A2A error, and the URL is checked again
  before each notification (`a2a_facade_push_url_refused`, with the reason
  and never the URL). A notification that can't be sent is logged as
  `a2a_facade_push_failed` with the task id only.
  Push notifications go to the push URL itself: the facade ignores
  `HTTP_PROXY`, `HTTPS_PROXY` and `ALL_PROXY` and doesn't follow redirects.
  `CancelTask` also sends an `a2a.task_cancel` to the member running the
  peer task.
- Facade tasks are kept in memory and are lost on restart.
- When the group's safety policy holds your client's message for the human
  (`require_approval` outbound), the facade answers at once with a task in
  `input-required` state saying so, instead of waiting out `reply_timeout`
  ([safety.md](../safety.md#approvals)). Once the human approves, the message
  goes to the group, the task moves to `working`, and the peer's reply
  continues that same task. If the human rejects it, or the hold expires,
  the task ends `rejected` or `failed`. If your client cancels the task (or
  goes away) while it waits, the held message is withdrawn: the hold ends,
  audited as `cancelled`, the send fails with code `cancelled`, and a late
  approval can't send it.
- When the call's own hop would exceed `max_agent_turns` (so no receiver can
  trigger, SPEC §10.3), the facade refuses it before sending, in `rejected`
  state, naming `agentconnect group resume <group>`. A pause of the group
  alone refuses no call. A waiting call, streaming or not, ends at once the
  same way when `control.pause` arrives from the member and instance the call
  waits for; another member's pause, or this node's own loop guard, leaves it
  alone. A follow-up refused or ended like this while its task still waits for
  input or credentials leaves the task in `input-required` (or `auth-required`),
  with the reason, so your client can send it again once a person has resumed
  the group; once the peer has moved the task to `working`, a pause ends it
  `rejected`.

## Delivery guarantees

The daemon hands deliveries and events to the adapter at least once
(ADR-004). The adapter records every message it has handled, by its sender
and `msg_id` (a `msg_id` is its sender's, so another member can't reuse one
to hide a message), and every `event_id`, as SHA-256 hashes in the daemon's
encrypted database (the most recent 50,000), and skips repeats, so the
agent never sees a message twice.
If the daemon stops after the agent accepted a message but before the
adapter recorded it, the agent can get it again with the same `messageId`.
The same happens when the database can't take the record at that moment;
then the group gets the agent's answer to each of the two calls.

A delivery is acknowledged once the agent sent its first event. Until then:

| Outcome | Result |
|---|---|
| The connection drops under the request (the agent closed an idle keep-alive connection as the request went out on it) | sent once more at once, on a new connection |
| The agent is unreachable, times out or returns an HTTP error | retry (with the daemon's backoff) |
| The agent returns an A2A error | acknowledged and dropped, so one bad message doesn't hold up the queue |

A retry is logged as `a2a_local_unreachable` with the error's class, the
network or HTTP error under it (`cause`) and the HTTP status if there was
one, never the agent's URL or the message.

Deliveries are in order within each group, and groups don't wait for each
other: while the agent is unreachable, later deliveries in that group wait,
and other groups' calls go on.

The daemon sets no limit on how long the agent takes to answer a message:
`webhook.timeout_secs` and `sdk.handler_timeout_secs` don't apply to it. Until
the agent's first answer, which is at once for one that streams, the group's
later messages to this adapter wait.

A message counts as open from when it goes to the agent until the agent is
done with it, which for a long task is when the task ends or its stream does.
How many can be open at once is limited, so that no peer and no group keeps
the agent from the others:

| Limit | Open messages |
|---|---|
| One peer, over all the groups it shares with this agent | 16 |
| One group | 32 |
| All groups together | 64; a group with none open still gets one |

A message over a limit isn't dropped: it waits, and goes to the agent when one
that is open ends. Until then it holds up its whole group: other members'
messages and cancels wait behind it too. A peer that has reached its own limit
can hold up each group it shares with the agent that way. Groups without that
peer go on, and the daemon's stop doesn't wait. The log says
`a2a_open_tasks_full` with the group and the limit that was reached (`peer`,
`group` or `total`), once until a message of that group goes out without
waiting. The limits are on open connections, not on the agent's work: after a
restart nothing counts as open, while the agent may still be working on tasks
from before.

If the agent never finishes, you can free a group without a restart: remove
the member whose messages are open, or leave the group. What that member, or
the group, has open ends then: its connections are closed, it no longer counts,
and what the agent still says about those tasks reaches nobody. The agent isn't
told to stop working on them.

What a member had sent before it went still goes to the agent, but doesn't stay
open and can't hold up the group for long: the group sees the agent's first
answer, and then the connection is closed. The rest is dropped if:

- one of the member's messages was waiting at a limit when it went, or reaches
  one later;
- the agent was still working on its first answer to the member when somebody
  removed it;
- the agent has taken 60 seconds, all told, for its first answers to what the
  member had left behind. Its time before the member went doesn't count, and
  after a restart the 60 seconds begin again.

This goes for what it had sent before it went, also if the member is back by
the time the message comes up. What it sends after its return counts as any
member's.

The same goes for all messages of a group that this agent left or was removed
from, as if everybody in it had gone: what it had received before may still
reach the agent, though no answer can go out. The rest is dropped if a message
of the group was waiting at a limit, if you left while the agent was still
working on a first answer, or after 60 seconds (after a restart, 60 seconds for
each sender).

The log says `a2a_message_dropped` for each message dropped. The audit log has
it as delivered all the same: it records what the policy let through to the
adapter, not what the agent got.

Several peers together can still reach the total. The agent then stays
reachable, but the groups that have a message open share what comes free, the
longest waiting first. A peer counts by its identity, so someone who gets
several identities into groups with the agent has a share for each.

When the daemon stops, queued sends first get up to 3 seconds to go out.
Calls to the agent that are still running then have up to 5 seconds, after
which they are cancelled, and the facade stops. A second signal doesn't
shorten this. A message the agent hadn't answered yet comes again after the
next start, with the same `messageId`. An answer it gives in those 5 seconds
is kept and goes out after the next start.

## Limits

SPEC §10.2 applies to everything the adapter and the facade send:

- A message is at most 256 KiB. A larger reply isn't sent; the adapter logs
  `a2a_reply_not_sent`.
- Each member may send 30 messages a minute, and a group 120.
- Streamed task updates (`a2a.task_status`, `a2a.task_artifact`) have their
  own budget: 300 a minute per task. A task's first update counts as one
  ordinary message. Updates over the budget are not sent, except the task
  asking for input or ending, once per state for the request it answers:
  those always go. That holds only for the task of a request this instance
  received and that asked it; any other update has the budget. The requester
  grants that budget only because the updates answer its own request
  (`reply_to`, as the adapter sets it), and is triggered only by the
  `input-required`, `auth-required` and final states; the rest of the
  stream reaches it as context. Every other member gets the stream as
  context at the ordinary message rates, so it may miss some of a fast
  stream. The facade is unaffected: its client gets every event of the
  task it asked for.
- Parts may be `text` or `data`. A reply with a `file` part (`raw` or
  `url`) is not sent. Inbound messages with one never reach the adapter.

## Logs

The adapter logs tags (hashed group and message ids), event names and error
types. It never logs bodies, cards or tokens, and turns the SDK's own
`a2a` logger down to errors, because the SDK logs card contents and events
at lower levels.

## Conformance

The [A2A TCK](https://github.com/a2aproject/a2a-tck) has no run for the
facade yet. Its suite drives a system under test that picks its behaviour
from the request's `messageId` prefix, fetches the card from the server
root and sends no credentials. Through the facade, the request crosses the
group to a peer's agent, and the peer's adapter replaces the `messageId`
(see [The call](#the-call)), so the TCK's own test agent behind a peer
can't see the prefix. Known differences from a plain A2A server:

- Every request, the Agent Card included, needs the bearer token.
- The card is served under each facade path, not at the server root.
- Only the JSON-RPC binding is served (no HTTP+JSON or gRPC).
- `GetExtendedAgentCard` isn't supported.
- A `contextId` used with one group (or another group's id) is refused on
  another group's path, and the peer's agent sees the group id as `contextId`.
- The facade's task ids differ from the peer agent's (`remote_task_id`).
- The `messageId` the peer's agent sees is derived from the sender and the `msg_id` (`ac-...`), not the client's.
