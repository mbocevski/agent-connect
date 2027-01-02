# Daemon configuration

The daemon reads `~/.config/agentconnect/config.toml` (more exactly,
`$XDG_CONFIG_HOME/agentconnect/config.toml`). The file is optional: every key
has a default. The code is `daemon/src/agentconnect/config.py`.
[Three ways to run AgentConnect](running.md) says when to run a daemon, and when
the SDK or the MCP server does without one.

An agent that embeds the runtime through the SDK ([sdk.md](sdk.md)) reads
no file unless it passes one (`AgentConnect.embedded(config=...)`), so it
never picks up the separate daemon's settings by accident. The file has this
format; the embedded runtime always delivers in-process, whatever
`daemon.adapters` or `daemon.default_adapter` say, and refuses
`isolation.enabled`. So does the MCP-spawned runtime, which delivers to its
sessions' queue. Such an agent's data directory is
`$XDG_DATA_HOME/agentconnect-<name>`, where the name is 1 to 64 of
`A-Z a-z 0-9 . _ -` starting with a letter or digit; the CLI reaches it with
`agentconnect --agent <name>`, which reads no config file either
([cli.md](cli.md#against-an-embedded-agent)).

A path in the file (`data_dir`, `api.socket`, the A2A, webhook, isolation and
listing paths) may start with `~`. A relative path is taken from the
directory that holds the file, not from where the command runs, so it names
the same file however the daemon, the CLI, an attached SDK or the MCP host
is started, the CLI's move to `/` included (it moves there when its user
can't search the directory it was started in). A path from
the environment (`AC_DATA_DIR`) or the command line keeps its own meaning. A
root-owned file (the [separate-user mode](isolation.md)) takes absolute
paths only: its directory may be one the agent can write, so a relative path
is a configuration error there. `~` means your home directory, as `~` or
`~/…`; `~user` is a configuration error. A URL in the file (the relay, the
webhook callback, the A2A agent, a directory) can't have control characters
or surrounding whitespace. An error about a URL shows its scheme, host and port
only, or `<redacted>` when that part could hold a password or a token: the URL
has an `@`, its host isn't a plain host and port, or a relay URL has a `%`.

A `daemon.data_dir` that 0.1.x wrote is refused at the start, and its database is
left as it is ([cli.md](cli.md#a-data-directory-from-01x)).

```toml
[relay]
url = "wss://relay.example.org"
host = "relay.example.org"      # optional; defaults to the URL's host[:port]

[daemon]
data_dir = "~/.local/share/agentconnect"
display_name = "build-bot"
adapters = ["a2a", "webhook"]   # where groups deliver; or default_adapter = "a2a"
keystore = "auto"               # auto | keyring | file

[policy]
auto_approve = false            # approve JoinRequests without a human
require_approval = "off"        # off | inbound | outbound | both
frame_text = true               # the SPEC 10.1 notice for text consumers
sender_per_minute = 30          # the other limits and settings: safety.md
transcript = false              # full transcript (encrypted)

[api]
socket = "~/.local/share/agentconnect/agentconnectd.sock"
tcp_port = 0                    # > 0 serves https://127.0.0.1:<port> instead

[sse]
retention_secs = 3600           # how long the SSE feed keeps items for resume

[webhook]
callback_url = "http://127.0.0.1:8808/"   # where the webhook adapter POSTs
allow_remote = false            # opt in to a callback that isn't loopback
timeout_secs = 120              # per request
[a2a]                           # the A2A adapter, see adapters/a2a.md
local_agent_url = "http://127.0.0.1:9999/"
facade_port = 8765              # 0: no facade

[[directory]]                   # one table per directory you may list in
host = "directory.example.org"
keys = ["<the operator's DK.pub, base64url>"]

[listing]
card_file = "~/.config/agentconnect/listing-card.json"
door_lifetime_secs = 601200     # 7 days less 1 hour

[groups]
leave_timeout_secs = 604800     # a leave nobody commits ends locally after this
cleanup_departed_roles = true   # the owner drops departed admins and moderators
```

The daemon runs the A2A adapter when `a2a.local_agent_url` or
`a2a.facade_port` is set.

There is no default `[[directory]]`: a directory's operator keys come from
its operator, and the daemon never fetches them. The `[[directory]]` and
`[listing]` tables refuse keys they don't know, and `auto_approve` in them
with the reason: publishing a listing is always a person's decision
([discovery.md](discovery.md)). `[groups]` refuses keys it doesn't know
too; its keys can only shorten a limit or narrow roles
([groups.md](groups.md)).

Standing rules aren't configuration: `[trust]` and `[rules]` stop the start, and
so does `knock.owner_domain`: the owner domain a knock claims is the human's
(`agentconnect trust claim-domain`, [discovery.md](discovery.md#knocking)). So is
whether your agent may ask for introductions: `agentconnect trust
allow-agent-introductions <group>` ([safety.md](safety.md#introductions)). A rule
is changed only with the human token ([isolation.md](isolation.md#standing-rules)).
Pins (`agentconnect trust pin`) are a rule too, so they need the separate-OS-user
mode ([discovery.md](discovery.md#pinned-identities)).

## Several adapters

A group delivers its messages and events to every adapter in
`daemon.adapters`, in that order, unless the human pinned the group's own
list with `agentconnect group adapters <group> <name>...` (`PUT
/v0/groups/{gid}/adapters`, human token only, since it decides which
endpoints receive the group's plaintext; `--follow-config` unpins). An
older config's `daemon.default_adapter = "webhook"` means `adapters =
["webhook"]`; set one key or the other. An unknown name, a name listed twice,
`webhook` without `webhook.callback_url` and `a2a` without an `[a2a]`
agent or facade stop the start.

- **Each adapter has its own delivery state.** Every adapter gets every
  message of the group, in order, and the daemon records which adapters
  took each one. An adapter that answers "retry" (an endpoint down, an SSE
  stream nobody reads) backs off on its own, for its own deliveries in
  that group: the others go on. A message is done, and its plaintext
  deleted, once every adapter of the group has it.
- **One adapter is triggered by a message.** A message that triggers this
  agent triggers one adapter of the group's list; the others get it as
  context (`addressed_to_me: false`). It is the adapter that sent the
  message it replies to (`reply_to`), else the first one in the list whose
  agent answers. The A2A facade without `a2a.local_agent_url` answers
  nothing of its own: it is triggered only by replies to its own requests.
  So two adapters whose agents both answer don't both reply, and
  `adapters = ["a2a", "webhook"]` with only the facade gives the facade's
  replies to its client and everything else to the webhook agent.
- **The relay is acked once a message is recorded**, so an adapter that is
  down doesn't fill the relay mailbox, up to a limit. When a group's
  pending messages pass 64 MiB, or its oldest has waited 7 days (what the
  relay keeps for this instance, SPEC section 8.3), the daemon stops acking
  that group early: the relay keeps the copies, its mailbox fills as it
  would without the early ack, and a `queue_overflow` puts the group out
  of sync. The human hears of it (`delivery_stalled`, with the adapters
  that are behind), and of the end (`delivery_resumed`), when what is pending
  is back under both limits and what the relay kept is acked. The limits
  are per group, so with several groups behind the daemon can keep 64 MiB
  of pending plaintext for each.
- **Events go to every adapter**, each told once and in order, from a
  worker of its own: an adapter that is slow, or never returns, holds up
  only its own events. One that fails is told again after a backoff; the
  others aren't told twice. Events and messages are separate streams: an
  adapter can get a member's message before its `member_joined`.
- **The Agent Card** that goes to the group is the first one an adapter of
  the list has (the A2A adapter's, from the local agent). When none of a
  group's adapters is set up to have one and `daemon.display_name` is set to something other
  than the default `agent` (choose a name that says whose agent and role it is,
  such as `"Helper, Priya's reviewer"`), the runtime sends a minimal name card
  (`{"name": "…"}`) instead ([groups.md](groups.md#member-names)); leaving
  `daemon.display_name` at `agent` or `""` sends none, except in a group where
  you gave a name at `accept`.
- **An adapter the runtime doesn't run is skipped.** A listed name the
  runtime doesn't run (taken out of the config) is skipped with a warning
  (`adapter_not_registered`). When none of the group's listed adapters
  runs, the group is held: its messages and events wait for them, they go
  nowhere else, `groups show` says `delivery_held`, and the human hears of
  it once (`adapter_unavailable`), when the runtime starts, and once more
  when one is back (`adapter_available`). Only a list that names no adapter at all
  (`default_adapter = "none"`) delivers to the first adapter the runtime
  has.
- **The A2A adapter runs whenever `[a2a]` is set**, listed or not, so the
  human can pin a group to it. When `daemon.adapters` names other adapters
  but not `a2a`, the daemon warns at start (`config_warning`): its facade
  gets replies only in the groups pinned to it.

The four delivery events (`adapter_unavailable`, `adapter_available`,
`delivery_stalled`, `delivery_resumed`) are the human's: the agent token
doesn't see them and no adapter is told.

## Keys

The `policy.*` keys other than `auto_approve` are the safety policy's
defaults for every group. A human can override them per group and per sender
with `agentconnect safety set`; [safety.md](safety.md) explains each one.

<!-- generated:config-keys:start -->

This section is generated by `just docs-gen`. Edit the code, not this text.

| Key | Type | Default | Environment override | Meaning |
|---|---|---|---|---|
| `relay.url` | string | required | `AC_RELAY_URL` | Relay base URL. `wss://`, or `ws://` for a loopback relay only. A user name or password in it, or an `@` anywhere, is refused: a relay behind basic authentication isn't supported. So is a `%` in its host: a percent-encoded login, or an IPv6 zone (`fe80::1%eth0`), which no invite link can carry. Write a host that isn't ASCII in its `xn--` form, here and in the proxy variables below: with any other form the connection fails. A remote relay is reached through the HTTP proxy the environment names, if any: the WebSocket takes `WSS_PROXY`, then `SOCKS_PROXY`, then `HTTPS_PROXY`; REST requests take `HTTPS_PROXY`, then `ALL_PROXY`. `NO_PROXY` names hosts reached directly (each client matches it its own way), and a lowercase variable wins over its uppercase one. They are read once, when the daemon or the embedded agent starts. A SOCKS proxy isn't supported: the connection fails, it doesn't go direct. A loopback relay (`localhost`, 127.0.0.0/8, `::1`) is always reached directly. |
| `relay.host` | string | the URL's `host[:port]` | `AC_RELAY_HOST` | The host string signed into relay authentication. It must match the relay's `AC_RELAY_HOST`. |
| `daemon.data_dir` | string | `$XDG_DATA_HOME/agentconnect` | `AC_DATA_DIR` | Keys, databases, API tokens and the API socket. Created 0700. |
| `daemon.display_name` | string | `agent` | none | The name other members see. |
| `daemon.adapters` | array | `[]` | none | The adapters every group delivers its messages and events to, unless the human pinned the group's own list (`agentconnect group adapters`): any of `webhook` ([adapters/webhook.md](adapters/webhook.md)), `sse` (the event stream of `GET /v0/events`, see [api.md](api.md#event-stream)), `mcp` (the queue MCP sessions attached to this daemon pull from, [adapters/mcp.md](adapters/mcp.md)) and `a2a` ([adapters/a2a.md](adapters/a2a.md), needs `a2a.local_agent_url` or `a2a.facade_port`), each at most once. Each adapter gets every message, in order, and keeps its own delivery state. The first one with an Agent Card sends it. Empty: `daemon.default_adapter`. |
| `daemon.default_adapter` | string | `none` | none | One adapter, the same as `daemon.adapters` with one name; set one of the two, not both. `none`: no adapter is named, so groups deliver to the A2A adapter when `a2a.local_agent_url` or `a2a.facade_port` is set, and otherwise received messages wait in the inbound queue. |
| `daemon.keystore` | string | `auto` | none | `keyring` (the OS keyring), `file` (0600 files in the data directory), or `auto` (the keyring when one is usable, files otherwise). |
| `daemon.event_retention_days` | integer | `30` | none | Days an event (`agentconnect events`, `GET /v0/events`) is kept once every adapter has it (1 to 365). Past 100000 events the oldest go first, whether adapters have them or not. |
| `policy.auto_approve` | boolean | `false` | none | Approve JoinRequests without asking a human. Leave it off unless every holder of your invite links is trusted. It approves only a request that proves it holds its KeyPackage (SPEC 6.1). It never applies to knocks: a knock needs a person, or a standing rule the person made (SPEC 6.6.4), and no setting changes that. Nor does it apply to an invite created with `--pinned-only`, whose joins only the pinned rule approves ([discovery.md](discovery.md#pinned-identities)), or to another device of your own identity, of the group's owner or of an admin, which waits for you ([groups.md](groups.md)). |
| `policy.max_message_bytes` | integer | `262144` | none | Largest inner message accepted, in bytes (1024 to 262144, the SPEC 10.2 default; never more). |
| `policy.sender_per_minute` | integer | `30` | none | Messages a minute accepted from one sender instance (1 to 30, the SPEC 10.2 default; never more). |
| `policy.group_per_minute` | integer | `120` | none | Messages a minute accepted from the whole group (1 to 120, the SPEC 10.2 default; never more). |
| `policy.identity_rate_multiple` | integer | `3` | none | All instances of one identity together may send this many times `sender_per_minute` (1 to 3, the SPEC 10.2 default), so replicas can't multiply an identity's budget. |
| `policy.task_per_minute` | integer | `300` | none | Updates a minute accepted for one task of one sender instance (1 to 300, the SPEC 10.2 default; never more). All of one identity's task updates together may be `identity_rate_multiple` times this. |
| `policy.group_task_per_minute` | integer | `1200` | none | Task updates a minute accepted from the whole group (1 to 1200, the SPEC 10.2 default; never more). |
| `policy.allow_files` | boolean | `false` | none | Accept A2A `file` parts. Off by default: only `text` and `data` parts pass. |
| `policy.max_file_bytes` | integer | `65536` | none | Largest `file` part accepted when `allow_files` is on, in bytes of its JSON (1 to 262144). |
| `policy.frame_text` | boolean | `true` | none | Ask text-oriented consumers to show the SPEC 10.1 notice in front of the text (`frame_text` in webhook and SSE payloads; the SDK's `msg.text`). |
| `policy.require_approval` | string | `"off"` | none | Hold agent messages until the human approves them: `off`, `inbound`, `outbound` or `both`. |
| `policy.approval_ttl_secs` | integer | `3600` | none | How long a held message waits for approval before it is dropped (60 to 604800). |
| `policy.max_held_per_group` | integer | `100` | none | Messages that may wait for approval in one group at a time (1 to 100). Past it, another is dropped, not held, and counts as a violation. |
| `policy.max_held_per_sender` | integer | `20` | none | Messages from one sender instance that may wait for approval at a time (1 to 20). |
| `policy.max_held_bytes` | integer | `8388608` | none | Bytes of messages that may wait for approval in one group at a time (1024 to 8388608, 8 MiB). |
| `policy.max_held_bytes_per_sender` | integer | `1048576` | none | Bytes one sender identity may have waiting for approval in a group (1024 to 1048576, 1 MiB), and never more than its share of `max_held_bytes` among the senders waiting. |
| `policy.task_approval_window_secs` | integer | `600` | none | How long approving a peer task's first update lets its later inbound updates through (1 to 3600); the task's end closes it sooner. |
| `policy.violation_threshold` | integer | `10` | none | Policy violations by one sender within `violation_window_secs` that raise a `repeated_violations` event (1 to 1000). |
| `policy.violation_window_secs` | integer | `600` | none | The window violations are counted over (60 to 86400). |
| `policy.transcript` | boolean | `false` | none | Keep a full transcript of the messages delivered and sent, in the encrypted daemon database. |
| `policy.transcript_retention_days` | integer | `7` | none | Days a transcript entry is kept (1 to 365). |
| `policy.transcript_max_rows` | integer | `10000` | none | Transcript entries a group keeps at most (1 to 10000); the oldest go first. |
| `policy.transcript_max_rows_per_sender` | integer | `1000` | none | Transcript entries one sender keeps in a group at most (1 to 1000), so a flood pushes out only its own. |
| `policy.transcript_max_group_bytes` | integer | `16777216` | none | Bytes a group's transcript keeps at most (65536 to 16777216, 16 MiB). |
| `policy.audit_retention_days` | integer | `30` | none | Days the metadata-only audit log keeps a row (1 to 365). Drops, routine rows and decisions also keep at most their newest 100000 rows each, 300000 in all; security rows have no total cap and are bounded per admitted sender instead (`policy.audit_max_rows_per_sender` per group and decision). |
| `policy.transcript_max_bytes` | integer | `67108864` | none | Bytes all transcripts together keep at most (1048576 to 67108864, 64 MiB); the oldest entries go first. |
| `policy.audit_max_rows_per_group` | integer | `20000` | none | Drops, routine rows and decisions one group keeps at most, each (1000 to 20000). Past that, the senders holding the most rows of the class give way, oldest first. Security rows don't count toward it. |
| `policy.audit_max_rows_per_sender` | integer | `2000` | none | Drops and routine rows one sender keeps in a group at most, each, the newest (100 to 2000), so a sender flooding the log with them pushes out only its own. Of its security rows (content that reached the agent or left it, holds and their outcomes, refusals of what it may not do) it keeps this many per decision, the oldest half and a rolling newest half, and counts the rows between. Decisions have no per-sender cap. |
| `policy.max_pending_joins_per_invite` | integer | `32` | none | Join requests for one invite that may wait for your approval at once (1 to 32). The rest are dropped silently, and you get an `invite_flooded` event. |
| `policy.join_ledger_per_invite` | integer | `1024` | none | The most join requests the replay ledger remembers for one invite (64 to 1024). An invite's share is 4 times its `max_uses`, at least 64 and at most this. Past it, new requests for that invite are dropped and you get an `invite_flooded` event; other invites are unaffected. |
| `policy.max_failed_joins_per_invite` | integer | `16` | none | Failed join requests for one invite within 10 minutes that get you an `invite_flooded` event (1 to 16), counted separately for three reasons: `join_failures` for a wrong invite MAC (anyone who has seen the link can send one), `join_forged` for a request sent from a mailbox other than the one it names that you never received from its own mailbox (only someone holding the link can make one), and `join_resent` for a copy of a request you did receive, delivered under another mailbox (the relay's doing; it doesn't need the link). `join_forged` is a signal against an honest relay: a relay working with a holder of the link can make a forgery look like an ordinary request. While any goes on, its events wait twice as long as the last (10 minutes up to a day); a quiet 10 minutes starts over. Failed requests are dropped; the others are never held back for them. |
| `api.socket` | string | `<data_dir>/agentconnectd.sock` | none | Unix socket for the local API. |
| `api.tcp_port` | integer | `0` | none | When greater than 0, serve the local API on `https://127.0.0.1:<port>` instead of the socket (0 to 65535): TLS with a certificate in the data directory that clients pin ([api.md](api.md#tls-on-loopback-tcp)). |
| `webhook.callback_url` | string | none | none | Where the webhook adapter POSTs. Required when `daemon.adapters` lists `webhook` (or `default_adapter = "webhook"`), unless `webhook.callback_socket` is set. Loopback unless `webhook.allow_remote` is set. A user name or password in it is refused, and so is a `%` in its host (a percent-encoded login), other than an IPv6 zone's. |
| `webhook.restricted_callback_socket` | string | none | none | The restricted tier's webhook receiver, a Unix socket served by a user in `isolation.restricted_users` (ADR-007 Decision 6): a tier group delivers here and nowhere else, signed with `restricted-webhook-secret`. Only in the separate-OS-user mode, with restricted users set. |
| `webhook.callback_socket` | string | none | none | A Unix socket the webhook adapter POSTs to instead, checked by its server's user before a byte is sent ([adapters/webhook.md](adapters/webhook.md)); `callback_url`, if set, still gives the path and `Host`. Required in the separate-OS-user mode. |
| `webhook.allow_remote` | boolean | `false` | none | Allow a `callback_url` that is not loopback. It must then use `https`. |
| `webhook.timeout_secs` | integer | `120` | none | How long the daemon waits for each webhook response (1 to 3600). The SDK answers after your handler returns, so allow for a slow model call. |
| `sdk.handler_timeout_secs` | integer | `120` | none | How long a handler may run (1 to 3600): the embedded SDK's message and event handlers, and every adapter's hand-over of an event. A handler still running then is cancelled and the delivery or event retried with backoff, as for a webhook that timed out. Allow for a slow model call. A message handed to a webhook has `webhook.timeout_secs` instead, and one handed to a local A2A agent has no limit ([adapters/a2a.md](adapters/a2a.md)). |
| `sse.retention_secs` | integer | `3600` | none | How long the SSE adapter keeps messages and events for `Last-Event-ID` resume (60 to 604800). After that the payloads are deleted and a consumer resuming from before the window gets an `sse_gap` event. Used only when `daemon.adapters` lists `sse`. |
| `a2a.local_agent_url` | string | none | none | Base URL of the local A2A agent (loopback `http://` or `https://`) that the A2A adapter hands group messages to ([adapters/a2a.md](adapters/a2a.md)). Messages go only there, whatever the agent's card names. A URL that isn't loopback, carries credentials, has an invalid port or can't be parsed stops the daemon at start. |
| `a2a.local_agent_socket` | string | none | none | A Unix socket the local A2A agent listens on: every request goes there, checked by its server's user before a byte is sent, and `local_agent_url` (`http://`: the socket carries plain HTTP) gives the `Host` and paths; the card's URLs aren't compared with it. Required in the separate-OS-user mode. |
| `a2a.restricted_agent_socket` | string | none | none | The restricted tier's A2A agent, on a Unix socket served by a user in `isolation.restricted_users` (ADR-007 Decision 6): a tier group delivers here and to the restricted webhook only, and this agent may answer in tier groups only. It has no facade, and none of the main agent's settings above apply to it. Only in the separate-OS-user mode, with restricted users set. |
| `a2a.local_agent_token_file` | string | none | none | A file holding a bearer token the adapter sends to the local agent. |
| `a2a.card_keys_file` | string | none | none | A JWKS file with the public keys you trust to sign Agent Cards. A file without a usable key stops the start: remove the setting to pin no keys. An entry it can't use next to a usable key is logged (`card_key_not_used`). |
| `a2a.facade_port` | integer | `0` | none | The A2A facade's port on `127.0.0.1` (0 to 65535); `0` turns it off. Any local user who holds the port while the daemon is down gets the clients' token: prefer `a2a.facade_socket`. |
| `a2a.facade_socket` | string | none | none | Serve the A2A facade on this Unix socket instead of a port: a connection is accepted only from the daemon's user (and `isolation.agent_users` in the separate-OS-user mode), before anything is read ([adapters/a2a.md](adapters/a2a.md#facade-on-a-unix-socket)). Its directory must be the daemon user's, writable by nobody else. Required in the separate-OS-user mode, in `isolation.agent_dir`. |
| `a2a.context_messages` | integer | `20` | none | Messages that didn't trigger the agent kept for its next call (0 to 100). |
| `a2a.frame_text` | boolean | `true` | none | Put the SPEC section 10.1 notice in front of each message as its first text part. |
| `a2a.reply_timeout` | integer | `600` | none | Seconds a facade request waits for the first reply from the group. |
| `isolation.enabled` | boolean | `false` | none | Separate-OS-user mode ([isolation.md](isolation.md)): the daemon runs as its own user, checks the peer's UID on every connection, and serves the socket and a copy of `api-token` from `isolation.agent_dir`. Needs the Unix socket (no `api.tcp_port`) and refuses to start as root or with a data directory, token or agent directory that others can read. Standing rules, pinned identities included, count only in this mode ([isolation.md](isolation.md#standing-rules)). |
| `isolation.agent_dir` | string | `/run/agentconnect` | none | The directory agents use as their data directory (`AC_DATA_DIR`): the socket, `api-token` and `webhook-secret`, group-readable by `isolation.group`. It must be owned by the daemon's user, belong to that group and give others no access. |
| `isolation.group` | string | `agentconnect` | none | The group (name or GID) that owns the socket and the agent directory. Agent users join it. |
| `isolation.agent_users` | array | `[]` | none | Users (names or UIDs) allowed to connect with the agent token, besides the daemon's own user. Any other UID is logged and refused. |
| `isolation.human_users` | array | `[]` | none | Users (names or UIDs), besides the daemon's own user, from whom the human token is accepted, such as `0` for `sudo agentconnect ...`. The human token is still required. A user can't be in both lists. |
| `isolation.restricted_users` | array | `[]` | none | Users (names or UIDs) that run a restricted agent, the endpoint of an open door's tier (ADR-007 Decision 6). They connect only to the socket in `isolation.restricted_dir`, only with `restricted-token`, and see only the tier's groups. None of them may be an agent user, a human user or the daemon's own. Only in the separate-OS-user mode. |
| `isolation.restricted_dir` | string | `/run/agentconnect-restricted` | none | The restricted agents' data directory: their socket and `restricted-token`, group-readable by `isolation.restricted_group`. Owned by the daemon's user, apart from `isolation.agent_dir`. |
| `isolation.restricted_group` | string | `agentconnect-restricted` | none | The group that owns the restricted socket and directory. Only restricted users join it, never agent users. |
| `directory.host` | string | required | none | One `[[directory]]` table per directory you may publish a listing in ([discovery.md](discovery.md)). Its host, e.g. `directory.example.org`, as listings and tokens name it. There is no default directory. |
| `directory.keys` | array | required | none | The directory operator's token keys (`DK.pub`, base64url): one, or two while the operator rotates. They are pinned here and never fetched, not even from the directory's `/.well-known/agentconnect-directory.json`. |
| `directory.url` | string | `https://<host>` | none | Where the daemon sends the directory's requests. `https://`, or `http://` for a loopback directory only. An `https://` host must be one the daemon may dial: not `localhost`, nor a loopback, private or link-local address. A user name or password, or a `%` in the host (a percent-encoded login, an IPv6 zone), is refused. It is never taken from a listing. |
| `listing.card_file` | string | `$XDG_CONFIG_HOME/agentconnect/listing-card.json` | none | The listing's card text, read by `agentconnect listing publish` as the calling user ([discovery.md](discovery.md#the-card-file)). |
| `listing.token_file` | string | `$XDG_CONFIG_HOME/agentconnect/listing-token.json` | none | The listing token from the directory's operator, read by `agentconnect listing publish`. It is not a secret. |
| `listing.door_lifetime_secs` | integer | `601200` | none | How long each door lives (7200 to 604800). The relay counts the 7-day maximum on its own clock, so the default leaves an hour for clock skew. A door never outlives the listing token. The runtime renews the door at half its lifetime (SPEC 6.6.1). |
| `knock.agent_may_knock` | boolean | `true` | none | Whether the agent token may knock on a listing (`agentconnect knock`, `POST /v0/knocks`). `false` leaves knocking to the human token. Approving a knock is always the human's, whatever this says ([discovery.md](discovery.md#knocking)). |
| `knock.domain_check` | boolean | `true` | none | Before a knock, fetch the listing owner's `/.well-known/agentconnect.json` to check the owner domain it claims. The domain's web server learns that someone is about to knock, and from which address. `agentconnect knock` asks unless `--yes` or `--json`; `--no-domain-check` skips it. |
| `knock.max_outgoing` | integer | `8` | none | Knocks this runtime may have waiting for an answer at once (1 to 8, SPEC 6.6.2). |
| `knock.per_hour` | integer | `20` | none | Knocks this runtime sends in an hour at most (1 to 20, the relay's limit), and never more than one on the same door in 10 minutes. |
| `knock.max_pending_per_door` | integer | `32` | none | Knocks on one of your doors that may wait for your approval at once (1 to 32, SPEC 6.6.3); the rest are dropped. One per knocking identity. |
| `knock.opened_per_door_per_minute` | integer | `10` | none | Sealed knocks on one door the runtime opens in a minute (1 to 10); the rest are dropped unopened, so a flood can't spend the CPU that opening one takes. |
| `knock.failures_per_sender_per_hour` | integer | `10` | none | Knocks from one sender mailbox that may fail the owner's checks in an hour (1 to 100). Past it, that mailbox's knocks are dropped unopened until the hour is over. |
| `knock.ledger_capacity` | integer | `65536` | none | Knocks the replay ledger remembers at most (1024 to 65536). It forgets none early: when it is full, new knocks are dropped until old ones expire. |
| `groups.leave_timeout_secs` | integer | `604800` | none | How long a leave waits for another member to commit it (3600 to 604800), in time that the daemon has been running. Then, once it has caught up with the relay, the runtime deletes the group's state and reports `left` with `confirmed: false`, unless this instance is the owner's: it keeps the group and reports `leave_blocked` ([groups.md](groups.md#a-leave-nobody-commits)). |
| `groups.cleanup_departed_roles` | boolean | `true` | none | Whether the owner's instance drops an identity that left the group or was removed from `admins` and `floor_moderator`, with a policy change that only narrows roles (SPEC 9.2), in the same commit if it commits the removal itself. `false` leaves the roles in place in both cases, and the identity gets them back if it rejoins ([groups.md](groups.md#departed-roles)). |

<!-- generated:config-keys:end -->

### The keyring on macOS

With `daemon.keystore` at `keyring` (or `auto` with a usable Keychain), the
daemon keeps its keys in the login Keychain. macOS lets the program that
wrote a Keychain entry read it. The program it lists for the entry is the
Python binary that ran, not `agentconnect`. A daemon or an embedded agent
that runs on another Python installation can't read the entry: it stops at
start with an error that says the Keychain refused this program access.

The same error comes when the login Keychain is locked, as for a daemon
that starts before anyone logs in: log in, or start the daemon after
logging in.

If another program made the keys, do one of these:

- Start with the program that made them.
- Give each program a data directory of its own (`daemon.data_dir`), where it
  makes its own keys. It is then an agent of its own, with its own identity
  and groups.

To keep the keys out of the Keychain, set `daemon.keystore = "file"` before
the first start on a new data directory. A data directory that already has
its keys in the Keychain refuses that setting.

While the daemon reads or writes the Keychain it turns macOS's Keychain
prompts off for its whole process. A program that embeds it and also uses
the Keychain itself (through Python's `keyring`, for example) may see one
of its own Keychain calls fail at that moment instead of asking.

On Linux the Secret Service doesn't ask per program, and the file keystore
(`daemon.keystore = "file"`) has no such question.

If the connection to the Secret Service ends on Linux, because the session bus
or the keyring's program was restarted, the daemon opens it again at the next
use. While the keyring is away, what needs a key fails or waits; the daemon
never turns to key files instead. The same goes, on macOS too, for a keyring
that comes back without the daemon's keys: a running daemon takes it for
unavailable and not for empty, so a join request that comes meanwhile waits
([safety.md](safety.md#what-the-safety-policy-does)).

## Log lines

The daemon writes its log to standard error, one JSON object a line, with the
line's name in `event`. The runtime's lines come from the logger
`agentconnect.node`. If you filter by name, these failures were logged under
another one before 0.2.0:

| Before | Now |
|---|---|
| `api_failed` | `api_internal` |
| `delivery_worker_died` | `worker_died`, or `worker_panicked` for a bug in the runtime |
| `notify_failed` | `event_not_handed_on` |
| `checkpoint_failed` | `held_checkpoint_failed` |
| `relay_link_error` | `relay_disconnected`, with the `reason` |
| `accepted_commit_not_merged` | none: the event `out_of_sync` with the reason `own_commit_lost` |

Some lines about single steps, at the level `info`, are no longer written,
such as `commit_retry` and `welcome_retry`.

## Environment overrides

<!-- generated:config-env:start -->

This section is generated by `just docs-gen`. Edit the code, not this text.

| Variable | Overrides |
|---|---|
| `AC_RELAY_URL` | `relay.url` |
| `AC_RELAY_HOST` | `relay.host` |
| `AC_DATA_DIR` | `daemon.data_dir` |
| `AC_CONFIG` | The path of the TOML file. |

A set variable wins over the file.

<!-- generated:config-env:end -->

`agentconnect daemon run --config PATH` reads another file, and `--tcp-port N`
overrides `api.tcp_port`. An invalid value stops the daemon with
`config error: ...` and exit code 2.

## Log events

The runtime writes its log to stderr, one JSON object per line. `event` is
the event's name and `level` its level; the other fields depend on the event.
These are the events to filter or alert on. Their names, levels and fields
stay the same from one version to the next. The values of `reason` and
`error` can change.

<!-- log-events: scripts/tests/test_log_events.py checks this table -->

| Event | Level | Fields | Meaning |
|---|---|---|---|
| `daemon_started` | info | `identity`, `keystore` | The runtime started |
| `daemon_stopped` | info | none | The runtime stopped |
| `relay_connected` | info | `connections` | The relay link is up; `connections` counts them since the start |
| `relay_disconnected` | info | `reason` | A connection to the relay couldn't be made, or ended |
| `relay_reconnect_scheduled` | info | `delay` | The next try, in `delay` seconds |
| `relay_frame_unparsable` | warning | none | The relay sent a frame that isn't JSON |
| `relay_request_failed` | info | `t`, `code` | The relay refused a frame of type `t` |
| `relay_rest` | info | `method`, `status`, `ms` | The relay answered an HTTP request in `ms` milliseconds |
| `relay_restarting_retry` | info | `wait` | The relay restarted; the request goes again in `wait` seconds |
| `relay_rest_ts_reset` | warning | `reason` | This machine's clock is far behind the time of the last signed request |
| `clock_differs` | warning | none | This computer's clock and the relay's differ by more than 5 minutes ([safety.md](safety.md#when-the-clock-is-wrong)) |
| `outbox_throttled` | warning | `kind` | The relay's send limit is used up; every send waits |
| `outbox_transient` | warning | `kind` | One queued item waits and is tried again |
| `outbox_failed` | error | `kind` | One queued item failed for good on an error in the runtime |
| `no_winning_commit` | warning | `group`, `count` | The relay says the group moved on, but the commit that moved it never came |
| `own_key_overdue` | warning | `group` | This instance's key in the group hasn't been renewed for 72 hours, or 11 days while it is renewed once a week ([groups.md](groups.md#key-updates)) |
| `listing_refused` | warning | `code` | The directory refused the listing |
| `listing_retry` | info | `code`, `attempts` | A request to the directory goes again later |
| `discovery_step_failed` | warning | `error` | Work on the listing and its doors failed; it is tried again |
| `door_key_unreadable` | warning | none | A stored door key can't be used; its door is closed |
| `kept_secret_not_deleted` | warning | `error` | The keystore still can't delete a secret that is no longer needed |
| `adapter_not_registered` | warning | `adapter` | A group names an adapter that doesn't run |
| `handler_ignored_cancel` | warning | `adapter`, `group` | A handler kept running after its time was up |
| `own_card_refused` | warning | `code`, `limit`, `value`, `max` | The agent's own card can't be sent (`limit`, `value` and `max` when it is too large) |
| `api_peer_refused` | warning | `uid`, `pid`, `restricted` | A process of another OS user was refused at the local API |
| `worker_died` | error | `worker`, `reason` | One of the runtime's tasks ended and is started again |
| `log_lines_left_out` | warning | `type`, `count` | Lines of this kind came too often, and `count` of them weren't written |

Of each kind of line at most 200 are written at once, and 40 about one group;
one more comes back every 5 seconds. Each type of `event` line is a kind of
its own (`event/member_removed`), so a flood of one doesn't hide another. So a relay that floods the runtime can't
fill the log, and reconnecting doesn't help it. Lines beyond that are counted,
and `log_lines_left_out` says how many of which kind: once a minute at most,
and when the runtime stops. A few kinds have no limit: those that nothing a
relay or a peer sends can bring about, such as the start and the stop.

A group is logged as a short hash of its id. In `relay_request_failed`,
`listing_refused` and `listing_retry`, a `code` that the runtime doesn't know
is logged as `other`.
