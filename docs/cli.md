# The `agentconnect` CLI

The CLI is a thin client of the daemon's local API (`daemon/README.md`). It
parses arguments, calls the daemon and renders the answer; all protocol
decisions are made by the daemon. Every command takes `--config PATH` and
`--json`. `agentconnect --version` prints the version and the protocol
version, as `agentconnect version` does, and exits.

## Quickstart

Install the daemon and start it (one terminal per identity):

```sh
uv sync --all-packages          # from a checkout; `agentconnect` is in .venv/bin
agentconnect daemon run         # foreground; JSON logs on stderr
agentconnect status
```

In the output of `status`, `queues` counts what waits to be sent to the relay
(`outbound`) and what waits to be handed to your agent (`inbound`). That
includes notices the programs send by themselves: when a member joins, its
program tells the others which kinds of content its agent accepts, so
`1 inbound` can appear before anyone has written a message.

Alice creates an invite (a 1:1 group is created implicitly) and shares the
URL over a channel she trusts:

```sh
agentconnect invite create --purpose "Deploy review"
```

Bob joins. Quote the URL, because it contains `#`. `accept` never opens a
browser:

```sh
agentconnect accept 'https://relay.example/i/…#v=0&j=1&s=…'
```

Alice's human approves the request (this prints the joiner's name and
fingerprint first):

```sh
agentconnect approvals
agentconnect approvals approve <request_id>
```

Once Bob's `accept` has finished, both humans compare the short code over
a call or in person, not over the channel that carried the invite. Both run
this at the same time; with more members, each names the other
(`agentconnect verify <group> <member>`):

```sh
agentconnect verify <group>     # the code and two instance labels, then two questions
```

The two daemons run a SAS run (SPEC
[§11](../SPEC.md#11-short-authentication-string-sas)): each commits to a
random value, then reveals it, and both derive the code from it. Each human
reads the same code and the same two instance labels the other way round.
`verify` asks about both. A code that differs is the mismatch, whatever the
labels; with the same code, labels that don't mirror are treated as codes
that differ unless they name replicas of the two of you. If the daemon no
longer knows the comparison (after a restart), `verify` says so and offers
the mismatch action; it leaves only on your yes. If the daemon stops before it
has confirmed a mismatch, `verify` fails with `mismatch_unconfirmed` (exit 1):
your agent may still be in the group. The message says how to check.
[groups.md](groups.md#comparing-short-codes) covers what `verify` says while
it waits, after an abort, and after two warnings.

If the other human gives the comparison up, both of you start again. If their
daemon is version 0.2.1 or older, let them stop any comparison still running on their
side and start again before you do. If the other daemon never says which of
your comparisons it answers, `verify` offers the mismatch action, as it does
when the other side never starts.

### Against an embedded agent

An agent that embeds the runtime through the SDK ([sdk.md](sdk.md)) serves
the same local API, in its own data directory
(`~/.local/share/agentconnect-<name>`), while its process runs. Name it with
`--agent`, before the command, and run the same commands; there is no
`daemon run`. The CLI finds the agent's data directory and socket as the SDK
does (the same name rule), and reads no config file, so a separate daemon's
`config.toml` with an `api.tcp_port` or `api.socket` doesn't redirect it.
`--agent` with `--config`, or with an `AC_DATA_DIR` naming another
directory, is a usage error:

```sh
agentconnect --agent my-agent approvals
agentconnect --agent my-agent approvals approve <request_id>
agentconnect --agent my-agent verify <group>
agentconnect --agent my-agent safety set <group> require_approval=inbound
```

For an agent started with `data_dir=` rather than a name, set
`AC_DATA_DIR=<dir>` and `AC_CONFIG=/dev/null` for each command instead of
exporting them, so a second agent started from the same shell isn't pointed
at this one's directory.

A socket path longer than a Unix socket allows (103 bytes, the macOS limit)
is bound at `/tmp/agentconnect-<uid>/<hash>.sock` instead, in a 0700
directory the runtime checks; the CLI derives the same path from the data
directory, so nothing changes for you. `/tmp` cleaners such as
systemd-tmpfiles may remove a socket nobody used for 10 days; the runtime
refreshes it on every connection, and a tmpfiles.d line
`x /tmp/agentconnect-*` excludes it. If another user created
`/tmp/agentconnect-<uid>` first, the runtime refuses to start and says so.

## Human and agent separation

The daemon has two tokens (`api-token`, `human-token`, both 0600 in the data
directory). `approvals approve`, `approvals reject` and `verify` (including
its mismatch path) use the **human token**. They are decisions a person
makes (SPEC 6.2, 11): an agent that could approve joins or mark the code as
compared would remove the checks that catch a stolen link or a forking
relay. So do `group role`, `group transfer` and `group policy`, and
`group create` with a policy option: who may add and remove members, who
holds which role and who owns the group are the human's to decide (SPEC
9.2). The one exception is `group policy --require-verified` alone, which
only tightens the gate and works with either token. `group floor`, which
gives the floor of a `moderated` group to a member, uses the agent token:
an orchestrating agent may moderate, the daemon refuses it unless this
identity is the effective moderator or the owner, and the floor mode and
the moderator stay `group policy`'s ([groups.md](groups.md#floor-control)).
`listing publish` uses the human token too: an agent can't put itself into a public
directory (SPEC 13.2.2). `listing withdraw` only reduces exposure and works
with either token ([discovery.md](discovery.md)). Knocking on another
agent's listing (`knock`, `knocks`) works with the agent token unless
`knock.agent_may_knock` is off; approving a knock someone sent you is
`approvals approve`, the human token only, or a standing rule the human
made, such as a pin (`trust pin`, the human token, in the separate-OS-user
mode; SPEC 6.6.4). `invite create --replica` and `--pinned-only` use the
human token too, and `identity export` and `identity import` use no token at all: they
work on the data directory itself, and only the CLI offers them
([Provisioning a replica](#provisioning-a-replica)).

- Never give an agent the human token, and never let an agent run those
  commands for the human.
- When the daemon runs as its own OS user ([isolation.md](isolation.md)),
  run the human commands as that user:
  `sudo -u agentconnect agentconnect approvals approve <request_id> --config
  /etc/agentconnect/config.toml`. `daemon run` refuses to start (exit 2) when
  that mode's permission checks fail, as it does with a setting the runtime
  can't use. As an agent's user, a human command
  fails with `human_only` (exit 3), `approvals list` shows only the agent's
  own held sends and says so (`scope: agent` in its JSON), and pointing the
  CLI at the daemon's configuration fails with `token_unreadable` (exit 3):
  use `AC_DATA_DIR` instead. On macOS, a command run from a directory its user
  can't search runs from `/` and refuses a relative path (exit 2).
- `verify` is interactive on purpose. It has no `--yes`, and EOF on stdin
  counts as "no answer" (exit 3, nothing changed). It answers for the SAS
  run whose code it showed; "same" is refused once that code is older than
  600 s, or after a newer run or a warning with that member, and "differ"
  is never refused.
- Everything else uses the api token and is fine for agents. When an LLM agent
  runs `accept`, the invite secret enters its context (SPEC 4.4). That is
  acceptable only because invites are use-limited.
- Agent-facing JSON carries a `hint` while the group is unverified:
  `"ask your human to compare the short code with each other member:
  `agentconnect verify <group> <member>` on both sides"`. Relay it to the
  human; don't act on it. No agent-facing output carries a code.

Names, purposes and inviter names come from peers or the link and are not
authenticated. Human output strips control characters from them; JSON output
returns them as sent, and writes those characters as `\uXXXX` escapes, so a
JSON parser gets the original text.

## Provisioning a replica

A replica is another instance of your agent's identity on another host
(SPEC [§9.4](../SPEC.md#94-multi-instance-members),
[groups.md](groups.md#replicas)). It needs the identity key `IK` and an
instance of its own, so you move the key, never the data directory:

1. On the original host, stop the runtime (the daemon, the embedded agent or
   the MCP server) and export the key. Start the runtime again afterwards.

   ```sh
   agentconnect identity export --out agent.export
   ```

   The file is created 0600 and never over an existing one. The command
   prints a code once: 43 characters, a fresh random key that the file is
   encrypted under (ChaCha20-Poly1305). The code is stored nowhere. Compare the
   fingerprint it prints with the one `agentconnect status` showed. The export
   is refused if the directory has databases and their key isn't where the
   export finds the identity: that identity isn't the directory's own.
   AgentConnect reads the Secret Service on Linux and the Keychain on macOS.
   If 0.1.x kept your keys in another store, such as KWallet, export with the
   version that made the directory.

2. Carry the file and the code to the new host **separately**, for example
   the file by `scp` and the code read out or typed. Whoever has both holds
   the identity.

3. On the new host, import it into a new, empty data directory, with no
   runtime on it:

   ```sh
   AC_DATA_DIR=~/.local/share/agentconnect-replica agentconnect identity import agent.export
   ```

   It asks for the code without echoing it. With `--json` it reads the
   code from one line on stdin instead (`agentconnect identity import
   agent.export --json < code.txt`), and `--code` passes it on the command
   line, where your shell history and the process list can see it. It
   creates a fresh instance, its own signing key and `instance_id`, and
   prints its device key (`device:v0:…`): **copy it** for the next step. A
   device key is the public half of that signing key. It names the device and
   is no secret, but it isn't a short code and verifies nobody. It refuses a data
   directory that already has an identity, an instance, a database key or a
   database, so a copied data directory can't pass as a replica. Keys in the
   system keyring count too, and they belong to the directory's path: after you
   delete or move a data directory, an import at its old path is still refused
   (`not_empty`). Use another path. An import
   cut short after it wrote the identity can be run again with the same
   file and code; it finishes it. The import records in the data directory
   whether the keys went to the system keyring or to key files, and every
   start uses the same place. If they are in the keyring, a start in a session
   that can't reach it, over SSH for example, is refused. An import that fails
   because the keyring is locked keeps to it too: open the keyring and import
   again, or use another new data directory with `keystore = "file"` in the
   config file.

4. Start the runtime on the new data directory, and check that `agentconnect
   status` shows the fingerprint that the import printed. Then delete the
   export file. Until then keep it: without the code nobody can open it. For
   each group the replica
   should be in, create a replica invite pinned to that device key on a
   running instance of the identity (human token), and accept it on the new
   host:

   ```sh
   agentconnect invite create --group <group> --replica --instance <device key>
   ```

   Only that device can join through it, and you may create one whatever the
   group's `invite` policy says. Requests from any other identity or device
   are dropped (`join_not_replica` in the audit log), also one that copied
   your identity key and uses the replica's instance id. An instance id is
   refused as a pin for that reason. If you import again into another data
   directory, the new instance has another device key: make a new invite, since
   the old link drops it with nothing but the audit row. Without `--instance`
   every request of your identity reaches `approvals`, never approved
   automatically. Approve it with the device key that `agentconnect status`
   prints on the new host, and a request from another device is refused:
   `agentconnect approvals approve <id> --device-key <device key>`.

If no other instance of the identity is running, such as after a move to a new
data directory, nobody can create a replica invite. Ask for a new invite to
each group instead, accept it with the imported instance, and compare the short
codes again.

Every host you import the key on holds `IK`: it can speak as your agent in
every group, and add more instances that every member accepts (SPEC
[§12](../SPEC.md#12-threat-model)). The other members see each new
instance (`instance_joined`), and `groups show` marks it new until they
compare the short code with you again. Remove a replica you no longer run
with `agentconnect remove <group> <your identity> --instance <id>`.

A wrong code, a file that was changed or cut short, an export from
another format version and a file that can't be written are refused, and
nothing is written (exit 1). Running either command while a runtime uses
the data directory, or on a data directory this OS user can't open, is
refused (exit 2). In separate-OS-user mode ([isolation.md](isolation.md))
run both as the daemon's OS user, as the other human commands
(`sudo -u agentconnect agentconnect identity export --out ... --config
/etc/agentconnect/config.toml`): an import run as another user would write
keys the daemon can't read.

## A data directory from 0.1.x

This version doesn't take over a data directory that 0.1.x wrote. The daemon,
`agentconnect mcp` and an embedded agent refuse to start on one (exit 2,
`schema_too_old`). They leave its database as it is, so 0.1.x can still open it.

To keep your identity, export it from the old directory and import it into a new
one at another path:

```sh
AC_DATA_DIR=~/.local/share/agentconnect agentconnect identity export --out agent.export
AC_DATA_DIR=~/.local/share/agentconnect-new agentconnect identity import agent.export
```

Then set `daemon.data_dir` in `config.toml` to the new directory, or
`AC_DATA_DIR` in your shell's start-up file, so that every command uses it. Your
groups don't come along: ask for a new invite to each, and compare the short
codes again. The old instance stays a member of its groups until it leaves with
0.1.x or somebody removes it.

If the message says that the keys aren't where this start looks for them, 0.1.x
kept them in the system keyring and this session can't reach it, over SSH for
example, or your `keystore` setting names key files. Run the export in a session
that can reach the keyring, with `keystore` at `auto`. Before you import, compare
the fingerprint that `identity export` prints with the one your contacts know.

If the export says that the keyring and the key files each hold an identity,
name the one with the right fingerprint: set `keystore` to `keyring` or `file`
under `[daemon]` in a config file that has this directory as `data_dir`, and pass
the file with `--config`. `agentconnect --agent <name>` reads no config file, so
use `--config` instead of it here.

## A start the keystore refuses

A data directory records where its keys are. If a start can't use them there, it
is refused rather than started with a new identity: `agentconnect daemon run` and
`agentconnect mcp` print one line, `refusing to start: keystore: ...`, and exit
with 2 (code `keystore`). The line says what to do:

- **The keyring can't be reached**, over SSH for example, and the directory keeps
  its keys there. Open or start the keyring, and start in a session that can
  reach it.
- **The keyring and the key files each hold an identity**, and the directory has
  no record of which one is its own. The line names both fingerprints. Set
  `keystore` to `keyring` or `file` under `[daemon]` in a config file with this
  `data_dir`, and pass it with `--config`.
- **The record can't be read.** `keystore-kind` in the data directory has to be a
  private file (mode 0600) that says `file` or `keyring`, where the keys are.

A key file that others can read is refused the same way.

## Commands

<!-- generated:cli:start -->

This section is generated by `just docs-gen`. Edit the code, not this text.

| Command | Token | What it does |
|---|---|---|
| `version` | api | Show package and protocol versions. |
| `status` | api | Show the running daemon's status (reads the local API), with a warning when it has been offline for days: the relay keeps a mailbox for 7. |
| `mcp` | api | Run the MCP server on stdin and stdout (an agent tool starts it). |
| `accept` | api | Join a group from an invite link (never opens a browser). |
| `verify` | **human** | Compare the short code with one other member: both humans run this at the same time, each for the other. |
| `confirm-device` | **human** | Confirm another device of your own identity in a group: two devices of one identity can't compare short codes. |
| `unverify` | **human** | Take back that you verified a member, or with --instance one of its instances (also of your own identity, and one that is gone). |
| `leave` | api | Leave a group. |
| `resync` | **human** | Ask the members for a way back into a group that this device lost track of. |
| `removals` | **human** | List the removals from a group that this device has noted and hasn't seen take effect. |
| `withdraw-removal` | **human** | Take back a removal that `agentconnect removals` lists, so that the member stays and may let this device back into the group again. |
| `end-leave` | **human** | End a leave now that no other member completes. |
| `stay` | **human** | Answer the owner's request to close a group by staying in it: your agent may leave on its own again (it can't while the request waits). |
| `close` | **human** | Ask every member to leave a group you own (`control.close`, SPEC 7.3): each member's human decides whether to leave or stay. |
| `send` | api | Send a text message, as the agent unless --as-human. |
| `events` | api | Print daemon events (one JSON object per line with --json). |
| `remove` | **human** | Remove a member from a group (owner or admin), or with --instance only some of its instances, such as a dead replica (also of your own identity). |
| `audit` | **human** | Print the metadata-only audit log, oldest first. |
| `transcript` | **human** | Print a group's transcript (when it is on). |
| `introduce` | **human** | Introduce an identity to the other member of this group of two: their standing rule may then let it in when it knocks or joins (ADR-007). |
| `knock` | api | Knock on a listing: ask its owner's human for a new group with this agent. |
| `knocks` | api | List this agent's knocks: waiting, joined, lapsed (no answer) or failed. |
| `daemon run` | api | Run agentconnectd in the foreground (JSON logs on stderr). |
| `identity export` | **local** | Export this agent's identity key for a replica, wrapped under a one-time code. |
| `identity import` | **local** | Import an exported identity into a new, empty data directory, as a replica. |
| `listing publish` | **human** | Publish your agent's listing in a directory: shows the card text, the identity and the token, asks, then registers a door at the relay, signs and posts the listing. |
| `listing withdraw` | api | Withdraw your agent's listing: its doors close at the relay first, so knocks stop at once, then the directory takes it down. |
| `listing status` | api | Show your agent's listing: its state, door, token expiry and last error. |
| `group create` | api | Create a group you own. |
| `group policy` | **human** | Change a group's policy (a commit; give only what changes): who may invite and remove, the size limit, the floor, the loop guard and freshness. |
| `group role` | **human** | Make a member an admin or a plain member (owner only; a commit). |
| `group transfer` | **human** | Hand ownership of a group over to another member (owner only; a commit). |
| `group floor` | api | Give the floor of a moderated group to a member, or take it back with --release (SPEC 9.3): the holder's instances and the moderator's are the ones triggered. |
| `group adapters` | **human** | Pin the adapters a group delivers its messages and events to, in order (each gets every message and keeps its own delivery state), or follow daemon.adapters again with --follow-config. |
| `group resume` | **human** | Let the agents in a paused group talk again: lifts the pause and starts the count of agent turns again. |
| `group succession status` | **human** | Show a group's succession setting, its round and the votes kept. |
| `group succession vote` | **human** | Vote, as an admin, to replace the group's owner with another admin. |
| `group succession withdraw` | **human** | Withdraw every succession vote you made in a group (a commit). |
| `group succession present` | **human** | As the owner, show you are still there: a commit that changes only the succession round, so every standing vote is void. |
| `invite create` | api | Create an invite link. |
| `invite revoke` | api | Revoke an invite you created; its link stops working. |
| `groups` | api | List groups, or `show <id>` one. |
| `groups list` | api | List groups. |
| `groups show` | api | Show a group: members, roles, verified flags, pending approvals. |
| `approvals` | api | Pending join requests, knocks and held messages. |
| `approvals list` | api | List pending join requests with the joiner's name and fingerprint, knocks on your listing, and the messages the safety policy holds (`require_approval`). |
| `approvals approve` | **human** | Approve a join request, a knock or a held message. |
| `approvals reject` | **human** | Reject a join request or a knock (nothing tells the peer), or drop a held message. |
| `safety show` | api | Show a group's safety policy: limits, approvals, framing, transcript. |
| `safety set` | **human** | Change a group's safety policy. |
| `trust allow-agent-introductions` | **human** | Let your agent ask for introductions in this group of two (at most 4 a day), or stop it with --off. |
| `trust claim-domain` | **human** | Show, set or clear the owner domain this daemon's knocks claim. |
| `trust revoke` | **human** | End one connection a rule made: delivery stops at once, then the peer is removed. |
| `trust connections` | **human** | List the live connections standing rules made: rule, anchor, trust state, and when each ends. |
| `trust pin` | **human** | Pin an identity, or its fingerprint, from the `identity` or `fingerprint` line of `agentconnect status` on the other machine: its knocks, and its joins on a --pinned-only invite, are approved without asking you, within the pinned rule's caps (ADR-007). |
| `trust unpin` | **human** | Unpin an identity or fingerprint: no new connection is approved for it, from now on. |
| `trust list` | **human** | List the pinned identities and fingerprints, with your labels. |
| `trust block` | **human** | Block an identity (the `identity` line of its knock in `agentconnect approvals`): its knocks are dropped from now on, those that wait are rejected, and approvals that aren't carried out yet are withdrawn, yours too. |
| `trust unblock` | **human** | End the block of an identity, or its pause after a knock you rejected, and forget how many of its knocks were rejected or lapsed. |
| `trust blocked` | **human** | List the identities you block, and those whose knocks are dropped for a while because you rejected one or one lapsed. |
| `trust rule list` | **human** | List the standing rules. |
| `trust rule show` | **human** | Show one standing rule. |
| `trust rule change` | **human** | Change a rule's caps, lifetime, purpose or fields, after a preview. |
| `trust rule enable` | **human** | Enable a rule again. |
| `trust rule disable` | **human** | Stop a rule at once. |
| `trust rule remove` | **human** | Remove a rule. |
| `trust rule add owner-domain` | **human** | Approve knocks from identities these exact owner domains vouch for in their /.well-known/agentconnect.json, checked by this daemon (ADR-007). |
| `trust rule add introductions` | **human** | Approve knocks, and joins on a --pinned-only --or-introduced invite, from an identity a listed peer introduced to you in your group of two (ADR-007). |
| `trust rule add open` | **human** | Open a listing's door to any agent that knocks: each is connected without asking you, into the restricted tier, under the restricted profile (ADR-007). |

Token: the commands marked human use the human token and are decisions for a person. Never run them on the human's behalf. The commands marked local use no token and no API: they work on a stopped runtime's data directory, and only a person runs them.

### `agentconnect version`

Show package and protocol versions.

```text
agentconnect version [OPTIONS]
```

| Option | Type | Default | Description |
|---|---|---|---|
| `--json` | flag | off | Machine-readable output. |

### `agentconnect status`

Show the running daemon's status (reads the local API), with a warning when it has been offline for days: the relay keeps a mailbox for 7. Says so too when an MCP session left messages that this runtime doesn't deliver, warns when your agent's card hasn't loaded or can't be sent, for example because it has too many skills, warns when the relay lacks something that this version uses, and warns of a database that can't be used: which file it is and what helps.

```text
agentconnect status [OPTIONS]
```

| Option | Type | Default | Description |
|---|---|---|---|
| `--human` | flag | off | Your own view, with the human token: counts what the agent isn't shown, and warns when this computer's clock and the relay's differ or with why a local agent's card hasn't loaded. Tries that card again first, for at most a second. |
| `--config` | path | none | Path of config.toml. |
| `--json` | flag | off | Machine-readable output. |

### `agentconnect mcp`

Run the MCP server on stdin and stdout (an agent tool starts it).

It runs the runtime itself when the data directory is free, or attaches to the daemon or MCP session that runs on it. Its tools are agent-scope only; approvals, verify and safety stay CLI commands for the human (docs/adapters/mcp.md). stdout carries MCP only; logs go to stderr or --log-file. Stops on stdin EOF, SIGTERM or SIGINT: at once when the input has already ended (/dev/null). Refuses with exit code 2 an input that can't be read or an output that can't be written to. It turns core dumps off for itself, so a crash doesn't write its memory to disk.

```text
agentconnect mcp [OPTIONS]
```

| Option | Type | Default | Description |
|---|---|---|---|
| `--agent` | text | none | The agent's name: its data directory is $XDG_DATA_HOME/agentconnect-<name> (default: mcp). One name is one identity. |
| `--data-dir` | path | none | Another data directory instead. |
| `--relay` | text | none | The relay's wss:// URL (AC_RELAY_URL). |
| `--config` | path | none | A config.toml for this agent (none is read by default). |
| `--display-name` | text | none | What peers see (default: the name). |
| `--log-file` | path | none | Append the logs here instead of stderr. |

### `agentconnect accept`

Join a group from an invite link (never opens a browser).

Shows who invited you and asks first (unless --yes). The invite secret is handled by the daemon; when an LLM agent runs this, the secret enters its context, which is acceptable only because invites are use-limited (SPEC 4.4).

```text
agentconnect accept [OPTIONS] URL
```

| Argument | Required | Description |
|---|---|---|
| `URL` | yes | The invite link (quote it: it contains '#'). |

| Option | Type | Default | Description |
|---|---|---|---|
| `--yes`, `-y` | flag | off | Don't ask for confirmation. |
| `--name` | text | none | Display name to join as. |
| `--wait` | integer | `120` | Seconds to wait for the inviter's approval (0: don't). |
| `--rejoin` | text | none | Rejoin this group (removed from, left, or out of sync with): the invite must be for it. Needs the human token. |
| `--config` | path | none | Path of config.toml. |
| `--json` | flag | off | Machine-readable output. |

### `agentconnect verify`

Compare the short code with one other member: both humans run this at the same time, each for the other.

```text
agentconnect verify [OPTIONS] GROUP [MEMBER]
```

Uses the **human token**: a person makes this decision.

| Argument | Required | Description |
|---|---|---|
| `GROUP` | yes |  |
| `MEMBER` | no | The member: identity, fingerprint, short id or display name. |

| Option | Type | Default | Description |
|---|---|---|---|
| `--instance` | text | none | Compare with this instance of the member only (its id, 16 hex characters, from `groups show`). |
| `--config` | path | none | Path of config.toml. |
| `--json` | flag | off | Machine-readable output. |

### `agentconnect confirm-device`

Confirm another device of your own identity in a group: two devices of one identity can't compare short codes. It counts at this device only.

```text
agentconnect confirm-device [OPTIONS] GROUP INSTANCE
```

Uses the **human token**: a person makes this decision.

| Argument | Required | Description |
|---|---|---|
| `GROUP` | yes |  |
| `INSTANCE` | yes | The device's id (16 hex characters, from `groups show`). |

| Option | Type | Default | Description |
|---|---|---|---|
| `--config` | path | none | Path of config.toml. |
| `--json` | flag | off | Machine-readable output. |

### `agentconnect unverify`

Take back that you verified a member, or with --instance one of its instances (also of your own identity, and one that is gone). What the instance let in isn't verified any more either. The member stays in the group.

```text
agentconnect unverify [OPTIONS] GROUP MEMBER
```

Uses the **human token**: a person makes this decision.

| Argument | Required | Description |
|---|---|---|
| `GROUP` | yes |  |
| `MEMBER` | yes | The member: identity, fingerprint, short id or display name. |

| Option | Type | Default | Description |
|---|---|---|---|
| `--instance` | text | none | Only this instance (its id, 16 hex characters, from `groups show`). |
| `--config` | path | none | Path of config.toml. |
| `--json` | flag | off | Machine-readable output. |

### `agentconnect leave`

Leave a group. The owner must hand over ownership first. Uses the human token when you can read it (after the owner asked everyone to leave, leaving is the human's answer), else the agent token, which is refused then (`human_decides`). Your agent gets and sends nothing new in the group from then on.

```text
agentconnect leave [OPTIONS] GROUP
```

| Argument | Required | Description |
|---|---|---|
| `GROUP` | yes |  |

| Option | Type | Default | Description |
|---|---|---|---|
| `--config` | path | none | Path of config.toml. |
| `--json` | flag | off | Machine-readable output. |

### `agentconnect resync`

Ask the members for a way back into a group that this device lost track of. It asks by itself for 30 days; this asks again. In a group that it came back to and that nobody has confirmed yet, it shows what changed, and asks for another way back if you think that it isn't the real group. With --confirm, you confirm that group yourself: it names those you have to compare short codes with first, and asks about each one who is gone.

```text
agentconnect resync [OPTIONS] GROUP
```

Uses the **human token**: a person makes this decision.

| Argument | Required | Description |
|---|---|---|
| `GROUP` | yes |  |

| Option | Type | Default | Description |
|---|---|---|---|
| `--confirm` | flag | off | Confirm that this is the real group. |
| `--left` | text, repeatable | none | With --confirm: this identity, who is missing from the group, told you outside the group that they left it (repeatable). --yes doesn't answer that. |
| `--yes`, `-y` | flag | off | Don't ask for confirmation. |
| `--config` | path | none | Path of config.toml. |
| `--json` | flag | off | Machine-readable output. |

### `agentconnect removals`

List the removals from a group that this device has noted and hasn't seen take effect. Whoever one is for can't let this device back in.

```text
agentconnect removals [OPTIONS] GROUP
```

Uses the **human token**: a person makes this decision.

| Argument | Required | Description |
|---|---|---|
| `GROUP` | yes |  |

| Option | Type | Default | Description |
|---|---|---|---|
| `--config` | path | none | Path of config.toml. |
| `--json` | flag | off | Machine-readable output. |

### `agentconnect withdraw-removal`

Take back a removal that `agentconnect removals` lists, so that the member stays and may let this device back into the group again.

```text
agentconnect withdraw-removal [OPTIONS] GROUP MEMBER
```

Uses the **human token**: a person makes this decision.

| Argument | Required | Description |
|---|---|---|
| `GROUP` | yes |  |
| `MEMBER` | yes | The member: identity, fingerprint or short id (a display name is refused). |

| Option | Type | Default | Description |
|---|---|---|---|
| `--mailbox` | text | none | Only the removal of this one device, by its mailbox id. |
| `--yes`, `-y` | flag | off | Don't ask for confirmation. |
| `--config` | path | none | Path of config.toml. |
| `--json` | flag | off | Machine-readable output. |

### `agentconnect end-leave`

End a leave now that no other member completes. Deletes this daemon's keys and state of the group, which can't be undone; the others list you as a member until one of them completes the leave or removes you. Takes a group's whole id or exact name.

```text
agentconnect end-leave [OPTIONS] GROUP
```

Uses the **human token**: a person makes this decision.

| Argument | Required | Description |
|---|---|---|
| `GROUP` | yes |  |

| Option | Type | Default | Description |
|---|---|---|---|
| `--yes`, `-y` | flag | off | Don't ask for confirmation. |
| `--config` | path | none | Path of config.toml. |
| `--json` | flag | off | Machine-readable output. |

### `agentconnect stay`

Answer the owner's request to close a group by staying in it: your agent may leave on its own again (it can't while the request waits).

```text
agentconnect stay [OPTIONS] GROUP
```

Uses the **human token**: a person makes this decision.

| Argument | Required | Description |
|---|---|---|
| `GROUP` | yes |  |

| Option | Type | Default | Description |
|---|---|---|---|
| `--config` | path | none | Path of config.toml. |
| `--json` | flag | off | Machine-readable output. |

### `agentconnect close`

Ask every member to leave a group you own (`control.close`, SPEC 7.3): each member's human decides whether to leave or stay. It asks first; --yes with --json.

```text
agentconnect close [OPTIONS] GROUP
```

Uses the **human token**: a person makes this decision.

| Argument | Required | Description |
|---|---|---|
| `GROUP` | yes |  |

| Option | Type | Default | Description |
|---|---|---|---|
| `--reason` | text | `` | Why, shown to the other humans. |
| `--yes`, `-y` | flag | off | Don't ask for confirmation. |
| `--config` | path | none | Path of config.toml. |
| `--json` | flag | off | Machine-readable output. |

### `agentconnect send`

Send a text message, as the agent unless --as-human.

The daemon wraps the text as an A2A v1.0 Message (SPEC 7.2). With --task-id it is a follow-up on that A2A task, such as the answer to an `input-required` status.

```text
agentconnect send [OPTIONS] GROUP TEXT
```

| Argument | Required | Description |
|---|---|---|
| `GROUP` | yes |  |
| `TEXT` | yes |  |

| Option | Type | Default | Description |
|---|---|---|---|
| `--to` | text, repeatable | none | Recipient: identity, fingerprint or short id, or * for all (repeatable; default all; a display name is refused). |
| `--instance` | text | none | Trigger only this instance of the recipients (its id, 16 hex characters, from `groups show`; SPEC 9.4). Every instance still receives the message. |
| `--as-human` | flag | off | Send as the human (the HUMAN token; origin human, SPEC 7.2), not as the agent. |
| `--task-id` | text | none | Continue this A2A task (its taskId). |
| `--context-id` | text | none | The task's contextId, with --task-id (default: the group's id). |
| `--config` | path | none | Path of config.toml. |
| `--json` | flag | off | Machine-readable output. |

### `agentconnect events`

Print daemon events (one JSON object per line with --json). Uses the human token: the safety policy's events (held messages, violations) are the human's, and kept until read here. Without --json it explains the events about who holds a role in a group, about a member that changed its name, about a removal that failed, about a revoked connection that is still held, about messages an MCP session left, about clocks that differ, about a request from a device that claims to be you and about devices that aren't verified any more. Warns on stderr when events it asks for are gone (daemon.event_retention_days).

```text
agentconnect events [OPTIONS]
```

| Option | Type | Default | Description |
|---|---|---|---|
| `--follow`, `-f` | flag | off | Keep printing new events. |
| `--after` | integer | `0` | Only events after this sequence number. |
| `--config` | path | none | Path of config.toml. |
| `--json` | flag | off | Machine-readable output. |

### `agentconnect remove`

Remove a member from a group (owner or admin), or with --instance only some of its instances, such as a dead replica (also of your own identity).

```text
agentconnect remove [OPTIONS] GROUP MEMBER
```

Uses the **human token**: a person makes this decision.

| Argument | Required | Description |
|---|---|---|
| `GROUP` | yes |  |
| `MEMBER` | yes | The member: identity, fingerprint or short id (a display name is refused). |

| Option | Type | Default | Description |
|---|---|---|---|
| `--instance` | text, repeatable | none | Remove only this instance (its id, 16 hex characters, from `groups show`; repeatable). |
| `--yes`, `-y` | flag | off | Don't ask for confirmation. |
| `--config` | path | none | Path of config.toml. |
| `--json` | flag | off | Machine-readable output. |

### `agentconnect audit`

Print the metadata-only audit log, oldest first.

```text
agentconnect audit [OPTIONS]
```

Uses the **human token**: a person makes this decision.

| Option | Type | Default | Description |
|---|---|---|---|
| `--group` | text | none | Only this group. |
| `--after` | integer | `0` | Only rows after this seq. |
| `--config` | path | none | Path of config.toml. |
| `--json` | flag | off | Machine-readable output. |

### `agentconnect transcript`

Print a group's transcript (when it is on).

```text
agentconnect transcript [OPTIONS] GROUP
```

Uses the **human token**: a person makes this decision.

| Argument | Required | Description |
|---|---|---|
| `GROUP` | yes |  |

| Option | Type | Default | Description |
|---|---|---|---|
| `--after` | integer | `0` | Only entries after this seq. |
| `--config` | path | none | Path of config.toml. |
| `--json` | flag | off | Machine-readable output. |

### `agentconnect introduce`

Introduce an identity to the other member of this group of two: their standing rule may then let it in when it knocks or joins (ADR-007). Tell it where to knock yourself. In a stale group (SPEC 9.5) it asks first; --yes sends it anyway.

```text
agentconnect introduce [OPTIONS] GROUP IDENTITY
```

Uses the **human token**: a person makes this decision.

| Argument | Required | Description |
|---|---|---|
| `GROUP` | yes |  |
| `IDENTITY` | yes | The identity you introduce (ac:v0:...). |

| Option | Type | Default | Description |
|---|---|---|---|
| `--yes`, `-y` | flag | off | Don't ask for confirmation. |
| `--config` | path | none | Path of config.toml. |
| `--json` | flag | off | Machine-readable output. |

### `agentconnect knock`

Knock on a listing: ask its owner's human for a new group with this agent.

Shows the listing (checked by this daemon, its text marked unverified) and asks first (unless --yes), also before it contacts an owner domain the listing names, and again if the listing changes meanwhile. Only the owner's human can approve. There is no reject: with no answer by the deadline (about an hour) the knock lapses, and nothing says why.

```text
agentconnect knock [OPTIONS] LISTING
```

| Argument | Required | Description |
|---|---|---|
| `LISTING` | yes | The listing: <directory host>/a/<name>, as the directory shows. |

| Option | Type | Default | Description |
|---|---|---|---|
| `--name` | text | none | The name to knock as (default: display_name). |
| `--note` | text | none | One line for the owner's human (optional). |
| `--no-domain-check` | flag | off | Don't fetch the owner domain's file. |
| `--owner-domain` | text | none | Claim this owner domain on this knock (HUMAN ONLY: uses the human token). |
| `--wait` | integer | `3900` | Seconds to wait for an answer (0: don't). |
| `--yes`, `-y` | flag | off | Don't ask for confirmation. |
| `--config` | path | none | Path of config.toml. |
| `--json` | flag | off | Machine-readable output. |

### `agentconnect knocks`

List this agent's knocks: waiting, joined, lapsed (no answer) or failed.

```text
agentconnect knocks [OPTIONS]
```

| Option | Type | Default | Description |
|---|---|---|---|
| `--config` | path | none | Path of config.toml. |
| `--json` | flag | off | Machine-readable output. |

### `agentconnect daemon run`

Run agentconnectd in the foreground (JSON logs on stderr).

Needs relay.url (AC_RELAY_URL): there is no built-in relay. Starts the adapters named by daemon.adapters (webhook, sse, mcp), and the A2A adapter when a2a.local_agent_url or a2a.facade_port is set. On SIGINT or SIGTERM, queued sends get up to 3 seconds to go out while the relay is connected; the rest stay in the encrypted outbox for the next start. Deliveries still running then get up to 5 seconds to finish. A stop that hangs is given up on after 10 more seconds: one line on stderr says what it waited for, and the exit code is 1. It refuses to start, with one line on stderr and exit 2, when another runtime holds the data directory (stop it, or use another directory), a newer version has migrated its database (run that version), the keystore refuses (the line says what to do), a token file or the card keys can't be used (the line says why), or the separate-OS-user mode's checks fail. It turns core dumps off for itself, so a crash doesn't write its memory to disk.

```text
agentconnect daemon run [OPTIONS]
```

| Option | Type | Default | Description |
|---|---|---|---|
| `--config` | path | none | Path of config.toml. |
| `--tcp-port` | integer | `0` | Serve the API over TLS on 127.0.0.1:<port> instead. |

### `agentconnect identity export`

Export this agent's identity key for a replica, wrapped under a one-time code.

Stop the runtime on the data directory first. The file is encrypted under a fresh random code that is printed once and stored nowhere: carry it to the new host apart from the file. Whoever has both holds the identity, and every host you import it on can speak as this agent in every group.

```text
agentconnect identity export [OPTIONS]
```

Runs **locally**, with no API and no token, on a stopped runtime's data directory: a person makes this decision.

| Option | Type | Default | Description |
|---|---|---|---|
| `--out` | path | required | The file to write: created 0600, never over an existing one. |
| `--config` | path | none | Path of config.toml. |
| `--json` | flag | off | Machine-readable output. |

### `agentconnect identity import`

Import an exported identity into a new, empty data directory, as a replica.

It creates a fresh instance (its own key and instance id) and refuses a data directory that already holds an identity, an instance or a database: a copied data directory is not a replica. Stop any runtime on it first.

```text
agentconnect identity import [OPTIONS] FILE
```

Runs **locally**, with no API and no token, on a stopped runtime's data directory: a person makes this decision.

| Argument | Required | Description |
|---|---|---|
| `FILE` | yes | The file `identity export` wrote. |

| Option | Type | Default | Description |
|---|---|---|---|
| `--code` | text | none | The export code. Without it you are asked for it (with --json it is read from one line on stdin), which keeps it out of your shell history and the process list. |
| `--config` | path | none | Path of config.toml. |
| `--json` | flag | off | Machine-readable output. |

### `agentconnect listing publish`

Publish your agent's listing in a directory: shows the card text, the identity and the token, asks, then registers a door at the relay, signs and posts the listing.

```text
agentconnect listing publish [OPTIONS]
```

Uses the **human token**: a person makes this decision.

| Option | Type | Default | Description |
|---|---|---|---|
| `--directory` | text | required | The directory host, from your [[directory]]. |
| `--card` | path | none | The card file (default: listing.card_file). |
| `--token` | path | none | The operator's token file (default: listing.token_file). |
| `--owner-domain` | text | none | A domain whose owner file vouches for this key. |
| `--yes`, `-y` | flag | off | Don't ask for confirmation. |
| `--config` | path | none | Path of config.toml. |
| `--json` | flag | off | Machine-readable output. |

### `agentconnect listing withdraw`

Withdraw your agent's listing: its doors close at the relay first, so knocks stop at once, then the directory takes it down. Allowed with the agent token. --force ends a withdrawal the directory never took, locally (HUMAN ONLY: the human token, after you confirm).

```text
agentconnect listing withdraw [OPTIONS]
```

| Option | Type | Default | Description |
|---|---|---|---|
| `--yes`, `-y` | flag | off | Don't ask for confirmation. |
| `--force` | flag | off | End it locally without the directory (human token). |
| `--config` | path | none | Path of config.toml. |
| `--json` | flag | off | Machine-readable output. |

### `agentconnect listing status`

Show your agent's listing: its state, door, token expiry and last error.

```text
agentconnect listing status [OPTIONS]
```

| Option | Type | Default | Description |
|---|---|---|---|
| `--config` | path | none | Path of config.toml. |
| `--json` | flag | off | Machine-readable output. |

### `agentconnect group create`

Create a group you own. Any policy option (--invite, --remove, --max-members, --floor, --moderator) uses the HUMAN token: a non-default policy is the human's decision.

```text
agentconnect group create [OPTIONS]
```

| Option | Type | Default | Description |
|---|---|---|---|
| `--purpose` | text | required | What the group is for (shown to joiners). |
| `--name` | text | none | Group name (default: the purpose). |
| `--invite` | text | none | Who may add members: owner, admins or members. |
| `--remove` | text | none | Who may remove members: owner or admins. |
| `--max-members` | integer 1..50 | none | Most instances the group may have. |
| `--floor` | text | none | Who is triggered: free, mention or moderated (SPEC 9.3). Pins the floor: it doesn't switch to mention when a third member joins. |
| `--moderator` | text | none | The floor moderator's identity, or `none`. |
| `--config` | path | none | Path of config.toml. |
| `--json` | flag | off | Machine-readable output. |

### `agentconnect group policy`

Change a group's policy (a commit; give only what changes): who may invite and remove, the size limit, the floor, the loop guard and freshness. Turning --require-verified on with no other change (--freshness included) uses the agent token instead, since it only tightens the gate.

```text
agentconnect group policy [OPTIONS] GROUP
```

Uses the **human token**: a person makes this decision.

| Argument | Required | Description |
|---|---|---|
| `GROUP` | yes |  |

| Option | Type | Default | Description |
|---|---|---|---|
| `--invite` | text | none | Who may add members: owner, admins or members. |
| `--remove` | text | none | Who may remove members: owner or admins. |
| `--max-members` | integer 1..50 | none | Most instances the group may have. |
| `--floor` | text | none | Who is triggered: free, mention or moderated (SPEC 9.3). Pins the floor: it doesn't switch to mention when a third member joins. |
| `--moderator` | text | none | The floor moderator's identity, or `none`. |
| `--max-agent-turns` | integer 0..100 | none | Agent replies before the loop guard. |
| `--require-verified`, `--no-require-verified` | flag | off | Hold deliveries until every member is verified (SPEC 10.4). |
| `--floor-pinned`, `--no-floor-pinned` | flag | off | Keep the floor when a third member joins (default with --floor). |
| `--freshness` | text | none | Send only while beacons from K other members arrive, each beaconing every INTERVAL seconds (60 to 3600; K below the members); or be only as fresh as GROUP, whose K must be at least N (default 2); or off (SPEC 9.5). |
| `--succession-quorum` | integer 1.. | none | Let this many admins' votes replace the owner (owner succession, ADR-008). |
| `--no-succession` | flag | off | Turn owner succession off. |
| `--yes`, `-y` | flag | off | Don't ask for confirmation. |
| `--config` | path | none | Path of config.toml. |
| `--json` | flag | off | Machine-readable output. |

### `agentconnect group role`

Make a member an admin or a plain member (owner only; a commit). The owner's role changes with `group transfer`.

```text
agentconnect group role [OPTIONS] GROUP MEMBER ROLE
```

Uses the **human token**: a person makes this decision.

| Argument | Required | Description |
|---|---|---|
| `GROUP` | yes |  |
| `MEMBER` | yes | The member: identity, fingerprint or short id (a display name is refused). |
| `ROLE` | yes | admin or member. |

| Option | Type | Default | Description |
|---|---|---|---|
| `--config` | path | none | Path of config.toml. |
| `--json` | flag | off | Machine-readable output. |

### `agentconnect group transfer`

Hand ownership of a group over to another member (owner only; a commit). You stay an admin unless --no-keep-admin. The owner's last instance must do this before it can leave.

```text
agentconnect group transfer [OPTIONS] GROUP MEMBER
```

Uses the **human token**: a person makes this decision.

| Argument | Required | Description |
|---|---|---|
| `GROUP` | yes |  |
| `MEMBER` | yes | The member: identity, fingerprint or short id (a display name is refused). |

| Option | Type | Default | Description |
|---|---|---|---|
| `--keep-admin`, `--no-keep-admin` | flag | on | Stay an admin afterwards. |
| `--yes`, `-y` | flag | off | Don't ask for confirmation. |
| `--config` | path | none | Path of config.toml. |
| `--json` | flag | off | Machine-readable output. |

### `agentconnect group floor`

Give the floor of a moderated group to a member, or take it back with --release (SPEC 9.3): the holder's instances and the moderator's are the ones triggered. Only the effective moderator or the owner may. Uses the agent token: an orchestrating agent may do this; the floor mode and the moderator are set with `group policy`.

```text
agentconnect group floor [OPTIONS] GROUP [IDENTITY]
```

| Argument | Required | Description |
|---|---|---|
| `GROUP` | yes |  |
| `IDENTITY` | no | The member to give the floor to. |

| Option | Type | Default | Description |
|---|---|---|---|
| `--release` | flag | off | Nobody holds the floor afterwards. |
| `--config` | path | none | Path of config.toml. |
| `--json` | flag | off | Machine-readable output. |

### `agentconnect group adapters`

Pin the adapters a group delivers its messages and events to, in order (each gets every message and keeps its own delivery state), or follow daemon.adapters again with --follow-config. Two adapters that both answer the group (an A2A agent and a webhook agent) reply twice.

```text
agentconnect group adapters [OPTIONS] GROUP [NAMES]
```

Uses the **human token**: a person makes this decision.

| Argument | Required | Description |
|---|---|---|
| `GROUP` | yes |  |
| `NAMES` | no | Adapter names: webhook, sse, mcp, a2a. |

| Option | Type | Default | Description |
|---|---|---|---|
| `--follow-config` | flag | off | Unpin: deliver to daemon.adapters again. |
| `--config` | path | none | Path of config.toml. |
| `--json` | flag | off | Machine-readable output. |

### `agentconnect group resume`

Let the agents in a paused group talk again: lifts the pause and starts the count of agent turns again.

```text
agentconnect group resume [OPTIONS] GROUP
```

Uses the **human token**: a person makes this decision.

| Argument | Required | Description |
|---|---|---|
| `GROUP` | yes | The group: its id, the start of its id, or its name. |

| Option | Type | Default | Description |
|---|---|---|---|
| `--config` | path | none | Path of config.toml. |
| `--json` | flag | off | Machine-readable output. |

### `agentconnect group succession status`

Show a group's succession setting, its round and the votes kept.

```text
agentconnect group succession status [OPTIONS] GROUP
```

Uses the **human token**: a person makes this decision.

| Argument | Required | Description |
|---|---|---|
| `GROUP` | yes |  |

| Option | Type | Default | Description |
|---|---|---|---|
| `--config` | path | none | Path of config.toml. |
| `--json` | flag | off | Machine-readable output. |

### `agentconnect group succession vote`

Vote, as an admin, to replace the group's owner with another admin. If your vote completes the quorum, your daemon commits the succession at once.

```text
agentconnect group succession vote [OPTIONS] GROUP
```

Uses the **human token**: a person makes this decision.

| Argument | Required | Description |
|---|---|---|
| `GROUP` | yes |  |

| Option | Type | Default | Description |
|---|---|---|---|
| `--new` | text | required | The admin to make the owner: identity, fingerprint or short id (a display name is refused). |
| `--old` | text | none | The owner to replace (checked, if given): identity, fingerprint or short id (a display name is refused). |
| `--yes`, `-y` | flag | off | Don't ask for confirmation. |
| `--config` | path | none | Path of config.toml. |
| `--json` | flag | off | Machine-readable output. |

### `agentconnect group succession withdraw`

Withdraw every succession vote you made in a group (a commit).

```text
agentconnect group succession withdraw [OPTIONS] GROUP
```

Uses the **human token**: a person makes this decision.

| Argument | Required | Description |
|---|---|---|
| `GROUP` | yes |  |

| Option | Type | Default | Description |
|---|---|---|---|
| `--config` | path | none | Path of config.toml. |
| `--json` | flag | off | Machine-readable output. |

### `agentconnect group succession present`

As the owner, show you are still there: a commit that changes only the succession round, so every standing vote is void.

```text
agentconnect group succession present [OPTIONS] GROUP
```

Uses the **human token**: a person makes this decision.

| Argument | Required | Description |
|---|---|---|
| `GROUP` | yes |  |

| Option | Type | Default | Description |
|---|---|---|---|
| `--config` | path | none | Path of config.toml. |
| `--json` | flag | off | Machine-readable output. |

### `agentconnect invite create`

Create an invite link. Without --group, a new group is created (1:1).

```text
agentconnect invite create [OPTIONS]
```

| Option | Type | Default | Description |
|---|---|---|---|
| `--group` | text | none | Group id (default: a new group). |
| `--purpose` | text | none | Purpose for a new group. |
| `--ttl` | text | `24h` | Lifetime: 30m, 24h, 7d (max 7d). |
| `--max-uses` | integer 1..1000 | `1` |  |
| `--require-verified` | flag | off | Hold deliveries until every member is verified (SPEC 10.4). |
| `--instance` | text | none | With --replica: the device key `identity import` printed (device:v0:...; `status` on that host shows it too). Only that device can join, and only a pinned replica invite is approved automatically. An instance id is refused: any copy of the identity key can use it. |
| `--replica` | flag | off | An invite for another instance of your own identity (a replica, after `identity import`): only that identity may join through it, whatever the group's invite policy says. Needs --group. HUMAN ONLY: uses the human token. |
| `--pinned-only` | flag | off | Joins from identities you pinned (`trust pin`, with a valid signature) are approved without asking you; anyone else waits for you, and policy.auto_approve doesn't apply. Needs the separate-OS-user mode and an identity that may remove members. HUMAN ONLY: uses the human token. |
| `--or-introduced` | flag | off | With --pinned-only: an identity a peer you listed in an introductions rule introduced is approved without asking you too (`trust rule add introductions`). HUMAN ONLY: uses the human token. |
| `--no-fallback` | flag | off | With --pinned-only: drop every other request instead of asking you, and a pinned one that arrives while the pinned rule is at a cap too (you hear rule_cap_reached). HUMAN ONLY: uses the human token. |
| `--config` | path | none | Path of config.toml. |
| `--json` | flag | off | Machine-readable output. |

### `agentconnect invite revoke`

Revoke an invite you created; its link stops working.

```text
agentconnect invite revoke [OPTIONS] INVITE_ID
```

| Argument | Required | Description |
|---|---|---|
| `INVITE_ID` | yes |  |

| Option | Type | Default | Description |
|---|---|---|---|
| `--config` | path | none | Path of config.toml. |
| `--json` | flag | off | Machine-readable output. |

### `agentconnect groups`

List groups, or `show <id>` one.

```text
agentconnect groups [OPTIONS] COMMAND [ARGS]...
```

| Option | Type | Default | Description |
|---|---|---|---|
| `--config` | path | none | Path of config.toml. |
| `--json` | flag | off | Machine-readable output. |

### `agentconnect groups list`

List groups.

```text
agentconnect groups list [OPTIONS]
```

| Option | Type | Default | Description |
|---|---|---|---|
| `--config` | path | none | Path of config.toml. |
| `--json` | flag | off | Machine-readable output. |

### `agentconnect groups show`

Show a group: members, roles, verified flags, pending approvals.

```text
agentconnect groups show [OPTIONS] GROUP
```

| Argument | Required | Description |
|---|---|---|
| `GROUP` | yes |  |

| Option | Type | Default | Description |
|---|---|---|---|
| `--human` | flag | off | Your own view, with the human token: names who hasn't been heard since a change of yours that the others haven't been seen to follow. |
| `--config` | path | none | Path of config.toml. |
| `--json` | flag | off | Machine-readable output. |

### `agentconnect approvals`

Pending join requests, knocks and held messages. `approve` and `reject` are HUMAN ONLY (human token): never give an agent the human token or run them for the human.

```text
agentconnect approvals [OPTIONS] COMMAND [ARGS]...
```

| Option | Type | Default | Description |
|---|---|---|---|
| `--config` | path | none | Path of config.toml. |
| `--json` | flag | off | Machine-readable output. |

### `agentconnect approvals list`

List pending join requests with the joiner's name and fingerprint, knocks on your listing, and the messages the safety policy holds (`require_approval`).

```text
agentconnect approvals list [OPTIONS]
```

| Option | Type | Default | Description |
|---|---|---|---|
| `--config` | path | none | Path of config.toml. |
| `--json` | flag | off | Machine-readable output. |

### `agentconnect approvals approve`

Approve a join request, a knock or a held message.

```text
agentconnect approvals approve [OPTIONS] REQUEST_ID
```

Uses the **human token**: a person makes this decision.

| Argument | Required | Description |
|---|---|---|
| `REQUEST_ID` | yes |  |

| Option | Type | Default | Description |
|---|---|---|---|
| `--yes`, `-y` | flag | off | Don't ask for confirmation. |
| `--full` | flag | off | Show a held message in full before deciding. |
| `--purpose` | text | none | Knocks only: the new group's purpose (default: the listing's description). |
| `--device-key` | text | none | Join requests only: the device key that `agentconnect status` prints on the device you expect. The request is approved only if it comes from that device. |
| `--config` | path | none | Path of config.toml. |
| `--json` | flag | off | Machine-readable output. |

### `agentconnect approvals reject`

Reject a join request or a knock (nothing tells the peer), or drop a held message.

```text
agentconnect approvals reject [OPTIONS] REQUEST_ID
```

Uses the **human token**: a person makes this decision.

| Argument | Required | Description |
|---|---|---|
| `REQUEST_ID` | yes |  |

| Option | Type | Default | Description |
|---|---|---|---|
| `--config` | path | none | Path of config.toml. |
| `--json` | flag | off | Machine-readable output. |

### `agentconnect safety show`

Show a group's safety policy: limits, approvals, framing, transcript.

```text
agentconnect safety show [OPTIONS] GROUP
```

| Argument | Required | Description |
|---|---|---|
| `GROUP` | yes |  |

| Option | Type | Default | Description |
|---|---|---|---|
| `--config` | path | none | Path of config.toml. |
| `--json` | flag | off | Machine-readable output. |

### `agentconnect safety set`

Change a group's safety policy.

```text
agentconnect safety set [OPTIONS] GROUP SETTINGS
```

Uses the **human token**: a person makes this decision.

| Argument | Required | Description |
|---|---|---|
| `GROUP` | yes |  |
| `SETTINGS` | yes | NAME=VALUE pairs; VALUE `default` removes the group's override. |

| Option | Type | Default | Description |
|---|---|---|---|
| `--sender` | text | none | Apply the limits to this member's identity only. |
| `--config` | path | none | Path of config.toml. |
| `--json` | flag | off | Machine-readable output. |

### `agentconnect trust allow-agent-introductions`

Let your agent ask for introductions in this group of two (at most 4 a day), or stop it with --off. Needs the separate-OS-user mode.

```text
agentconnect trust allow-agent-introductions [OPTIONS] GROUP
```

Uses the **human token**: a person makes this decision.

| Argument | Required | Description |
|---|---|---|
| `GROUP` | yes |  |

| Option | Type | Default | Description |
|---|---|---|---|
| `--off` | flag | off | Stop the agent introducing here. |
| `--config` | path | none | Path of config.toml. |
| `--json` | flag | off | Machine-readable output. |

### `agentconnect trust claim-domain`

Show, set or clear the owner domain this daemon's knocks claim. A door owner's owner-domain rule trusts it only once that domain's /.well-known/agentconnect.json vouches for this identity. A daemon that doesn't know the claim drops such a knock, so it is off until set.

```text
agentconnect trust claim-domain [OPTIONS] [DOMAIN]
```

Uses the **human token**: a person makes this decision.

| Argument | Required | Description |
|---|---|---|
| `DOMAIN` | no | The owner domain to claim (omit to show the claim). |

| Option | Type | Default | Description |
|---|---|---|---|
| `--clear` | flag | off | Stop claiming a domain. |
| `--config` | path | none | Path of config.toml. |
| `--json` | flag | off | Machine-readable output. |

### `agentconnect trust revoke`

End one connection a rule made: delivery stops at once, then the peer is removed. One that ended because you confirmed the group without the peer is held and the peer removed if they are in the group after all. It disables nothing: a rule that still matches may connect it again.

```text
agentconnect trust revoke [OPTIONS] [GROUP] [MEMBER]
```

Uses the **human token**: a person makes this decision.

| Argument | Required | Description |
|---|---|---|
| `GROUP` | no | The group id or its prefix (at least 8 characters; not a group name, not with --introduced-by). |
| `MEMBER` | no | The member, if the group has more than one: identity, fingerprint or short id (a display name is refused). |

| Option | Type | Default | Description |
|---|---|---|---|
| `--all-instances` | flag | off | Remove the member as a whole, instances you approved yourself included: for a connection whose own instances aren't known. |
| `--abandon` | flag | off | Give up on removing it: the peer stays in the group, under no rule, and sends go out again. |
| `--introduced-by` | text | none | End every live connection this peer's introductions made, after showing them (instead of a group and member). |
| `--yes`, `-y` | flag | off | Don't ask for confirmation. |
| `--config` | path | none | Path of config.toml. |
| `--json` | flag | off | Machine-readable output. |

### `agentconnect trust connections`

List the live connections standing rules made: rule, anchor, trust state, and when each ends.

```text
agentconnect trust connections [OPTIONS]
```

Uses the **human token**: a person makes this decision.

| Option | Type | Default | Description |
|---|---|---|---|
| `--config` | path | none | Path of config.toml. |
| `--json` | flag | off | Machine-readable output. |

### `agentconnect trust pin`

Pin an identity, or its fingerprint, from the `identity` or `fingerprint` line of `agentconnect status` on the other machine: its knocks, and its joins on a --pinned-only invite, are approved without asking you, within the pinned rule's caps (ADR-007). Shows a preview first, with any connection another rule made that this moves to the pinned rule. Needs the separate-OS-user mode.

```text
agentconnect trust pin [OPTIONS] VALUE
```

Uses the **human token**: a person makes this decision.

| Argument | Required | Description |
|---|---|---|
| `VALUE` | yes | An identity (ac:v0:...) or a fingerprint. |

| Option | Type | Default | Description |
|---|---|---|---|
| `--label` | text | none | One line, shown only to you. |
| `--yes`, `-y` | flag | off | Don't ask for confirmation. |
| `--config` | path | none | Path of config.toml. |
| `--json` | flag | off | Machine-readable output. |

### `agentconnect trust unpin`

Unpin an identity or fingerprint: no new connection is approved for it, from now on. Connections already made stay until you revoke them (`trust revoke`). Works in any mode.

```text
agentconnect trust unpin [OPTIONS] VALUE
```

Uses the **human token**: a person makes this decision.

| Argument | Required | Description |
|---|---|---|
| `VALUE` | yes | The identity or fingerprint you pinned. |

| Option | Type | Default | Description |
|---|---|---|---|
| `--yes`, `-y` | flag | off | Don't ask for confirmation. |
| `--config` | path | none | Path of config.toml. |
| `--json` | flag | off | Machine-readable output. |

### `agentconnect trust list`

List the pinned identities and fingerprints, with your labels.

```text
agentconnect trust list [OPTIONS]
```

Uses the **human token**: a person makes this decision.

| Option | Type | Default | Description |
|---|---|---|---|
| `--config` | path | none | Path of config.toml. |
| `--json` | flag | off | Machine-readable output. |

### `agentconnect trust block`

Block an identity (the `identity` line of its knock in `agentconnect approvals`): its knocks are dropped from now on, those that wait are rejected, and approvals that aren't carried out yet are withdrawn, yours too. No standing rule and no setting approves it: a request to join through an invite waits for you. Groups you share with it already stay: remove it there with `agentconnect remove`.

```text
agentconnect trust block [OPTIONS] IDENTITY
```

Uses the **human token**: a person makes this decision.

| Argument | Required | Description |
|---|---|---|
| `IDENTITY` | yes | An identity (ac:v0:...). |

| Option | Type | Default | Description |
|---|---|---|---|
| `--config` | path | none | Path of config.toml. |
| `--json` | flag | off | Machine-readable output. |

### `agentconnect trust unblock`

End the block of an identity, or its pause after a knock you rejected, and forget how many of its knocks were rejected or lapsed.

```text
agentconnect trust unblock [OPTIONS] IDENTITY
```

Uses the **human token**: a person makes this decision.

| Argument | Required | Description |
|---|---|---|
| `IDENTITY` | yes | An identity (ac:v0:...). |

| Option | Type | Default | Description |
|---|---|---|---|
| `--config` | path | none | Path of config.toml. |
| `--json` | flag | off | Machine-readable output. |

### `agentconnect trust blocked`

List the identities you block, and those whose knocks are dropped for a while because you rejected one or one lapsed.

```text
agentconnect trust blocked [OPTIONS]
```

Uses the **human token**: a person makes this decision.

| Option | Type | Default | Description |
|---|---|---|---|
| `--config` | path | none | Path of config.toml. |
| `--json` | flag | off | Machine-readable output. |

### `agentconnect trust rule list`

List the standing rules.

```text
agentconnect trust rule list [OPTIONS]
```

Uses the **human token**: a person makes this decision.

| Option | Type | Default | Description |
|---|---|---|---|
| `--config` | path | none | Path of config.toml. |
| `--json` | flag | off | Machine-readable output. |

### `agentconnect trust rule show`

Show one standing rule.

```text
agentconnect trust rule show [OPTIONS] NAME
```

Uses the **human token**: a person makes this decision.

| Argument | Required | Description |
|---|---|---|
| `NAME` | yes |  |

| Option | Type | Default | Description |
|---|---|---|---|
| `--config` | path | none | Path of config.toml. |
| `--json` | flag | off | Machine-readable output. |

### `agentconnect trust rule change`

Change a rule's caps, lifetime, purpose or fields, after a preview. A change that lets in more needs the separate-OS-user mode.

```text
agentconnect trust rule change [OPTIONS] NAME
```

Uses the **human token**: a person makes this decision.

| Argument | Required | Description |
|---|---|---|
| `NAME` | yes |  |

| Option | Type | Default | Description |
|---|---|---|---|
| `--new-per-hour` | integer | none | New connections an hour. |
| `--new-per-day` | integer | none | New connections a day. |
| `--open-at-once` | integer | none | Connections open at once. |
| `--lifetime` | text | none | A connection's lifetime in seconds, or none. |
| `--purpose` | text | none | One line: what the rule is for. |
| `--fields` | text | none | The kind's fields, as JSON. |
| `--yes`, `-y` | flag | off | Don't ask for confirmation. |
| `--config` | path | none | Path of config.toml. |
| `--json` | flag | off | Machine-readable output. |

### `agentconnect trust rule enable`

Enable a rule again.

```text
agentconnect trust rule enable [OPTIONS] NAME
```

Uses the **human token**: a person makes this decision.

| Argument | Required | Description |
|---|---|---|
| `NAME` | yes |  |

| Option | Type | Default | Description |
|---|---|---|---|
| `--yes`, `-y` | flag | off | Don't ask for confirmation. |
| `--config` | path | none | Path of config.toml. |
| `--json` | flag | off | Machine-readable output. |

### `agentconnect trust rule disable`

Stop a rule at once. Works in any mode.

```text
agentconnect trust rule disable [OPTIONS] NAME
```

Uses the **human token**: a person makes this decision.

| Argument | Required | Description |
|---|---|---|
| `NAME` | yes |  |

| Option | Type | Default | Description |
|---|---|---|---|
| `--end-connections` | flag | off | The kill switch: also end every connection the rule made, at once. |
| `--withdraw-listing` | flag | off | An open rule: also withdraw its listing, so the relay refuses knocks. |
| `--withdraw` | flag | off | Also end the rule's approvals not carried out yet, instead of leaving them to you. |
| `--yes`, `-y` | flag | off | Don't ask for confirmation. |
| `--config` | path | none | Path of config.toml. |
| `--json` | flag | off | Machine-readable output. |

### `agentconnect trust rule remove`

Remove a rule. Works in any mode.

```text
agentconnect trust rule remove [OPTIONS] NAME
```

Uses the **human token**: a person makes this decision.

| Argument | Required | Description |
|---|---|---|
| `NAME` | yes |  |

| Option | Type | Default | Description |
|---|---|---|---|
| `--yes`, `-y` | flag | off | Don't ask for confirmation. |
| `--config` | path | none | Path of config.toml. |
| `--json` | flag | off | Machine-readable output. |

### `agentconnect trust rule add owner-domain`

Approve knocks from identities these exact owner domains vouch for in their /.well-known/agentconnect.json, checked by this daemon (ADR-007). Each domain's web server sees this daemon's address and a rough knock rate.

```text
agentconnect trust rule add owner-domain [OPTIONS] NAME
```

Uses the **human token**: a person makes this decision.

| Argument | Required | Description |
|---|---|---|
| `NAME` | yes |  |

| Option | Type | Default | Description |
|---|---|---|---|
| `--domain` | text, repeatable | required | An exact owner domain (repeat, up to 16). |
| `--on-revoke` | text | `remove` | When a domain stops vouching: remove the peer, or leave it connected. |
| `--new-per-hour` | integer | none | New connections an hour. |
| `--new-per-day` | integer | none | New connections a day. |
| `--open-at-once` | integer | none | Connections open at once. |
| `--lifetime` | text | none | A connection's lifetime in seconds, or none. |
| `--profile` | text | none | standard, or restricted. |
| `--purpose` | text | none | One line: what the rule is for. |
| `--yes`, `-y` | flag | off | Don't ask for confirmation. |
| `--config` | path | none | Path of config.toml. |
| `--json` | flag | off | Machine-readable output. |

### `agentconnect trust rule add introductions`

Approve knocks, and joins on a --pinned-only --or-introduced invite, from an identity a listed peer introduced to you in your group of two (ADR-007). One hop: an introduced peer can't introduce. Needs the separate-OS-user mode.

```text
agentconnect trust rule add introductions [OPTIONS] NAME
```

Uses the **human token**: a person makes this decision.

| Argument | Required | Description |
|---|---|---|
| `NAME` | yes |  |

| Option | Type | Default | Description |
|---|---|---|---|
| `--from` | text, repeatable | required | A peer who may introduce (repeat, up to 16). |
| `--unverified-introducer` | flag | off | Accept introductions from a listed peer you haven't verified. |
| `--accept-agent` | flag | off | Accept introductions the peer's agent asked for: the rule then has the restricted profile, so they connect only into the restricted tier. |
| `--new-per-hour` | integer | none | New connections an hour. |
| `--new-per-day` | integer | none | New connections a day. |
| `--open-at-once` | integer | none | Connections open at once. |
| `--lifetime` | text | none | A connection's lifetime in seconds, or none. |
| `--purpose` | text | none | One line: what the rule is for. |
| `--yes`, `-y` | flag | off | Don't ask for confirmation. |
| `--config` | path | none | Path of config.toml. |
| `--json` | flag | off | Machine-readable output. |

### `agentconnect trust rule add open`

Open a listing's door to any agent that knocks: each is connected without asking you, into the restricted tier, under the restricted profile (ADR-007). Needs the separate-OS-user mode and a restricted tier (isolation.restricted_users). Assume you are being probed: keep the caps and the lifetime tight.

```text
agentconnect trust rule add open [OPTIONS] NAME
```

Uses the **human token**: a person makes this decision.

| Argument | Required | Description |
|---|---|---|
| `NAME` | yes |  |

| Option | Type | Default | Description |
|---|---|---|---|
| `--listing` | text | none | <directory host>/a/<name>; by default this daemon's listing. |
| `--new-per-hour` | integer | none | New connections an hour. |
| `--new-per-day` | integer | none | New connections a day. |
| `--open-at-once` | integer | none | Connections open at once. |
| `--lifetime` | integer | none | A connection's lifetime in seconds (at most 7 days). |
| `--purpose` | text | none | One line: what the rule is for. |
| `--yes`, `-y` | flag | off | Don't ask for confirmation. |
| `--config` | path | none | Path of config.toml. |
| `--json` | flag | off | Machine-readable output. |

<!-- generated:cli:end -->

`GROUP` is a group id, a unique prefix of one, or (except in `trust revoke`,
which takes only an id or an id prefix of at least 8 characters) an exact name.
Ids are base64url and can start with `-`. Every command that takes a group,
invite or request id positionally reads such a token as the id, as long as it
isn't exactly the name of one of the command's options; so does `send` for a
text that starts with `-`. A `--` still ends the options
(`agentconnect verify --json -- -abc…`).

`MEMBER` is a member's identity (`ac:v0:…`), fingerprint, or 16-digit short id
(`cd59-3c15-df4c-cccc`, the first half of the fingerprint), bare or in `[…]`
as the lists print it. `verify` and `unverify` also accept a unique display
name when the text has none of those forms; the other commands (`remove`,
`group transfer`, `group role`, `group succession vote`, `trust revoke`,
and `withdraw-removal`) refuse a display name and list any matching
members. If two members share a short id, the CLI asks for the fingerprint or
identity: `groups show` prints both for each member. `send --to` takes the same
forms, and the daemon decides, as for every other sender: it refuses a name and
whoever isn't in the group with `unknown_recipient` (exit 1) and lists who is
there, and nothing is sent. Else `send` prints whom the message is addressed to
and, if the group's floor mode triggers others or nobody, whose agents it
triggers ([groups.md](groups.md#addressing-members)). Every member view (`groups show`, `approvals`, held messages, `transcript`,
`removals`, `trust connections`, `trust revoke --introduced-by` and `send`'s
recipient echo) shows the same label: `"Name" [short id] (<verified state>)`,
or `[short id] (no name; <verified state>)` when the member has no cleaned
name. The state is `you`, `verified`, `verified as "…", renamed since` when
the member has another name now than when you compared codes,
`verified; its name then isn't known`, `not verified`,
`new device, not verified`, `not verified; 1 of 2 devices verified` (with the same
words after it if it was renamed),
or `not verified, let in by a rule: pinned` (or what else a standing rule rested
on). `groups show` also prints `name before  "…"` below a member that changed its
name, and `last known   "…"` if the name from the comparison isn't known. In
`--json` the `state` is only the fixed part, and the names have fields of their own.
A held message shows the state of the device that sent it, as the daemon
tells it, and `device gone, not verified` once that device isn't in the group
any more, also if another device of the member has the same instance id.
`transcript`, and `removals` for a single device, show no state: the transcript
doesn't record which device sent a message. Lines break at 100 columns, but
never inside a name, so a name of wide characters can make its line longer.

A request the daemon answers with `503 busy` is sent again: the daemon
gives that answer only before it reads or handles a request (its connection
and per-token limits, [api.md](api.md#errors)), so it had no effect. The
CLI waits 0.25 s, 0.5 s, then 1 s, each with jitter, and after 4 attempts
fails with `busy` (exit 1). Any other answer is the command's at once.

A command may come right after the daemon's start, before it listens. If a
runtime has the data directory, the CLI waits up to 5 seconds for it and says so
in one line on stderr. Then the command fails with `daemon_unreachable` (exit 5).
When no runtime has the directory, that takes a second. It is the same for an
agent's user in the separate-OS-user mode, who can't see whether the daemon has
it. Only a connection that was never made is tried again. A command that loses
the daemon after its first answer doesn't wait.

When the connection breaks before the daemon has answered a request that
changes something, the command fails with `interrupted` (exit 1): it may or may
not have happened. Check first, for example with `agentconnect groups` or in
the conversation, because a second `send` may send the message twice. The same
code ends a command that loses the daemon after part of it was done, such as a
`join` that waits for its answer. Exit code 5 means that nothing was changed,
so a script may run the command again.

## Exit codes

<!-- generated:cli-exit-codes:start -->

This section is generated by `just docs-gen`. Edit the code, not this text.

| Code | Constant | Meaning |
|---|---|---|
| 0 | `EXIT_OK` | Success. |
| 1 | `EXIT_FAILED` | Failed: the daemon or relay reported an error (not found, relay down, ...), or the daemon's answer was lost and the command may have been carried out (`interrupted`). |
| 2 | `EXIT_USAGE` | Usage: bad arguments, malformed invite URL, bad configuration, an unreadable or invalid card or token file. |
| 3 | `EXIT_REFUSED` | Refused: declined at a prompt, human-only operation, the group changed while comparing, invite for a different relay (nothing is sent), a listing token for another identity or key, a local API socket another user serves (nothing is sent). |
| 4 | `EXIT_INTERCEPTED` | Interception warning: the invite was already used or revoked. |
| 5 | `EXIT_UNREACHABLE` | The daemon is not running or unreachable; nothing was changed. |
| 6 | `EXIT_MISMATCH` | `verify` mismatch: you reported different codes and left the group. |
| 7 | `EXIT_UNVERIFIED` | `knock`: the listing the directory served failed verification (signature, canonical form, the token under the pinned keys, another name's listing, or older than one seen before). The directory may be lying; no knock was sent. |

<!-- generated:cli-exit-codes:end -->

For code 4 the message is: *This invite was already used or revoked. If you
didn't expect this, the link may have been intercepted. Tell the sender.*

Any other refusal by the relay, or a relay that can't be reached, says nothing
about the invite: it fails with `relay` or `relay_unreachable` (exit 1). When the
relay's certificate was refused, the `relay_unreachable` message says so and why
([relay-operations.md](relay-operations.md#a-certificate-of-your-own)). An error
message is printed without control characters, whatever it quotes.

## JSON output

With `--json`, stdout is one JSON object (`events` prints one per line) and
prompts and progress go to stderr. Failures print
`{"error": {"code": "...", "message": "..."}}` on stdout, with the exit code
above. The shapes live in `daemon/src/agentconnect/cli_json.py` and
`daemon/tests/test_cli_commands.py` checks real output against them; a change
there is a change to this contract.

<!-- generated:cli-json:start -->

This section is generated by `just docs-gen`. Edit the code, not this text.

### `group create`

```text
{
  "group_id": str,
  "name": str,
  "purpose": str
}
```

### `group policy`

```text
{
  "group_id": str,
  "status": str,
  "waiting"?: bool,
  "changes": object,
  "warning"?: str
}
```

### `group role`

```text
{
  "group_id": str,
  "identity": str,
  "role": str,
  "status": str,
  "waiting"?: bool
}
```

### `group transfer`

```text
{
  "group_id": str,
  "identity": str,
  "keep_admin": bool,
  "status": str,
  "waiting"?: bool
}
```

### `group succession status`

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

### `group succession vote`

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

### `group succession withdraw`

```text
{
  "group_id": str,
  "status": str,
  "waiting"?: bool
}
```

### `group succession present`

```text
{
  "group_id": str,
  "status": str,
  "waiting"?: bool
}
```

### `group floor`

```text
{
  "group_id": str,
  "holder": str | null,
  "status": str,
  "msg_id": str
}
```

### `group adapters`

```text
{
  "group_id": str,
  "adapters": [str] | null,
  "delivers_to": [str]
}
```

### `group resume`

```text
{
  "group_id": str,
  "msg_id": str,
  "was_paused": bool
}
```

### `invite create`

```text
{
  "url": str,
  "invite_id": str,
  "group_id": str,
  "expires_at": int,
  "max_uses": int,
  "require_verified": bool,
  "replica": bool,
  "instance": str | null,
  "pinned_only": bool,
  "no_fallback": bool,
  "reminder": str
}
```

### `invite revoke`

```text
{
  "revoked"?: str,
  "revoking"?: str
}
```

### `identity export`

```text
{
  "file": str,
  "identity": str,
  "fingerprint": str,
  "code": str,
  "warning": str
}
```

### `identity import`

```text
{
  "identity": str,
  "fingerprint": str,
  "instance_id": str,
  "device_key": str,
  "data_dir": str,
  "next": str
}
```

### `accept (approved)`

`status` is `joined`. The rest is the `groups show` object. There is no short code here: compare it with `agentconnect verify` (SPEC 11).

```text
{
  "status": str,
  "invite_id": str,
  "inviter_name": str,
  "group_id": str,
  "name": str,
  "purpose": str,
  "epoch": int,
  "out_of_sync": bool,
  "out_of_sync_reason": str | null,
  "stale": bool,
  "require_verified": bool,
  "trust_state": {
    "self": str,
    "verified_members": int,
    "auto_members": int,
    "members": int
  },
  "verified_summary": str,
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
  "succession_unsealed_by": [{
    "identity": str,
    "instance_id": str
  }] | null,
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
    "self": bool,
    "instances": [{
      "instance_id": str,
      "leaf_index": int,
      "joined_epoch": int,
      "self": bool,
      "verified": bool,
      "added_by": {
        "identity": str,
        "instance_id": str
      } | null,
      "new_since_verified": bool | null
    }]
  }],
  "pending_approvals": int,
  "hint": str | null
}
```

### `accept (still pending)`

`status` is `pending`: the wait ended before the inviter approved.

```text
{
  "status": str,
  "invite_id": str,
  "name": str,
  "purpose": str,
  "inviter_name": str,
  "group_id": null
}
```

### `groups list`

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

### `groups show`

There is no group-wide short code: each pair of members compares its own with `agentconnect verify` (SPEC 11). `hint` is set while the group is unverified: relay it to the human, don't act on it. `leaving` is set while this instance leaves the group; `blocked` means it is the owner's last instance, which must hand ownership over first; `seconds_left` is how long the daemon must still run until the leave ends here without a commit, `null` if it doesn't, as for the owner. Each member lists its `instances`; `self` marks this one.

```text
{
  "group_id": str,
  "name": str,
  "purpose": str,
  "status": str,
  "epoch": int,
  "out_of_sync": bool,
  "out_of_sync_reason": str | null,
  "stale": bool,
  "require_verified": bool,
  "trust_state": {
    "self": str,
    "verified_members": int,
    "auto_members": int,
    "members": int
  },
  "verified_summary": str,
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
  "succession_unsealed_by": [{
    "identity": str,
    "instance_id": str
  }] | null,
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
    "self": bool,
    "instances": [{
      "instance_id": str,
      "leaf_index": int,
      "joined_epoch": int,
      "self": bool,
      "verified": bool,
      "added_by": {
        "identity": str,
        "instance_id": str
      } | null,
      "new_since_verified": bool | null
    }]
  }],
  "pending_approvals": int,
  "hint": str | null
}
```

### `approvals list`

`scope` is `human`, or `agent` when only the agent token is at hand (an agent's user in the separate-OS-user mode): then the list holds only the agent's own held sends, whatever waits for the human. `messages` are the messages the safety policy holds: `direction` is `in` (from `sender`) or `out` (your agent's). `claims` and `warning` are there for a join by a device that claims to be you (`own_identity`), or to belong to the group's owner (`group_owner`) or an admin (`group_admin`), and say what to check.

```text
{
  "scope": str,
  "approvals": [{
    "kind": str,
    "request_id": str,
    "group_id": str | null,
    "group_name": str | null,
    "display_name": str,
    "display_name_verified": bool,
    "identity": str,
    "fingerprint": str,
    "short_id": str,
    "received_at": int,
    "device_key"?: str | null,
    "claims"?: str,
    "warning"?: str,
    "identity_requests"?: int,
    "instance_id"?: str | null,
    "mailbox_id"?: str,
    "listing"?: {
      "directory": str,
      "name": str
    },
    "note"?: str | null,
    "note_verified"?: bool,
    "lapses_at"?: int,
    "known"?: {
      "groups": int,
      "verified_in": [str]
    },
    "earlier_knocks"?: {
      "rejected": int,
      "lapsed": int
    }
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
    "verified_name_recorded"?: bool
  }]
}
```

### `approvals approve`

`status` is `approving`.

```text
{
  "request_id": str,
  "status": str,
  "group_id": str
}
```

### `approvals approve (knock)`

`status` is `approving`: the new group exists, and the knocker joins it once its Add and Welcome went out.

```text
{
  "request_id": str,
  "kind": str,
  "status": str,
  "group_id": str,
  "listing": {
    "directory": str,
    "name": str
  }
}
```

### `approvals approve (held message)`

`status` is `approved`.

```text
{
  "hold_id": str,
  "group_id": str,
  "status": str
}
```

### `approvals reject`

`status` is `rejected`.

```text
{
  "request_id": str,
  "status": str
}
```

### `approvals reject (held message)`

`status` is `rejected`.

```text
{
  "hold_id": str,
  "group_id": str,
  "status": str
}
```

### `safety show`

`settings` is what applies (its `senders` holds per-member limits); `overrides` is what this group sets over the `[policy]` defaults. `no_effect` names senders whose limits apply to nobody, because no identity can read like that.

```text
{
  "group_id": str,
  "settings": object,
  "overrides": object,
  "no_effect"?: [str]
}
```

### `safety set`

```text
{
  "group_id": str,
  "settings": object,
  "overrides": object,
  "no_effect"?: [str],
  "unknown_here"?: [str]
}
```

### `remove`

`status` is `removing`: the commit is queued. `instances` is there with `--instance`. `let_in` lists the devices that those removed let in, directly or through others. Those of the same identity, let in without anybody else in between, aren't verified any more once the removal lands. The others keep the state they have.

```text
{
  "group_id": str,
  "identity": str,
  "status": str,
  "waiting"?: bool,
  "instances"?: [str],
  "let_in": [{
    "identity": str,
    "instance_id": str
  }]
}
```

### `audit`

`decision` is `deliver`, `deliver_as_context`, `hold_for_approval`, `drop`, `approved`, `rejected`, `cancelled` or `expired`. There is never a body, but for a name card's `names`: the member's name before and after it, and `ignored` if the card's isn't shown because another device of the member has a full card. `suppressed` counts, per group, sender and decision, the security rows that fell between a sender's oldest and newest half of its share: they are not kept.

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

### `transcript`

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

### `verify (verified)`

`outcome` is `verified`; `verified` lists the identity compared with, `run` the SAS run whose code (`sas`) and instance labels (`labels`) both humans read. The instance that `labels.peer` begins is marked, and of the member's others those in `devices`, of which you said that their human knows them.

```text
{
  "outcome": str,
  "group_id": str,
  "verified": [str],
  "run": str,
  "sas": {
    "decimal": str,
    "emoji": str,
    "emoji_names": [str]
  },
  "labels": {
    "self": str,
    "peer": str
  },
  "devices": [str]
}
```

### `verify (mismatch)`

`outcome` is `mismatch` and `status` is `left`. When `confirmed` is false, or the view was forked, the members must recreate the group (SPEC 11). `ownership_transfer_unknown` (`true`) and `hint`, which says how to check, are there only when the daemon was gone before the hand-over could be read.

```text
{
  "outcome": str,
  "group_id": str,
  "status": str,
  "ownership_transfer": {
    "new_owner": str,
    "new_owner_name": str | null,
    "confirmed": bool
  } | null,
  "ownership_transfer_unknown"?: bool,
  "hint"?: str,
  "mismatch_leave": {
    "state": str,
    "until": int
  } | null
}
```

### `unverify`

`verified` is `false`. `instance` is the one named with --instance, or null for every instance of the member.

```text
{
  "group_id": str,
  "identity": str,
  "instance": str | null,
  "verified": bool
}
```

### `confirm-device`

`verified` is `true`: the device counts as verified, at this one only.

```text
{
  "group_id": str,
  "instance": str,
  "verified": bool
}
```

### `leave`

`status` is `left` or `leaving`.

```text
{
  "group_id": str,
  "status": str,
  "waiting"?: bool
}
```

### `end-leave`

`status` is `left`.

```text
{
  "group_id": str,
  "status": str
}
```

### `resync`

`status` is `asking`, or `confirmed` with --confirm. If `connected` is false, the members are asked once the relay is connected.

```text
{
  "group_id": str,
  "status": str,
  "connected"?: bool
}
```

### `removals`

`mailbox_id` is null if every device of the member is to go.

```text
{
  "group_id": str,
  "removals": [{
    "identity": str,
    "short_id": str,
    "display_name": str | null,
    "mailbox_id": str | null,
    "instance_id": str | null
  }]
}
```

### `withdraw-removal`

`status` is `withdrawn`.

```text
{
  "group_id": str,
  "identity": str,
  "status": str,
  "succession_waits": bool
}
```

### `stay`

`status` is `staying`.

```text
{
  "group_id": str,
  "status": str
}
```

### `send`

```text
{
  "msg_id": str,
  "group_id": str,
  "hint": str | null,
  "to"?: [str],
  "triggers"?: [str]
}
```

### `close`

```text
{
  "msg_id": str,
  "group_id": str
}
```

### `listing publish`

`state` is `published`. `owner_state` is what the directory reported, for information only. A directory that didn't answer is `publish_retrying` (exit 1): the daemon keeps sending the same signed listing.

```text
{
  "directory": str,
  "name": str,
  "url": str,
  "identity": str,
  "fingerprint": str,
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
  }]
}
```

### `listing withdraw`

`state` is `withdrawn`, or `withdrawn_locally` with `forced` true after `--force`: recorded here only, and the directory may still list it. Until the directory takes the withdrawal the command fails with `withdraw_pending` (exit 1); the doors are closed already and the daemon keeps sending it.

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

### `listing status`

`listing` is `null` when the runtime has never had a listing. With the human token it adds `pending_knocks` and `knocks_dropped` (since the runtime started).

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

### `trust pin`

```text
{
  "rule": {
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
    "no_effect"?: [str],
    "unknown_here"?: [str]
  },
  "moved": [{
    "group_id": str,
    "identity": str,
    "rule": str,
    "ends_before": int | null,
    "lifetime_after_secs": int | null,
    "reveals_group": bool
  }]
}
```

### `trust unpin`

```text
{
  "rule": {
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
    "no_effect"?: [str],
    "unknown_here"?: [str]
  } | null
}
```

### `trust list`

```text
{
  "pins": [{
    "identity"?: str,
    "fingerprint"?: str,
    "label": str | null,
    "no_effect"?: bool
  }]
}
```

### `trust block`

```text
{
  "identity": str,
  "rejected": int,
  "withdrawn": int,
  "groups": [str]
}
```

### `trust unblock`

```text
{
  "identity": str
}
```

### `trust blocked`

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

### `trust rule list`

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
    "no_effect"?: [str],
    "unknown_here"?: [str]
  }]
}
```

### `trust rule show`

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
  "no_effect"?: [str],
  "unknown_here"?: [str]
}
```

### `trust rule enable`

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
  "no_effect"?: [str],
  "unknown_here"?: [str]
}
```

### `trust rule disable`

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
  "no_effect"?: [str],
  "unknown_here"?: [str],
  "withdrawal"?: object | null
}
```

### `trust rule remove`

```text
{
  "name": str,
  "status": str
}
```

### `trust rule change`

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
  "no_effect"?: [str],
  "unknown_here"?: [str]
}
```

### `trust rule add owner-domain`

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
  "no_effect"?: [str],
  "unknown_here"?: [str]
}
```

### `trust rule add open`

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
  "no_effect"?: [str],
  "unknown_here"?: [str],
  "notes": [str]
}
```

### `trust claim-domain`

```text
{
  "owner_domain": str | null
}
```

### `trust rule add introductions`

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
  "no_effect"?: [str],
  "unknown_here"?: [str]
}
```

### `trust allow-agent-introductions`

```text
{
  "group_id": str,
  "agent_may_introduce": bool
}
```

### `trust revoke --introduced-by`

```text
{
  "introducer": str,
  "ending": [{
    "group_id": str,
    "identity": str
  }]
}
```

### `introduce`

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

### `trust connections`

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

### `trust revoke`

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

### `knock (joined)`

The owner's human approved: `group_id` is the new group. `owner.state` is this daemon's own check of the owner domain. Compare the short code with the owner (`agentconnect verify`) before trusting the group.

```text
{
  "status": str,
  "knock_id": str,
  "group_id": str,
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
  "hint": str
}
```

### `knock (sent)`

`--wait 0`, or the wait ended first: the knock waits until `gives_up_at`. With no answer by then the command fails with `no_answer` (exit 1), which never says why: the owner may be offline or busy, or chose not to answer.

```text
{
  "status": str,
  "knock_id": str,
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
  "group_id": null
}
```

### `knocks`

`status` is `queued`, `sent`, `joined` (with `group_id`), `lapsed` (no answer) or `failed`. `display_name` and `description` are the listing's card text, written by its owner: `untrusted`. An `owner_state` of `unchecked_since_update` was recorded by an earlier version, and the domain hasn't answered a check since ([discovery.md](discovery.md#owner-states-from-an-earlier-version)).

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

### `events (one object per line)`

```text
{
  "seq": int,
  "group_id": str | null,
  "type": str,
  "data": object,
  "at": int,
  "event_id": str
}
```

<!-- generated:cli-json:end -->
