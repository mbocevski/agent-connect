# The runtime contract

What the AgentConnect runtime must pass, on every host it runs under. The
runtime is the Rust one ([ADR-011](../docs/adr/011-runtime-in-rust.md)); a
browser member runs the same code as WebAssembly.

## What is in it

- **The harness scenarios** (`harness/tests`). Each runs once per host:
  - `rust`: the runtime with no host around it, opened through core-py's
    `agentconnect_core.Node`;
  - `browser`: the runtime as WebAssembly in Node, a browser member (ADR-011
    phase 4). It runs the scenarios in `BROWSER_SCENARIOS`
    (`agentconnect_harness/host_scenarios.py`); every other one is expected to
    fail on it (`BrowserRuntimeMissingError`) until it is listed there.
    The listed ones need the WebAssembly build, so `just wasm` runs them, in CI
    too, and `just test` skips them ([below](#the-browser-host)).

  The scenarios about a host itself (`HOST_SCENARIOS` in
  `agentconnect_harness/host_scenarios.py`: its start and stop, its
  configuration, the CLI against it, the README quickstart, the SDK's calls)
  run on the hosts as they ship instead:
  - `daemon`: the runtime as `agentconnectd` runs it;
  - `embedded`: the runtime under the SDK's embedded host.

  Add a new scenario of that kind to the list.

  A smaller set runs in a headless browser (`just test-browser`,
  `harness/browser/tests`), outside `just test`: runtime-wasm in Chromium,
  Firefox and WebKit against the harness relay, today the relay link over
  the browser's WebSocket, the transport's refusals and the keystore on
  real IndexedDB, and the browser storage on real OPFS in a dedicated
  worker. A crash test ends that worker at each of the core's failpoints of
  a receive, around the inbox and between calls on its files, and the member
  must end where one that was never stopped is.

- **The daemon's and the SDK's tests** (`daemon/tests`, `sdk/python/tests`)
  test the Python that ships around the runtime: the configuration, the CLI,
  the adapters, the sockets and the hosts.

- **The wire vectors** in `testdata/`, which the core checks from Rust and
  from Python (`just contract`).

- **The recorded vectors** (`testdata/runtime-*.json`). They hold what the
  Python runtime, which the Rust one replaced, answered in each case, and
  the Rust tests replay them. Nothing writes most of them any more: they are
  frozen (`TESTING.md`, Runtime vectors written from Rust).

- **Data-directory compatibility** (`runtime/tests/data_dir.rs`): the
  runtime opens the recorded data directory `testdata/data-dir/` and goes on
  with its identity, its group and its schema.

## The `rust` host

On `rust`, `Cluster.node` starts a node on the Rust runtime through
core-py's `agentconnect_core.Node` (`agentconnect_harness/rust_node.py`).
It gets the config tables a host's config gives (the node's relay
proxy, data directory, display name, `auto_approve`,
the other `policy_*` settings, the `groups_*` settings and `sdk_handler_timeout`), the cluster's seed, and a clock that starts at the cluster's and moves when
`Cluster.advance` moves the cluster's. It starts with its delivery queue
as its adapter, which takes the recording adapter's place: the harness
takes from the queue, records each message in `node.adapter.deliveries` as
the recording adapter would, and acks it, as an attached MCP session does.
With `default_adapter="mcp"` it takes nothing: the queue is left to the
sessions `Cluster.mcp` attaches to the node's data directory.
Of the inner message, the queue's payload keeps only the reply references
and the addressees, so a recorded delivery's `inner` holds just those.
Its events, in `node.adapter.events`, are read from its events route
with the agent's token each time a scenario looks at them: the node has no
adapter hook that hands them over, so `node.adapter.wait_for` reads again
every 20 ms as well as on a recorded delivery. With `python_adapter=True`, `Cluster.node` registers a recording
adapter on the node as a Python adapter instead (`Node.start_with_adapters`,
through `agentconnect._node_adapter`), and it records the deliveries and
events the node hands it, as on a Python host, with its send on the node in
`node.adapter.send`. The adapters `make_adapters` builds are registered after
it (`node.extra`, by name). The node takes only an adapter that keeps nothing,
or, for the A2A adapter, keeps it in the node's store. Its local API is
served on its socket (`Node.serve`), and a scenario calls it with the
human or agent token, as a client does (`node.api`). With
`Cluster.node(api_tcp_port=...)` it is served on that loopback TCP port
instead, and the same calls go there over TLS with the pinned certificate.
It has no change pulse, so its waits read the node again every 20 ms, and on
any frame through a relay proxy.

A scenario and the cluster's helpers (`Cluster.group`, `invite`, `settle`)
go through the node's local API: `create_group`, `create_invite`,
`accept_invite`, `send`, `epoch`, `has_group`, `settled_at`, `idle` and
`wait_texts`. A read in a wait's predicate blocks until the node answers. A
node keeps its keys in its data directory, so a scenario can restart it
(`restart`), or open its files while it is stopped.

A node on a shipped host (`HostedNode`, for the `daemon` and `embedded` hosts)
is the same node with `Runtime` around it, so a scenario drives and reads both
the same way. `Cluster.hosted` gives one with its host's own parts: `config`,
`runtime` and, on `embedded`, `sdk` and what its handlers got (`handled`).

A node offers what a scenario checks through its public surface:
`mailbox`, `group_info`, `audit`, `introduce` and `leave`. A refusal raises
`ApiCallError`. `inbox_state` reads an
inbox row, which no route gives, through a hook only the `test-hooks`
build has (`Node._inbox_state_for_testing`), and that
`scripts/check_wheel_hooks.py` keeps out of release wheels.

A peer that doesn't keep to the sender's own checks is one of these nodes
too: `queue_inner` queues an inner message past them, with any field of it
replaced, and the node seals and sends it as any other (through a `test-hooks` hook, `Node._queue_inner_for_testing`). The peer stays
a full member that follows the group. `post` sends as the local API's route
does, with every field the route takes.

They also change a group's policy, a member's role, the owner and the node's
own safety settings for a group (`change_policy`, `set_role`,
`transfer_ownership`, `set_safety`), read and cast the
human's owner-succession votes (`succession`, `succession_vote`,
`succession_withdraw`, `succession_present`), and read the human's events of
one group (`human_events`, by group, so nothing is marked read) and the
outbox's queued rows (`outbox_queued`). `converged` and `group_state`
compare the nodes through the group view. `state`, the view's fingerprint
(the epoch authenticator), reads through another `test-hooks` hook
(`Node._state_fingerprint_for_testing`).
The human's decisions on join requests go through `approvals`, `approve` and
`reject`, those on held messages through `held_messages`, `approve_message`
and `reject_message`, and the choice of a group's adapters through
`set_adapters`. What no route shows (the join ledger, a failed approval), `stored`
in `stored.py` reads from a node's database, which it stops the node for;
`kept_until` does so until the node has written what is expected.
`identity_of` makes a node a replica: it starts with a copy of
the other node's identity key. A node never lets a device of its own identity in
by itself: `Cluster.invite` and `Cluster.group` approve it
as the inviter's human, and a scenario that accepts an invite itself calls
`Cluster.admitted`.
A group's events read the same whether or not the node still holds it,
so a test that asserts an event is absent first checks the node holds, or
held, the group.

A Rust node's own log records are off by default. With
`AC_TEST_NODE_LOG=1` set for the run, the `test-hooks` build writes each
record a node logs to stderr, one redacted JSON line each, which pytest
shows for a failed scenario. Every node in the run writes to the same
stderr: a node's `daemon_started` names its identity as
`agentconnect.log.hid(node.me)` (`TESTING.md`, the multi-node harness).

## The `browser` host

`Cluster.node` starts a browser member in a Node process of its own
(`agentconnect_harness/browser_node.py`, `runtime-wasm/tests/member.mjs`), on
the test build of runtime-wasm, SQLite's memory VFS and a keystore in memory,
both kept over a `restart`. OPFS and IndexedDB are for the headless-browser
set. A cluster's first node is native, on `rust`: a browser member creates no
group.

The process serves the node's routes on a socket, so the harness drives it as
it does the `rust` host's. It answers them through the two handles an
application has and nothing else: a call with the human's token goes through
the agent's handle, and through the human's only if the agent's leaves it to
the human (`human_only`, `human_decides`).
What a browser member may not do is refused there as it is in a browser.
The one read past the handles is the view's fingerprint (`state`).

Of the events that only a person sees, a browser member shows its person some
kinds (`shown_in_browser` in `testdata/runtime-human-events.json`, ADR-011,
section 7). `human_events` reads those through the person's handle, always from
the first, so that a look marks none of them as read. Asking it for another
kind raises, as do `event_rows` and any read of `GET /v0/events` with the
human's token: "none" would let a scenario pass that checks for its absence.
So does a node with `identity_of`, adapters or a data directory.

List a scenario only if the browser member does what it tests. The first node
is native, so many others pass and say nothing about a browser.

Its time is the cluster's: it moves with `Cluster.advance` only, and wakes the
node's timers that are due.

Moving the clock:

- A Rust node's API server takes its connections' deadlines and its
  certificate's dates from the system's time. With
  `Cluster.node(drive_api_clock=True)` it takes them from a clock of its own
  that starts at the present and moves only when the scenario says so
  (`node.api_clock.advance`), whatever the cluster's clock does. Its
  `sleepers` counts the certificate's renewal and each open connection's
  deadline. The hooks behind it are in the `test-hooks` build only
  (`Node._set_api_clock_for_testing`).
- A scenario checks what a woken timer did only by waiting for the state
  it expects: `await cluster.advance(seconds, until=predicate)`, never an
  assertion straight after `cluster.advance`. A Rust node's timers run on
  its own runtime, not the test's loop, and what they start goes on into
  the store and the relay, so it may not have happened yet when the
  advance returns. No signal says that work is done, so the harness offers
  none. Use `advance_until` to advance again and again until something
  holds.
- Never advance while a relay request the scenario depends on is in
  flight: wait for its outcome first (the refusal's event, say). A Rust
  node's requests wait for their answer on the node's clock, so a jump
  past their deadline ends one as unanswered and its frame is sent again.
- A jump of more than 120 seconds, the default handler timeout, waits until
  no native node hands anything to an adapter. It would cut the hand-over
  off, also one whose message the test has seen already, and the retry,
  with all that is behind it in the group, would wait on a clock that nobody
  moves. To cut one off on purpose, move the node's own clock
  (`node.advance`).
- Never advance eight times or more with nothing waited for between the
  steps. A Rust node pings a relay it hasn't heard from for four steps of 5
  seconds or more, and drops the connection when nothing came in the next
  four. The answer comes in real time, which such a loop doesn't leave it,
  and the reconnect then waits on a clock nobody moves. Take fewer, longer
  steps, or `advance_until`.
- Before cutting a connection or stopping a node, wait until the relay has
  confirmed what the node sent (`node.idle()`): what isn't confirmed is
  rightly sent again on the next connection. That the peer has the message
  doesn't say so.

## What the Rust runtime must hold to

Spike A ([the Python boundary](../docs/spikes/rust-python-boundary.md))
went ahead on these conditions. The first three are
built into the runtime's types:

1. **One batching dispatcher thread** carries every crossing between the
   `tokio` runtime and Python, taking the GIL once per batch. No `tokio`
   worker takes the GIL per hand-over or per completion.
2. **No call into Python while the store lock is held.** The lock order is
   the GIL before the store lock, everywhere, and the store-lock API can't
   be held across a call into Python.
3. **The end of a connection and each hand-over run on the Python loop
   thread.** The end (dropping pending rows, `withdraw` from every adapter)
   is one loop callback. A hand-over starts with a check on the loop thread,
   then starts the handler eagerly.
4. **`aclose()` waits for the handlers it cancelled to stop**, not only for
   its own workers.

Runs have `faulthandler` on: a deadlock across the boundary stops every
Python thread, so only a C-level watchdog can report it.
