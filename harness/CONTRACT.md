# The runtime contract

What any AgentConnect runtime must pass: the Python runtime today, and the
Rust runtime that [ADR-011](../docs/adr/011-runtime-in-rust.md) ports it to.
This is ADR-011's phase 0. The port changes no behaviour, so these tests
stay as they are and every runtime runs them.

## What is in it

- **The harness scenarios** (`harness/tests`). Each runs once per host:
  - `daemon`: the Python runtime as `agentconnectd` runs it;
  - `embedded`: the Python runtime under the SDK's embedded host;
  - `rust`: the Rust runtime;
  - `browser`: the Rust runtime as WebAssembly, a browser member (ADR-011
    phase 4). Every scenario is expected to fail on it
    (`BrowserRuntimeMissingError`, strict) until the browser member runs it,
    so one that starts passing as phases 2 and 4 land shows up, and its mark
    comes off. In the fast tier it will run as WebAssembly in Node, on a test
    storage without OPFS.

  The harness builds the `daemon` and `embedded` nodes on the Python runtime
  itself (`agentconnect_harness/python_nodes.py`), and their scenarios' names
  say `python-daemon` and `python-embedded`. So they go on checking the Python
  runtime after the shipped hosts have moved to the Rust one, until it is
  deleted. The scenarios about a host itself (`HOST_SCENARIOS` there: its
  start and stop, its configuration, the CLI against it, the README
  quickstart, the SDK's calls) run on the hosts as they ship, and say
  `daemon` and `embedded`. Add a new scenario of that kind to the list.

  A smaller set runs in a headless browser (`just test-browser`,
  `harness/browser/tests`), outside `just test`: runtime-wasm in Chromium,
  Firefox and WebKit against the harness relay, today the relay link over
  the browser's WebSocket, the transport's refusals and the keystore on
  real IndexedDB, and the browser storage on real OPFS in a dedicated
  worker.

- **The contract tests in `daemon/tests`**, the `[contract]` table of
  [`daemon/tests/contract.toml`](../daemon/tests/contract.toml). Each takes
  the `runtime_api` fixture and reads the runtime from it (`Runtime`,
  `AgentApi` and the rest of the `agentconnect.runtime` package's surface),
  never from the Python runtime's modules. The fixture runs each one on the
  `python` and the `rust` runtime.

- **The wire vectors** in `testdata/`, which the core already checks from
  Rust and from Python (`just contract`).

- **Data-directory compatibility**
  (`harness/tests/test_data_dir_compat.py`). The Python runtime makes a
  data directory (an identity, a group, messages both ways), and the runtime
  under test opens it and carries on:
  - the same identity and instance;
  - the same group at the same epoch;
  - nothing delivered again;
  - messages both ways.

  ADR-011's "no data migration" depends on it.

## Differential checks

A scenario can also be run on two hosts and their traces compared
(`agentconnect_harness.twin`, the `twin` fixture). Both runs get the same
seed, so the same keys, identities, instances and group, mailbox and invite
ids, and the same fake clock start. Each run has a relay of its own. A
run's trace is, per node:

- the events and deliveries its adapter got;
- the rows of the tables the ported paths own, read from the data
  directory once the nodes have stopped: `groups`, `members`, `inbox`,
  `outbox`, `transcript`, `events`, `audit` and `kv`, unless the test names
  others. The tables of later paths join the list as each path is ported
  (`approvals`, `joins`, `invites`, `auto_connections`, `succession_votes`,
  `hops` and the rest). MLS state, and its randomness, is in the core's own
  database, which isn't read.

Seeded values are compared as they are, so a port that derives them
differently fails. Message, event and request ids are random on every host:
the trace finds them by field (`msg_id`, `event_id`, `request_id`, inside
JSON text columns too) and renames each to `<idN>` in order of first
appearance, wherever it appears. Two runs match when they use the same ids
in the same places. Byte columns hold ciphertext or keys, random by design,
and are compared by length (`<blob N bytes>`). A mismatch fails with the
unified diff of the two traces.

A scenario waits for each step's effect before the next step: the rows of
steps that overlap (a member's announcement and a message sent at the same
time) land in either order, on any host.

`twin.compare(scenario)` compares `daemon` with `rust`. A test that does
carries `@pytest.mark.differential` and, like every `rust` item, is
expected to fail with `RustRuntimeMissingError` until its path is ported.
`harness/tests/test_twin.py` also compares `daemon` with `embedded`, which
run the same runtime, so the fixture itself is shown to be deterministic.

## How `daemon/tests` is split

`scripts/classify_tests.py` classifies every test by what it reaches: its
body, its fixtures, and the module's helpers they use. The result is
committed as `daemon/tests/contract.toml`.

- **`python_internal`:** it uses or patches a name from a runtime submodule
  (`agentconnect.runtime.<x>`, which ADR-005 keeps from the hosts) or from
  one of the runtime's leaf modules, which ADR-011 ports with the engine:
  `store`, `relay`, `limits`, `policy`, `backoff`, `identity`, `tasks`,
  `schemas` and `directory_client`. A test that builds a runtime and reads
  a private attribute counts too, except the core's `_*_for_testing`
  hooks. Its line in the list gives the first such thing found.
- **`contract`:** none of that, and it builds or inspects a runtime through
  the public surface.
- **`host`:** neither. It tests Python code that stays Python
  (configuration, the CLI, the adapters, sockets) without a runtime.

The `classify-tests` hook (pre-commit, so `just lint` and CI too) and
`scripts/tests/test_classify_tests.py` fail when the committed list is out
of date, so each new test gets classified (`python
scripts/classify_tests.py --write`). The test also fails when a contract
test doesn't take `runtime_api`.

`Seeded`, from the `identity` leaf module, counts as public: the public
`Options` takes it for deterministic keys and ids, and a Rust runtime takes
its seed the same way.

A Python-internal test isn't converted ahead of the port. When ADR-011's
phase 2 ports a path, the tests of that path's engine code become harness
scenarios or contract tests that pass on `rust`, or they go with the Python
code they test.

## The `rust` host

On `rust`, `Cluster.node` starts a node on the Rust runtime through
core-py's `agentconnect_core.Node` (`agentconnect_harness/rust_node.py`).
It gets the config tables a Python host's config gives (the node's relay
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
It has no change
pulse, so its waits read the node again every 20 ms, and on any
frame through a relay proxy; so does a Python node's wait in a cluster
that has a Rust node.

A scenario and the cluster's helpers (`Cluster.group`, `invite`, `settle`)
run on every host through what both nodes offer: `create_group`,
`create_invite`, `accept_invite`, `send`, `epoch`, `has_group`,
`settled_at`, `idle` and `wait_texts`. On the Rust node these go through
its local API (a read in a wait's predicate blocks until the node
answers). One cluster can hold nodes on both runtimes (`host=` on
`Cluster.node`), so a scenario can check that they talk to each other. A
node keeps its keys in its data directory, so a scenario can restart it
(`restart`), or open its files while it is stopped. A
node that asks for what the Rust node doesn't take
yet (extra adapters, the Python API server, `Options` seams or
other config) raises `RustRuntimeMissingError`.

Scenario files are wired to the `rust` host one by one:

- A file that isn't wired yet still raises `RustRuntimeMissingError` on
  `rust`, and the plugin marks each of its `rust` items as expected to
  fail with exactly that error (`xfail`, strict).
- A wired file carries `pytestmark = pytest.mark.rust_wired`, and its
  `rust` items run on the Rust node.
- A wired scenario that fails on `rust` because a path isn't ported yet
  carries `@pytest.mark.rust_pending("<what it waits on>")`. It is a
  strict expected failure: the run reports the reason, and a pass fails
  the run, so the mark comes off when the path lands. Any failure counts
  as the expected one, a hang to the test's timeout included, so an
  `XFAIL` there says only that the scenario doesn't pass yet. The mark goes
  only on a scenario in a wired file, never on a differential one: the
  plugin refuses it elsewhere.

A scenario may mix the hosts. `Cluster.group(n, first_host=...)` puts
the first member, which creates the group and invites the others, on
another host. `cluster.python_host` is `daemon` on `rust` for a member
the scenario drives through the Python daemon's own calls (an Update, an
internal send), which no local API route offers, and the cluster's own
host elsewhere.

Both node kinds offer what a scenario checks through their public
surfaces: `mailbox`, `group_info`, `audit`, `introduce` and `leave`. A
refusal raises the same `ApiCallError` on both: a Python daemon's is
turned into what the local API would answer. `inbox_state` reads an
inbox row, which no route gives, through a hook only the `test-hooks`
build has (`Node._inbox_state_for_testing`), and that
`scripts/check_wheel_hooks.py` keeps out of release wheels.

A peer that doesn't keep to the sender's own checks is one of these nodes
too: `queue_inner` queues an inner message past them, with any field of it
replaced, and the node seals and sends it as any other (on the Rust node
through a `test-hooks` hook, `Node._queue_inner_for_testing`). The peer stays
a full member that follows the group. `post` sends as the local API's route
does, with every field the route takes.

They also change a group's policy, a member's role, the owner and the node's
own safety settings for a group (`change_policy`, `set_role`,
`transfer_ownership`, `set_safety`), read and cast the
human's owner-succession votes (`succession`, `succession_vote`,
`succession_withdraw`, `succession_present`), and read the human's events of
one group (`human_events`, by group, so nothing is marked read) and the
outbox's queued rows (`outbox_queued`). So `converged` and `group_state`
compare both kinds through the group view. `state`, the view's fingerprint
(the epoch authenticator), reads through another `test-hooks` hook
(`Node._state_fingerprint_for_testing`).
The human's decisions on join requests go through `approvals`, `approve` and
`reject`, those on held messages through `held_messages`, `approve_message`
and `reject_message`, and the choice of a group's adapters through
`set_adapters`. What no route shows (the join ledger, a failed approval), `stored`
in `twin.py` reads from a node's database, which it stops the node for;
`kept_until` does so until the node has written what is expected.
`identity_of` makes a node a replica on every host: it starts with a copy of
the other node's identity key.
A group's events read the same whether or not the node still holds it,
so a test that asserts an event is absent first checks the node holds, or
held, the group.

A Rust node's own log records are off by default. With
`AC_TEST_NODE_LOG=1` set for the run, the `test-hooks` build writes each
record a node logs to stderr, one redacted JSON line each, which pytest
shows for a failed scenario. Every node in the run writes to the same
stderr: a node's `daemon_started` names its identity as
`agentconnect.log.hid(node.me)` (`TESTING.md`, the multi-node harness).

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
  The Python daemon waits on the loop's own time, so only a Rust node
  shows it.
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

A contract test in `daemon/tests` runs on `rust` through
`agentconnect.runtime.node`, the `Runtime` and `AgentApi` over the Rust
node, and has to pass there: the plugin marks none of them. The surface runs
the delivery queue and adapters that only receive, and refuses one that keeps
deliveries, waits before handing them over or sends.

## What covers the scenarios that stay off the node

A scenario runs on the Rust node when its file is marked `rust_wired`, its
`hosts` mark (if any) names `rust` and it has no `rust_pending` mark. Every
other scenario function is listed in `harness/tests/coverage-transfer/`, one
file per area, with what covers its behaviour on the Rust runtime. The
statuses and references are those of `daemon/tests/coverage-transfer.toml`
(`scripts/coverage_transfer.py` explains them), except that a harness scenario
covers one only if it runs on the node.

`just coverage-map` fails when an entry's cover names a test that doesn't
exist, or a status lacks what it needs. A scenario with no entry counts as
unreviewed, and an entry whose scenario is gone or runs on the node now is
left aside: both are listed and fail nothing, so a new scenario breaks no one
else's change. `just coverage-map --write` adds and drops entries and keeps
what was reviewed; a new file's area is set in the script's `HARNESS_AREAS`.
`just coverage-map --strict` fails while anything is unreviewed or a gap, and
must pass before the Python runtime is deleted.

## What the Rust runtime must hold to

Spike A ([the Python boundary](../docs/spikes/rust-python-boundary.md))
went ahead on these conditions. They are requirements on the `rust` host,
and phase 1 builds the first three into the runtime's types:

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

The `rust` host also runs the #212 scenarios and pi-connect's scenario
unchanged, with `faulthandler` on: a deadlock across the boundary stops
every Python thread, so only a C-level watchdog can report it.
