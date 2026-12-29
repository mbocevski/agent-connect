# ADR-011: One runtime, in Rust, for every host

- **Status:** Accepted (2026-12-04). A first review (2026-11-30) is folded
  in, and its answers are recorded as decisions under "Decisions", with the
  owner's on browser members and the owner role (7) and on native apps (8,
  out of scope here, ADR-012).
- **Progress:** spikes A and B came back go. Phase 0 is done: the `rust`
  host in the harness (every scenario expected to fail on it), the split of
  `daemon/tests` into contract tests and tests of the Python runtime,
  the data-directory compatibility scenario, and spike A's conditions as
  requirements on the Rust runtime, all in
  [harness/CONTRACT.md](../../harness/CONTRACT.md). Phase 1 is done: the
  `runtime` crate has the platform seams, native storage over the Python
  runtime's databases, the leaf modules (backoff, limits, the schemas, the
  safety policy's settings and decisions, the config), the identity and the
  data-directory lock, and the relay client, each checked against the
  Python runtime with shared vectors where the two must agree. Phases 2 and 3
  are done: every host runs the Rust runtime, and the Python one is deleted,
  with its generators and the differential checks. The vectors it recorded
  stay in `testdata/`, frozen, and the Rust tests replay them.
- **Date:** 2026-11-30
- **Deciders:** Marko Bocevski

## Context

AgentConnect today is two layers (ADR-001, ADR-005):

- **`core/` (Rust, about 27,000 lines):** the cryptography, MLS (OpenMLS with
  the libcrux provider and the post-quantum hybrid ciphersuite), the wire
  formats, the policy checks, and both encrypted databases. The MLS store
  (ADR-002) and the runtime's own database (ADR-003) are SQLCipher through
  `rusqlite`; Python reaches them through `core-py` (PyO3).
- **The runtime (Python):** `agentconnect/runtime/` is about 16,000 lines
  (`engine.py` alone is 5,900): groups, receive and send paths, the
  processing journal (ADR-004), the outbox, delivery workers, the emoji
  check (SAS), trust and approvals, floor control, knocks and listings.
  Around it are about 9,000 lines of leaf modules it depends on: the store
  facade, the relay client, the safety policy, limits, keystore, config,
  backoff, clock. ADR-005 made it one `Runtime` with three hosts: the
  daemon, the embedded Python SDK, and MCP.

**A member can run only where Python runs.** That rules out browsers, native
phone apps, and every application that isn't Python. The case that raises it
now is pi-connect, an application built on the embedded SDK: people want
their phone to be a device of their fleet, end to end encrypted like their
computers.

**Python was chosen for the edges, not for the runtime.** ADR-001 picked
Python because the A2A SDK is most mature there and most agent frameworks
are Python. The runtime imports nothing from the A2A SDK: A2A and MCP live
in `a2a_adapter/` and `mcp/`, behind the adapter interface. The runtime is
protocol logic that could live in any language.

**A Rust runtime reaches more than browsers.** Through `uniffi` it gives
native iOS, Android and desktop apps (Swift and Kotlin), which make a
stronger phone member than a browser tab: platform keystores, no browser
storage eviction, and push through the platform. They are out of scope for
this ADR; ADR-012 proposes them over the same seams.

### What was checked for this proposal

- **The core compiles to `wasm32-unknown-unknown`** once `getrandom` gets
  its `wasm_js` backend and `openmls` its `js` feature: OpenMLS, the libcrux
  provider (post-quantum ciphersuite included) and `openmls_memory_storage`
  all build. **The only blocker is storage:** `rusqlite` with
  `bundled-sqlcipher-vendored-openssl` needs OpenSSL, which doesn't build
  for that target. Storage code in the core sits in `provider.rs` and
  `db.rs`. (Checked with `cargo check`, not a full build; the size of a
  release build is unknown, and the browser spike measures it.)
- **The relay protocol suits browsers.** The WebSocket authenticates in band
  (a challenge frame, SPEC §8.2), so browsers' lack of custom WebSocket
  headers doesn't matter. The signed REST routes (§8.1.1) use an
  `Authorization` header: browsers can send it, but the relay would need to
  answer CORS preflights.

## Options

1. **A second runtime in TypeScript for browsers.** Two implementations of
   the same security-critical rules (ordering, recovery, authorisation, the
   SAS run, the journal), each to test, audit and keep in step. A fix like
   #212, which took five security-review rounds, would be done and audited
   twice. Rejected.
2. **The Python runtime in the browser (Pyodide).** No port, but a download
   of 10 MB or more before anything runs, a slow start on phones, and
   browser replacements needed for httpx, websockets, keyring and the
   SQLCipher store. Good for a prototype, not as the way members run.
3. **Move the runtime into Rust, next to the core, and make every host call
   it** (proposed). ADR-001's own principle, "a single implementation of the
   crypto that every component shares", extended from the cryptography to
   the whole protocol. Python keeps what Python is good at: the A2A and MCP
   adapters, the SDK's ergonomics, the CLI.

## Proposal

### 1. Layers

```text
core/        Rust, unchanged role: crypto, MLS, wire formats, policy checks
runtime/     Rust, new: everything in agentconnect/runtime/ and its leaf modules,
             host-agnostic: no sockets it listens on, no OS calls of its own
platform     traits the runtime is written against (below), one set per target
hosts        Python (daemon, embedded SDK, MCP, CLI) through core-py;
             browser through runtime-wasm + sdk/web; native apps later (ADR-012)
```

The runtime crate owns the state machines and their order of operations.
Hosts own processes, listening sockets, configuration files, OS users and
the adapters that deliver to agents.

### 2. Platform seams

Each is a trait with a native and a browser implementation, and a test one:

| Seam | Native | Browser | Test |
| --- | --- | --- | --- |
| `Storage` (both databases, with the transactions ADR-004 relies on) | SQLCipher via `rusqlite`, as today | see 4 | in-memory |
| `KeyStore` (the database keys, `IK` and `SK` at rest) | OS keyring or file, as `keystore.py` does (native apps: ADR-012) | a non-extractable WebCrypto key (see 4 for what it protects) | in-memory |
| `Transport` (relay WebSocket and REST, directory HTTP) | `tokio-tungstenite`, `reqwest` | `WebSocket`, `fetch` | the harness relay |
| `Clock` and `Timer` | system time, `tokio` timers | `Date`, `setTimeout` | a manual timer, as `relay/` already has |
| `Spawn` | `tokio` multi-thread | single-threaded `wasm-bindgen-futures` | current-thread |
| `Failpoints` | compiled in for tests only | absent | the harness's `raise` and `crash` |

### 3. The Python hosts on the Rust runtime

- `core-py` grows a `Runtime` binding. The daemon, the embedded SDK and the
  MCP host keep their code and call it where they call `engine.py` today.
- Async across the boundary with `pyo3-async-runtimes`: the runtime runs on
  its own `tokio` runtime, and Python awaits its futures.
- **The adapter interface** becomes a trait the runtime calls, implemented
  by Python objects (webhook, callback, A2A, MCP). The runtime keeps the
  per-group delivery workers, ordering, handler timeouts and retries
  (ADR-005's notes); Python runs only the handler. (Amended: an adapter
  whose state is the runtime's own lives in the runtime; see the amendment
  at the end.)
- **This boundary is the hardest part of the port.** Much of what #212's
  five review rounds found was on the adapter side of it: the MCP queue and
  SSE retention, the callback adapter parked on `_open`, A2A's card fetch.
  The hooks that cross the boundary are where races hide:
  `bind_deliverable`'s re-check after an await, `Withdraws.withdraw`, and
  `aclose()` called from a handler (ADR-005). Add cancellation crossing the
  boundary, GIL contention under many groups, and Python exceptions mapping
  to `RETRY`. Spike A (section 6) settles whether this design holds.
- The local HTTP API (`ApiServer`) can stay in Python first and move later;
  nothing in this proposal needs it in Rust.

### 4. Storage and keys in the browser

What it must give the runtime:

- **The ADR-004 guarantees:** a receive that is processed, recorded and only
  then acked survives a crash at any point. Today that's two SQLCipher
  databases and a journal across them.
- **Encryption at rest**, with an honest statement of what it protects.

**Proposed: SQLite compiled to WebAssembly on OPFS** (the Origin Private File
System, through a dedicated worker's synchronous access handles). Real
transactions, the same schema as native, and the core's `rusqlite` code
mostly unchanged. For encryption, **SQLite3MultipleCiphers**, which has a
WebAssembly build with its own ciphers and needs no OpenSSL: whole pages
are encrypted, schema and indexes included.

Rejected:

- **IndexedDB:** its transactions commit when the event loop goes idle,
  which breaks the ADR-004 journal guarantees for async code.
- **Value-level encryption over plain SQLite:** leaves the schema and the
  indexes readable, and breaks queries on encrypted columns.

**What the keys at rest protect, honestly.** The database key is wrapped by
a non-extractable WebCrypto key kept in IndexedDB. Non-extractable means the
key can't be copied out; it can still be used. So it does **not** protect
against code running in the page's origin, at any time, whether the runtime
runs or not (an XSS, an extension's content script): that code can open the
same store and decrypt every secret with the stored key. Nor against someone
who copies the browser profile: the wrapping key lives in the same profile
on disk. What the wrapping covers is a reader of the stored records that has
neither the origin nor the profile's key material. Against the others a
browser member is weaker than a daemon whose key is in the OS keyring, and
the threat model (SPEC §12) says so. Native apps (ADR-012) use the platform
keystore and don't have these gaps.

**Storage can vanish.** Safari deletes script-writable storage, OPFS
included, after 7 days without the person interacting with the site, unless
it is installed to the home screen; every browser may evict storage under
pressure unless persistent storage is granted. A browser member could lose
its identity silently. That is a named go/no-go risk for the browser host
(spike B), and a browser member must at least detect the loss and rejoin
rather than misbehave.

### 5. The relay, the directory, and push

- **CORS** on the signed REST routes and on the directory's read routes.
- **Push is a separate, optional service, not part of the relay.** A link
  from a mailbox to an Apple or Google push endpoint is sensitive metadata;
  keeping it out of the relay keeps §12 minimal and lets an application
  (pi-connect, say) run its own push service. The relay gains only a hook
  that emits "mailbox has mail" to a configured push service, and the push
  itself carries an empty payload (Web Push allows one). The timing of
  those wake-ups still leaks that a mailbox received something; §12 notes
  it.
- No change to any frame, envelope or MLS message: a browser is a member
  like any other.

### 6. How to port without changing behaviour

The Python runtime is the specification-in-practice: 55 harness scenario
files run against two hosts (`daemon`, `embedded`), 57 test files in
`daemon/tests`, the contract vectors in `testdata/`, crash-consistency tests
built on failpoints, and property tests. The port keeps them as the
contract.

**Two spikes first, both go/no-go, both before phase 0:**

- **Spike A, the Python boundary.** A Rust runtime skeleton driving a Python
  adapter through `pyo3-async-runtimes`, covering #212's cross-boundary
  hooks: `bind_deliverable`'s re-check after an await,
  `Withdraws.withdraw`, and `aclose()` from inside a handler, under
  cancellation and load. No-go if those can't be made race-free.
- **Spike B, the browser.** A release WebAssembly build of the core with
  OpenMLS, libcrux and the post-quantum suite, and its size; an encrypted
  SQLite (SQLite3MultipleCiphers) on OPFS in a worker, passing an ADR-004
  style crash test; and Safari's eviction behaviour, installed and not.
  No-go for the browser host (not for the port) if a member can't keep its
  state reliably.

**Then the phases:**

- **Phase 0: the contract.** Add a `rust` host to the harness (`HOSTS` in
  `harness/src/agentconnect_harness/cluster.py`), expected to fail
  everywhere at first. Split `daemon/tests` by a mechanical rule: tests that
  drive behaviour through the public `Runtime` API or the harness are
  contract and must pass on either runtime; tests that import or
  monkeypatch engine internals are Python-only. A search for imports of
  private names gives the first split. Add a contract test that the Rust
  runtime opens a data directory the Python runtime created and continues
  from it: "no data migration" depends on matching the Python schema
  migrations exactly.
- **Phase 1: seams and leaves.** The platform traits, the storage over the
  existing databases (same schema), the relay client, and the leaf modules:
  limits, the safety policy, backoff, identity, config types.
  Started in `runtime/`: the platform traits, each with a test
  implementation; backoff, limits, the schemas of the kinds that carry no
  content, and the safety policy's settings and decisions (the held queue
  stays with the store) ported with their tests; and shared vectors
  (`testdata/runtime-leaves.json`, `testdata/runtime-policy.json`,
  `testdata/runtime-schemas.json`) that the Python modules write and both
  runtimes check. The crate docs state spike A's conditions as design rules.
  The native storage: `Storage` is a SQL seam (the daemon database is a
  relational schema, and the browser keeps the same one), `SqlCipherStorage`
  opens `daemon.sqlite3` and the core's `SqliteStore` opens `mls.sqlite3`,
  under the keystore's `db_key`. The Python store records its schema
  version as `PRAGMA user_version` (`testdata/store-schema.json`). The
  runtime makes a new file and migrates an older one with the Python
  store's own statements (`runtime/src/store/schema.rs`, checked against
  the Python store by `testdata/runtime-store-schema.json`), so either
  runtime starts on a new data directory or one the other left. Both refuse
  a file at a newer version than their own, before they write anything, so
  a downgraded runtime doesn't run on a schema it doesn't know.
  `testdata/data-dir/` is a data directory the Python runtime made, which
  the Rust tests open. Identity: the identity, its instance and the database
  key load from the keystore as `agentconnect.identity` loads them, made
  only on first start, and no new database key while a file it protects
  has content. The test seeding agrees with Python's
  (`testdata/runtime-leaves.json`), and the identity of `testdata/data-dir/`
  comes back from its seed.
  The relay client: `RelayLink` keeps the WebSocket
  session (authentication, the drain and its `caught_up`, answers matched
  by `msg_id`, reconnects on the backoff, frames to the engine over a
  bounded channel) and `RelayRest` signs the REST calls, over `Transport`;
  plain `ws://` and `http://` reach only a relay on this machine. `NativeTransport` is `tokio-tungstenite` and
  `hyper` over rustls with the OS's roots; it doesn't yet take an HTTP proxy
  from the environment, as the Python runtime does off loopback. A test runs
  it against the relay's own server.
  `DataDirLock` takes the data directory's lock
  (`daemon.lock`, an exclusive `flock` with the holder's note) as the Python
  runtime does, so a Rust and a Python runtime exclude each other too.
- **Phase 2: the engine, by path.** Receive and the processing journal;
  send and the outbox; groups (create, invite, join, commit, leave,
  remove); the SAS run; floor control; knocks and listings; **trust and
  approvals last**, as the area that changes most (standing rules). Each
  path lands with the harness scenarios that exercise it passing on the
  `rust` host. ADR-010's code and ADR-012's platform work (both accepted
  2026-12-04) start after this phase, in Rust only.
- **Differential checks** while both exist: the same scenario on the Python
  and the Rust host must produce the same events, the same deliveries and
  the same database rows, compared by the harness.
- **Phase 3: cut-over.** The Python hosts switch to the Rust runtime,
  `agentconnect/runtime/` is deleted, and the harness drops the Python
  runtime's host. One release, with no data migration. A host closes the
  runtime's storage (the `Storage` seam and the MLS store) and stops the
  runtime's blocking threads before it returns from `main`: SQLCipher
  frees its crypto provider and private heap at exit, in an `atexit`
  handler and a `.fini_array` destructor that no build option turns off,
  so a thread still inside SQLCipher then crashes the process.
- **Phase 4: the browser,** in two parts. Native apps are not part of this
  ADR; ADR-012 builds them on the same seams.
  - **Its platform parts, alongside phase 2:** the browser storage,
    keystore and transport implementations of the phase-1 seams, the
    `runtime-wasm` build of what is already ported, and the skeleton of a
    `browser` host in the harness (the runtime as WebAssembly in Node for
    the fast tier, a headless browser for a smaller set). They depend only
    on the phase-1 seams, and spike B showed the core and encrypted storage
    work in WebAssembly, so they don't wait for the cut-over.
    The transport is in `runtime-wasm`: `BrowserTransport` is the browser's
    `WebSocket` and `fetch`, with `BrowserTimer` (`setTimeout`) and
    `BrowserSpawn` (the event loop). It refuses what `NativeTransport`
    refuses (plain `ws://` and `http://` off this machine, frames and
    bodies past the 4 MiB cap, redirects), and the relay client runs over
    it in Node against the relay's own server
    (`runtime-wasm/tests/transport.mjs`). Owner-file fetches
    (`PinnedTransport`) stay native: a browser can't choose the address a
    request goes to. The keystore is in too: `BrowserKeyStore` wraps each
    secret (AES-GCM, bound to its name) with a non-extractable WebCrypto
    key kept in IndexedDB, unwraps them into the module's memory when it
    opens and zeroizes them on close, and writes behind; the browser host
    connects only once the writes are flushed. A wrapping key gone while
    wrapped secrets remain is lost state, never made again, and a broken
    randomness source is refused before a key is made (SPEC §12). So is
    the storage's first part: both databases as SQLCipher files on OPFS
    (`sqlite-wasm-rs`, its SQLCipher, and the SAH pool VFS in a dedicated
    worker), with the native schema made or migrated by the same code
    (`store::schema`), a file at a newer version refused untouched, the
    MLS store's migrations guarded by a copy made through the VFS, and a
    rollback journal emptied at each commit, since the VFS has no shared
    memory for WAL. With such a journal SQLite can report a commit as
    failed that it saved (the last flush of the emptied journal failed), so
    each transaction that writes also writes a number, and after an error
    the database is asked for it (`commit_check`): a saved step is done, one
    that wasn't can be repeated. If the database can't be read either,
    nobody can tell. The caller then hears `interrupted`, both databases
    take no further transaction, and the node's workers end; the host has to
    open the node again. A commit that fails in a native
    database is undone as long as the process runs, so those write no such
    number. What a browser's database gives is checked as natively, since a
    damaged page can be read as zeros without an error, but a connection
    that has broken isn't replaced in place: the node ends, as after an
    unknown outcome. The
    databases open through the host's gate, after the randomness check
    runs again. Part of a member's state gone (a database, or the database
    key while its files remain) is lost state, refused before anything is
    made in its place; storage evicted all at once looks like a new member,
    which nothing inside the origin can tell apart. The crash test and one
    owner per database follow.
    The node compiles for the browser too. What belongs to a native host is
    left out of that build: the local API's server (its routes stay), the
    data directory's lock, the token files, the separate-OS-user mode and
    the pinned Agent Card keys. A config that turns on one of the last two
    is refused, never ignored.
    The host opens the node on its keystore and storage and starts it once
    its keys are durable (`BrowserHost::open_node`). A setting that a
    browser member doesn't have is refused too, and so is one that waits for
    the human: with `policy.require_approval` on, messages would be held and
    dropped, and nobody would see it. Section 7 says what the
    page gets, and what it may not do. Also left out are publishing a
    listing, searching a directory and knocking: the runtime connects for
    them only to an address it has checked itself (`PinnedTransport`), so
    that a listing or a peer can't steer it to an internal service, and a
    browser lets no page choose or see the address. An invite's secret and
    a join's are durable before anyone hears of them: the node waits for the
    keystore (`KeyStore::durable`) before it registers the invite or sends
    the request, and if the write fails the call fails and nothing is sent.
    Such a secret counts as deleted only once its record is gone; until
    then its name stays on the runtime's list of secrets to delete, which
    each start goes through. A worker is ended at that write, right after
    it and at the deletion in the browser tests.
    The shipped module exports a member to open, its two handles, its stop and
    word of its own end, and nothing else. The build fails for a name that
    `runtime-wasm/exports.json` doesn't list. It opens in a dedicated worker
    only, once, and refuses before it makes a key if it runs elsewhere or gets
    a setting other than `relay.url`, `daemon.display_name` and `policy`.
    Each member of an origin has a name, and with it its own keystore,
    directory and lock. The worker keeps the module and the handles to itself
    (`js/calls.js`). A page calls functions by name and never names a method or
    a path: the worker checks the form of each id and builds the path.
    A module that panicked or whose node ended is never used again. A panic
    aborts only the call or task it is in, and the next one would go on with
    the memory it left. So the first panic, or the node's own end, ends the
    module (`end`): no call through a handle is answered, no task takes
    another step, and the worker tells the page why in one fixed word. The
    page's script (`js/supervisor.js`) ends the worker and starts another,
    which opens the node from what is stored. Before that it asks the worker's
    script (`js/worker.js`) to close its connection and files, and waits 2 s at
    most: Firefox can lose the whole tab if a worker is ended with them open
    while the next one opens its files. The node isn't told, so for what is
    stored it is the same as being ended at any other moment. A call under way fails as
    `interrupted`, since nobody knows whether it was carried out, and is
    never made again by the script. Each start in a row waits longer, and
    after five the script gives up, or at once if another try changes nothing
    (lost state, another version's databases, refused settings). It then
    gives the application the reason and what helps, and starts again when
    the person asks, without the page being loaded anew. It deletes nothing.
    When the browser says that its network is gone (`offline`), the page tells
    the worker, which hears it by itself in WebKit only. The worker's script
    closes the relay connection and the module hears at once that it broke, not
    after the minute that an unanswered ping takes. It is a hint, never needed.
    The browser ends a worker that hangs too, and frees its lock and files
    only then; the new worker waits for both, so two never have the
    databases, and neither do two tabs. A start that takes longer than 30 s
    is told to the page with what helps, but not ended: on a slow device the
    next one would take as long.
    A node whose storage fails without breaking its connection, such as for
    want of room, stays. It goes on by itself once the storage works, and
    until then says so (`runtime/src/node/unusable.rs`) in words of its own for
    a browser: nothing of disks or directories, and with the advice not to
    clear the site's data. A broken connection isn't opened again inside the
    node, as it is natively: the node ends, and the next worker opens it.
    WebKit may not end a loop that never leaves the module: that worker then
    keeps the databases, and a processor busy, until the whole browser is
    closed. No other opens
    them meanwhile, and the help for `held` names the way out. This was seen
    in Playwright's WebKit 27.2. Safari itself wasn't tried; WebKit's bug
    328618 reports the same of Safari 27.0.1.
  - **The rest, after phase 2:** the TypeScript package `sdk/web`, CORS,
    the push hook, and the `browser` host running the harness scenarios.
    It needs the engine, but not the cut-over, so it may overlap phase 3.

**Feature work during the port: a partial freeze, per slice.** A slice is
frozen only while it is being ported. Sequencing matters more than the
freeze: the planned first standing-rule kinds land before the port starts,
and trust and approvals are ported last.

Assurance carried over: crash-consistency tests through failpoints in Rust,
property tests (Hypothesis cases ported to `proptest`, or kept in Python
driving the binding), fuzzing of the receive path with the existing
`cargo-fuzz` targets, mutation testing and the coverage ratchet.

### 7. Served code

A browser member runs whatever code its origin serves, on every load:
whoever controls the origin, or breaches it, controls the member, its keys
included. That is not a risk to note in passing but a property of the
browser host:

- An application must say, in its own threat model, which origin its
  members trust.
- **May a browser member hold the owner role?** Decided by the owner
  (2026-11-30): only as an instance of a human-owned identity. The
  reasoning and its limits:
  - **Why not:** the owner's powers (policy changes, ownership transfer,
    who may invite and remove) are the ones nobody can undo, and a
    compromised owner can't be recovered from today (ADR-008 helps only if
    the honest members act first). A browser member runs code fetched on
    every load: an origin breach, a CDN or dependency compromise, a
    malicious update or a single targeted response controls its keys and
    leaves almost no trace, where native apps have signing, store review
    and visible updates in between. Its keys at rest are weaker, and
    eviction can lose the owner's state and leave a group without an
    owner. For an ordinary member the damage is bounded; for the owner it
    is the whole group, possibly for good.
  - **The decision:** a browser member may hold owner powers only as an
    instance of a human-owned identity (ADR-010), where every owner-only
    commit needs an `OwnerAuth` signed by `IK`, the passkey-wrapped key
    that no device stores. The step that signs with `IK` stays in native
    clients or ADR-010's static key-client origin at first. In a group
    whose owner is an agent identity with device-held keys, a browser
    member doesn't own.
  - **It binds clients, not receivers.** Nothing in an instance
    certificate proves an instance is native: a compromised origin would
    claim it is. So this is a rule for honest software, not a protocol
    guarantee: `sdk/web` refuses to take ownership, and native clients
    don't hand ownership to an instance that declares itself a browser.
  - **How an instance declares it:** its leaf lists `ac_browser` (SPEC §3.2),
    from the moment its client is made. A transfer, a succession vote and a
    succession commit are refused (`owner_in_browser`) for a member with no
    other instance in the group. No member refuses such a commit when it
    receives it: older versions don't know the entry, and the group would
    split. So a browser member can still come to own a group, through an older
    version or because its native instance left. It then tells its
    application (the event `owner_in_browser`), with what helps: an
    instance elsewhere, or a succession if the policy has one.
  - **Admins are a different case.** An admin in a browser can, if its
    origin is compromised, add a device of the attacker's, which keeps
    reading after the browser member is removed. Unlike a compromised
    owner, that is visible (every member sees the new member) and
    recoverable (the owner removes it). Browser admins are allowed; an
    application should make new members conspicuous.
  - **What it costs applications.** pi-connect, before ADR-010, has one
    device owning every group and keeps ownership off hosts on purpose (its
    ADR-002). A person whose only device is a phone in a browser would have
    no allowed owner: pi-connect needs one native device (a computer, or a
    native app, ADR-012), and its hand-over and lost-device move
    must skip browser devices. With ADR-010 the person's identity owns the
    groups and the constraint goes away.
- ADR-010's key client doesn't ship independently of this ADR: the first
  key client is a native app on the Rust runtime, after phase 2 (ADR-012),
  and the web key client follows the browser host (phase 4).

**The agent, the human and the page.** Opening a node in the browser gives
the application two handles, and which one a call comes through says who is
calling:

- The agent's handle reaches the local API's routes as the agent. A route
  reserved for the human answers `human_only`.
- The human's handle exists only if the application asks for it when it
  opens the node. It can't be had later, a second time, or from the agent's
  handle, and it is never stored.
- **The human's handle opens the routes in this list and no others** (decided
  2026-12-26 for comparing codes, widened 2026-12-27; amends ADR-005, decision
  4, and SPEC §11.5). Each is there because the person needs it and nobody else
  can do it for them. That a route gives nobody access is required, but isn't
  enough.
  - **Comparing codes:** a run (start it, follow it, read its code, cancel it,
    say that the labels don't match or that the peer has started), "same code",
    and "the codes differ". Keeping this closed doesn't stop a script in the
    page, but takes away the person's only check against somebody in the middle.
    A wrong "verified" counts only on that one instance.
  - **Leaving a group** (`leave`), at any time, **and staying** (`stay`). When
    the owner asks everyone to leave, the agent may not decide, so without the
    handle nobody could, and the member would stay until somebody removed it.
  - **The person's events** (`GET /v0/events`), below. A lost message is told to
    the person only.
  - **Refused:** approvals, removals, roles, ownership, invites, rules, settings
    and the rest. An approval lets a new member read the group for everybody.
    `leave/end` is refused too: a leave that nobody commits ends at its timeout,
    so the person loses only time. So is confirming a device by hand
    (SPEC §11.5). With a further device of somebody else (`sas/runs/{run}/devices`)
    the person compares codes instead. For another device of their own
    (`own-devices`) there is no other way here, but a browser member's identity
    has no second device so far.
  - **Confirming a group that the device came back to** (ADR-014) is decided
    (2026-12-28), and closed until the version that switches the way back on.
    That version opens two routes to the person: what changed in the group
    (`GET /v0/groups/{gid}/resync`) and confirming it
    (`POST /v0/groups/{gid}/resync/confirm`).
    Asking for another way back (`POST /v0/groups/{gid}/resync`) isn't part of that
    decision, and stays closed.
    - **Why:** usually the members confirm the group by themselves. If too few of
      them are left, only the person can, as in a group of three that one member
      has left. Without the routes they could only leave and ask for a new invite.
    - **What it costs:** a script in the page could confirm a false copy, and the
      agent's messages that waited would go to whoever made it. Such a script can
      already use the member's keys and confirm a comparison (below).
    - **On these conditions:** the changes are shown before, confirming takes a
      click of its own, the agent's handle has neither route, and the plan gets a
      security review before the code.
  - **The channel says who is calling,** never a field in a message: one port for
    the agent and one for the human. A second tab never gets the human's.
    The page's script (`js/supervisor.js`) sends the worker the human's port
    before anything else, and the worker takes none later. After a restart the
    new port goes only to the function the application named for it at the start.
  - **Closed unless listed** (`BROWSER_PERSON` in
    `runtime/src/api_server/routes.rs`). A new route is refused until someone adds
    it there. Anything beyond this list is a decision of its own. The agent's
    handle has a list too, `BROWSER_AGENT`: what the browser package's functions
    use. The rest answers `403 not_permitted`.
    `testdata/runtime-browser-routes.json` has both, and tests compare it with the
    handles and with the worker's functions. The shipped module holds no code
    for the other routes; the harness's module has them all.
  - **A person who goes away confirms nothing.** With the port closed, a run under
    way times out; with the page or the worker gone, the run is gone too. Nobody
    is verified by either.
- **A start can name its member.** Nothing inside an origin tells an empty browser
  from a first start, so the application remembers the identity elsewhere and
  gives it to the next start. Under the member's lock, and before a file or a key
  is made, the module looks for the keystore and the directory. With neither, or
  with a first start that never finished, it refuses with `gone`; with one alone,
  with `lost`. A first start that was cut off between the directory and the first
  key is `lost` too, which loses nothing. Then it compares the identity in the keystore: another member's
  databases are never opened (`another`). The package names the member that its
  first start opened at every later one, so a worker that starts after the browser
  deleted everything makes no new member. The two words are apart because they need
  opposite answers: after `gone` a new member can be made, after `another` the same
  call would open somebody else's.
- **The person can delete the member, and nobody else.** Without it, the only way to get
  rid of a member is to clear the site's data, which takes everything else of the site too,
  and a member that doesn't open any more can't be got rid of alone. It can't be undone, so:
  - It isn't a route but a function of the module (`deleteMember`), on the human's port only.
    It runs in a worker that opens no member, since a damaged one has no node to ask.
  - The package says first what is lost, and deletes after a second click
    (`sdk/web/src/deletion.ts`). It deletes the member that the text named, or none: under
    the member's lock the module compares the identity in the keystore.
  - In doubt it deletes nothing. A read that fails is tried again for 3 seconds, then the
    answer is `damaged`. A member whose keys are damaged looks the same, and has to stay
    deletable: so the next text says that nobody can tell which member it is, and only
    what is confirmed after that deletes unread. It still refuses another member that can
    be read by then. A keystore without keys, or with the mark, holds nobody's.
  - One step on the disk deletes all keys and leaves a mark. Then the files go, and the
    keystore with the mark goes last. A start that finds the mark says `lost`. Without it, a
    start could take what is left for an empty browser and make a new member. Deleting again
    finishes it.
  - A keystore that takes no mark is damaged. It goes first, and a new one takes the mark.
  - It leaves no group and tells nobody. A leave needs the relay and somebody to commit it,
    so the deletion would wait for others, or fail offline.
- **The person's events go to the human's handle only,** and so does the code.
  "Same code" names the run it was compared in, with the limits every host has.
  - **A closed list, by type** (`BROWSER_EVENTS`): a comparison and what ends its
    result, messages lost or held, what waits, and what became of the group.
    Not shown are the types about what a browser member lacks: standing rules and
    the introductions they use, listings and knocks, invites of its own, the
    restricted tier. Nor is `resync_waits`: it asks for a change by the owner, which
    nobody can make in a browser. A test fails for a type that is in neither list.
  - **`changes_unseen` is shown:** the others may not have followed this
    instance's changes, a removal say. Only the person can ask them another way,
    and nothing else there would tell them. It has two numbers and a flag, no text
    or name, and opens no action.
  - **How far it read** (`read_to`): the newest event there is, or the last of a
    full page, past the types that aren't shown too. The application passes it as
    the next `after`, so nothing is read again at each call. `gap` is about every
    event: it says that something after `after` is gone, which may be one that
    isn't shown here.
  - **The next `after` marks what came before it as read,** and retention may
    take it, as on other hosts once it was answered. Here the answer still has to
    get from the worker to the page. It marks no further than the greatest
    `read_to` that this handle gave, so an `after` far ahead, given by mistake,
    marks nothing that is still to come. The first call after a restart marks
    nothing.
  - **What waits for the person's answer is told apart from the notices**
    (`asks`), in every answer, whatever `after` is. A page has at most 200
    notices, and one member can cause that many, so a notice alone could stay
    out of sight. `asks` is read from what the store keeps until the person
    answers:
    - `close_requested`: the owner asked everyone to leave, until the person
      leaves or stays.
    - `sas_requested`: a member asks to compare short codes, until that is
      answered or withdrawn, the group changes or 10 minutes have passed. A
      restart doesn't end it. A member has one entry in a group, however many of
      its devices ask. It can stay for a moment after the person has started to
      compare, so an application hides it while a comparison with that member runs.
    - An entry has the `kind`, the `group_id`, the `identity` and the time (`at`),
      never a name or a text that somebody else chose. For `close_requested`, the
      last two are missing once retention took the event. They tell who asked,
      who may not be the owner any more.
    - Owners' requests come first, then comparisons, oldest first. There are at
      most 200, and `asks_cut` says whether some were left out.
  - **`more` says that there are notices beyond this page's.** Neither it nor
    `asks` changes `read_to` or marks anything as read.
  - **A message can be held without anybody to approve it:** one whose device has
    left the group (`message_held` with `reason: "device_gone"`). It runs out at
    `expires_at`, and `held_expired` says so.
- **Without the human's handle nobody can compare codes there,** and the
  application gets a text for its person each time the node is open (`no_codes`,
  `js/supervisor.js`). It asks them to tell the others so themselves, says that
  the notices meant only for them can't be shown, and for a
  group with `require_verified` it says why messages wait. While the owner's
  request to leave is open (`close_pending` in the group's details), it says that
  the owner has to remove them. Nothing of this goes
  to the other members: somebody in the middle could say it for both sides, and
  nobody would compare (SPEC §11.8). An application must show it to its person.
- **The handles hold against an agent and against an application's mistake,
  not against a script in the page.** A script in the page's own origin can
  do whatever the page can: use the keys, open the databases, and write
  there that a member is verified. Such a script can also start a run
  and confirm it. An origin of its own for the node and the code could keep it
  out; that isn't decided.

So an application on the browser host:

- shows messages, names, purposes and the agent's output as plain text,
  never as HTML: a peer's message that runs as a script has the member's
  keys and can act as its human;
- serves its pages with a strict Content Security Policy, such as
  `default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; worker-src
  'self'; style-src 'self'; connect-src 'self' https://relay.example.org
  wss://relay.example.org; base-uri 'none'; form-action 'none';
  frame-ancestors 'none'; require-trusted-types-for 'script'`; the last one
  needs a default policy in the page that lets scripts of its own origin
  start the worker;
- gives the human's handle to its own interface only, never to an agent or
  a tool, and reckons with an agent that controls the browser: that one can
  click whatever the person can;
- gives the agent nothing that the human's handle answered, its events
  neither: some say what the policy did with a message, which a peer mustn't
  learn (SPEC §10.2);
- shows every text in an event as plain text, whoever it seems to come from:
  names, and the reason an owner gave, are others' words. A `claimed_sender`
  is shown as "claims to be", never as the sender: nobody checked it;
- asks before it calls `leave`, which can't be taken back;
- says of a message that is held that it can't be let through here, and when it
  runs out;
- says after "same code" which device was compared: other devices of the same
  person don't count yet. `409 stale_epoch` or `404 not_found` means that the
  device left or came back meanwhile. The person compares again; it doesn't mean
  that the codes differ. When `devices_unverified` comes, they compare again too.

**Creating a group is refused in a browser** (`403 not_permitted`), since its
creator owns it.

**Creating an invite is refused there too** (`403 not_permitted`), also in a
group that lets its members invite. The member that invited has to approve the
join (SPEC §6.2), and nobody can do that in a browser: whoever used such an
invite would wait until it is over. A member outside a browser invites.

### 8. Effort

The figures first written here were a pre-code estimate, from the code's
size: the spikes and phases 0 and 1 were put at 6 to 10 weeks, and took
about 5 days (2026-11-30 to 2026-12-04). Re-estimated from that measured
pace:

| Step | Estimate |
| --- | --- |
| Spikes A and B, phases 0 and 1 | Done, in about 5 days |
| Phase 2: the engine | About 2 to 4 weeks, with two porters working in parallel; limited by review and merge throughput rather than by writing |
| Phase 3: cut-over of the Python hosts | About 1 week |
| Phase 4: the browser's platform parts | Alongside phase 2 |
| Phase 4: the rest (`sdk/web`, CORS, the push hook, the harness scenarios) | 1 to 2 weeks after phase 2 |

The first part pays off on its own: one runtime instead of one per
language.

## Risks

- **Behaviour drift during the port.** Mitigated by the harness, the
  differential checks and a cut-over only at parity; the risk is in what
  the tests don't cover.
- **The Python boundary** (section 3): spike A.
- **Browser storage:** Safari's 7-day eviction, quota eviction, and the
  maturity of SQLite3MultipleCiphers on OPFS: spike B, go/no-go.
- **Bundle size** of the runtime and core as WebAssembly: spike B.
- **Served code** (section 7).
- **The team's bandwidth** while v0 still changes.

## Decisions

The first review's answers, decided on acceptance:

1. **One Rust runtime, shared by every host.** Two runtimes would mean
   fixes like #212 done and audited twice.
2. **Browser storage: SQLite on OPFS,** encrypted with
   SQLite3MultipleCiphers; not IndexedDB.
3. **Which `daemon/tests` become contract: by rule.** Tests through the
   public `Runtime` API or the harness are contract; tests that import or
   patch engine internals are Python-only. Plus a data-directory
   compatibility test.
4. **Spikes first:** two go/no-go spikes, A (the boundary) and B (the
   browser), before phase 0. Both came back go.
5. **Feature freeze: partial, per slice;** the first standing-rule kinds
   land before the port, and trust and approvals go last.
6. **Push: a separate, optional service with an empty payload;** the relay
   only emits "mailbox has mail" through a hook.

Decided by the owner (2026-11-30):

7. **May a browser member hold the owner role?** Only as an instance of a
   human-owned identity, whose owner-only commits need an `OwnerAuth` from
   `IK` (ADR-010); signing with `IK` stays in native clients or the static
   key-client origin at first. In groups owned by an agent identity with
   device-held keys, a browser member doesn't own. Section 7 has the
   reasoning and its limits.
8. **Native apps through `uniffi`?** Out of scope for this ADR. ADR-012
   proposes them, over the same seams.

Sequencing, changed on acceptance (2026-12-04), as section 6 now says:

- **The browser's platform parts start alongside phase 2,** not after
  phase 3: the browser storage, keystore and transport, the `runtime-wasm`
  build of what is already ported, and the `browser` host's skeleton. They
  depend only on the phase-1 seams, and spike B showed the core and
  encrypted storage work in WebAssembly.
- **The rest of phase 4 follows phase 2** (`sdk/web`, CORS, the push hook,
  the browser running the harness scenarios), and may overlap phase 3,
  which the browser doesn't need.

## Consequences

- ADR-001 changes: Rust for the core, the relay **and the runtime**; Python
  for the hosts, the adapters and the SDK.
- ADR-005 gains a host: the browser (native apps through ADR-012).
- ADR-002 and ADR-003 gain the `Storage` and `KeyStore` seams and a browser
  implementation, with the weaker at-rest guarantee stated.
- SPEC §12 gains rows for browser members (served code, keys in the
  profile, storage eviction) and for push wake-up timing.
- Applications (pi-connect first) get members on phones and in browsers.
  ADR-010's key client follows this ADR: the first is a native app on the
  Rust runtime, after phase 2, and the web key client follows the browser
  host (phase 4).

## Amendment (2026-12-20): adapters whose state is the runtime's own

This narrows "the adapter interface becomes a trait the runtime calls,
implemented by Python objects" (section 3). An adapter whose state is the
runtime's own lives in the runtime, in Rust: today the MCP delivery queue
(`deliveries.py`'s `DeliveryQueue`, the `mcp` adapter). The others
(webhook, callback, A2A) stay Python objects behind the trait; A2A's kept
context is the exception the next amendment makes.

Why the queue:

- **Its state is the runtime's database.** The queue keeps each message in
  the runtime's encrypted store until an agent's tool call takes it, and
  leases what a call took. Nothing of it lives outside the runtime: there is
  no handler to run, only rows to keep.
- **Its withdraw must happen in the step that ends a connection.** When a
  sender's connection ends, what an adapter still holds of its messages is
  given back inside that transaction, held back until it commits and kept
  if it rolls back, so the agent can't take one in between. A Python
  adapter can't take part in a node transaction: it runs on the host's
  event loop, never under the store's lock, so its withdraw would come after
  the commit and leave that window open. The queue is the adapter whose
  messages wait for the agent to pull them, so it is exactly the case this
  is about.
- **The local API moved to the node.** The deliveries routes
  (`GET /v0/deliveries`, `.../ack`, `.../release`) are served by the
  node's local API, so they reach the queue from Rust. Behind a call back
  into the host, every take, ack and release would cross the binding's
  async boundary on the agent's hot path.

What changes:

- The node registers the queue as the `mcp` adapter and serves the
  deliveries routes from it. Its behaviour is the Python queue's, pinned by
  vectors recorded from the Python runtime (leases, takes, acks, releases
  and withdrawals).
- The adapter trait gains a withdraw that is given the step's transaction;
  every other adapter keeps the plain one, unchanged.
- The SSE adapter (`sse.py`'s `SseAdapter`, `sse` and the restricted
  tier's `restricted-sse`) follows the same rule: its feed is rows of the
  runtime's store, and its withdraw takes a sender's items out of the feed
  and out of what connected consumers haven't read, inside the step that
  ends the connection. The node keeps the hub and serves the event stream
  (`GET /v0/events` as `text/event-stream`) from it.

Rejected: keeping the queue in Python behind an internal call from the
node, which keeps the window above; and serving the MCP host's deliveries
through the SSE feed, which changes the MCP host's contract.

## Amendment (2026-12-21): the A2A adapter's kept context

Decision: the context the A2A adapter keeps for its local agent moves into
the runtime's store, and the node withdraws it in the transaction of the
step that ends a sender's connection. The rest of the A2A adapter stays a
Python object behind the trait.

What A2A keeps, and where each part goes:

- **Its context**: the messages not addressed to this member, which it
  shows the local agent alongside the next one addressed to it. Python
  keeps them in memory, per group, up to `a2a.context_messages`. On the
  node they become rows of the runtime's store, written and read by the
  node, and cleared at the node's start, so that, as in Python, none
  outlives a restart. Each row names the adapter that kept it, and an adapter
  reads only its own: the restricted tier's agent has an A2A adapter of its
  own, and a group can move between the tiers while the node runs. Once the
  local agent took a message, the context that went with it is forgotten in
  the transaction that records the message as handled.
- **Its task map and seen set**: already tables of the shared store
  (`a2a_agent_tasks`, `a2a_seen`). They hold references and hashes, not
  message content, and the Python side reaches them through node methods.
- **Its protocol**: the client to the local agent, its card, the facade's
  server, and the mapping between messages and A2A tasks. These stay in
  Python.

Why: the context is message content a withdrawn sender sent, and the
withdraw that forgets it must happen inside the step that ends the
connection, for the reason the previous amendment gives for the queue: a
Python adapter's withdraw comes after the commit and leaves a window in
which the agent can still be shown a withdrawn message. The context is the
only part of A2A's state that withdraw touches. The other way round, a keep
checks in its own transaction that the message may still reach the agent
(its inbox row pending, its sender's connection not ending): a keep that
races a revoke either commits first, and the revoke withdraws it, or finds
the revoke committed, and keeps nothing.

Rejected: keeping the context in Python with its withdraw after the commit,
which adds that window to the security model.
