# ADR-011: One runtime, in Rust, for every host

- **Status:** Proposed. For the agent-connect team to analyse and answer;
  nothing here is decided.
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
  Around it are another 10,000 or so lines of leaf modules it depends on:
  the store facade, the relay client, the safety policy, limits, keystore,
  config, backoff, clock. ADR-005 made it one `Runtime` with three hosts:
  the daemon, the embedded Python SDK, and MCP.

**A member can run only where Python runs.** That rules out browsers, and so
phones without a native app, and every application that isn't Python. The
case that raises it now is pi-connect, an application built on the embedded
SDK: people want their phone to be a device of their fleet, end to end
encrypted like their computers. ADR-010 (human accounts) needs the same
thing for its key client.

**Python was chosen for the edges, not for the runtime.** ADR-001 picked
Python because the A2A SDK is most mature there and most agent frameworks
are Python. The runtime imports nothing from the A2A SDK: A2A and MCP live
in `a2a_adapter/` and `mcp/`, behind the adapter interface. The runtime is
protocol logic that could live in any language.

### What was checked for this proposal

- **The core compiles to `wasm32-unknown-unknown`** once `getrandom` gets
  its `wasm_js` backend and `openmls` its `js` feature: OpenMLS, the libcrux
  provider (post-quantum ciphersuite included) and `openmls_memory_storage`
  all build. **The only blocker is storage:** `rusqlite` with
  `bundled-sqlcipher-vendored-openssl` needs OpenSSL, which doesn't build
  for that target. Storage code in the core sits in `provider.rs` and
  `db.rs`. (Checked with `cargo check`, not a full build; the binary size of
  a release build is still unknown.)
- **The relay protocol suits browsers.** The WebSocket authenticates in band
  (a challenge frame, SPEC §8.2), so browsers' lack of custom WebSocket
  headers doesn't matter. The signed REST routes (§8.1.1) use an
  `Authorization` header: browsers can send it, but the relay would need to
  answer CORS preflights.

## Options

1. **A second runtime in TypeScript for browsers.** Two implementations of
   the same security-critical rules (ordering, recovery, authorisation, the
   SAS run, the journal), each to test, audit and keep in step. Every future
   SPEC change made twice. Rejected.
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
             browser through runtime-wasm + sdk/web; later others
```

The runtime crate owns the state machines and their order of operations.
Hosts own processes, listening sockets, configuration files, OS users and
the adapters that deliver to agents.

### 2. Platform seams

Each is a trait with a native and a browser implementation, and a test one:

| Seam | Native | Browser | Test |
| --- | --- | --- | --- |
| `Storage` (both databases, with the transactions ADR-004 relies on) | SQLCipher via `rusqlite`, as today | see 4 | in-memory |
| `KeyStore` (the database keys, `IK` and `SK` at rest) | OS keyring or file, as `keystore.py` does | a non-extractable WebCrypto key in IndexedDB wrapping the database key | in-memory |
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
  (ADR-005's notes); Python runs only the handler.
- **Points to design with care:** cancellation crossing the boundary
  (`aclose()` from inside a handler, ADR-005), GIL contention under many
  groups, and errors raised in Python handlers mapping to `RETRY`.
- The local HTTP API (`ApiServer`) can stay in Python first and move later;
  nothing in this proposal needs it in Rust.

### 4. Storage in the browser

The open design question. What it must give the runtime:

- **The ADR-004 guarantees:** a receive that is processed, recorded and only
  then acked survives a crash at any point. Today that's two SQLCipher
  databases and a journal across them.
- **Encryption at rest** comparable to ADR-002 and ADR-003, against someone
  who copies the browser profile.

Candidates for the team to weigh:

- **SQLite compiled to WebAssembly on OPFS** (the Origin Private File System,
  through a dedicated worker's synchronous access handles). Real
  transactions, the same schema as native, and the core's `rusqlite` code
  mostly unchanged. Encryption: a SQLCipher build for WebAssembly, or
  encrypting values with a WebCrypto key before they reach SQLite. Needs
  OPFS, which current Chrome, Firefox and Safari ship.
- **IndexedDB with application-level encryption.** Available everywhere, but
  its transactions commit when the event loop goes idle, which fights async
  code and makes the ADR-004 guarantees hard to keep.

The first is the proposal's lean; the team's view of SQLCipher in
WebAssembly decides the encryption half.

### 5. The relay and the directory

- **CORS** on the signed REST routes and on the directory's read routes.
- **Waking a sleeping device:** phones close WebSockets in the background.
  A content-free Web Push from the relay ("this mailbox has mail") brings a
  device back. The relay then learns a push endpoint per mailbox: a new
  metadata row for SPEC §12, and opt-in per mailbox.
- No change to any frame, envelope or MLS message: a browser is a member
  like any other.

### 6. How to port without changing behaviour

The Python runtime is the specification-in-practice: 55 harness scenario
files run against two hosts (`daemon`, `embedded`), plus 57 test files in
`daemon/tests`, the contract vectors in `testdata/`, crash-consistency tests
built on failpoints, and property tests. The port keeps all of them as the
contract:

- **Phase 0: the contract.** Add a `rust` host to the harness (`HOSTS` in
  `harness/src/agentconnect_harness/cluster.py`), expected to fail
  everywhere at first. List the `daemon/tests` that test runtime behaviour
  rather than Python internals, and make them drive the runtime through its
  public interface, so they run against either implementation.
- **Phase 1: seams and leaves.** The platform traits, the storage over the
  existing databases (same schema: a Rust runtime opens today's data
  directories), the relay client, and the leaf modules: limits, the safety
  policy, backoff, identity, config types.
- **Phase 2: the engine, by path.** Receive and the processing journal;
  send and the outbox; groups (create, invite, join, commit, leave,
  remove); the SAS run; trust and approvals; floor control; knocks and
  listings last. Each path lands with the harness scenarios that exercise
  it passing on the `rust` host.
- **Differential checks** while both exist: the same scenario on the Python
  and the Rust host must produce the same events, the same deliveries and
  the same database rows, compared by the harness.
- **Phase 3: cut-over.** The Python hosts switch to the Rust runtime,
  `agentconnect/runtime/` is deleted, and the harness drops the Python
  runtime's host. One release, with no data migration.
- **Phase 4: the browser.** Browser storage, keystore and transport;
  `runtime-wasm` and a TypeScript package `sdk/web`; a `browser` host in the
  harness (the runtime as WebAssembly in Node for the fast tier, a headless
  browser for a smaller set); the relay's CORS and push.
- **Feature work during the port** lands in Python and is ported with its
  slice, or waits; the team decides which features are frozen.

Assurance carried over: crash-consistency tests through failpoints in Rust,
property tests (Hypothesis cases ported to `proptest`, or kept in Python
driving the binding), fuzzing of the receive path with the existing
`cargo-fuzz` setup, mutation testing and the coverage ratchet.

### 7. Effort, roughly

From the code's size, not measured; for the team to correct:

| Phase | Rough size |
| --- | --- |
| 0 and 1: contract, seams, leaves | 3 to 5 weeks |
| 2: the engine | 2 to 3 months |
| 3: cut-over of the Python hosts | 3 to 5 weeks |
| 4: browser (storage, bindings, SDK, relay) | 1.5 to 2.5 months |

So 5 to 7 months to a browser member, about 4 of them before any browser
work, which pays off on its own: one runtime instead of a runtime per
language.

## Risks

- **Behaviour drift during the port.** Mitigated by the harness, the
  differential checks and a cut-over only at parity; the risk is in what
  the tests don't cover.
- **The Python boundary:** async, cancellation and the GIL under load.
  Worth a spike before phase 2 commits to the design.
- **Browser storage:** encryption maturity of SQLCipher in WebAssembly, OPFS
  limits on mobile Safari, and quota eviction (a browser may delete storage
  under pressure; persistent storage must be requested, and a member must
  survive losing it by rejoining).
- **Bundle size** of the runtime and core as WebAssembly: unknown; a build in
  phase 1 settles it.
- **Served code:** a browser member runs code its origin serves. Whoever
  controls that origin controls the member (ADR-010 discusses the key
  client). Applications must say so; this proposal doesn't change it.
- **The team's bandwidth** while v0 still changes.

## Questions for the team

1. Is a Rust runtime shared by every host the direction, or is a second
   runtime per language acceptable?
2. Browser storage: SQLite on OPFS (and how to encrypt it) or IndexedDB?
3. Which parts of `daemon/tests` test behaviour and should move to the
   contract, and which test Python internals?
4. Is a spike on the Python boundary (an async Rust runtime driving Python
   adapters, with `aclose()` from a handler) the right first step?
5. Feature freeze during phase 2: full, or features ported in their slice?
6. Push for sleeping devices: in the relay, or a separate service?

## Consequences, if accepted

- ADR-001 changes: Rust for the core, the relay **and the runtime**; Python
  for the hosts, the adapters and the SDK.
- ADR-005 gains a host: the browser.
- ADR-002 and ADR-003 gain the `Storage` and `KeyStore` seams and a browser
  implementation.
- SPEC §12 gains the push-endpoint metadata row, if push lands in the relay.
- Applications (pi-connect first) get members on phones and in browsers,
  and ADR-010's key client becomes a real member.
