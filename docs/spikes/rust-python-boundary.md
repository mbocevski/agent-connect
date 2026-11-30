# Spike: an async Rust runtime driving Python adapters

- **Date:** 2026-11-30
- **Code:** a throwaway crate, `spikes/rust-python-boundary/`, on the
  branch
  [`spike/rust-python-boundary`](https://github.com/mbocevski/agent-connect/tree/spike/rust-python-boundary/spikes/rust-python-boundary).
  It is not merged and not part of the product workspace (its `Cargo.toml`
  is a workspace of its own).
- **Question:** Can a Rust runtime on `tokio` drive the Python adapters
  (webhook, callback/SDK, A2A, MCP, SSE) through PyO3 with the delivery
  guarantees the Python runtime has today? ADR-011 (section 6, spike A)
  makes this a go/no-go before phase 0.

## Result

**Go, with three conditions.** The prototype keeps every guarantee it was
tested for: the #212 races, `aclose()` from a handler, cancellation both
ways, and each item of pi-connect's "must never happen" list with all of
its handlers calling back into the runtime. It does so only with design
rules that the Python runtime never needed, because it runs on one thread:

1. **Every crossing goes through one batching dispatcher thread.** A
   `tokio` worker that takes the GIL for each hand-over spends most of its
   time waiting for it (31 s of waiting in total for 50,000 messages over
   1,000 groups). One dispatcher thread that takes the GIL once per batch
   removes that (0.2 s) and doubles throughput. The same holds in the other
   direction: calls a handler makes into Rust either cross synchronously
   (no I/O: a store read or write) or have their results resolved in
   batches by the dispatcher, never one GIL acquisition per completion on a
   `tokio` thread.
2. **Never call into Python while holding the runtime's store lock.** With
   the GIL, that means one lock order everywhere: the GIL before the store
   lock. The natural Rust order (store lock, then the GIL to call
   `withdraw`) deadlocks against any Python-side caller that holds the GIL
   and waits for the store, and that includes the runtime's own start-time
   check, not only `bind_deliverable`. The deadlock hangs the process so
   that no Python-level watchdog can fire.
3. **Steps that must be atomic with adapter code run on the Python loop
   thread.** The end of a connection (drop pending rows, `withdraw` from
   every adapter) runs as one loop callback, and each hand-over starts with
   a check on the loop thread followed by an eager start. Without this, a
   message the worker picked before the end can be kept by a queue-style
   adapter after it.

These rules belong in phase 1 as structure, not as review checklists: one
dispatcher type for every crossing, a store-lock API that can't be held
across a call into Python, and the end step as a loop callback.

## What was built

| Part | What it does |
|---|---|
| `src/lib.rs` | A `Runtime` pyclass: an in-memory inbox, a `tokio` worker per (group, adapter) with strict per-group order, handler timeouts, retries with backoff, the dispatcher, `aclose(flush)`, the end of a connection, `leave`, `deliverable` for `bind_deliverable`, calls a handler makes back in (`info`, `op`; synchronous, as a Rust future, or batched), and test-only pause points. |
| `src/bridge.py` | The Python half of a hand-over: starts the handler as an asyncio task on the host's loop, reports its outcome to Rust, and cancels it when Rust asks. |
| `tests/adapters.py` | Adapters shaped like the daemon's: a recording one, a waiting one like the SDK's callback adapter, a queue like the MCP delivery queue. |
| `pi_connect/` | pi-connect's scenario, copied byte for byte from pi-connect at `880c5bd` (`upstream/`, see `ORIGIN.md`), its runtime calls mapped onto the prototype (`glue.py`). |
| `bench/` | The load benchmarks, the same loop in plain asyncio, and today's engine delivery loop over its SQLite inbox. |

Python adapters implement `async deliver(delivery)` returning `"ack"` or
`"retry"` (an exception is a retry), and optionally `withdraw(group,
identity)` and `bind_deliverable(check)`, as the daemon's adapters do.

## Tests

28 tests, all passing on Python 3.12, 3.13, 3.14 and 3.15 with one `abi3`
wheel, and five runs in a row without a failure.

| Area | Test | Shows |
|---|---|---|
| Outcomes | Handlers that await, raise, return `"retry"` and hang | A raise and a `"retry"` are retried; a hang reaches the timeout, its asyncio task is cancelled (the handler sees `CancelledError`) and the delivery is retried; order within each of 8 groups holds over 200 messages. |
| | A stuck group | Holds up only itself. |
| `aclose()` | From inside a handler | `in_handler()` is true there (a context variable the bridge sets); the call schedules the shutdown and returns at once, and the shutdown completes after. |
| | With running handlers | Waits up to the flush window for them, then cancels the rest, and returns only once they have stopped. |
| Cancellation | Rust cancels a Python await | The timeout cancels the handler's task. |
| | Python cancels a Rust future | Cancelling the awaitable drops the Rust future. |
| #212: re-check | A delivery parked in one adapter, and in two | Not handed over after the end; the row stays dropped despite the ACK. |
| | 50 groups, ends on the loop while deliveries resume | Nothing from an ended sender after its end, nothing else lost. |
| #212: withdraw | The end withdraws what the queue kept | In the same step, audited. |
| | The worker picked the row, then the end ran | Deterministic, see the design constraints. |
| | The end against an adapter's synchronous section | On the loop thread the step never lands inside it. |
| Lock order | Store lock before the GIL | Deadlocks, unless every Python-side caller releases the GIL while it waits for the store lock (shown in a subprocess). |
| pi-connect | One test per "must never happen" item | Below. |

## Design constraints, and the tests that show them

**Single-threaded asyncio gave the Python runtime atomicity for free.**
Between the engine deciding to hand a row over and a synchronous adapter's
`deliver` running, nothing else runs today. A `tokio` worker decides on its
own thread, so the end of a connection can run in between.
`test_a_message_the_worker_picked_before_the_end_isnt_kept_after_it` makes
the race deterministic: a pause point stops the worker after it picked the
row, the end runs, then the worker goes on. With neither fix, an MCP-style
queue keeps the message after its connection ended. Either fix alone closes
it:

- the bridge re-checks the row on the loop thread and starts the handler
  eagerly (`asyncio.Task(..., eager_start=True)`, Python 3.12), so the
  check and a synchronous adapter's `deliver` are one step on the loop;
- an ACK of a row dropped meanwhile triggers `withdraw` again.

A handler already running when the end comes is not recalled, as in the
Python runtime today.

**The GIL is not a lock for adapter state.** It switches threads every few
milliseconds, also inside an adapter's synchronous section, so a step on a
`tokio` thread can land between an adapter reading its queue and writing
it back. `test_the_end_on_the_loop_thread_never_splits_an_adapters_synchronous_section`
runs the step as a loop callback 20 times against such an adapter and
always finds the ended sender's messages withdrawn.

**Lock order.** `test_store_lock_before_the_gil_deadlocks_unless_python_callers_release_it`
runs, in a subprocess, the end step written the natural Rust way (store
lock, then the GIL) against a handler calling `deliverable` in a loop: it
hangs. With `deliverable` releasing the GIL while it waits for the store
lock it finishes, but the runtime's own start-time check still deadlocked
against the same step in a test run (its stacks dumped by `faulthandler`).
A rule that every caller must follow didn't survive the prototype itself;
hence condition 2 as a type, not a convention.

**A deadlock across the boundary hangs the process hard.** A thread
blocked on the store lock while holding the GIL stops every Python thread,
so `pytest-timeout`'s watchdog never runs. `faulthandler` (a C watchdog)
still dumps the stacks; CI for the port needs it.

**`pyo3-async-runtimes` 0.30.0 doesn't cancel a Python await from Rust.**
`into_future` (and `into_future_with_locals`) schedules the awaitable on
the event loop and returns a future that waits on a oneshot channel;
dropping that future only drops the receiver, and the Python task keeps
running. A handler timeout built on it would leave the handler running. The
prototype's bridge keeps the asyncio task and cancels it with
`call_soon_threadsafe`
(`test_rust_cancelling_a_python_await_cancels_the_task`). The other
direction works as documented: cancelling the awaitable `future_into_py`
returns drops the Rust future
(`test_python_cancelling_a_rust_future_drops_it`). No upstream issue
covers this: the repository's open issues on cancellation are #64 (a
Python future garbage-collected while the Rust one runs on) and #90
(`future_into_py` calling a closed loop during cancellation).

## pi-connect's scenario

pi-connect embeds the SDK in its daemon. Its scenario has three handlers,
and all three call back into the runtime from inside: the fleet handler
reads the group on every message, a catch-up page asks for the next one,
and a membership event runs up to four human-API calls in a row. Its
background loops (5 s batches, 250 ms task artifacts with a 90 s watch
lapse, a 5 s status poll, fleet moves as tasks) run alongside. Every test
goes through the batched dispatcher.

| "Must never happen" (pi-connect's README) | Test | Result |
|---|---|---|
| A message from anyone but the host handled as its session news | Host news and an impostor's, interleaved in nine host groups and batched together | Each handler sees its own message's sender; only the hosts' entries are applied. |
| A delivery after this machine left or was removed | A fleet event makes the handler leave a host's group while that group's worker holds a row; and a handler leaving its own group | Neither the held row nor anything after reaches a handler; `leave` from inside the group's own handler returns without waiting for that handler. |
| A slow handler in one group holding up another | A start awaiting `tmux` for 0.8 s | The other groups' 180 deliveries finish meanwhile. |
| `aclose()` returning while a handler still runs | pi-connect's `close()` during a start; a handler that holds on for 0.3 s after its cancellation and then calls back in | `aclose()` returns only after the handlers stopped; the late call is refused. |
| A handler's runtime call deadlocking on the runtime waiting for that handler | The peak load, compressed, with every handler calling back in, synchronously, as Rust futures, and batched | No stall; all delivered. |

Two things came out of it:

- **The first prototype broke the fourth item.** `aclose()` aborted the
  workers and returned while the cancelled handlers were still unwinding.
  It now counts live handlers and returns once they have stopped. The
  runtime has to track handlers on the Python side as well as its own
  workers.
- **For pi-connect:** the runtime's handler timeout cancels a start that
  `tmux` holds up, and the redelivery runs the start again. pi-connect
  records a start only after `tmux` returned, so a cancelled start that
  `tmux` did run is launched a second time for the same request id
  (`test_the_runtimes_timeout_cancels_a_start_that_tmux_holds_up` counts
  three launches). This is true of the Python runtime's timeout today as
  well; recording the request before the `tmux` call would close it.

**Load.** One device at the README's peak, in real time for 15 s: nine
other hosts' news, three task streams at 4 a second, fleet traffic,
membership events, a reconnect burst of 20 catch-up pages from every host
(each asking for the next), and pi-connect's own loops. Then 100 such
devices sharing one runtime (1,100 groups), to find the headroom. Latency
is from receipt to the handler's return; a "call" is one runtime call a
handler made. Medians of three runs.

| Devices (groups) | Implementation | Delivered | p50 | p99 | Call p99 | Loop lag p99 | GIL wait, total |
|---|---|---|---|---|---|---|---|
| 1 (11) | asyncio, in memory | 408 | 0.14 ms | 0.8 ms | 4 µs | 0.12 ms | - |
| 1 (11) | Rust, synchronous calls | 408 | 0.54 ms | 3.7 ms | 25 µs | 0.14 ms | 0.00 s |
| 1 (11) | Rust, calls as Rust futures | 408 | 0.65 ms | 9.0 ms | 861 µs | 0.18 ms | 0.00 s |
| 1 (11) | Rust, futures batched | 408 | 0.49 ms | 3.8 ms | 265 µs | 0.13 ms | 0.00 s |
| 100 (1,100) | asyncio, in memory | 40,800 | 6.3 ms | 104 ms | 1 µs | 0.43 ms | - |
| 100 (1,100) | Rust, synchronous calls | 39,500 | 7.3 ms | 200 ms | 5 µs | 0.35 ms | 0.12 s |
| 100 (1,100) | Rust, calls as Rust futures | 39,500 | 16.9 ms | 721 ms | 46.8 ms | 1.48 ms | 0.33 s |
| 100 (1,100) | Rust, futures batched | 39,500 | 8.7 ms | 286 ms | 21.2 ms | 0.88 ms | 0.22 s |
| 100 (1,100) | Rust, no dispatcher | 39,200 | 13.7 ms | 329 ms | 2 µs | 0.73 ms | 11.1 s |

At pi-connect's peak every variant has milliseconds to spare. At 100 times
that, re-entrancy is what strains the batched design: a call returned as a
Rust future takes the GIL on a `tokio` thread for its completion, and its
p99 reaches 47 ms. Resolving the futures through the dispatcher halves it;
crossing synchronously avoids it. (The deliveries differ by a few percent
because the load generator sends per tick, and ticks ran slightly fewer
times in the Rust runs.)

## Delivery throughput

**Not like for like with today's engine.** The prototype's inbox is in
memory; the engine's numbers include its SQLite inbox, its framing and the
verification gate. The boundary's own cost is what the batched Rust rows
show against the asyncio rows (the same loop in Python, also in memory).
The engine bench uses groups in the `joining` state, so the gate reads the
stored policy; an `active` group would read it from the core's MLS group,
which the bench doesn't create. Its rows are recorded before its workers
start, and its latency counts from that start.

Python 3.12.16 on the development machine (16 cores, 32 threads). Each
group gets 50 messages in one burst, handed to one Python adapter. Latency
is from receipt to the adapter's ACK; the loop lag is how late a 1 ms
timer fires on the asyncio loop. Medians of three runs. The handler yields
once (`yield`), awaits 2 ms (`io`) or runs about 0.2 ms of synchronous
Python (`cpu`, 20 messages per group).

| Groups | Handler | Implementation | Messages/s | p50 | p99 | Loop lag p99 | GIL wait, total |
|---|---|---|---|---|---|---|---|
| 100 | yield | today's engine | 3,478 | 594 ms | 1,076 ms | 355 ms | - |
| 100 | yield | Rust, batched | 114,080 | 20 ms | 37 ms | 6 ms | 0.01 s |
| 100 | yield | Rust, direct | 52,233 | 51 ms | 87 ms | 7 ms | 2.0 s |
| 100 | yield | asyncio, in memory | 197,804 | 13 ms | 19 ms | 6 ms | - |
| 1,000 | yield | today's engine | 3,031 | 7,540 ms | 12,718 ms | 3,752 ms | - |
| 1,000 | yield | Rust, batched | 97,889 | 253 ms | 464 ms | 11 ms | 0.19 s |
| 1,000 | yield | Rust, direct | 44,291 | 557 ms | 1,066 ms | 25 ms | 30.7 s |
| 1,000 | yield | asyncio, in memory | 172,391 | 146 ms | 229 ms | 76 ms | - |
| 1,000 | io | today's engine | 2,948 | 7,891 ms | 13,190 ms | 3,699 ms | - |
| 1,000 | io | Rust, batched | 81,699 | 299 ms | 560 ms | 12 ms | 0.20 s |
| 1,000 | io | asyncio, in memory | 118,993 | 202 ms | 359 ms | 80 ms | - |
| 1,000 | cpu | Rust, batched | 4,728 | 2,164 ms | 4,210 ms | 355 ms | 0.52 s |
| 1,000 | cpu | Rust, direct | 4,557 | 2,295 ms | 4,346 ms | 342 ms | 90.2 s |
| 1,000 | cpu | asyncio, in memory | 4,891 | 2,043 ms | 4,036 ms | 4,064 ms | - |

How to read it:

- **The boundary's cost is GIL contention, and batching removes most of
  it.** Direct crossings from 32 `tokio` threads waited 31 s (and 90 s with
  CPU-bound handlers) for 50,000 messages; the dispatcher waited 0.2 s.
- **Per hand-over, the boundary adds a few microseconds** (batched Rust
  against the same loop in asyncio). Today's engine spends about 330 µs
  per hand-over, most of it in its SQLite transaction. The boundary is not
  what limits a Rust runtime; storage is, and in the Rust design storage
  runs off the Python loop.
- **The loop stays responsive.** With the runtime's work off the loop, the
  loop lag at 1,000 groups is 11 ms against 76 ms for the same loop in
  asyncio. With CPU-bound handlers the Python CPU limits everything (about
  4,800 messages/s), and batched Rust stays within 3% of asyncio.

## Free-threaded CPython

Untested: `abi3` wheels don't support 3.14t. None of the three conditions
relies on the GIL for safety. Condition 1 is about throughput. Condition 2
becomes "never call into Python while holding the store lock": without a
GIL that specific inversion is gone, but Python code called under a Rust
lock can still wait on locks of its own. Condition 3 relies on the loop
thread, not the GIL: adapter code and the steps that must be atomic with
it all run there. A runtime that ran adapter code on other threads would
lose condition 3 with or without a GIL.

## Not covered

- **Real storage on `tokio` threads:** the prototype's store is in memory.
  Phase 1 measures it with the real schema.
- **The local HTTP API, the relay link and MLS:** out of scope (ADR-011
  keeps the API in Python first).

## Conditions under which the go holds

- Phase 1 builds conditions 1 to 3 above into the runtime's types.
- `aclose()` waits for the handlers it cancelled to stop, not only for its
  own workers.
- Every adapter that waits before handing over takes `bind_deliverable` and
  calls it after the wait, and every adapter that keeps messages after its
  ACK implements `withdraw`, as #212 already requires.
- The harness's `rust` host runs the #212 scenarios and pi-connect's
  scenario unchanged, with `faulthandler` on.
