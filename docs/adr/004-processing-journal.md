# ADR-004: A processing journal for crash-consistent receive and commit paths

- **Status:** Accepted
- **Date:** 2026-10-17
- **Deciders:** Marko Bocevski

## Context

Processing an MLS message is one-shot. `Group::process` consumes the
message's ratchet key or merges a commit, and that state change is stored in
the core's SQLCipher store (`mls.sqlite3`). The daemon then records what the
message means in its own database (`daemon.sqlite3`, ADR-003): the inbox row
with the plaintext, the member and policy cache, the epoch, events, queued
Agent Cards. Only then does it ack the relay.

The two databases share no transaction. A crash, or any exception, between
the core's write and the daemon's loses the message for good: the relay
redelivers the unacked frame, and the core rejects it because its key is
already used. For a commit, the merge survives but the daemon's bookkeeping
doesn't, so its view of the group goes stale. The review of the daemon found
the same shape of gap in five more places:

1. **Welcome:** the core keeps the joined group, the daemon has no row for
   it, and the redelivered Welcome fails on the spent KeyPackage.
2. **Own-commit confirmation:** the merge on `accepted` happens before the
   daemon records it, and a resend after a restart can't be confirmed again.
3. **Leave/removal:** the core state was deleted before the daemon marked
   the group, so a crash left an "active" group with no MLS state.
4. **Invite creation:** the relay registered the invite before the daemon
   recorded it, which orphaned the secret.
5. `synchronous=NORMAL` in WAL mode: a power loss could undo daemon
   transactions whose effects (frames, acks) had already gone out.

The core was not atomic on its own either. OpenMLS's SQLite provider owned
its connection, so the core's records went through a second connection, and
a merge was a dozen separate autocommit writes. A crash in the middle could
leave a torn group.

## Options

### A. A processing journal in the core's store

The core writes the result of processing (the event with the decrypted
message, the commit summary, the joined group id) to a journal table **in the
same SQLite transaction** as the MLS state change, keyed by the caller's id
for the message (`sender/msg_id`) and bound to the SHA-256 of its bytes.
Processing the same bytes under the same key again returns the journalled
result instead of failing. The daemon records the result, consumes the
entry (its plaintext is deleted and its key and hash kept to recognise a
redelivery), and only then acks. On start it finishes every entry not yet
consumed.

### B. Two-phase stage/commit

`process` returns a staged result without storing anything. The daemon
records the result and then tells the core to commit.

- The crash window moves rather than closes: between the daemon's commit and
  the core's, the daemon has recorded a message whose key the core will
  reuse. After a restart the core decrypts it again, and the daemon must
  deduplicate it anyway (its inbox does), so B needs most of A's
  bookkeeping.
- OpenMLS writes to storage *during* `process_message` and
  `merge_staged_commit`. Staging would mean buffering every storage write in
  memory and replaying it later, which is a second storage provider of our
  own.
- An application message would stay decryptable until the daemon commits,
  so the plaintext path depends on the daemon finishing promptly.

### C. Move the daemon's tables into the core's database

One file, one connection, so `process` and the inbox insert share a
transaction. That makes the core run the daemon's schema and SQL, crosses
the PyO3 boundary for every daemon query on the MLS connection, and still
doesn't help with effects outside SQLite (keystore, relay). It would also
undo ADR-003's separation of keys.

## Decision

**Option A.**

### Core

- **One connection.** `SqliteStore` owns a single `rusqlite::Connection`.
  OpenMLS's state goes through `openmls_sqlite_storage::SqliteStorageProvider`
  over a *borrowed* `&Connection`, created per call by a thin delegating
  `StorageProvider` (`provider.rs`). The OpenMLS book's guidance is the same:
  the storage traits have no transaction API, so atomicity comes from the
  backing store, by running the provider against the connection that holds
  the transaction. A shared `Arc<Connection>` isn't possible
  (`Connection` is `Send` but not `Sync`, and the store must be `Send`), and
  the crate forbids `unsafe`, so delegation is the safe way to share it.
  Records and the journal (`agentconnect_journal`) use the same connection.
- **Every operation is a transaction** (a SQLite savepoint, so they nest):
  group creation, KeyPackage creation, every commit build, confirm, discard,
  seal, process, join and delete. On failure the transaction rolls back and
  the in-memory group is reloaded from the store, so a failed step leaves
  nothing behind and can be retried. Two failures commit on purpose: an own
  commit lost (SPEC §8.3: the pending commit is discarded) and a failed
  Welcome (SPEC §6.3: the KeyPackage is spent), unless the store itself
  failed. A panic rolls back too (the transaction guard runs on unwind).
- **The journal.** `Group::process_journaled`,
  `Group::confirm_pending_commit_journaled` and `Client::join_journaled`
  take a key and opaque caller context. `Client::journal_pending`,
  `journal_consume` and `journal_purge` complete the API. An own commit is
  journalled under the key its fan-out copy arrives under
  (`own mailbox/msg_id`), so whichever of `accepted` and the fan-out comes
  first confirms it and the other gets the same result. A key reused for
  other bytes is `JournalConflict`; a consumed key is `Duplicate`.
  `Client::join_journaled_or_leave` journals the leave of a Welcome it
  refuses (SPEC §9.1), with the `msg_id` to send it under, in the transaction
  that spends the KeyPackage. It opens the group before that, in a
  transaction of its own that is always rolled back; a crash in between
  leaves the store as it was, and the Welcome, not acked yet, comes again.
  `Client::refused_joins` lists those entries, and `journal_pending` leaves
  them out, since they joined nothing.
- `synchronous=FULL` and `secure_delete=ON` on the store, so consumed
  plaintext is overwritten.

### Daemon

- Every journalled result is finished by recording its effects (the inbox
  row, members, policy, epoch, events, queued sends) in **one** daemon
  transaction. The inbox row `(sender, msg_id)` is the marker that the entry
  was applied, so a replay after that transaction only consumes the entry.
  A member's group message is recorded and journalled under its envelope
  sender only once the core has checked that sender (SPEC §7.1); a
  Welcome, join request or knock under its sender prefixed with its kind's
  key space (`welcome:`, `join:`, `knock:`), and a frame dropped before any
  check not at all. A member's message that fails alone before the core
  checked its sender is recorded under `unchecked:` and its sender. Entries an older daemon journalled under the bare
  sender are still finished under that key.
  Events are recorded in the transaction, each with a stable `event_id`;
  adapters are told after it commits, and an event is marked notified once
  the adapter accepted it. Effects outside SQLite (deleting the core's group state, the
  join secret) run after it and are swept on start if a crash skipped them.
- Who joined or left a group comes from the commit summary, not from a diff
  of the cache, so a replay emits the same events.
- On start (and on every reconnect) the inbound worker first finishes every
  pending journal entry. Transient failures are retried in order with the
  same key; a retry that finds the result journalled records it once, so
  delivery to the adapter stays exactly-once.
- A removal records the daemon's state first and deletes the core's after.
- Invites are recorded as `registering` before the relay hears of them; one
  left behind by a crash is revoked and its secret deleted on the next
  connect. A registration that ends opens the invite only if it is still
  `registering`: one revoked or closed meanwhile is `revoking`, and is
  revoked at the relay once the registration ended.
- The daemon database uses `synchronous=FULL`.

### Fault injection

Both sides have test-only failpoints at every step boundary (TESTING.md).
They are inert unless a test arms one: one atomic load (core) or one falsy
check (daemon) per point.

## Consequences

- Nothing visible to peers changes: no wire format, no relay behaviour.
  SPEC is unchanged.
- Plaintext lives in the encrypted core store from processing until the
  daemon has recorded it (normally the same event-loop step), then only in
  the daemon's inbox until every adapter of the group has taken it
  (ADR-003 retention).
- Journal tombstones (ids and hashes) are kept for the relay's message TTL
  (7 days) and purged after.
- **The adapter contract is at-least-once, with stable ids** (the
  maintainers' decision). `deliver` and `on_event` may repeat after a crash;
  adapters deduplicate by `msg_id` and `event_id`. Nothing is lost:
  - a delivery is acked to the relay only after `deliver` returned `ACK`;
    a crash between that and the daemon recording it repeats the delivery
    with the same `msg_id` (amended below: acked once recorded, with each
    adapter's delivery tracked per adapter);
  - an event is recorded first (in the transaction that records its cause)
    and marked notified only after `on_event` returned. Unnotified events
    (a crash in between, or an adapter that raised) are sent again on start
    and on every reconnect. The `event_id` comes from the event's cause (the
    journal key of the message that caused it and the event's place among
    the events it caused, or an explicit cause such as a request id or an
    epoch), so an event regenerated after a crash has the same id and is
    recorded once. Security alerts (`relay_misbehaviour`,
    `unauthorized_commit`, `out_of_sync`, `sas_mismatch`) follow the same
    rule, so a crash can't lose one. A malformed envelope has no message
    scope: its `sender` and `msg_id` are the relay's, unchecked. Its alerts
    take their cause from the group, the field that failed and the group's
    epoch, so a relay can't raise one per envelope.
  - The local API's event log (`GET /v0/events`) carries the same
    `event_id`.
- The delegating storage provider has to follow `openmls_sqlite_storage`'s
  trait when OpenMLS is upgraded (the compiler enforces the signatures).

## Amendment (2026-10-19): acked when recorded, delivered per adapter

A group now delivers to several adapters (`daemon.adapters`, or the list the
human pinned for the group; [ADR-005](005-deployment-modes.md) amendment), so
"acked after `deliver` returned `ACK`" no longer names one moment. Two
changes:

- **The relay frame is acked once the message is recorded in the inbox**,
  in the step that consumes its journal entry, whether the row is pending
  delivery or not (held messages were already acked that way). Holding the
  ack back added no safety: the journal entry is consumed before any
  adapter sees the row, so a frame the relay delivers again is a duplicate
  the core refuses, and the inbox row is what gets delivered. It did let one
  adapter that stays down keep frames unacked at the relay, where they count
  against the mailbox until a `queue_overflow` puts the whole group out of
  sync.
- **Delivery and notification are tracked per adapter.** An adapter that
  returned `ACK` for an inbox row gets a marker (`inbox_acks`), and the row
  is done, its plaintext deleted, once every adapter of its group has one.
  An event is marked per adapter after its `on_event` returned
  (`event_acks`) and notified once every adapter has it. A crash between an
  adapter's `ACK` and its marker repeats the delivery to that adapter
  alone, with the same `msg_id`; the marker and the row's state change are
  written in one transaction. The contract stays at-least-once with stable
  ids, per adapter. A `RETRY` backs off only that group's deliveries to that
  adapter. An adapter taken out of a group's list no longer counts, so what
  waited only for it is done; a group none of whose listed adapters runs is
  held instead, with nothing settled.
- **The early ack is bounded.** The relay mailbox was the only bound on how
  much plaintext a daemon took in for an adapter that is down. So the early
  ack stops for a group whose pending plaintext passes 64 MiB, or whose
  oldest pending message has waited 7 days (the relay's mailbox quota and
  retention, SPEC section 8.3): the relay keeps those copies, its mailbox
  fills, and `queue_overflow` puts the group out of sync as before. The
  daemon records which rows it hasn't acked and acks each once it is
  delivered, or all of them once what is pending is under both limits again.
  The human hears of both (`delivery_stalled`, `delivery_resumed`). The
  pending load is counted as rows change, so checking it costs the same however
  long it is.
- **Events go out from per-(group, adapter) workers**, as messages do, in
  order per adapter, not from the inbound worker: an adapter whose
  `on_event` is slow or never returns holds up neither the processing of
  inbound frames nor another adapter's events. The event is still recorded
  in the transaction of its cause, so a crash loses none. An event the
  agent may not see (the human's, or one of a group hidden from the agent)
  is recorded as notified in that same transaction, so no worker, retry or
  crash can hand it to an adapter (SPEC 10.2). What is not kept any more is
  the order between a group's events and its messages, or between events
  of no group and a group's: an adapter can get a new member's message
  before its `member_joined`. Messages are in order per group and adapter,
  and so are events.
- **The bound is per group.** The relay mailbox is one per instance, so on
  a daemon with several groups behind, the pending plaintext it keeps can
  reach 64 MiB for each of them, each group stopping the early ack at its
  own limit. A daemon-wide cap would let one group's undelivered
  messages stall the others' early acks; the per-group bound and the
  human events were preferred.

## Amendment (2026-12-02): changes after acceptance

An own commit is merged when the relay accepts it, not when its fan-out copy
comes back, and the relay's answer reaches the sender at once while every
other frame goes through the inbound queue. So the answer could overtake an
application message the relay had delivered first. A member that committed
twice before reading it was then two epochs on, and the message, readable only
in the current and the previous epoch (SPEC section 8.3), failed with
"Generation is too old to be processed": lost for that member alone
(`harness/tests/test_crash_consistency.py`, the failed-grant test, 23 to 31
of 200 runs on four cores). Two changes:

- **An own commit is confirmed at the relay's accept only after every frame
  delivered before the answer has been handled.** `_confirm_own` waits until
  the inbound worker has finished as many frames as had been queued when it
  started (counted over every connection, so a frame of an earlier one counts
  too), then merges as before. The wait holds no lock and no transaction. The
  outbox worker waits for the inbound worker and nothing waits for it, so there
  is no cycle; the inbound path never calls `_confirm_own`, the outbox, or a
  lock the commit path holds. If the frames aren't handled in 30 seconds the
  row fails transiently and runs again after its backoff, and the commit's
  fan-out copy, reached in its place in the queue, confirms it meanwhile: it is
  never merged out of order. A crash while waiting leaves what a crash before
  the merge leaves (`confirm.waiting`): the restart finds no confirmation, and
  the resend or the journal finishes it as for `confirm.before_core`.
- **After a (re)connect, queued application messages wait until the relay's
  drain has been handled** (the `_caught_up` marker for the connection),
  for at most 60 seconds. One sealed before that is sealed in the epoch this
  member had when it went away, which the group may have left. The row is
  chosen once the link is back, so a message queued while offline meets the gate
  of the connection it is sent on. Commits, acknowledgements and everything else
  go as before, but a lane keeps its order: a commit in the same group queued
  behind a held application message waits with it. A relay that withholds
  `drained` can therefore delay that group's commits by up to 60 seconds per
  connection, which is bounded and within what a relay can already do.

The relay now also writes an answer only after the messages it stored before
the request (SPEC section 8.3, "Order on the connection"), so a fan-out copy of
an own commit normally reaches the sender before the answer and confirms it
first. The two changes above remain for what the relay's order doesn't cover: a
frame that has arrived but not yet been handled when the answer comes, and
frames of an earlier connection. A relay that breaks the order of section 8.3
can make messages unreadable to a member that merged first. That is a denial
of service a malicious relay already has, not a loss of confidentiality.

The order of the two is part of the contract that the Rust runtime
([ADR-011](011-runtime-in-rust.md)) must keep.
