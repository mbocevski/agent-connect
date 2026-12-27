# ADR-013: Re-syncing a member after a queue overflow

- **Status:** Accepted (2026-12-05).
- **Date:** 2026-12-02
- **Deciders:** Marko Bocevski

## Context

A relay keeps a mailbox's group traffic in a queue of 64 MiB, of which one
group holds at most half (SPEC
[§8.3](../../SPEC.md#83-delivery-service-rules), "Limits"). A member whose
daemon stays offline while a busy group fills its share misses what comes
after: the fan-out queues each message for every recipient with room, and
the full one doesn't get it. The relay then queues one `queue_overflow`
marker for that mailbox and group, naming the `msg_id` and `epoch` of the
first message dropped.

What the member lost decides what is wrong with it:

- **Only application messages.** Its MLS state is still the group's. It
  has a gap in the conversation, and nothing else is wrong. It can go on
  reading and sending.
- **A handshake message** (a commit, or a leave proposal a later commit
  carries). It can't enter the epoch the commit started, so it can process
  nothing after it. Its application messages are refused once the group is
  two epochs ahead (the relay's grace window is one epoch, §8.3), and its
  commits get `epoch_conflict` forever. It is out of the group in all but
  name: its leaf stays in the tree, members encrypt to it, and it reads
  nothing.

The marker doesn't say which of the two happened. SPEC tells a member that
gets one to alert its human and re-sync by **rejoining with a new invite**,
and the admins to remove an instance that stays unresponsive. A rejoin
takes:

- an invite from a member allowed to invite, and that member's human to
  approve the join;
- the stale instance's own human, since a rejoin replaces what the
  instance holds of the group and is a human action (SPEC §9.2,
  "Rejoining");
- a reset of verification, so every member compares short codes again.

For a person's agent that is tolerable. For headless agents with no human
nearby (the fleet case of [pi-connect](https://github.com/mbocevski/pi-connect)), a single overflow can leave an
instance out of a group for good. Even the case where it lost only
application messages ends in a rejoin, because the member can't tell the
cases apart.

## What a re-sync must and must not do

1. **Bring the instance back** to the group's current epoch, with the MLS
   state every other member has, and without a human where the membership
   doesn't change.
2. **Add no power.**
   - Nobody who isn't a member gets in.
   - An instance the group removed doesn't come back by it, even with its
     keys.
   - The relay can do nothing it can't do today.
3. **Keep the checks.** Today every member checks every commit against the
   policy in force at its epoch (§9.2). A re-sync that skips commits skips
   those checks, and has to say what it trusts instead.
4. **Not promise history.** Application messages that were dropped are
   gone: the epochs they were sent in moved on, and forward secrecy is why.
   A re-sync is about keys and membership, not about the conversation.

## Options

### A. Keep the rejoin (today)

No protocol change. It costs a human on both sides and a verification
reset. It is the only path for an instance whose leaf the group already
removed, and it stays as the last resort whatever else is chosen.

### B. Never drop a handshake message: a reserve for commits

Give handshake messages (commits and proposals) their own room: a reserve
outside the 64 MiB group part (its size and sharing under "Bounds" below),
that application messages can't use. The fan-out queues a handshake message in
the reserve when the group part is full, and drops application messages as
today. The marker gains a field saying what was lost:

```text
{"t": "queue_overflow", "group_id", "msg_id", "epoch", "lost": "application" | "handshake"}
```

`application`: only application messages were dropped. The member knows
its keys are current, shows its human (or its agent) a gap, and goes on.
`handshake`: the reserve filled too, and the member falls back to C or A.

- **Checks:** none skipped. The member processes every commit as it does
  now, with every policy check.
- **Who triggers it:** nobody. It is a queueing rule.
- **What the relay learns:** nothing new. It already tells commits from
  application messages (the envelope's `kind`) and already sends the
  marker.
- **Replay:** none added.
- **Cost:** storage. A group's commit rate is bounded by the relay's
  ordering (one commit an epoch, each needing the last accepted) and the
  per-sender rates. Commits are at most about 1.4 MiB on the wire (the
  frame cap).
- **Bounds** (settled in review):
  - **Per mailbox:** the reserve is 16 MiB in all, shared fairly among the
    mailbox's groups, as the group part is (one group holds at most half),
    so a busy group can't take it from the mailbox's other groups.
  - **Per committer:** reserve use is counted per committer, so a member
    that commits Updates in a loop fills only its own share of every other
    member's reserve.
- **Limit:** it doesn't help past the 7-day message TTL, or when the
  reserve fills.

### C. A fresh Welcome on a signed request: replace the stale leaf

The stale instance asks the group to re-add it, and a member commits that
in one step: a Remove of the stale leaf and an Add of a fresh KeyPackage of
the same instance, with a Welcome to it.

- **The request.** The stale instance can't encrypt for the current epoch,
  so it sends a new envelope kind through the relay to the group's members:
  `resync_request`.
  - **Contents:** a plaintext object with `group_id`, the epoch the
    instance last had, the stale leaf's HPKE `encryption_key`, a fresh
    KeyPackage carrying the same `ac_instance_cert` (same identity,
    `instance_id` and signature key), a timestamp, and a signature by the
    instance's `SK`.
  - **Visibility:** nothing in it is secret. The relay sees that this
    mailbox wants back into this group, which the overflow already told it.

- **When it runs** (settled in review). Only after the instance's own
  send was refused with `epoch_conflict` (a commit, a proposal or an
  application message older than the grace window; SPEC §8.3 names the
  code for each). The overflow
  marker is unauthenticated, and a relay can send one at will, so a marker
  alone never starts a re-sync. A refusal of the instance's own send is
  still the relay's word, which is why (a) and (d) below are needed too.

- **Who may trigger it:** only the instance itself.
  - Receivers verify the signature under the `signature_key` of the leaf
    named in the current tree, and the KeyPackage's certificate must equal
    that leaf's.
  - A removed instance has no leaf, so its request is refused, even with
    its keys.
  - A thief holding a stale instance's `SK` can trigger it while the leaf is
    still there. It gains nothing it doesn't already have: holding that
    key, it is that member.

- **Replay.** The request names the stale leaf's `encryption_key`. The
  re-sync gives the leaf a new one, so a replayed request no longer names
  a leaf in the tree and is refused. The KeyPackage is single-use (SPEC
  §6.2, "KeyPackage reuse"). A request older than a bound (say 1 hour) is
  dropped.

- **A late request** (settled in review). A request that arrives after the
  instance caught up some other way could remove a working instance.
  - **Receivers:** they refuse a request from a leaf they have heard from in
    an epoch later than the one the request names. That leaf isn't stale.
  - **The instance:** it keeps the request's KeyPackage private key until
    the request expires, so a re-sync that lands late can still be joined.

- **Who commits.** It's a new §9.2 row, "re-sync": a commit whose only
  proposals are the Remove of one leaf and the Add of a KeyPackage with that
  leaf's certificate, carrying the request in its `authenticated_data`. Any
  member may commit it, since it changes no membership.
  - **Who goes first:** the member with the lowest leaf index commits it
    at once, and the others only after a random 30 to 120 seconds (as for
    leaves and ADR-008's succession). A race resolves through
    `epoch_conflict`.
  - **What receivers check:** the request, that the certificates match,
    and that nothing else is in the commit.

- **The joiner's checks.** The Welcome is checked as a rejoin's is:
  - the group it named;
  - its recorded `created_by`;
  - a committer whose leaf (and signature key) the instance knew in the
    epoch it last had.

  A relay can't build a Welcome a member didn't sign, so it can't serve a
  group of its own.

- **What it skips.** The instance doesn't see the commits between its last
  epoch and the new one, so it doesn't check them against the policy. It
  trusts the committer for those epochs, and through MLS every other member
  who processed them.

- **The gap this opens** (found in review). The joiner's check admits any
  committer the instance knew in its last epoch, and that includes a member
  R that the skipped epochs removed. A relay working with R can push the
  instance into a re-sync and have R's Welcome answer it. The instance then
  joins R's fork of the group, a group the honest members left behind,
  and everything it sends goes to R. The skipped checks are what let a
  removed member capture the instance this way. Three rules close it, and
  all three are part of C:
  - **(a) Freshness after a re-sync.** The group counts as stale under
    ADR-009 until beacons come from `k` identities that were countable
    before the re-sync, even in a group without a freshness policy (default
    `k = 2`, or ADR-009's anchored form). Until then the instance holds
    every outgoing message. R alone can't produce beacons from identities
    other than its own. [ADR-014](014-resync-request.md#changes-to-adr-013)
    narrows this to the instances the re-synced one knew.

    A group with fewer than `k + 1` identities (every 1:1, with `k = 2`)
    can never collect beacons from `k` others. There, (a) is met through
    the group's anchor when its policy names one (ADR-009's anchored form,
    `{"anchor": "<group_id>"}`): the
    instance is fresh in the anchor group and every other instance of this
    group is in the anchor's roster. A small group without an anchor waits
    for the human instead, as in (d). Without this, C would leave every 1:1
    it re-syncs holding its messages for good.

  - **(c) No re-sync on a marker alone** (When it runs, above).

  - **(d) The human for what matters.** Content waits for the human when the
    group has `require_verified`, or when the change shown adds members or
    moves the owner or admins.

- **What the human sees.** After every re-sync:
  - verification is reset, as on a rejoin (settled in review: always, never
    kept for members whose leaf keys didn't change, since that can't tell a
    fork from the real group);
  - the human sees what changed: the members, roles and policy before and
    after;
  - the agent is told it re-synced.

- **Cost:** a new envelope kind, a new commit row with its checks in core,
  a new event, and the relay routing one more kind as member traffic.

### D. A commit log the relay keeps

The relay keeps a group's last commits (one copy per group, not per
mailbox) for the TTL, and a stale member fetches the ones it missed.

- **Checks:** none skipped. It is B on request.
- **Storage:** less than B, since it is one copy a group.
- **Cost:** a new relay request and its limits, a per-group index, and
  rules for a member asking for commits of an epoch it has no right to (it
  can't read them anyway: commits are `PrivateMessage`s under the epoch's
  keys).
- **What the relay learns:** which member is behind, and when it comes
  back.

B gets the same result with no new request, so D isn't proposed.

### E. An external commit by the stale instance

MLS lets a non-member join from a published `GroupInfo` with an external
commit (RFC 9420 §12.4.3).

- **Why it doesn't fit:** SPEC refuses external senders and `ExternalInit`
  in v0 (§9.2). Allowing them needs someone to publish a `GroupInfo` for
  every epoch: the relay, which would then hold a group's membership,
  roles and policy, or a member, which brings back the request of C.
- **Who could use it:** anyone holding an instance's keys, after a removal
  too, unless new rules stop it.

Not proposed.

## Decision

1. **B first:** the handshake reserve of 16 MiB per mailbox, shared fairly
   by group, with its use counted per committer, and `lost` in the marker.
   It keeps every check, needs no human and no new message, and turns the
   common case (only application messages lost) into a gap the member knows
   about, instead of a rejoin. It is a relay rule and a marker field, and
   the runtime shows the gap.
2. **C as the fallback** when handshake messages were lost anyway (the
   reserve filled, or the instance was offline past the TTL), its own send
   was refused for its epoch, and its leaf is still in the group. It
   replaces the rejoin there without an invite. The checks it skips are
   answered by freshness from identities it knew (a), no re-sync on a marker
   alone (c), the human where the group or the change needs one (d), and
   the verification reset.
3. **A stays** for an instance the group removed, and for groups whose
   policy or humans want the full rejoin.

## Sequencing

- **B now:** in the relay and SPEC §8.3, with the runtime's gap event in the
  Python runtime. The Rust port of the runtime carries that event too.
- **C only in Rust, after ADR-011's phase 2** (the engine), like ADR-010: its
  SPEC changes, its checks in core and its runtime side aren't built in the
  Python runtime and ported. Until C exists, a member that lost handshake
  messages rejoins (A).

## Settled in review

- **B's reserve:** 16 MiB per mailbox, shared fairly by group, with use
  counted per committer.
- **Verification after C:** always reset.
- **`require_verified`:** content waits for the human after a re-sync in
  such a group (d).
- **A removal racing a re-sync:** a removal names the identity or the
  instance, not the leaf index, so it still removes the instance after its
  leaf was replaced. The admins need not wait for C's window.

## Consequences

- **SPEC §8.3:** the handshake reserve with its per-mailbox and
  per-committer bounds, and `lost` in the marker.
- **SPEC §7:** the `resync_request` envelope kind, and the receivers'
  refusal of a request from a leaf heard from later.
- **SPEC §9.2:** the re-sync commit row and the joiner's checks.
- **SPEC §8.3, already:** the application-message rule names
  `epoch_conflict` for a message outside the grace window, as the
  reference relay answers, so C's trigger points at a SPEC line. That
  one-line edit was made when this ADR was proposed; it changed no
  behaviour.
- **ADR-009:** a re-sync marks the group stale until beacons from `k`
  identities known before it, in every group.
- **The runtime:** shows an application gap as an event. It runs C only
  after its own send was refused for its epoch, holds content until (a)
  and, where (d) applies, the human. The rejoin stays for what C can't do.
- **`docs/groups.md`:** describes what a member sees after an overflow.
