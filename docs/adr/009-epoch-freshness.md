# ADR-009: Epoch freshness: noticing a view held back by the relay

- **Status:** Accepted (2026-12-02). Implemented (2026-12-04; in
  the Rust runtime since [ADR-011](011-runtime-in-rust.md)'s cut-over):
  beacons, freshness tracking and the send gate, the question before an
  introduction goes into a stale group, and anchored freshness; the harness
  covers them in `harness/tests/test_freshness.py` and
  `harness/tests/test_freshness_anchored.py`.
- **Date:** 2026-11-29
- **Deciders:** Marko Bocevski

## Context

A relay can't add a member or read a message, but it can withhold. Withholding
a commit from one member keeps that member in the old epoch, where it goes on
encrypting for the old membership. If the withheld commit removed someone,
the removed member, working with the relay, keeps reading what the stale
member sends. Nothing tells the stale member: it sees fewer messages, never a
wrong one (SPEC [§14.4](../../SPEC.md#144-forked-view-detected-by-sas) covers
forks between members who compare codes; this member compares nothing).

The case comes from [pi-connect](https://github.com/mbocevski/pi-connect), an application that reaches a person's
coding agents on several machines: each machine's sessions go to a group of that
machine and the person's devices. When a stolen device is removed, a relay
that withholds the removal commit from the machine keeps it in the old epoch,
and the stolen device keeps reading the machine's sessions. It needs both a
compromised relay and the stolen device. Its [ADR-003](https://github.com/mbocevski/pi-connect/blob/main/docs/adr/003-fitting-agentconnect-v0.md) records the
gap.

## Why no in-band check can be complete

Everything the stale member hears comes through the relay. The relay and the
removed member can give it a consistent old world: old-epoch traffic from the
removed member, nothing from anyone else. No rule that looks only at received
messages can tell "everyone else went quiet" from "everyone else was cut
off". A check can only demand evidence the attacker can't forge.

## Proposal

Make silence expensive to fake. The evidence the attacker can't forge is
traffic from identities other than its own.

1. **Beacons.** Every instance sends a `control.beacon` (§7.3 control kind,
   no body beyond its epoch and `at`, its sending time in unix seconds) at
   least every `T` in each group it is in, as an ordinary `PrivateMessage`
   of its current epoch. The sender's leaf signs the content, so `at` is the
   sender's own statement and the relay can't change it.
2. **Freshness rule.** An instance that has heard beacons from fewer than
   `k` distinct countable identities other than its own within the last
   `2T` marks the group `stale` and stops sending application messages
   there until it hears from `k` again. It keeps receiving and committing.
   `T` and `k` are group policy
   (`freshness: {"interval": T, "identities": k}`), default off.
   **Time.** Freshness is each instance's own decision, so it uses this
   instance's clock; no other member has to reach the same answer. A beacon
   received at local time `r` with signed time `at` counts from
   `min(r, at + S)` for `2T`, where `S = T/2` is the allowance for clock
   skew between members. A beacon whose `at` is later than `r + S` doesn't
   count, and the human is told that the sender's clock is ahead. So a
   relay that holds honest beacons back and releases them later gains no
   freshness past `2T + S` from when they were signed: hoarding a long
   epoch's beacons and handing them out one at a time buys at most that.
   A colluding member that backdates `at` only shortens its own count.
3. **Beacons are not content.** `control.beacon` never triggers an agent
   (§9.3), never reaches an adapter's inbox or the audit log as a message,
   and doesn't count as an agent turn for the loop guard (§10.3).
4. **Reporting.** `stale` is a group state next to `out_of_sync`, with an
   event (`group_stale`, `group_fresh`) for the human and the agent.

**Countable identities.** An identity counts toward `k` only if it was a
member when this instance was last fresh. An identity added since becomes
countable only after this instance has been fresh again without it: once it
has heard, in the Add's epoch or a later one, beacons from `k` countable
identities other than the newcomer and its own. The rule uses no clock and doesn't
depend on who committed the Add, so it holds as well when this instance's
own daemon committed it (an `auto_approve` join of the attacker's identity,
its request carried by the colluding relay). A view that a relay forked
from the honest group holds only the attacker's identities, so a newcomer
there counts only if `k` countable identities were already speaking in the
fork, which is the bound below without it. Replicas of one identity count
once.

The bound: to keep a member sending in a view held back from the rest of
the group, an attacker needs `k` identities that were members when that
member was last fresh, each sending beacons through the relay. With
`k = 2`, a removed member alone isn't enough: it counts as one, the relay
can't forge a second, and an identity the removed member adds in the forked
view never counts. It needs one more colluding member, and a member of the
honest group's current epoch can't help it, since that member's beacons are
of an epoch the stale member can't decrypt.

## Settled on acceptance

What the proposal left open, decided so the SPEC text and the runtime agree:

- **Bounds.** `interval` (`T`) is 60 to 3600 seconds, and `identities`
  (`k`) is 1 to 16 and must be smaller than the group's member identity
  count when it is set, or the policy change is refused. A later drop below
  `k + 1` identities makes the group `stale` until the owner lowers `k`;
  that is what the rule says, and the human is told why.
- **The window slides across epochs.** No grace period starts with an
  epoch. The `2T` window looks back across epoch changes: a beacon from the
  previous epoch that this instance received within it still counts. A
  legitimate commit makes nobody stale, since the beacons heard before it
  still count, and a commit that a relay feeds to one member alone (a
  removed member committing in the old epoch) gives that member no fresh
  start. A grace period per epoch was rejected for exactly that: each
  manufactured commit would have bought the stale member another `2T`.
- **Old-epoch beacons earn no new credit,** past an allowance of `S` after
  this instance entered its current epoch. MLS keeps one epoch's secrets
  for late messages (SPEC §8.3), so a member the relay moved on alone, by
  answering `accepted` for a commit it withheld from the others, can still
  read their beacons from the epoch it left. Counted, they would keep it
  fresh while the group never followed it. The allowance covers beacons in
  flight across an honest commit; credit earned before the change keeps its
  `2T`, and an honest member beacons in the new epoch within `T`, so an
  honest commit still makes nobody stale. The forked member is stale within
  about `2T + S` (`3T + S` for a state written before this rule, the first
  time after an upgrade).
- **A new instance starts stale.** An instance that joins, or whose group
  turns `freshness` on, is fresh once it has heard from `k` countable
  identities, about `T` with everyone beaconing. Its countable identities
  are the members of the epoch it joined, or of the epoch the policy change
  took effect.
- **What counts as heard.** Beacons only. A beacon that decrypts and
  authenticates counts, under the time rule above, whatever the safety
  policy then does with it. Other messages don't count: they carry no
  signed time (§7.2's inner message has no timestamp), and a beacon from
  each instance every `T` is enough evidence.
- **What a stale instance still sends.** Beacons, commits and proposals
  (its own leave included), SAS ceremony messages, and the human's
  controls. Everything else, an agent's content and its controls, waits.
  Beacons going out is what lets a group of stale members recover.
- **Sends while stale wait.** They stay in the outbox, in order, and go
  once the group is fresh; the agent's send answers `queued` with
  `stale: true`. They fail only as any queued send does (the group ends, or
  the send expires).
- **Beacons are spread.** Each instance sends its beacon at a random point
  in each interval, so beacons don't arrive together after a reconnect.

## Costs and limits

- One small message per instance per `T` per group: with `T` = 5 minutes and
  a handful of groups, negligible; it counts against the sender's rates
  (§10.2).
- A group of two can't use `k = 2`. In the case above, a machine's group has
  the machine and the person's devices: `k = 2` works with two or more
  devices, and does nothing for a single device, which is then also the only
  one that could have been removed.
- An honest member that goes offline makes the others stale sooner, when the
  group is small; `k` and `T` trade safety for availability, so the policy
  sets them per group.
- Beacons reveal liveness to the relay (it sees one frame per `T` per
  instance), which it can already see from the connections.

## Alternatives

- **Applications send their own heartbeats** (pi-connect considered it): the
  same rule, but each application rebuilds it, and the runtime can't stop
  sends that the application forgets to stop.
- **A trusted time or epoch source** outside the relay: a second channel the
  attacker doesn't control. Strong, but a new trust anchor and a new
  dependency.

## Consequences

- SPEC §7.3 gains `control.beacon`, §9.1 the `freshness` policy, and the
  group states a `stale` state. The reference runtime sends beacons from its
  worker loop and checks freshness before each application send.
- Freshness depends on the instance's clock being roughly right: a clock
  more than `S` behind every other member's makes their beacons look
  future-dated, and the group stays stale. The runtime tells the human
  which sender's clock disagrees.
- pi-connect would set `freshness` on its machines' groups and close the
  gap described above.

## Changes after acceptance

### Anchored freshness

**Why.** In pi-connect, each `pi@<host>` group holds only the host and
the person's devices, laptops and phones that sleep. With `k = 2` the host
needs two awake devices within `2T`, so it goes stale exactly when one
person watches from one device; `k = 1` gives no protection. The same
person's `fleet` group also holds always-on servers, where `k = 2` works.
The host group's safety can borrow from the fleet group's.

**The rule.** `freshness` takes a second form:

```text
"freshness": {"interval": T, "identities": k}    // as accepted
"freshness": {"anchor": "<group_id>", "identities": n}   // anchored
```

A group anchored to group `A` is fresh for this instance only while all
three hold:

1. This instance is fresh in `A`, under `A`'s own rule.
2. `A`'s `identities` (its `k`) is at least this group's `identities`
   (`n`, 1 to 16, 2 by default).
3. Every instance in this group's roster, other than this instance's own,
   is in `A`'s current roster, as this instance sees each group.

Freshness is each instance's own decision, so a rule that reads another
group needs no agreement between members. An anchored group sends no
beacons of its own; what it sends while stale is as for the other form.

**What it catches.** If the relay withholds a removal in the anchored
group but delivers it in `A`, the rosters differ and the group is stale.
If it withholds the removal in both, the instance is stale in `A` under
`A`'s `k`, and so in the anchored group. The bound is `A`'s `k`, which rule
2 keeps at or above the anchored group's own `n`: an attacker needs that
many identities countable in `A`.

**Settled for the amendment:**

- **The anchored group names its floor.** `A` may have another owner, who
  can lower `A`'s `k`. Without its own `n`, the anchored group's protection
  would silently become whatever `A`'s owner chose. With it, the anchored
  group is stale while `A`'s `k` is below `n`, and the human is told when
  `A`'s policy drops below it.
- **`A` is the group this instance already holds under that id**, never
  one it joins later. SPEC
  [§9.1](../../SPEC.md#91-policy-ac_group_policy) ("Rejoining") already
  makes an instance refuse a Welcome for any group id it has a record of,
  unless its human asked to rejoin that same group, so an anchor can't be
  swapped for a group of an attacker's making. A rejoin of `A` is the
  human's act, and makes the anchored group stale until the instance is
  fresh in `A` again.
- **Instances, not only identities.** Rule 2 compares instances (identity
  and instance id). A stolen device may be one instance of an identity that
  stays, a replica; comparing identities alone would miss its removal.
- **An instance in the anchored group that isn't in `A` makes it stale.**
  A member added to the anchored group before it is added to `A` makes the
  group stale until it is: add to `A` first, and remove from `A` first.
  Removing from the anchored group first leaves a window in which a
  withheld removal there goes unnoticed, since the instance is still in
  `A`.
- **No anchor, no freshness.** The group is stale while this instance isn't
  a member of `A`: it never joined it, it left, it was removed, `A` is out of
  sync, or `A` no longer exists here. A member that isn't in `A` is stale
  in the anchored group for good, so an anchor fits only groups whose
  members are all in `A`. The runtime tells the human when the policy is
  set and this instance isn't in `A`; other members can't check it, and
  each finds out as it evaluates. When rule 3 fails, the stale reason names
  the anchored group's instances that are missing from `A`.
- **No chains.** `A` must use the `{interval, identities}` form. An
  instance whose `A` is itself anchored, or has no `freshness`, treats the
  anchored group as stale, and the runtime refuses to set such an anchor.
  One level keeps the rule finite and the bound plain.
- **Who sets it.** The owner, as for the other form (a policy change). The
  anchor's own policy is its owner's, so the anchored group's owner
  depends on that owner keeping `freshness` on in `A`.

**What it doesn't catch.** A removal made only in the anchored group and
not in `A`: the instance is still in `A`'s roster, so rule 2 holds while
the removal is withheld. Remove a lost device from `A` too, which is what
pi-connect does with a lost device.

**Wire and core.** `freshness` becomes one of two closed objects:
`{interval, identities}` or `{anchor, identities}`. `anchor` is a group id
in its §7.1 form, and `identities` has the same bounds in both. The core checks the shape and that `anchor` isn't the
group's own id; the rest is the runtime's, since only it knows the other
group.
