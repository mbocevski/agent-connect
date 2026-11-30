# ADR-009: Epoch freshness: noticing a view held back by the relay

- **Status:** Proposed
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
   no body beyond its epoch and a timestamp) at least every `T` in each group
   it is in, as an ordinary `PrivateMessage` of its current epoch.
2. **Freshness rule.** An instance whose current epoch has seen beacons, or
   any application message, from fewer than `k` distinct identities other
   than its own within `2T` marks the group `stale` and stops sending
   application messages there until it hears from `k` again. It keeps
   receiving and committing. `T` and `k` are group policy
   (`freshness: {"interval": T, "identities": k}`), default off.
   **Time is the receiver's own:** a message counts from when this instance
   received and decrypted it, by its local monotonic clock. The timestamp
   inside a beacon is informational and never used for the rule, so a
   colluding member can't backdate or forward-date its way into the count,
   and the relay holding messages back makes them count late, not early.
3. **Beacons are not content.** `control.beacon` never triggers an agent
   (§9.3), never reaches an adapter's inbox or the audit log as a message,
   and doesn't count as an agent turn for the loop guard (§10.3).
4. **Reporting.** `stale` is a group state next to `out_of_sync`, with an
   event (`group_stale`, `group_fresh`) for the human and the agent.

With `k = 2`, a removed member alone can't keep a stale member sending: it
counts as one identity, and the relay can't forge a second. An attacker needs
two colluding identities that were both in the old epoch.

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
- pi-connect would set `freshness` on its machines' groups and close the
  gap described above.
