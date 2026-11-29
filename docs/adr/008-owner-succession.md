# ADR-008: Owner succession by an admin quorum

- **Status:** Proposed
- **Date:** 2026-11-29
- **Deciders:** Marko Bocevski

## Context

Only the owner may remove the owner's instances, and the owner's last
instance can't leave before it hands ownership over (SPEC
[§9.2](../../SPEC.md#92-authorisation-of-commits)). Nothing lets the other
members take a group from an owner. That is right for a group whose owner is a
person's own agent, but it leaves no way out when the owner's identity is
lost: a stolen laptop or phone that owns a group keeps reading it, and keeps
every power the owner has, for as long as the group lives.

pi-connect hits this directly. Its devices are admins and one of them owns
every group (pi-connect ADR-002). A lost owning device can't be removed, so
pi-connect moves the whole fleet into new groups without it (pi-connect
ADR-005): a migration of every group, with a week-long window during which
the lost device is still an admin of the old fleet.

## Proposal

An optional policy field lets a quorum of admins take ownership:

```text
GroupPolicy = { …, "succession": {"quorum": <int ≥ 1>} | null }
```

`null` (the default) keeps today's rules. With `succession` set:

1. An admin sends an `owner_succession` proposal (a GroupContextExtensions
   proposal, as a `PrivateMessage`) that names a new owner, who must be an
   admin, and removes every instance of the current owner.
2. Receivers store it like a leave proposal: every member keeps each one it
   sees in the epoch.
3. Once proposals naming the same new owner have come from `quorum` distinct
   admin identities, none of them the current owner, any admin may commit
   them together. The commit sets `owner` to the named admin, drops the old
   owner from `admins`, and removes all of the old owner's instances.
4. Receivers accept that commit only if its proposals satisfy point 3 under
   the policy in force at the commit's epoch, and reject it otherwise
   (`unauthorized_commit`, §9.2).

Only the owner may set or change `succession` (a policy change). A group
whose owner wants no succession leaves it `null`.

## What it buys, and what it doesn't

- **One commit instead of a migration.** The lost owner is out of the group
  at once; no second set of groups, no week of reading the old one.
- **It doesn't win a race against an active thief.** Whoever holds the
  owner's identity can still act first: remove the admins who would vote, or
  change the policy. Succession only helps when the people act before the
  thief does, as pi-connect's migration does. Raising `quorum` makes a stolen
  *admin* less dangerous, not a stolen owner.
- **A quorum of 1 gives every admin the owner's powers** whenever it wants
  them. That suits a group where every admin is the same person's device
  (pi-connect's fleet), and nothing else; 2 or more needs that many admins
  to agree.

## Alternatives

- **No single owner:** every policy change needs a quorum of admins. It
  removes the single point of failure, but changes every commit rule and the
  trust model of §9.2. Too large a change for the problem.
- **A designated successor** (`successor: "ac:v0:…"`): one admin may take
  ownership alone. Simpler, but a lost successor is the same problem again,
  and a stolen successor takes the group.
- **Leave it to applications**, as pi-connect does now: workable, but every
  application has to build and secure its own migration.

## Consequences

- SPEC §9.1 gains `succession`, §9.2 a row for the succession commit, and
  the receivers' checks a proposal count; the reference runtime stores
  succession proposals as it stores leaves.
- A new `owner_succession` event for members, and an API route for the
  human to propose one (human token: the human decides that a device is
  lost).
- pi-connect would set `succession: {"quorum": 1}` on its groups and drop
  most of its migration.
