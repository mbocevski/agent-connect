# ADR-008: Owner succession by an admin quorum

- **Status:** Accepted (2026-12-02). Implemented (2026-12-04): the protocol
  and the core in #303, #308 and #312, and the Python runtime of the time,
  with the CLI, in #315. The Rust runtime does it since
  [ADR-011](011-runtime-in-rust.md)'s cut-over; the harness covers it in
  `harness/tests/test_succession.py`.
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

The case comes from [pi-connect](https://github.com/mbocevski/pi-connect), an application that reaches a person's
coding agents on several machines. Its devices (laptops, phones) are admins of
every group, and one of them, the device that paired the others, owns them all
(its [ADR-002](https://github.com/mbocevski/pi-connect/blob/main/docs/adr/002-fleet-and-pairing.md)). When
that device is lost, no other device can remove it. pi-connect works around
it by moving every member into a new set of groups without the lost device: a
migration of every group, during which the lost device stays an admin of the
old ones for as long as members keep reading them (a week, so that members
that are offline can follow). Its [ADR-005](https://github.com/mbocevski/pi-connect/blob/main/docs/adr/005-removing-a-lost-owner.md) records the move, and the
race it can't close.

## Proposal

An optional policy field lets a quorum of admins take ownership:

```text
GroupPolicy = { …, "succession": {"quorum": <int ≥ 1>} | null }
```

`null` (the default) keeps today's rules. With `succession` set:

1. **A vote is a signed statement, not an MLS proposal.** An admin that wants
   the owner replaced sends a `control.succession_vote` (§7.3) as an
   application message:

   ```text
   SuccessionVote = {
     "v": 0, "group_id": "…", "old_owner": "ac:v0:…", "new_owner": "ac:v0:…",
     "round": <u64, the group's succession_round when the vote was made>,
     "seq": <u64, the voter's vote_seq when the vote was made>,
     "issued_at": <unix seconds>,
     "expires_at": <unix seconds, at most 7 days after issued_at>,
     "sig": "<b64url Ed25519(IK, "agentconnect/v0/succession-vote" || JCS(vote without "sig"))>"
   }
   ```

   It is signed with the voter's identity key `IK`, not an instance's `SK`, so
   it names the identity that votes. Being an application message, it doesn't
   end with the epoch: members store valid votes until `expires_at`, until
   the round they name ends, or until the voter withdraws them (step 5),
   whatever other commits come between.

2. **Receivers check each vote:** the signature under the voter's `IK`; the
   voter is an admin, and not `old_owner`, under the current policy;
   `old_owner` is the current owner; `new_owner` is an admin; `group_id` is
   this group; `round` is the group's current `succession_round`, and `seq`
   is the voter's current `vote_seq` (0 when it has none);
   `expires_at - issued_at` is at most 7 days, `expires_at` is in the
   future, and `issued_at` is no later than receipt plus 5 minutes of clock
   skew. A vote that fails a check is dropped.

3. **One commit carries the succession.** Once valid votes for the same
   `old_owner` and `new_owner` come from `quorum` distinct identities, any
   admin may commit: a single GroupContextExtensions proposal that sets
   `owner` to `new_owner` and drops `old_owner` from `admins`, Remove
   proposals for every instance of `old_owner`, and the votes themselves in a
   new commit-authenticated extension, `ac_succession_votes` (the votes'
   JCS, in the commit's `authenticated_data`). RFC 9420 §12.2 allows one
   GroupContextExtensions proposal per commit, and this needs only one.

4. **Receivers accept that commit only if** the votes it carries pass the
   checks of step 2 that use no clock (signature, voter, pair, group,
   `round`, `seq`, and `expires_at - issued_at` at most 7 days) under the
   policy, `succession_round` and `vote_seq` in force at the commit's
   epoch, and reach
   `quorum`, and the commit changes nothing else. Otherwise they reject it
   (`unauthorized_commit`, §9.2). The check uses only the group's state and
   the commit, so every member reaches the same answer whenever the commit
   reaches it. Expiry decides which votes a daemon keeps and commits, not
   whether others accept the commit: what bounds a vote's use there is its
   round, which ends at the owner's next commit, and its `seq`, which ends
   when the voter withdraws.

5. **Rounds.** The group context holds `succession_round` (in
   `ac_group_policy`, starting at 0). Every commit an instance of the owner
   makes raises it by one, in that commit's GroupContextExtensions proposal
   (with whatever policy change the commit also makes), and so does the
   succession commit. An owner commit that doesn't raise it is rejected.
   An owner that only wants to show it is still there makes a "present"
   commit: a GroupContextExtensions proposal that changes nothing but the
   round.
   Votes name the round they were made in, and a commit is valid only with
   votes for the current round, so:
   - **An owner that comes back voids every standing vote** by committing
     anything, a present commit included. A vote made for an earlier owner
     can't be replayed after ownership returns to the same identity: its
     round is over.
   - **A voter withdraws by commit.** `ac_group_policy` also holds
     `vote_seq: {identity: n}`, a counter per voter. Any admin may commit a
     GroupContextExtensions proposal that raises only its own identity's
     counter by one, and nothing else: that withdraws every vote the
     identity made before, deterministically, since a vote must name the
     voter's current counter. An owner that stays silent doesn't keep an
     old vote alive, which is the case succession is for. The succession
     commit resets every counter along with raising the round. Within one
     round and counter, a later vote from the same identity for the same
     pair replaces the earlier one.

Only the owner may set or change `succession` (a policy change).

## Settled on acceptance

What the proposal left open, decided so the SPEC text and the runtime agree:

- **`new_owner` needn't vote.** A vote from `new_owner` counts toward the
  quorum like any other admin's, but the commit doesn't require one: the
  quorum decides, and `new_owner` may then hand ownership on as any owner
  can (§9.2).
- **One standing vote per identity and pair.** A later vote from the same
  identity for the same `old_owner` replaces its earlier one (the later
  `expires_at` stands). Later is by round, counter and `issued_at`, never by
  arrival: the relay chooses the order votes arrive in, so a receiver drops
  a vote older than the one it keeps. Two votes alike in all three (two
  instances of the identity voting in the same second) are ordered by their
  canonical bytes, so every member keeps the same one. Votes for different
  `new_owner`s are counted separately, so a split vote reaches no quorum.
- **A quorum the admins can't reach is allowed.** `quorum` is checked only
  as an integer of at least 1 when it is set: admins come and go, so a
  `quorum` above the number of admins other than the owner is accepted, and
  the runtime tells the human that no succession can happen until there are
  enough of them.
- **Any instance of a voting identity can sign.** Every instance holds `IK`
  (SPEC [§9.4](../../SPEC.md#94-multi-instance-members), "Provisioning a
  replica"), so the vote comes from whichever
  instance the human uses; identities, not instances, count.
- **Who commits.** A succession commit is for one replacement (old and new
  owner) and carries only its votes. The daemon whose own vote completes the
  quorum for a replacement commits that replacement at once. Other admins'
  daemons that see a replacement reach the quorum commit it only if no
  succession commit lands within a random delay of 30 to 120 seconds,
  counted from when each first saw that replacement at the quorum, so one
  admin offline at the moment doesn't stall it and several online don't
  race. The delay is also the old owner's window to show presence, so
  nothing shortens it: a vote for another candidate doesn't, and a
  replacement that reaches the quorum late doesn't inherit another's delay. Two that do race are resolved by the relay's commit
  ordering (§8.3): the second is for a stale epoch and gets
  `epoch_conflict`.
- **Recovering from a stolen admin device.** Every instance of an identity
  holds its `IK` (§9.4), so removing the stolen instance isn't enough: the
  thief can still sign votes, and make a new instance, as that identity.
  The owner takes the identity out of `admins`, or the person rotates the
  identity and re-adds it. Until then the identity's votes still count.
  The thief can also date a vote up to 300 s ahead, which outranks a new
  vote of the human's until then, so the human withdraws rather than votes
  again: a withdrawal raises the counter, and that outranks every earlier
  vote.
- **A quorum of 1 is warned about in words.** The runtime's policy preview
  says, when `succession.quorum` is 1, that any single admin can take the
  group, before the human confirms the change.
- **The human sees votes; agents don't.** A valid vote received is an event
  for the human (`succession_vote`, with the voter, the pair and the expiry)
  and an audit row. The prompt for casting a vote tells the human it stays
  usable until they withdraw it or the owner acts, whatever its expiry,
  since expiry only governs which votes daemons keep. The succession commit
  is the usual `policy_changed` and `member_left` events, plus
  `owner_succeeded` naming the votes. Agents get none of the votes and see
  only the resulting membership.

## What it buys, and what it doesn't

- **One commit instead of a migration.** The lost owner is out at once; no
  second set of groups, and no week of reading the old ones.
- **Votes survive other members' commits.** Ordinary group traffic, and
  commits by members other than the owner, don't wipe the count. The
  owner's commits do, by design: an owner that is still there ends the
  round. A thief holding the owner's identity can do the same, but it could
  already remove the voters or set `succession` to `null` (below), so the
  rounds give it nothing new.
- **It doesn't win a race against an active thief.** Whoever holds the
  owner's identity can still act first: remove the voting admins, or set
  `succession` to `null`. Succession helps only when the people act before
  the thief does. Raising `quorum` makes a stolen *admin* less dangerous, not
  a stolen owner. ADR-010 removes the race for groups owned by a person.
- **A quorum of 1 gives every admin the owner's powers** whenever it wants
  them. That suits a group where every admin is the same person's device,
  and nothing else; 2 or more needs that many admins to agree.

## Alternatives

- **Votes as MLS proposals.** Rejected: proposals end with their epoch (any
  commit resets the count), and a commit may carry only one
  GroupContextExtensions proposal.
- **No single owner:** every policy change needs a quorum of admins. It
  removes the single point of failure, but changes every commit rule and the
  trust model of §9.2. Too large a change for the problem.
- **A designated successor** (`successor: "ac:v0:…"`): one admin may take
  ownership alone. Simpler, but a lost successor is the same problem again,
  and a stolen successor takes the group.
- **Leave it to applications**, as pi-connect does now: workable, but every
  application has to build and secure its own migration.

## Consequences

- SPEC §9.1 gains `succession`, `succession_round` and `vote_seq`; §9.2 rows
  for the owner's round bump and an admin's withdrawal; §7.3
  `control.succession_vote`; §3.5 its
  signature label; §3.2 the `ac_succession_votes` extension; §9.2 a row for
  the succession commit and its checks. Votes never trigger an agent (§9.3)
  and never reach an adapter's inbox.
- The reference runtime stores valid votes per group until they expire, and
  an API route lets the human vote (human token: the human decides that a
  device is lost).
- For groups owned by a person, ADR-010 replaces this; it stays useful for
  groups made only of agents.

## Changes after acceptance

The decisions above stand. Later SPEC edits settled details this ADR left
open or states differently. `SPEC.md` is the source of truth for each:

- **The vote names its voter.** `SuccessionVote` also carries
  `"voter": "ac:v0:…"`, covered by the signature, which verifies under the
  key it names. A succession commit carries its votes in
  `authenticated_data`, where no inner message names who sent each one, and
  the commit check needs every voter: an admin and not `old_owner`, its
  `vote_seq`, and distinct from the others (SPEC §7.3).
- **The counters never go down.** Turning `succession` off keeps
  `succession_round`, and every owner commit raises it whenever
  `succession` is set before or after the commit, including the commits
  that turn it on and off. No commit lowers the round or a `vote_seq`
  entry, except that the succession commit resets `vote_seq` along with
  its round raise. Votes from an earlier period, and withdrawn votes, stay
  void when `succession` is turned on again (SPEC §9.1, §9.2).
- **No vote for the owner itself.** `new_owner` is an admin other than
  `old_owner` (SPEC §7.3).
