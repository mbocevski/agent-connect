# ADR-014: The way back for an instance that is out of sync

- **Status:** Proposed.
- **Date:** 2026-12-25
- **Deciders:** Marko Bocevski

It builds part C of [ADR-013](013-resync-after-overflow.md), "a fresh
Welcome on a signed request", and changes it where
[Changes to ADR-013](#changes-to-adr-013) says so.

## Context

An instance that missed a commit is out of sync: it can't enter any later
epoch. Today its way back is a rejoin. Its old leaf is removed, a member
invites it, that member's human approves, and its own human accepts with
`--rejoin` (SPEC [§9.2](../../SPEC.md#92-authorisation-of-commits),
"Rejoining").

An owner with one instance doesn't have that way. Only the owner may remove
the owner's instances, and a commit that leaves the owner without an instance
from before it is rejected. So nobody can remove the old leaf, the invite
can't be approved (`already_member`), and the group stays without a working
owner for good. A relay causes this by withholding one commit, and it lasts
after the relay is honest again. A restored backup lacks the same commit.

What an owner can do about it must be set up beforehand: a second instance,
`invite: admins`, or succession
([groups.md](../groups.md#an-owner-with-one-instance)).

## Decision

The instance asks for its own way back, with its own key. A member answers
by replacing its leaf in one commit and sending it a fresh Welcome. The
membership, by identity and instance, is the same before and after. So the
answer needs no permission, and gives nobody a new one.

### Who lets the instance back in

| Question | Answer |
|---|---|
| Who may ask? | Only the instance itself, while its leaf is in the group. |
| Who may answer? | Any instance that was already in the group at the epoch the request names. No role is needed. |
| Does the answering side's human agree? | No. The human is told. |
| Does the asking side's human agree? | Not to ask. The human does before the instance sends anything, unless other members the instance knew confirm the group first ([below](#until-the-group-is-confirmed)). |
| A removed instance? | It has no leaf, so its request is refused. It needs a new invite, as today. |

The owner's instances follow the same rules. The one open point is whether
an owner's return should wait for a human on the answering side
([Open](#open-for-the-decider)).

### The request

A new envelope kind, `resync_request`, with `group_id`, `epoch`, `msg_id`,
`sender` and `ct`, and no `to` or `routing`. `ct` is the JCS of:

```text
ResyncRequest = {
  "v": 0,
  "group_id": "<b64url>",
  "epoch": <the last epoch the instance was in; the envelope's `epoch` too>,
  "leaves": ["<b64url SHA-256 of a leaf's encryption_key>", …],   // 1 to 32
  "key_package": "<b64url KeyPackage>",
  "issued_at": <unix seconds>,
  "expires_at": <unix seconds, 1 s to 7 days after issued_at>,
  "sig": "<b64url Ed25519(SK, "agentconnect/v0/resync-request" || JCS(request without "sig"))>"
}
```

- `leaves` names every leaf whose private key the instance still holds: the
  one of its last epoch, and those of the KeyPackages of its earlier requests
  for this group. The second kind matters when a commit answered an earlier
  request and the instance never got its Welcome.
- The KeyPackage passes the checks of SPEC §6.2 step 3, is unused, and carries
  the `ac_instance_cert` of the leaf it replaces, byte for byte.
- Nothing in it is secret. The relay sees that the mailbox wants back in. It
  knew the mailbox was a member, and the KeyPackage carries what a
  JoinRequest's does.

**When it is sent.** When the group goes out of sync. That can rest on the
relay's word alone (an overflow marker), so two others check it. An honest
relay takes a request only if its `epoch` is before the group's current one,
and answers `epoch_conflict` otherwise. And no member accepts a re-sync at the
epoch the request names (check 3 below): a commit the instance missed must
exist.

**How often.** One request is live per group. It is sent again, the same bytes
under a new `msg_id`, when the instance connects and every 6 hours. A new one,
with a new KeyPackage, is made after 24 hours, and once a week after the first
seven. The instance keeps these KeyPackages, with their private keys, past
their requests' expiry: a dishonest member can still commit an expired request,
and a later one must be able to name the leaf it made. With 32 of them it stops
asking, and tells its human.

Once back, the instance commits an Update at once. That gives its leaf a key no
request names, so every request still under way is void. Then it deletes the
KeyPackages.

### The answer: one commit

A new row in SPEC §9.2, "Re-sync". The commit holds exactly:

- a Remove of the leaf the request is for, and an Add of its KeyPackage;
- the request, as one MLS `Extension` of the new type `ac_resync` (0xF0A5),
  in the commit's `authenticated_data`, as a succession commit carries its
  votes;
- and, only if the committer is an instance of the owner and `succession` is
  set, the GroupContextExtensions proposal that raises `succession_round` by
  one and changes nothing else.

**What every member checks**, using only the group's state and the commit, so
that all reach the same answer:

1. The Remove's leaf has a certificate equal to the KeyPackage's, and its
   `signature_key` verifies the request.
2. The SHA-256 of that leaf's `encryption_key` is in `leaves`.
3. The request names this group, an epoch before the commit's, and a lifetime
   of at most 7 days.
4. The KeyPackage added is the request's, and unused.
5. The committer isn't the leaf replaced.
6. Every leaf after the commit supports re-sync ([Older
   members](#members-on-02x)).

Anything else is `unauthorized_commit`. If the checks pass, `remove`,
`invite`, "only the owner may remove the owner's instances" and "the owner
must keep an instance" don't apply: the leaf replaced counts as kept.

**What only the committer checks**, because it depends on a clock or on what
one member saw:

- the request hasn't expired;
- it hasn't authenticated a message or a commit of that leaf in an epoch later
  than the one the request names;
- no leave of that leaf and no removal of it by this instance is waiting;
- it was itself in the group at the request's epoch. The asking instance
  accepts no one else ([below](#the-welcome));
- it has seen fewer than 3 re-syncs of that instance in 24 hours;
- if a re-sync added that leaf, that was an hour ago or more, and it has heard
  nothing from the leaf since.

These decide who commits. They are never a reason to reject another member's
commit: members would then disagree, and the group would split.

**Who goes first.** Among the instances online, the one with the lowest leaf
index commits at once if it may, and each other one after a random 30 to 120
seconds, unless a commit replaced the leaf by then.

**Two answers at once.** The relay takes one commit an epoch. The other member
gets `epoch_conflict`, drops its commit and merges the first one, as after any
lost race (SPEC §8.3). It then looks at the request again: the leaf it names is
gone, so there is nothing left to do. Only the member whose commit was accepted
sends a Welcome, and the relay takes a Welcome only from the mailbox whose
commit added the instance. The members' humans see one event.

**Repeated requests.** The instance's daemon repeats itself, and a broken or
hostile one can do so without end. Members bound it:

| What arrives | What a member does |
|---|---|
| The same request again, under any `msg_id` | Nothing new: it is known by its SHA-256 until it expires |
| A request that fails a check | Drops it, with a count in the log. After 10 in an hour for one group, it drops the rest of that hour unread |
| A fifth valid request of one instance in 24 hours | Drops it unread |
| A valid one, after 3 re-syncs of that instance in 24 hours | Doesn't answer. Its human gets `resync_repeated` once, with the instance and what may be wrong: a damaged store, or two copies of one instance |

A request alone shows a human nothing: only a re-sync does. These limits are
each member's own. A dishonest member can go on answering, and each answer costs
the group a commit, as its own Updates would.

### The Welcome

It travels as `welcome_wrapped`. Its `ct` is

```text
HPKE.Seal(pk   = encryption_key of the leaf the commit removed,
          info = "agentconnect/v0/resync-welcome" ‖ group_id ‖ SHA-256(request),
          aad  = "", Welcome)
```

So opening it takes the private key of the leaf that was in the group, as
well as `SK` and the KeyPackage's keys. That is the answer to a copied device
key: see [below](#someone-with-a-copy-of-the-instances-key).

The instance accepts the Welcome only if it opens so, passes SPEC §6.3's
checks and a rejoin's (the group it named, the recorded `created_by`), and
the member that sent it had the same identity and `signature_key` in the
instance's last epoch. It refuses one from an identity it tried to remove
since. The roster must hold the instance itself, and nobody twice.

It then replaces what it held of the group. A Welcome it refuses changes
nothing and, unlike an invite's (SPEC §6.3), doesn't use up the KeyPackage: the
group's tree holds that KeyPackage's leaf now, and the next request must be able
to name it.

### Until the group is confirmed

The instance skipped commits, so it couldn't check them. The committer it
trusts may have been removed by one of them, and be answering from a fork
([ADR-013](013-resync-after-overflow.md#options), "The gap this opens"). So
the group starts **unconfirmed**.

**How it is confirmed.** Every member that merges a re-sync commit sends one
`control.beacon` in the new epoch, after a random 0 to 10 seconds, whether or
not the policy sets `freshness`. The group is confirmed once the instance has
authenticated a beacon, sealed in the Welcome's epoch or a later one, from
`k` identities that were members in its last epoch. `k` is the policy's
`identities` if it sets an interval, and 2 otherwise. The instance's own
identity doesn't count, nor one it tried to remove since.

No clock is needed. The epoch's keys come from a KeyPackage made for this
request, so the relay has no older beacon to replay, and a leaf's signature
can't be made by another member.

**When there aren't `k` such identities:**

- **An anchor** (ADR-009) in the policy the instance last had confirms the
  group as ADR-013 (a) says.
- **A pair.** The group is confirmed at once if the instance's last roster and
  the new one are the same two identities, with the same roles and policy, the
  committer is the other one, the instance's own identity had no second
  instance, and it didn't try to remove the other since. The only one who can
  fork such a group is the peer it was already talking to.
- **Otherwise the human** confirms it.

**The human is needed as well**, whoever confirmed, when the policy has
`require_verified`, or when the change adds an identity, or moves the owner or
an admin (ADR-013 (d)).

**What waits until then:**

| | While unconfirmed |
|---|---|
| The agent's messages and controls | Wait, in order |
| Invites, approvals, removals, policy changes, owner transfer | Refused, `409 resync_unconfirmed` |
| Beacons, `control.capabilities`, short-code runs, the daemon's own Update, the human's leave | Go out |
| What members send | Is delivered, as in a stale group (SPEC §9.5) |

The second row is for the owner above all. In a fork, "remove this member"
would look done to the human while the member stays in the real group.

If nothing confirms the group within an hour, the human is told. A new
request is possible 24 hours after the last one, or at once when the human
asks for it.

### What happens to the rest

- **SAS.** The instance's verifications are all reset, always. The other
  members keep theirs of its identity: the identity key, the certificate and
  the `SK` are the ones they verified, and a new instance of a verified
  identity keeps the flag too (SPEC §11.5).
- **Roles.** They name identities, so none changes. A standing succession vote
  stays valid: only an owner's commit ends a round. If a succession lands
  first, the old owner's leaves are gone and the request is refused. If it
  lands after, it removes the new leaf.
- **Queued messages.** The agent's messages and controls stay queued while a
  request is live, and go once the group is confirmed. Today they fail with
  `out_of_sync`. They still expire as any queued send does. Queued commits
  (policy, removal, invite approval) fail as today, since they were decided on
  a view that is out of date.
- **Missed messages** are lost. The human and the agent get `application_gap`.
- **Messages behind the Welcome** wait for it, as in a rejoin (SPEC §6.3).
- **Everything else** the instance recorded about the group is replaced as in
  a rejoin: open invites, introductions, short-code runs, connections.

### What the humans see

| Who | Event | Says |
|---|---|---|
| The instance's human | `resync_requested` | Out of sync; asked the group for a way back |
| | `group_resynced` | Who answered; members, roles and policy before and after; verification reset; confirmed by whom, or what is needed |
| | `resync_unanswered` | After 24 hours: no answer, with the other ways back |
| The instance's agent | `resynced` | What it knew of the group may not hold any more |
| Every other member's human | `member_resynced` | Whose instance came back, its role, who answered |
| | `resync_repeated` | An instance came back 3 times in a day and asks again; it isn't answered |
| The human of an instance that was replaced and didn't ask | `instance_replaced` | Someone else holds this instance's keys |

`instance_replaced` is raised when an instance merges a commit that replaces
its own leaf with a KeyPackage it didn't make.

`agentconnect resync <group>` asks at once, and `agentconnect resync <group>
--confirm` confirms the group. Both need the human token.

## Someone with a copy of the instance's key

Every instance holds its identity's `IK` too (SPEC §9.4), so assume that the
thief has both.

ADR-013 says that such a thief gains nothing, because "holding that key, it is
that member". That is wrong for an old copy. MLS encrypts to the leaf's
`encryption_key`, which the instance's commits replace. A copy from
before the last one can't read the group today, or return without an invite.
With part C as written, it could ask with `SK`, and get a current Welcome.
For an owner's instance it would get the owner's powers.

The sealed Welcome closes this:

| The thief's copy | Today | With this ADR |
|---|---|---|
| `SK` and `IK`, no group state | Not in the group | The same: it can't name the leaf, or open the Welcome |
| All state, from before the instance's last commit | Not in the group | The same |
| All state, from after it | It is that member, if it gets the commits since | It is that member, also when those commits are gone |

"Last commit" means one that renews the leaf. Today a plain Add doesn't: MLS
lets a commit that only adds members leave the committer's key as it is. So an
Add carries an Update from now on, which members on 0.2.x accept.

The last line is what remains. The commits are gone once the real instance
acked them, or after 7 days. To keep the window short, an instance of the
owner or an admin commits an Update when it is connected and its last commit
is 24 hours old, also when it sends nothing. Then a copy older than a day is
of no use, unless the instance has been offline or out of sync since.

An instance of the owner doesn't do this while `succession` is set. Each
commit of the owner ends the round and voids every vote (ADR-008), so a lost
device that is still online would void them daily. There the window stays as
long as the owner is silent, and succession is the remedy.

A thief who uses that window is seen. The real instance's leaf is replaced, so
it gets `instance_replaced` if it is in step, or no answer to its own request
if it isn't, and every member's human gets `member_resynced`.

**Is that enough for an owner?** The conditions of ADR-013 alone aren't; with
the sealed Welcome and the daily Update, a thief gets in only with a copy that
already made it the owner while it was fresh. What ends that is the same as
today: succession, or a human account (ADR-010), whose devices don't hold `IK`.
A re-sync there needs no `OwnerAuth`, since it uses no power of the owner.

A dishonest member who also has the instance's `SK` can answer for the thief.
That member can write messages and commits as that leaf already: every member
holds the epoch's keys, and `SK` is the signature.

## A dishonest relay or member

| Attack | Result |
|---|---|
| Replays a request | Refused: the leaf it names was replaced, and its KeyPackage is used. |
| Sends an older request that was never answered | Void once the instance has committed its Update after coming back. In the moments before that, it causes a second re-sync, which the instance can join: it still holds that KeyPackage. |
| Holds a request past its expiry, and a dishonest member then commits it | Accepted, since receivers use no clock. The instance still holds the KeyPackage and joins. If the Welcome is withheld too, its next request names that leaf. |
| Says the instance is out of sync when it isn't | Members refuse the request while no later epoch exists. Held back until one does, it costs one re-sync, as in the next row but one. |
| Forges or changes a request | Refused: `sig`. |
| Withholds the request, the commit or the Welcome | The instance stays out, and its human is told. If only the Welcome is lost, the next request names the new leaf. |
| Forces a re-sync by withholding a commit | One a day at most. It costs a verification reset and the messages in between. The relay could already withhold everything. |
| Answers together with a member that was removed | That member's fork stays unconfirmed: it can't make beacons for `k` others. Nothing of the agent's goes to it, and no owner's change is made in it. `k` colluding identities do confirm it, as in ADR-009. |
| A present member sends the instance a Welcome to a group of its own | The same: unconfirmed. |
| An instance or a member asks again and again | Bounded, see "Repeated requests" above. |
| A member answers with another change in the commit | Rejected by every member. |
| Shows the request to one member only | That member answers, or nobody does. |

The relay's own rules for a `resync_request`: the sender is in the group's
member set (`not_member` otherwise, which tells a removed instance that it
needs an invite), `ct` is at most 16 KiB, its `epoch` is before the current one
(`epoch_conflict`), at most 10 an hour per mailbox and group, and it goes to every other member as group traffic. The commit and the
Welcome need no new rule: a commit whose `routing` removes and adds the same
mailbox keeps it as a member that is due one Welcome.

## Members on 0.2.x

A member on 0.2.x rejects a re-sync commit. It knows no `ac_resync`, and it
sees an owner's leaf removed by someone else. The relay has moved on by then,
so that member would be out of sync itself. So:

- An instance that can re-sync lists `ac_resync` in the `extensions` of its
  leaf's capabilities. 0.2.x accepts a leaf that lists more than it knows.
  After an upgrade, an instance's next commit brings the new list. It makes an
  Update for that at its first start.
- Check 6 above: a re-sync commit is valid only if every leaf after it lists
  `ac_resync`. An honest member then never makes one that a 0.2.x member would
  see.
- An instance doesn't ask while a leaf in its last epoch doesn't list it. Its
  human hears which members need an upgrade, and the ways back of today. If a
  0.2.x member joined since, its daemon raises one `relay_misbehaviour`
  (`malformed_envelope`) for the unknown kind.
- A 0.2.x relay refuses the unknown kind (`bad_request`). The instance reports
  that this relay can't pass the request on.

**What changes:**

| | |
|---|---|
| Wire format | The `resync_request` kind, `ResyncRequest`, `ac_resync`, the sealed Welcome, two labels in SPEC §3.5 |
| SPEC | §3.2, §3.5, §6.3, §7.1, §7.3 (`control.beacon` outside `freshness`), §8.3, §9.2, §9.5 (the daily Update belongs in §3.1), §12 |
| Protocol version | Stays 0: nothing existing changes its meaning, and the capability keeps the new commit away from those who don't know it |
| Group policy | None. A new field would make 0.2.x reject every policy that has it |
| Local API and events | The events above; `resync` in the group's details; the two commands; `409 resync_unconfirmed` |
| Store | A table for the live request and its KeyPackages, and the unconfirmed state |

## What it doesn't solve

- **The instance's own commit was accepted, and it never learned that**
  (`own_commit_lost`). The group's leaf then has a key the instance threw away
  with the refused commit, and the sealed Welcome can't be opened. Keeping that
  key until another commit of the epoch is merged would solve it. That is a
  change of SPEC §8.3's rule for discarding a commit, and a follow-up. Until
  then this case needs the ways of today.
- **A relay that has moved past everyone** (`kind_mismatch`, or a group the
  relay no longer has). No member can commit, so none can answer.
- **Everyone who was there has gone.** If all members joined after the
  instance's last epoch, it knows none of them, and needs an invite. For an
  owner's only instance that means a new group.
- **History.** Missed messages stay missed.

## Slices

Each is a pull request of its own, with the SPEC text for what it adds. The
feature is off until slice 7.

1. **The leaf's private key.** The core opens an HPKE box sealed to its own
   leaf. OpenMLS has no public call for this. The core asks its own storage
   provider for the epoch's key pairs, through the provider's public trait, and
   reads the leaf's from them. A probe against OpenMLS 0.10.0-rc.1 and an
   encrypted store on disk showed that:
   - the key is there after a join, after another member's commit, after an own
     Update, and after each restart, and it opens the box;
   - it is stored in one place, and reading it writes nothing;
   - once an own Update is merged, no table holds the old key, and it doesn't
     open a box for the new leaf;
   - until the Update is merged, the old key is there and is the leaf's;
   - an unused KeyPackage's leaf key is stored with that KeyPackage only.

   The type OpenMLS stores is private, so the core reads it by its serialised
   form.
   *Tests:* each of these, kept; so an OpenMLS upgrade that changes the form
   fails a test, not an owner's way back.

2. **The capability.** Leaves list `ac_resync`; the Update after an upgrade; an
   Update in every Add;
   the daily Update of the owner's and admins' instances. It can ship ahead of
   the rest, so that groups are ready.
   *Tests:* a stored 0.2.0 group accepts the new leaf; no daily Update by a
   plain member, by the owner while `succession` is set, during a short-code
   run or while leaving.

3. **The request, in the core.** `ResyncRequest`, its label, vectors in
   `testdata/resync.json` for both languages.
   *Negative:* each field changed; another `SK`; a certificate of another
   instance; a second encoding; a lifetime over 7 days; no leaf, and 33.

4. **The commit and the Welcome, in the core.** Build, authorise, seal, open.
   *Tests:* for an owner's only instance, an admin, a member, and with
   `succession` set. *Negative:* forged request; replay after a re-sync and
   after a rejoin; a removed instance; a leaf not named; a used KeyPackage; the
   leaf's holder as committer; a refused Welcome, then the next one; each extra proposal; a leaf without the
   capability; an old copy that can't open the Welcome; a Welcome from a member
   the instance didn't know, or from one it tried to remove.

5. **The relay.** The new kind and its limits.
   *Tests:* fan-out, `not_member`, the current epoch, size and rate, no `ct` in the logs, a commit
   that removes and adds one mailbox, then its Welcome.

6. **The answering side, in the runtime.** Who commits, the delay, the beacon,
   `member_resynced`, `instance_replaced`.
   *Tests:* two members race, and one Welcome goes out; each limit on repeated
   requests; a leaf heard from later; a waiting removal or
   leave; a crash between the commit and the Welcome; an instance replaced by a
   copy.

7. **The asking side, in the runtime.** The request and its repeats, the unconfirmed state, what waits, the events, the CLI and the
   guide.
   *Tests:* each way of confirming, and each that must not; a crash at each
   step; queued messages go once and in order; nothing leaves the agent, and no
   invite or policy change is made, while unconfirmed; a commit held past
   its request's expiry, then the next request.

8. **Acceptance, in the harness.** With the malicious relay: an owner's only
   instance misses a commit and gets back without an invite, then changes the
   policy; a pair; a removed member's fork stays unconfirmed; a lost Welcome; a
   withheld request; a group with a 0.2.x member asks nobody. A removed
   instance still has to rejoin.

Slices 1, 2, 3 and 5 can be built side by side. 4 needs 1 and 3, 6 and 7 need
4 and 5. Slices 4, 6 and 7 get a security review each.

## Changes to ADR-013

| ADR-013 C | Here | Why |
|---|---|---|
| The Welcome is wrapped as in a rejoin | Sealed to the replaced leaf's key | An old copy of the keys |
| "It gains nothing it doesn't already have" | Corrected | As above |
| Receivers refuse a request from a leaf heard from later | Only a would-be committer does | Members saw different messages, so a check on receipt would split the group |
| Requests end after 1 hour | 7 days | Members that sleep would never see one |
| Freshness needs beacons, which only a group with `freshness` has | Every member sends one after a re-sync | Otherwise other groups would wait forever |
| Every 1:1 without an anchor waits for its human | Not if nothing changed and nobody else could fork it | Headless pairs are the common case |
| Triggered only by a refused send | By being out of sync; the relay and every member check that a later epoch exists | An instance that only reads would never ask. A refusal is the relay's word as well; the group's epoch isn't |
| A request's keys are kept until it expires | Until the instance is back and has renewed its leaf | A held request could shut an owner out for good |
| Nothing on older members | The capability | They would fall out of the group |

## Alternatives

- **Admins may remove the owner's stale instance**, without its request, or
  with a grace period. Rejected: a dishonest or deceived admin could remove an
  owner that is well. The group can't tell a stale instance from a silent one.
- **Admins may approve the owner's rejoin.** Rejected for the same reason:
  whoever holds the invite's answer replaces the owner's leaf without its key.
- **An invite-free rejoin without the leaf's key**, signed by `SK` or `IK`
  only. Rejected: an old copy or a backup would be enough.
- **Asking the live instance to object** before it is replaced. Rejected as a
  protection: a thief with `SK` can connect to the instance's mailbox and take
  the question, and the relay can withhold it.
- **A policy field that turns re-sync off.** Not now: 0.2.x members reject a
  policy with a field they don't know.

## Open for the decider

**Should an owner's instance come back without a human on the answering
side?**

- **Yes, as for everyone else** (proposed). A group of agents whose people are
  away gets its owner back. Every human is told.
- **A human has to approve an owner's.** It would stop a thief with a recent
  copy, if that human notices. But each daemon can only decide that for itself:
  a member that is set to answer still does, and receivers can't check that a
  human agreed. It would also leave headless groups where they are today.
