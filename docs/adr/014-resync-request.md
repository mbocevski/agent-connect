# ADR-014: The way back for an instance that is out of sync

- **Status:** Accepted (2026-12-26).
- **Date:** 2026-12-25
- **Deciders:** Marko Bocevski

It builds part C of [ADR-013](013-resync-after-overflow.md), "a fresh Welcome
on a signed request", and changes it where [Changes to
ADR-013](#changes-to-adr-013) says so.

## Context

An instance that missed a commit is out of sync: it can't enter any later
epoch. Today its way back is a rejoin. Its old leaf is removed, a member
invites it, that member's human approves, and its own human accepts with
`--rejoin` (SPEC [§9.2](../../SPEC.md#92-authorisation-of-commits),
"Rejoining").

An owner with one instance doesn't have that way. Only the owner may remove the
owner's instances, and a commit that leaves the owner without an instance from
before it is rejected. So nobody can remove the old leaf, the invite can't be
approved (`already_member`), and the group stays without a working owner for
good. A relay causes this by withholding one commit, and it lasts after the
relay is honest again. A restored backup lacks the same commit.

What an owner can do about it must be set up beforehand: a second instance,
`invite: admins`, or succession
([groups.md](../groups.md#an-owner-with-one-instance)).

## Decision

The instance asks for its own way back, with its own key. A member answers by
replacing its leaf in one commit and sending it a fresh Welcome. The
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

The owner's instances follow the same rules: an owner's return doesn't wait for a
human on the answering side either
([Decided](#decided-an-owner-comes-back-like-everyone-else)).

### The request

A new envelope kind, `resync_request`, with `group_id`, `epoch`, `msg_id`,
`sender` and `ct`, and no `to` or `routing`. `ct` is the
[sealed](#the-seal) JCS of:

```text
ResyncRequest = {
  "v": 0,
  "group_id": "<b64url>",
  "epoch": <the last epoch the instance shared, below; the envelope's `epoch` too>,
  "last_sent": <the latest epoch the instance sent or committed in>,
  "leaves": ["<b64url SHA-256 of a leaf's encryption_key>", …],   // 1 to 256
  "key_package": "<b64url KeyPackage>",
  "issued_at": <unix seconds>,
  "expires_at": <unix seconds, 1 s to 7 days after issued_at>,
  "sig": "<b64url Ed25519(SK, "agentconnect/v0/resync-request" || JCS(request without "sig"))>"
}
```

- `epoch` is the last epoch in which the instance merged another member's commit
  or authenticated a message of another member, or the one it joined in. An
  epoch only its own commit led to doesn't count: the relay may have shown that
  commit to nobody.
- `last_sent` is the latest epoch in which it sealed a message or a commit,
  whatever view of the group it had. It may be before `epoch`, and is 0 if it
  sent nothing. Members that heard the instance after `epoch` can tell by it
  that the instance has fallen behind since.
- `leaves` names every leaf the group may hold for the instance: all those whose
  key it [keeps](#keys-the-instance-keeps).
  They are in strictly ascending order of the hash bytes, and anything else is
  refused. So one set has one encoding, and the relay can't read from the order
  which leaf is the newest.
- A sealed request is at most 32 KiB, the relay's limit for its `ct`.
- The KeyPackage passes the checks of SPEC §6.2 step 3, is unused, and carries
  the `ac_instance_cert` of the leaf it replaces, byte for byte.
- The KeyPackage and its certificate name the instance's identity, which the
  relay may never have seen: whoever created the group sent it no JoinRequest.
  And a relay can cause a request by withholding one commit. That is why the
  request is sealed.

**When it is sent.** When the group goes out of sync. That can rest on the
relay's word alone (an overflow marker), so two others check it. An honest
relay takes a request only if its `epoch` is before the group's current one,
and answers `epoch_conflict` otherwise. And no member accepts a re-sync at the
epoch the request names (check 3 below): a commit the instance missed must
exist.

**How often.** One request is live per group. It is sent again, the same bytes
under a new `msg_id`, every 6 hours and when the instance connects, but on
connecting at most once an hour. Otherwise an instance with a bad connection
would use up the relay's limit for the day. A new one,
with a new KeyPackage, is made after 24 hours, and once a week after the first
seven. There is one exception. The relay delivers the instance the commit that
replaces its leaf, and its `routing` shows that. If no Welcome the instance can
use follows within 10 minutes, it asks again at once, naming the new leaf, at
most twice in 24 hours. These early requests neither count towards the seven nor
move the time of the next daily one, or a member that answers and never sends the
Welcome could slow the instance down.

### The seal

**A key for each epoch.** On entering an epoch, and for the current one when it
first starts with a version that knows re-sync, each instance derives

```text
resync_key = MLS-Exporter("agentconnect/v0/resync", group_id, 32)
```

and keeps it, with the epoch's number, in the core's encrypted store. All of them
are deleted when the instance leaves, is removed, or its human deletes the group.
This doesn't wait until its own leaf or the others list `ac_resync`: those are the
epochs that every member shares, and an owner's instance may list it much later
while `succession` is set.

**How long a key is kept.** A key goes once the group is 4,096 · 2^`t` epochs
past its own, where 2^`t` is the largest power of two that divides the epoch's
number (the key of epoch 0 stays). So the last 4,096 are all there, and of the
older ones the rounder numbers last longer. Everybody keeps the same ones,
whenever they joined, so two members always have keys in common. Steps counted
back from each member's own newest epoch would hardly ever meet. In a group of 50
with an Update each a day that is about 8,400 keys after a year, and 15,000 after
ten, of about 100 bytes each. Keeping every key would let one member that commits
all the time fill the others' stores.

While the group is [unconfirmed](#until-the-group-is-confirmed), the keys up to the
last confirmed epoch go as if the group were still at that epoch, so none of them
goes. A request made then has to begin with that epoch, and whoever led the
instance into a fork could otherwise make 4,096 commits there, which no other
member sees, until its key is erased.

A fork and the group can have epochs with the same number. On entering an epoch,
its key replaces one that is kept under that number.

**What is sent.** The request is padded and sealed with ChaCha20-Poly1305 under
a key made for it alone. That key is sealed under the `resync_key` of up to 48
epochs, each named by its number, as far as the instance has their keys:

- `epoch` and the 7 before it;
- for each power of two from 8 on, the two newest multiples of it up to `epoch`;
- the first epoch the instance derived a key in, and for each power of two the
  first multiple of it after that one, up to `epoch`.

"After", because epoch 0 is a multiple of every power of two: a founder would
name none of its other early epochs, and it was alone in that one.

That first epoch is the one the instance joined in, or the one it was in when it
began to keep keys. It is stored, and stays the same when keys are erased. In a
group that is older than the kept keys, counting from the epoch the instance joined
in would name epochs without a key, and leave out the first ones that have one.

After a re-sync, the first epoch stays the old one until the group is
[confirmed](#until-the-group-is-confirmed), and then becomes the one the instance
came back in. The members of today share the epochs from there on, and may not
have been in the group before. Until then the answer may have led into a fork,
and only the old epochs are shared for sure. The older keys aren't erased with
the change: they open the requests of others.

They are taken in this order until there are 48: `epoch` and the 7 before it, that
first epoch, the second kind, and then the rest of the third kind from the largest
power of two down. Only a group with millions of epochs gets that far. In the
request the numbers are in descending order, each once, and the first is `epoch`.

**Nonces.** Each seal, of the request and of its key for each epoch, has a fresh
random nonce of 12 bytes, sent beside it. All members share a `resync_key` and use
it more than once, so a fixed or derived nonce would repeat.

The additional data of each seal names its use, the group, `epoch`, the mailbox
that asks and the whole list of epochs, and for a sealed key also the epoch it is
for.
`ct` as a whole is 8 KiB if all of it fits, and 24 KiB if not. The larger size is
normal for a long certificate or many leaves, and no request needs more.

**How far that reaches.** Without a fork, a member that shared the last `L` epochs
of the request with the instance can open it until the group is
4,095 · 2^`k` epochs past `epoch`, where 2^`k` is the largest power of two up to
`L`. For the newest multiple of 2^`k` is one of those `L`, the request names it,
and its key is kept that long. In the busiest group that is 80 days if they shared
one epoch, and years if they shared a week.

**Why more than one epoch.** A dishonest member and the relay can lead the
instance into a fork. The others never had the keys of the epochs there, and the
instance can't tell which epoch it still shared with them. But both sides have
the epochs before the fork, and the first ones the instance was in are the surest
to be among those.

Since everybody keeps the same keys, members tend to fail together. So what
counts is how often nobody in the group can open the request. In a simulation of
groups with 2 to 49 other members, who joined at random times, that was after a
fork of

| Commits in the fork | The founder's request | Another member's |
|---|---|---|
| 100 | 0.1% to 2.2% | at most 0.1% |
| 1,000 | 1.4% to 2.5% | 0.3% to 0.7% |
| 5,000 | 2.2% to 2.6% | 0.3% to 2.3% |

The ranges are for instances that shared up to 6,000 epochs with the group before
the fork, and up to 300. Without the first epochs in the request it was up to 17%,
85% and 100% for a member. If all others joined within 50 epochs after the
instance, it was at most 0.6% for a founder and 5.1% for another member. What is
left are mostly groups in which everybody joined after the instance's first
epochs, and forks of thousands of commits. Then the instance needs an invite.

**Who can open it.** Whoever was in the group in one of those epochs together
with the instance. That includes members removed since. They knew the instance's
identity from the roster, and all they learn is that it wants back in. They can't
answer, as they can make no commit in the group.

**What a receiver does.** Before it decrypts anything, it checks the size, that
there are at most 48 epochs, and their order. Then it tries every named epoch that
it has a key for, until one gives it the request. One that doesn't isn't the end:
after a fork both sides have epochs with the same numbers and different keys, and
a dishonest sender can put a wrong key for the request into some entries. If no
entry's seal opens, it drops the request, without counting it as a bad one, since
it may come from an honest instance after a fork. If one opened and none gave the
request, or the request fails a check, it is a bad one. This costs at most 48
short decryptions and 48 of up to 24 KiB for each request, and the relay passes on
at most 10 an hour from a mailbox.

**A request is known by its content.** Wherever this document takes the SHA-256 of
a request, it is that of the opened request, its JCS, and never of `ct`. Any member
that can open a request can seal it again, and the signature in it stays valid. If
such copies counted as new ones, they would use up the instance's requests for the
day. Nothing relies on all members agreeing about a request: a sender can seal one
that only some can open. What counts for the group is the request in the commit,
which all open with the same key.

**What the relay learns.** The relay can see that a member's mailbox asks to
come back into a group, when it asks, and which member's mailbox answers. It
doesn't see who that member is. In detail, it gets the numbers of the epochs and
one of two sizes; and from the answer's `routing`, as from any commit's, the
mailbox that was replaced. The epochs show when the instance came into the
group, which the relay knows from the commit that added it, or when it began to
keep keys, if that was later. A dishonest member can tell it more, as it can
today.

**What the kept keys cost.** The exporter is one-way, so a `resync_key` opens
requests and no messages. Somebody with a copy of a member's store and recorded
traffic can open old requests, and so learns identities that this member's roster
shows.

### Keys the instance keeps

The instance can come back only with the private key of the leaf the group's
tree holds for it. A relay can leave it unsure which one that is:

- It refuses the instance's commit, and delivers it to the others. The group
  holds the commit's leaf. Today the instance deletes that key with the refused
  commit.
- It answers `accepted`, and delivers the commit to nobody. The group holds the
  leaf from before. Today the instance deletes that key when it merges.
- A member commits an old request. The group holds the leaf of that request's
  KeyPackage.

Each would shut an owner's only instance out for good. So an instance that can
re-sync keeps, per group and in the core's encrypted store:

- the private key of its current leaf, and of every leaf it had before;
- that of every own commit the relay refused, saved in the transaction that
  discards the commit;
- the KeyPackages of its requests, whole, each saved before its request is sent.
  A Welcome it accepts uses up that KeyPackage's `init_key`, as today, and only
  the leaf's key stays.

**When they are erased.** Once the group is seen to have followed: the instance
has authenticated a message or a commit from each of `k` other identities
([below](#until-the-group-is-confirmed)), or from all of them if there are
fewer, sealed in an epoch of its own view that no longer has that leaf, and that
no open request names. For a leaf it held, that is any epoch after its own
commit that replaced it. For a refused commit's leaf, it is any epoch after the
one that commit was made in, whoever's commit led there: a member takes one
commit per epoch, so whoever is heard later took another one. Only instances
that were in the group before the first such epoch count, also towards how many
there are: one added with it or later started without that leaf, and shows
nothing about the others. If none of them has another identity, the other
instances of its own count, `k` of them or all if there are fewer. Alone in the group, the instance erases at once. Once
this has happened after a commit of its own that renewed its leaf, everything
older has gone, which voids every request still under way as well. In an
unconfirmed group nothing is erased. One identity isn't enough where there are
more: the relay could show the commit to one dishonest member only, and have it
answer. All of them are erased when the instance leaves, is removed, or its
human deletes the group.

**From when on.** A key is kept if every other leaf lists `ac_resync` ([Members on
0.2.x](#members-on-02x)), in one of the views that a request may go by: the
instance's view before the commit, the one after it, or one it still holds of an
earlier epoch, the last confirmed one above all. Otherwise the instance couldn't ask for its way back, and the key would
be of no use. Its own leaf doesn't count, since the commit the relay lies about
may be the one that adds the capability. One view is enough: a commit that
removes the last member on 0.2.x may reach nobody, and so may one that adds such a
member. After such an Add the request still goes by the epoch before it until
somebody is heard, so the keys of further commits have to be kept too. This decides only what is kept, never what is erased. Adding one old
instance must not wipe the keys. There is no limit in time, since a relay would
only have to wait for it.

**How many.** Each own commit with an update path adds one key, until the group
is seen to have followed. No commit is ever refused for this: an owner may have
to remove someone in a hurry, after a theft for instance.

| Own commit | Adds a key |
|---|---|
| Automatic Update | Yes. About one a week is made while 64 keys or more are kept, and none at 256 |
| Add | Yes, up to 64 keys. After that it goes without an Update, as today, and adds none |
| Add that also changes the policy, removal, policy change, owner transfer | Yes, always |
| Commit of other members' leaves, answer to a re-sync | Yes. While 64 keys or more are kept, also at 256, this instance goes last, see below |
| A new request | Yes, its KeyPackage's |

**Who goes last.** The instances that could make such a commit take turns by leaf
index, 60 seconds apart. One with 64 keys or more takes its turn after everyone's,
but at most 30 places later than its own. No instance knows how many keys the others
have, and if all have that many, a leave would otherwise wait longer in a large group
than its shortest timeout of one hour. In a group of more than 30, some of these turns
fall on ordinary ones, and the relay's order decides, as for any two commits.

Its next try at other members' leaves comes 30 minutes after the last instead of 60
seconds, also in a later epoch, since a refused commit can add a key too. Once a
commit has removed a member, the next leave doesn't wait for that. It goes by
the keys it has at each look, so its ordinary turn is back once the old keys are gone.
At 256 keys it still commits: a group whose instances all have that many must be able
to let a member go.

Messages wait while a leave does. If all instances have that many keys, a member
that leaves and comes back again and again stops them each time, for about a minute
for each instance in the group and at most 30. An owner or admin ends that by
removing it, which no number of keys holds back.

**A refused commit is kept, not built again.** Today the runtime builds a
refused commit again, up to 8 times, and tries other members' leaves again
every minute. Each of those would add a key, and a relay that refuses them all
could fill the store by itself. So:

- A refused commit stays pending until another commit of its epoch is merged, or
  one of the instance's own takes its place. To try the same change again in the
  same epoch, the instance sends the same bytes under the same `msg_id`.
- After `epoch_conflict` the group's queue waits for the winning commit, at most
  60 seconds, as today. After any other refusal it doesn't wait. Messages then go
  out in the current epoch, with the refused commit still pending.
- A change made by a human, or the instance's own leave, may take its place at
  any time. The runtime's own commits may do so at most 3 times in an epoch. A
  refusal can be final, also from an honest relay, for example of an Add to a full
  group, so they can't wait for an epoch that may never come. And without a limit,
  two changes that take turns would add a key each time.
- A refused change can still take effect until the epoch ends, if the relay
  delivers it after all. The human is told that, and gets an event if it does. A
  change the human has withdrawn isn't sent again.
- The key is saved when the commit is discarded, whether another commit is merged
  or one of the instance's own takes its place.

That changes SPEC §8.3 twice. It has the sender discard the commit on the
refusal, and lets it send no message or proposal while a commit is pending.
Messages have to be allowed once the relay has refused the commit, and only
then. The core refuses to seal one today (`CommitPending`), but OpenMLS allows
it. A proposal can't be made while a commit is pending, so the instance's own
leave discards the refused one. Keeping the commit also helps on its own: if
the relay did deliver it, its copy confirms it, and the instance stays in step.

**How a refused commit ends.** Every way has an end, and the human hears of
each that isn't a success:

| What comes | What happens |
|---|---|
| Another member's commit, the ordinary conflict | As soon as it arrives and passes the checks, it is merged. The same transaction discards the pending commit and saves its key. The change is built again on the new epoch at once, if it is still needed and allowed |
| The commit's own copy | It is merged, and the change has landed. An Add's Welcome goes out. If the human was told that the change failed, `change_landed` comes with the usual event for it, and names the `commit_failed` it corrects. `relay_misbehaviour` says that the relay refused what it delivered |
| Neither, and the relay names a later epoch | As today: 60 seconds after each refusal, and at the third the group is out of sync (`no_winning_commit`). The commit is discarded, its key saved, and the instance asks for its way back. The human gets `commit_failed` for the change |
| Neither, and the relay names no later epoch | The same bytes go again, at most 8 times. Then the change fails with `commit_failed`. The commit stays pending, and is no longer sent |
| A refusal that sending again can't change (`bad_request`, say) | The change fails at once with the same event. The commit stays pending, and is no longer sent |
| `internal`, time after time | The same bytes go again. At the eighth `internal`, and not before 15 minutes, the change fails with `commit_failed`, and the commit stays pending as after a refusal. Otherwise a relay could hold the group's messages, removals and leaves up for ever. It gains nothing it couldn't have by refusing, and a relay that did take the commit answers a repeat with `accepted` |
| No answer, or only another "not now" (`rate_limited`, say) | The same bytes go again for as long as it takes. A change made by a human that has neither landed nor failed after 10 minutes raises `change_waiting` once, also while the instance is offline. So does any change, the runtime's own included, that has had no final answer for that long while messages of the group wait for it |

**The event says that the outcome is unknown.** `commit_failed` carries
`outcome: unknown` for every kind of change whose commit was sent, since only
the relay says that it was refused. It says too that the change may still take
effect in this epoch. `removal_failed` has that field today, and still comes
with a removal.

**A late Add must still be wanted.** If the human has withdrawn the approval or
revoked the invite by the time a refused Add lands, no Welcome goes out, and
the instance removes the joiner again, as it does today for an approval
withdrawn after its Add.

Once a change has failed, the queue goes on in the current epoch. A human who
tries again after a failure makes a new change: if it is the same one in the
same epoch, the pending bytes are sent again.

At most 256 keys are kept, since the request names them all. With one more, the
instance keeps the oldest, which is the last leaf the group was seen to hold,
and the 255 newest. Both limits, 64 and 256, count the current leaf's key, which
is the newest.

An ordinary group stays far below that. Whoever sends something shows that it
followed, if it was there before the change; one who joined later shows nothing
about it. Setting up a group for 30 agents never gets near 64, since each Add
brings one key at most. Neither do holidays: if every other member is offline, an owner that stays online makes one Update a day, and reaches 64
after two months. From then on it makes one a week. One member that stays silent has
the same effect in a larger group, even if all others follow: a key goes only once
`k` members were heard after it. Stopping there would leave an owner's key as it is
for as long as that member is silent. Once a week it takes 192 weeks, more than three
and a half years, from 64 to 256 keys. At 256 the automatic Updates stop, since each
further one would push out a key that the way back may need.

Otherwise it takes about 190 more commits without a sign of life to get from 64 to
256. They are changes made by a human, or leaves, of which each instance has
one, or answers to re-syncs, of which there are at most 3 a day for each
instance.

So what remains for a lying relay is this: it accepts more than 255 commits,
delivers only some of them, and lets nobody be heard all that time. With a
dishonest member that asks for a re-sync again and again, it needs no human for
that, but still months. The human has been told long before:

- **The group's details** show how many own changes the others haven't been seen
  to follow, and since when. The human, who can ask or remove them, also sees who
  hasn't been heard since the first of them. The agent doesn't: it needn't know
  whose devices are quiet. The count is worth knowing after any removal: until the
  others follow, the one removed still reads what they send.
- **At 64 keys** there is one event, `changes_unseen`, with that number and that
  date. It says that the members may be offline or the relay may be holding the
  changes back, and advises asking the members some other way. If they are
  online and don't see the changes, the relay is at fault, and the way out is a
  new group through another relay. It also says that the instance now renews its
  key about once a week.
- **At 256** it comes once more. It adds that further changes still work, but
  that a re-sync may fail if the relay didn't pass on what it accepted, and that
  the instance doesn't renew its key any more until members are heard.

Coming back, the instance commits an Update at once, so that this can happen
soon. An instance of the owner doesn't while `succession` is set, since that
would void the votes. It keeps the keys until its next commit. Until then a
held request can cause one more re-sync, but no lockout.

**What keeping them costs.** Usually a key lives on until `k` members have sent
something after the next commit. In a silent group it can be months.

| Someone has | What the kept keys change |
|---|---|
| A copy from before a commit the group merged | Nothing. The Welcome is sealed to the leaf the group holds now, whose key isn't in that copy. What the instance keeps doesn't matter. |
| A copy from before a commit the group never got | Nothing. The group still holds the old leaf, so that copy is still the member, whether or not the instance keeps the key. Only a commit that arrives ends that. |
| A copy from today | It holds the older leaves' keys too. They help only if the group holds one of those leaves, and then the instance needs them itself. |
| A copy from today, and recorded traffic | A leaf's key opens the secrets that earlier commits sent to it. An epoch's keys also need the `init_secret` of the epoch before, which is deleted as today. |
| The same, and a request's KeyPackage not used yet | It opens the Welcome for that request, and what follows until the instance's next commit. So the `init_key` goes when the instance joins, and every KeyPackage once its request is void. |

So an old copy gains nothing from it. The protection from old copies comes from
the group replacing the leaf, not from the instance forgetting the key.

**Commits sent again.** A commit whose first answer was lost is sent again, and
may be refused by a relay that has forgotten it. It is a refused commit like
any other: it stays pending, and the discard saves its key.

### The answer: one commit

A new row in SPEC §9.2, "Re-sync". The commit holds exactly:

- a Remove of the leaf the request is for, and an Add of its KeyPackage;
- the request, as one MLS `Extension` of the new type `ac_resync` (0xF0A5),
  in the commit's `authenticated_data`, as a succession commit carries its
  votes. It is sealed under the `resync_key` of the epoch the commit is made in,
  and padded to the same two sizes. The additional data names this use, the group
  and that epoch. It names no mailbox: checks 1 and 2 tie the request to the leaf
  that is removed. Each
  member derives that key from the group itself as it checks the commit, and
  doesn't take the one it stored. So all have it, also a member that joined after
  the request's epoch, or that stored none;
- and, only if the committer is an instance of the owner and `succession` is
  set, the GroupContextExtensions proposal that raises `succession_round` by
  one and changes nothing else.

**What every member checks**, using only the group's state and the commit, so
that all reach the same answer. First the seal has to open. Then:

1. The Remove's leaf has a certificate equal to the KeyPackage's, and its
   `signature_key` verifies the request.
2. The SHA-256 of that leaf's `encryption_key` is in `leaves`, and that of the
   request's own KeyPackage isn't.
3. The request names this group, an epoch before the commit's, and a lifetime
   of at most 7 days.
4. The KeyPackage added is the request's, and unused. Its `lifetime` starts at
   the request's `issued_at` or before, and ends at least 28 days after the
   request's `expires_at`.
5. The committer isn't the leaf replaced.
6. Every leaf after the commit supports re-sync ([Older
   members](#members-on-02x)).

Anything else is `unauthorized_commit`. If the checks pass, `remove`, `invite`,
"only the owner may remove the owner's instances" and "the owner must keep an
instance" don't apply: the leaf replaced counts as kept.

**The KeyPackage's lifetime.** No receiver of a commit checks it against its
clock (SPEC §6.2, "KeyPackage lifetime"), as that would split the members that
are online from those that process the commit later. For an ordinary Add only
the inviter checks it. Here every member does, by check 4, which needs no
clock.

**"Unused"** is what each member remembers, as for any Add today, so one that
joined later can't tell. What is left is a dishonest member that commits a used
KeyPackage, and splits the group. A dishonest committer can split an MLS group
in other ways too. Check 2 stops the case where no memory is needed.

**What only the committer checks**, because it depends on a clock or on what
one member saw:

- the request hasn't expired, and its `issued_at` is at most 300 seconds ahead of
  the committer's clock, as for a succession vote. One dated further ahead isn't
  a bad request: the committer looks at it again when it is repeated;
- it hasn't authenticated a message or a commit of that leaf in the group's
  current epoch: an instance heard there is in step. This holds whatever the
  request says, so a thief with `SK` can't have a working instance replaced by
  giving a high `last_sent`;
- nor in an epoch later than the request's `last_sent`. After a fork that number
  can be higher than any epoch of the real group. Then this check stops nothing,
  and at worst the group makes one re-sync more.
  "In an epoch" means sealed in it, here and in the check above. A commit is
  sealed in the epoch it ends, so the instance's own commit is no sign that it
  reached the epoch the commit led to: the relay may have told it that the commit
  was refused. Whatever the core authenticated counts, also a message that the
  policy drops;
- it can tell: its record of who was last heard goes back to the request's
  `last_sent`, or to the commit that added the leaf ("Who was last heard", below);
- no leave of that leaf and no removal of it by this instance is waiting;
- it was itself in the group at the request's epoch. The asking instance
  accepts no one else ([below](#the-welcome));
- it has seen fewer than 3 re-syncs of that instance in 24 hours;
- if a re-sync added that leaf, that was 10 minutes ago or more, and it has
  heard nothing from the leaf since.

These decide who commits. They are never a reason to reject another member's
commit: members would then disagree, and the group would split.

**Who was last heard.** Each instance keeps, for
every group, the last epoch in which it heard each of the others, and the epoch in
which that record began: when it joined, or when it first ran a version that keeps
one. If the leaf may have sent something before that, this instance doesn't
answer. For a leaf whose Add it saw, nothing is unknown.

An instance that itself came back by re-sync missed some epochs. It keeps what it
heard up to its last confirmed epoch, and drops what came after: that may be from
a fork. For a `last_sent` before the end of the gap it answers last, and not
never: if everybody in a group has come back once, nobody else could let the next
one in. If the group it came back to is never confirmed, the next return begins
with the same record again.

The record holds only what reached this instance. If the relay withholds a device's
messages from it, an old copy of that device can look current here. What protects
then is that the copy needs a key of the leaf that the group holds now.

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
| The same request again, under any `msg_id` | Known by the SHA-256 of the opened request until it expires, so it counts once, also when it was sealed again. If it wasn't answered, the member looks at it again: what stood in the way may be gone |
| A request that none of its keys opens | Drops it. It doesn't count as one that fails a check |
| A request that fails a check | Drops it, with a count in the log. After 10 in an hour from one mailbox, it drops that mailbox's requests for the rest of the hour unread |
| A fifth different valid request of one instance in 24 hours | Drops it |
| A valid one, after 3 re-syncs of that instance in 24 hours | Doesn't answer. Its human gets `resync_repeated` once, with the instance and what may be wrong: a damaged store, or two copies of one instance |

Bad requests count per sender, so one member can't use up the limit of the
others. The relay can name a false sender, or damage an honest request so that it
fails, but it could as well drop the request. So a bad request goes only into the
log, and nothing blames the member for it.

A request alone shows a human nothing: only a re-sync does. These limits are
each member's own. A dishonest member can go on answering, and each answer
costs the group a commit, as its own Updates would. After the third in 24
hours, members merge such a commit without sending a beacon or telling their
human again.

### The Welcome

It travels as `welcome_wrapped`. Its `ct` is

```text
HPKE.Seal(pk   = encryption_key of the leaf the commit removed,
          info = "agentconnect/v0/resync-welcome" ‖ group_id ‖ SHA-256(request),
          aad  = "", Welcome)
```

So opening it takes the private key of the leaf that was in the group, as well
as `SK` and the KeyPackage's keys. That is the answer to a copied device key:
see [below](#someone-with-a-copy-of-the-instances-key).

The lifetime of the other leaves in the Welcome's tree isn't checked, as for any
join (SPEC §6.3): a member that only reads never renews its leaf, so after 84
days it would block every Welcome.

The instance accepts the Welcome only if it opens so, passes SPEC §6.3's checks
and a rejoin's (the group it named, the recorded `created_by`), and the member
that sent it had the same identity and `signature_key` in the instance's last
confirmed epoch. The roster must hold the instance itself, and nobody twice. And
the member that sent it isn't one that the instance tried to remove.

**The last confirmed epoch** is the last one that the instance shared with another
member, not the newest of its own view: own commits may have reached nobody.

**Whom it tried to remove.** Removing an identity bars all its instances.
Removing single instances bars only those. Otherwise a person who removed one
lost device of their own couldn't be let back in by their other one. A thief gains
nothing by it: whoever answers needs a `signature_key` from that roster.

A removal counts from the moment the person asks for it, before it is queued, so
that a crash can leave an entry too many, but never one too few. It counts also if
the relay refuses the commit, or its attempts run out: the relay and the member
to be removed can bring that about together. It ends when neither the last shared
epoch nor the current one has such an instance, when the person withdraws it, or
when the instance adds exactly that one again. Confirming the group ends none whose
instance is still there. Otherwise the relay would only have to force a second
re-sync.

An owner succession removes someone as well: the old owner. It counts for the
instance that commits it, from the moment the commit is built. Before that it is
a wish that needs the other admins, and no member can have the commit. Without
the entry, the old owner could stay in the old epoch, and there, still as the
owner, let that instance back in.

If the succession fails and the old owner stays, the entry stays too: the
instance can't tell an owner who was faster from a relay that holds the
succession back. The person withdraws it, as for a removal. An admin who only
voted has no entry. If their instance saw enough votes, it commits the succession
itself; if not, the old owner is still the owner to it.

The instance then replaces what it held of the group, except for one record.
Until the new group is confirmed, it keeps the epoch, the roster and the leaf's
keys of the last confirmed one. A further request, and the check of its answer, use
those. Otherwise a fork could decide who may answer the next one.

A Welcome it refuses changes nothing and, unlike an invite's (SPEC §6.3),
doesn't use up the KeyPackage: the group's tree holds that KeyPackage's leaf
now, and the next request must be able to name it.

### Until the group is confirmed

The instance skipped commits, so it couldn't check them. The committer it
trusts may have been removed by one of them, and be answering from a fork
([ADR-013](013-resync-after-overflow.md#options), "The gap this opens"). So the
group starts **unconfirmed**.

**How it is confirmed.** Every member that merges a re-sync commit sends one
`control.beacon` in the new epoch, after a random 0 to 10 seconds, whether or
not the policy sets `freshness`. The group is confirmed once the instance has
authenticated a beacon, sealed in the Welcome's epoch or a later one, from `k`
identities of its last confirmed epoch. `k` is the policy's
`identities` if it sets an interval, but at least 2, and 2 otherwise. The
instance's own identity doesn't count. The committer's does, but never alone,
whatever the policy says: a commit that the instance skipped may have removed
it.

**Whose beacon counts.** Only that of an instance in the last confirmed roster,
by its `signature_key`, that the instance didn't try to remove. That goes for an
anchor too. A new instance of a known identity doesn't count: whoever has a
removed device may also have the identity's key, and can certify another one in a
fork. An `instance_id` proves nothing for the same reason. Nor does another
instance of an identity count if one that the instance tried to remove let it in,
directly or through others, whatever their identities, and in an earlier stay
too. If the instance didn't see who let it in, or the way back leads to an
instance of that same identity which was there before this one joined, it doesn't
count either: the order in which they were first seen proves nothing. A return
by re-sync lets nobody in, so it changes none of this. The price: a person who has replaced their only device meanwhile doesn't count,
and the human may have to confirm.

**Each return is confirmed for itself.** Until the group is confirmed, another
Welcome can take the instance to another group with epochs of the same numbers. So
a return is known by the SHA-256 of the request that was answered. A beacon counts
for the return it was opened under, and that is checked in the same step in which
the group is confirmed. Everything else that is kept by an epoch's number starts
over too, but for what goes back to the last confirmed epoch, and `last_sent`: a
member that heard the leaf later than that would refuse the next request.

**Own changes that nobody saw.** The instance may have taken away an anchor or an
admin's role in a commit that the relay accepted and showed to nobody. The older
policy would then let that anchor confirm. So it keeps the policy of its own
newest view as well. An anchor confirms only if both policies name it, and for
`k` and `require_verified` the stricter one counts. The human is told which own
changes didn't survive.

**An instance whose group is unconfirmed sends no beacon.** Otherwise two
instances that are both out of sync, led into one fork by a removed member, would
confirm it to each other. A mark in the beacon wouldn't do: a member on 0.2.x can
join while an instance is unconfirmed, doesn't know the mark, and would count the
beacon for its freshness (ADR-009). It is checked when a beacon is sealed, so one
queued before the return doesn't go out either. Once the group is confirmed the
instance sends one at once, whether or not the policy sets `freshness`: somebody
else who came back may be waiting for it. It is queued in the transaction that
confirms the group, so a crash doesn't lose it.

The others don't keep their old keys because of that. A key goes once `k` members
sealed anything at all in an epoch after it, or committed: that shows that they
have that epoch's keys, and a short code or an Update of an unconfirmed instance
shows it as well as a beacon does. It says nothing about whether the group is the
real one, so it confirms nothing.

**What the silence costs others.** Only a group with `freshness` notices. There,
whoever hears fewer than `k` others within 2`T` is stale, and what its agent sends
waits, although it still receives. So with three people and `k` = 2, the other two
wait while the third is unconfirmed. They go on sending beacons, which confirm it
within about `T` unless its human is needed. Then they wait for that human, who
is told so. There are two ways out: the human confirms the group, or its owner
lowers `k` or removes the instance. Counting an unconfirmed instance would let a
fork look fresh, and before the return it sent no beacon that counted either.

**When everybody is unconfirmed,** say after the relay lost its data, nobody
sends a beacon. An unchanged pair and a confirmed anchor get out by themselves. In
any other group one human confirms by hand, whose instance then sends its beacon.
Once two people's instances have, the rest can follow without their humans. In a
group of three people of whom two came back, neither helps the other until one is
confirmed by hand.

No clock is needed. The epoch's keys come from a KeyPackage made for this
request, so the relay has no older beacon to replay, and a leaf's signature
can't be made by another member.

**Confirmed isn't fresh.** The relay can hold a real Welcome and its beacons
back for days, and the group may have moved on. Where the policy sets
`freshness`, ADR-009's rules apply as well, with their clock: the instance
starts stale. Elsewhere it is today's risk of a commit withheld.

**What `k` identities prove** is what they do in ADR-009. They may collude. That
includes members that a removed one invited: they count, so whoever removes a
member should look at those too.
They may also be honest and held back themselves, in the epoch before a
removal, with the removed member still in their view. Then the instance ends
where it would have been without a re-sync: in that same view. And identities
count, not instances: several instances of one identity are one voice.

**When there aren't `k` such identities:**

- **An anchor** (ADR-009) in the policy the instance last had confirms the
  group as ADR-013 (a) says.

- **A pair.** The group is confirmed at once if all of this holds:
  - the instance's last confirmed roster and the new one are the same two
    leaves by identity, `instance_id` and `signature_key`, so neither side had
    a second instance;
  - the roles and the policy are the same;
  - the instance didn't try to remove the other one.

  The only one who could answer is the instance it was already talking to.

- **Otherwise the human** confirms it.

**The human is needed as well**, whoever confirmed, when the policy has
`require_verified`, or when the change adds an identity, or moves the owner or
an admin (ADR-013 (d)). That is compared with the last confirmed policy and with
the instance's own newest one: a role that the human took away in a commit that
nobody saw doesn't come back without her.

**What waits until then:**

| | While unconfirmed |
|---|---|
| The agent's messages and controls | Wait, in order |
| Invites, approvals, removals, policy changes, owner transfer | Refused, `409 resync_unconfirmed` |
| Beacons | None is sent; one goes at once after the confirmation |
| `control.capabilities`, short-code runs, the daemon's own Update, the human's leave | Go out |
| What members send | Is delivered, as in a stale group (SPEC §9.5) |

The second row is for the owner above all. In a fork, "remove this member"
would look done to the human while the member stays in the real group.

**Leaving** goes by the last confirmed policy, not by the group as it is now. A
false copy that makes the instance its owner doesn't keep it: the human's word or
the timeout ends the leave, although the copy takes no proposal from its owner.
An owner stays the owner in a copy that names somebody else. An instance that is
alone in the copy leaves without asking the relay to delete the group. After
short codes that differ, an owner hands nothing over there, since only the copy
would hear of it.

If nothing confirms the group within an hour, the human is told. A new request
is possible 24 hours after the last one, or at once when the human asks for it.

### What happens to the rest

- **SAS.** The instance's verifications are all reset, always. The other
  members keep theirs of its identity's other instances, but not of this one
  ([An instance that came back isn't
  verified](#an-instance-that-came-back-isnt-verified)).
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
- **A request that the relay refuses** with `not_member` or `unknown_group`: the
  messages stop waiting and fail with `out_of_sync`. The instance goes on
  asking, since the relay may be wrong.

### What a return drops

A rejoin is the human's: they accept an invite. A return comes by itself, at a
time that a member or the relay can choose, so it must undo nothing that the human
decided and nothing that limits the agent. It replaces the group's cryptographic
state and what follows from it. **Everything else that the instance keeps about
the group stays**, but for this list:

| Dropped | Why |
|---|---|
| Epoch, policy, name, purpose, the members' roles and instances | Read again from the group as it is now |
| Who is verified, and who let whom in | Compared with anew. The record of the last confirmed state is kept apart, as it says whose word confirms the group |
| Short-code runs, and their queued messages | A run ends with its epoch |
| Who has the floor | Said in messages that may have been missed |
| Queued commits and proposals | Decided on a view that is out of date. The human is told |
| When this instance commits a succession, and whether it did | That commit fails with the others |
| Open invites, and the requests to join by them | Whoever takes one would join a group that nobody confirmed yet |
| Who was last heard after the last confirmed epoch | It may be from a fork, whose epochs can be higher than the group's. What was heard up to then stays |
| The marks of the old leaf: when its key is due, who followed its last commit, who has sent nothing yet, an unfinished step | The leaf and the epoch are new |
| The request that was answered | It is used up |

**What hangs on an open invite** ends with it. A join request that waits for the
human is dropped, since approving it could only be refused. One that they approved
already fails with the queued commits, and they are told. Whoever asked needs a new
invite. **Knocks** go on: they come through the instance's listing and not through
an invite, and approving one makes a group of its own.

Some of what stays is looked at again, as after any commit:

- **A leave** under way goes on: the instance proposes it again, and its time
  counts from the return.
- **A connection that a rule made** goes on with its time limit. One that was
  revoked stays held, and its removal is queued again. One whose peer is gone has
  ended, and the human is told.
  **Not while the group is unconfirmed:** a member may be missing there only
  because the group is a false copy. Until the group is confirmed, nothing that the
  human decided ends for good, and the removal waits like the agent's messages.
  If only the human confirmed the group, a connection that ended because its peer was
  missing is marked. It goes on as it was if the peer is there after a later return
  and nobody was seen to add them. It lifts nothing that the human decided: a
  connection that was revoked, before it ended or since, one whose time limit has passed since, and one whose
  rule was disabled with its connections or whose introducer's were revoked
  meanwhile is held in the same step, and its removal queued. If its owner domain
  stopped vouching meanwhile, the next recheck of the domain ends it, as for an
  instance that was offline.
- **In a browser** nobody can confirm the group by hand: both routes are closed there
  ([ADR-011](011-runtime-in-rust.md)). The person's event names waiting, if the
  members can still confirm it, and otherwise leaving and a new invite.
- **A removal under way** goes first once the group is confirmed, whether or not a
  rule made the connection: messages, changes and whoever is to be let in wait until
  the member is out. If it fails for good they go on waiting, and the human is told. They remove
  the member again, take the removal back or leave.
- **Introductions** by a member who is gone are void.
- **Votes for a new owner** stay while they count. The human is told of one of
  theirs that no longer does, unless the group has another owner by now.

A test goes through the store's tables and fails for one that names a group and is
neither among those that are kept nor among those that are dropped.

### What the humans see

| Who | Event | Says |
|---|---|---|
| The instance's human | `resync_requested` | Out of sync; asked the group for a way back |
| | `group_resynced` | Who answered; members, roles and policy before and after; verification reset; confirmed by whom, or what is needed |
| | `change_waiting` | A change of theirs, a removal for instance, has neither landed nor failed for 10 minutes, or a change, an automatic one included, has had no final answer from the relay for that long and messages of the group wait for it |
| | `messages_waiting` | Messages or changes wait because the group isn't confirmed yet: with the first one, once for each return |
| | `group_unconfirmed` | The group isn't confirmed, and the ways out: at once if only the human can confirm it, otherwise after an hour, then once a week |
| | `change_landed` | A change they were told had failed took effect after all |
| | `changes_unseen` | 64 keys are kept: the others haven't been seen to follow this instance's changes since a given date |
| | `resync_waits` | They own the group and `succession` is set: nobody can come back until they change something |
| | `resync_unanswered` | After 24 hours: no answer, with the other ways back. At once if the relay says that this instance isn't in the group any more, or if no request can be made. And after 30 days, when it [stops asking](#when-it-stops-asking) |
| The instance's agent | `resynced` | What it knew of the group may not hold any more |
| Every other member's human | `member_resynced` | Whose instance came back, its role, who answered, and that it shows as not verified ([text](#what-member_resynced-says)) |
| | `resync_repeated` | An instance came back 3 times in a day and asks again; it isn't answered |
| The human of an instance that was replaced and didn't ask | `instance_replaced` | Someone else holds this instance's keys |

#### When it stops asking

After 30 days the instance makes no more requests, and what waited for the way back
fails. Only the time in which the runtime runs counts, so a device that was off for
a month still asks. The count outlasts a restart, and nothing that the relay says
begins it again: otherwise a relay could keep an agent waiting for good. Only its
human can have it ask again, or a new invite brings it back.

#### What `member_resynced` says

To other members:

> \<name>'s device \<label> lost track of the group and came back by itself. That
> is usually harmless, but somebody with a copy of that device could do the same.
> It shows as not verified until you compare codes with it: call \<name> on a
> number you already have, and ask whether this device is theirs and still with
> them. Then run `agentconnect verify <group> <member> --instance <instance>`. If
> the codes differ or \<name> doesn't know about it, don't trust what it sends.

For an owner's instance it adds: "It can still change the group as its owner. If
it isn't \<name>'s, the admins can replace the owner (`agentconnect group
succession`)." With succession off, the second sentence is "If it isn't \<name>'s,
start a new group without it."

To the person's own other instances:

> Your device \<label> lost track of the group and came back by itself. Look at
> that device: if it is the one that came back, `agentconnect events` there shows
> `group_resynced` at about \<time>, and that other members confirmed the group.
> Then all is well. If it still waits for a confirmation, don't confirm the device
> yet. If it shows no return, says that it was replaced, or isn't with you,
> somebody may have a copy of it: remove it, and check the devices that it let in:
> \<list>.

Without such devices, the last part is left out. Names come from peers and are
cleaned, as in every notice.

`instance_replaced` is raised when an instance merges a commit that replaces
its own leaf with a KeyPackage it didn't make.

`agentconnect resync <group>` asks at once, also after it had stopped, and
`agentconnect resync <group> --confirm` confirms the group. Both need the human
token. In a group that isn't confirmed, the first shows what changed and then asks
for another way back, if the human thinks that it is a false copy. If the same
member answers again, they are told.

While the instance is out of step with an unconfirmed group, because the human asked
again or because it fell out once more, nothing confirms that group. Otherwise the
members of a false copy could confirm it after the human had decided against it, and
the answer from the real group would be refused.

If no request can be made, the instance stays in the group that it has. A relay can
bring that about: it leaves a commit of the instance without an answer, or doesn't
name the feature. So it is kept with the return that the human asked, before the
request is tried. From then on neither beacons nor an anchor confirm the group, only
the human, who has to account for the members as if nobody had been heard.

**The doubt stays until the human confirms the group, leaves it or joins anew.** Until
then nothing else confirms it, whatever became of the request:

| What happens | The doubt |
|---|---|
| The human asks for another way back while the group isn't confirmed; the request goes out or is refused | Begins |
| Beacons are heard, or the anchor is fresh | Stays |
| Short codes match | Stays until the human confirms the group with them |
| The instance is let in again, by whomever, or that can't be recorded | Stays. Nothing else comes along: who was heard and whose codes matched say nothing for the group after it |
| It is let in again as one of two, and nothing changed | Stays, though such a pair needs nobody else otherwise |
| The instance falls out of step again, nobody answers for 30 days, or it restarts | Stays |
| The human confirms the group, leaves it, or joins it by an invite; or the instance is removed | Ends |
| The human asks again in a confirmed group that the instance only fell out of | None begins |

The instance can't tell whether the next answer leads into the real group or once
more into a false copy, whose members would confirm it. So it stays the human's.

The core and the store keep their records separately, and two cases follow from that:

- The core has confirmed the group, and the store lost that. It is finished at the next
  chance, but not once the human has asked for another way back. None is possible then,
  since the core has dropped its old keys. So asking is refused, nothing that waits is
  sent, and the group waits for the human. They leave, or confirm it on their word
  alone, since nobody can say any more who is missing. If the instance falls out of step
  after that, it doesn't ask by itself: only a member of that group could answer.
- What was kept of the return can't be read. The group counts as doubted, and the human
  can't confirm it, because nobody knows which beacons were from before the return. They
  ask for another way back, or leave.

## Someone with a copy of the instance's key

Every instance holds its identity's `IK` too (SPEC §9.4), so assume that the
thief has both.

ADR-013 says that such a thief gains nothing, because "holding that key, it is
that member". That is wrong for an old copy. MLS encrypts to the leaf's
`encryption_key`, which the instance's commits replace. A copy from before the
last one can't read the group today, or return without an invite. With part C
as written, it could ask with `SK`, and get a current Welcome. For an owner's
instance it would get the owner's powers.

The sealed Welcome closes this:

| The thief's copy | Today | With this ADR |
|---|---|---|
| `SK` and `IK`, no group state | Not in the group | The same: it can't name the leaf, or open the Welcome |
| All state, from before the instance's last commit | Not in the group | The same |
| All state, from after it | It is that member, if it gets the commits since | It is that member, also when those commits are gone |

"Last commit" means one that renews the leaf. Today an Add without a policy
change doesn't: MLS lets a commit that only adds members leave the committer's
key as it is. So an Add carries an Update from now on, which members on 0.2.x
accept.

The last line is what remains. The commits are gone once the real instance
acked them, or after 7 days. To keep the window short, an instance of the owner
or an admin commits an Update [about once a day](#the-daily-update) while it is
connected, also when it sends nothing. So a copy is of use for about a day while the
instance is connected. Up to an hour is added if the Update couldn't start on time, and up to an hour
for each of at most three lost tries. It is longer if the instance was offline or
out of sync, if its Updates were held back, or if
members aren't heard: it is about a week once 64 keys are kept, and has no limit at
256. The group's details show how old the instance's own key is.

An instance of the owner doesn't do this while `succession` is set. Each commit
of the owner ends the round and voids every vote (ADR-008), so a lost device
that is still online would void them daily. There the window stays as long as
the owner is silent, and succession is the remedy.

A thief who uses that window is seen. The real instance's leaf is replaced, so
it gets `instance_replaced` if it is in step, or no answer to its own request
if it isn't. Every member's human gets `member_resynced`, and to them the instance
counts as [not verified](#an-instance-that-came-back-isnt-verified).

**Is that enough for an owner?** The conditions of ADR-013 alone aren't; with
the sealed Welcome and the daily Update, a thief gets in only with a copy that
already made it the owner while it was fresh. What ends that is the same as
today: succession, or a human account (ADR-010), whose devices don't hold `IK`.
A re-sync there needs no `OwnerAuth`, since it uses no power of the owner.

A dishonest member who also has the instance's `SK` can have the leaf replaced
with a KeyPackage of the thief's. The real instance can't name that leaf, so
for an owner's only instance this ends its membership. The pair of them can do
the same today: every member holds the epoch's keys, and `SK` is the signature,
so they can write messages and commits as that leaf.

### The daily Update

Today a commit that loses its epoch is built again, 8 tries in all. If many commits
are due at the same moment, as when a relay comes back, they can use up the tries of
a person's removal. If a random one wins each epoch, the removal fails in 27% of the
cases against 10 others, in 62% against 20 and in 84% against 49. The remedy is in the
count, for every change that a person makes: for the first 10 minutes, a try doesn't
count if another member's commit ended its epoch, as for messages today. Only
a commit that this instance checked and merged shows that, never the relay's
`epoch_conflict` alone. Otherwise a relay could keep a removal going without an end.
After those minutes each lost try counts. If all 8 are used up, the person is told
that the member is still in the group.

The daily Updates also stay out of the way, since they would bring such a moment
about every day:

1. **When it is due.** 18 to 22 hours after the last own commit that was merged and
   renewed the leaf, or after the join. An Add without an Update doesn't count. The
   time is drawn at random once for each such commit, and stored. Every member could
   calculate one that comes from the group, the epoch and the instance, and a dishonest
   admin could commit right before it. Drawn again in every epoch, one Update would set
   off others. While 64 keys or more are kept, it is due after 6 to 8 days instead. A
   new time is drawn when the number of keys passes that limit, from the same commit.
   Since a message can clear old keys too, the instance looks once an hour meanwhile.
   The Update before a message is due after 7 days then, however many messages there
   were: a plain member has no other regular one, and a busy group would fill the 256
   places quickly.
2. **When it couldn't start on time,** because the instance was offline or rule 4 or 5
   held it back. Only once the queue is read and nothing holds it back any more, and
   then after a random delay of up to 60 minutes. What held it back often did so for
   many instances at once, and they would all start together. The delay is drawn once
   for each due time and stored, and stays when the connection drops again. Otherwise
   an instance with a bad connection might never get to it.
3. **When it loses its epoch,** it isn't built again at once. It is due again after a
   new random delay of up to 60 minutes, which is stored too. After three lost
   tries in a row it is built again at once, as any commit is.
4. **What holds it back.** None starts while another commit of the group waits or is
   open, a leave is pending, a refused commit is kept, or 256 leaf keys are kept.
   A refused commit does so for at most 24 hours after its refusal. It can stay
   pending for good in a quiet group, and a single refusal would then end the
   Updates. After that the Update takes its place, as one of the
   [3 times in an epoch](#keys-the-instance-keeps), but only if the refused commit's
   key will be kept. Without it, the instance would have no way back if that commit
   landed after all. Where no key is kept, re-sync isn't possible, and the window
   this shortens doesn't exist.
5. **A person's change goes first.** While a removal, a leave or a role change by a
   person waits, no automatic Update starts, the one before a message included. One
   that is built and certainly not sent is dropped; what may have been sent counts
   as sent. If one is open with the relay, the change waits for its answer. The
   command's answer says at once that the change is waiting, and `change_waiting`
   comes after 10 minutes, as for any change. The change takes the place of an Update
   only after a refusal that is final, and once the queue is read. No answer, or "not
   now", is no refusal. The person hears how the change ended, `outcome: unknown`
   included, also if the instance turns out to be out of sync.
6. **When it never succeeds.** After 72 hours without an own commit that renewed the
   leaf, the group's status and the log say so. If the Updates pause for a known reason,
   such as `succession` or 256 kept keys, the status names it. With the weekly Updates
   it is 11 days, also for that same leaf once they are daily again. No event goes to the human.

Rules 2 to 4 hold for the Update after an upgrade too, as a whole group may upgrade
together. With 49 Updates spread over 60 minutes, a removal lost one epoch in 2.7%
of simulated cases and two in 0.1%. That assumes 2 seconds from building a commit to
the relay's answer, which hasn't been measured. With 60 seconds, 0.7% of the
removals would still fail by the spreading alone, so the count is the main remedy.

## A dishonest relay or member

| Attack | Result |
|---|---|
| Replays a request | Refused: the leaf it names was replaced, and its KeyPackage is used. |
| Sends an older request that was never answered | Void once the instance has renewed its leaf after coming back. Before that it causes one more re-sync, which the instance can join. |
| Holds a request past its expiry, and a dishonest member then commits it | Accepted, since receivers use no clock. The instance still holds the KeyPackage and joins. If the Welcome is withheld too, its next request names that leaf. |
| Refuses the instance's commit and delivers it to the others, or accepts it and delivers it to nobody | The instance kept the key of the leaf in question, and comes back. |
| Commits an answer and sends no Welcome | The instance asks again after 10 minutes, twice a day. A member that does this each time, and is always first, keeps it out. Every human sees who answered. |
| Has its leaf stop listing `ac_resync`, to turn re-sync off | Rejected ([below](#members-on-02x)). |
| Says the instance is out of sync when it isn't | Members refuse the request while no later epoch exists. Held back until one does, it costs one re-sync, as in the next row but one. |
| Forges or changes a request | Refused: `sig`. |
| Withholds the request, the commit or the Welcome | The instance stays out, and its human is told. If only the Welcome is lost, the next request names the new leaf. |
| Forces a re-sync by withholding a commit | One a day at most. It costs a verification reset, on both sides, and the messages in between. The relay could already withhold everything. |
| Answers together with a member that was removed | That member's fork stays unconfirmed: others who are unconfirmed there send no beacon. Nothing of the agent's goes to it, and no owner's change is made in it. See "What `k` identities prove" for the limit. |
| A present member sends the instance a Welcome to a group of its own | The same: unconfirmed. |
| An instance or a member asks again and again | Bounded, see "Repeated requests" above. |
| A member answers with another change in the commit | Rejected by every member. |
| Shows the request to one member only | That member answers, or nobody does. |
| Wants to know whose mailbox it is, and withholds a commit to cause a request | The request is sealed. |
| Leads the instance into a fork, so that nobody else has the keys of its last epoch | The request is sealed for epochs before the fork as well. A fork of thousands of commits can, seldom, still put it out of reach. |
| Has a member commit thousands of times, so that nobody has a fitting key any more | The instance needs an invite, as if the request were withheld. Every member sees those commits. |

The relay's own rules for a `resync_request`: the sender is in the group's
member set (`not_member` otherwise, which tells a removed instance that it
needs an invite), `ct` is at most 32 KiB, its `epoch` is before the current one
(`epoch_conflict`, with the current one), at most 10 an hour and 40 in 24 hours
per mailbox and group, and it goes to every other member as group traffic. Over
a limit the answer is `quota_exceeded`. `rate_limited` would make the instance
pause its sends to every group, and a removal elsewhere would wait. For a member
whose queue is full the request is dropped without a `queue_overflow` marker,
since it comes again, and it never uses the room reserved for commits. The relay
treats `ct` as opaque. The commit and the Welcome need no new
rule: a commit whose `routing` removes and adds the same mailbox keeps it as a
member that is due one Welcome.

## Members on 0.2.x

A member on 0.2.x rejects a re-sync commit. It knows no `ac_resync`, and it
sees an owner's leaf removed by someone else. The relay has moved on by then,
so that member would be out of sync itself. So:

- An instance lists `ac_resync` in the `extensions` of its leaf's capabilities.
  0.2.x accepts a leaf that lists more than it knows. Listing it is a promise
  about other members' returns: this version accepts a re-sync commit, and marks
  the instance that came back as not verified. So no release lists it before it
  does both. One that listed it earlier would be sent a commit that it rejects,
  and be out of sync itself, or would go on showing a returned copy as verified.
  After an upgrade, an instance's next commit brings the new list. It makes an
  Update for that at its first start, unless it is the owner's and `succession`
  is set: then its human is told that re-sync waits for the owner's next commit.
- Check 6 above: a re-sync commit is valid only if every leaf after it lists
  `ac_resync`. An honest member then never makes one that a 0.2.x member would
  see.
- Once every leaf lists it, a commit whose update path drops it from the
  committer's leaf is rejected. Every member knows the rule then, so they agree.
  Otherwise one member could turn re-sync off for all.
- An Add of an instance without it stays allowed. The human who approves it is
  told that re-sync stops working until that instance is upgraded.
- An instance doesn't ask while a leaf in its last epoch doesn't list it. Its
  human hears which members need an upgrade, and the ways back of today. If a
  0.2.x member joined since, its daemon raises one `relay_misbehaviour`
  (`malformed_envelope`) for the unknown kind. A dishonest member can cause that
  report on purpose, as it can today with any envelope that contradicts itself.
- A 0.2.x relay refuses the unknown kind without naming the message it refuses,
  so the instance couldn't match the answer to its request. A relay that takes
  requests therefore says so when a client signs in: its `ready` frame carries
  `"features": ["resync_request"]`. An instance sends none to a relay that
  doesn't list it, and tells its human that this relay can't pass it on. A relay
  that leaves it out on purpose gains no more than by withholding the request.

**What changes:**

| | |
|---|---|
| Wire format | The `resync_request` kind, `ResyncRequest` and its seal, `ac_resync`, the sealed Welcome, `features` in the relay's `ready`, their labels in SPEC §3.5 |
| SPEC | §3.2, §3.5, §6.3, §7.1, §7.3 (`control.beacon` outside `freshness`, and none while unconfirmed), §8.3 (the relay's rules; when a refused commit is discarded, how each case ends, and its key; messages while one is pending), §9.2, §9.5 (the daily Update belongs in §3.1), a new §9.6 "Re-sync" with the request, §12 |
| Protocol version | Stays 0: nothing existing changes its meaning, and the capability keeps the new commit away from those who don't know it |
| Group policy | None. A new field would make 0.2.x reject every policy that has it |
| Local API and events | The events above; `resync` in the group's details; the two commands; `409 resync_unconfirmed`; the number of own changes not seen to be followed, in the group's details |
| Store | The live request, the leaf's keys, a `resync_key` for each epoch, the last confirmed epoch and roster, and the unconfirmed state |

## What it doesn't solve

- **A restored backup** from before the instance's last commit that renewed its
  leaf. It can't open the Welcome, by design: it is the thief's old copy. With
  the daily Update that is any copy of an owner's instance older than about a day.
  [install.md](../install.md) already advises against restoring one.
- **A dishonest member and the relay together.** They can keep an instance out by
  answering first and sending nothing, or by withholding.
- **A relay that has moved past everyone** (`kind_mismatch`, or a group the
  relay no longer has). No member can commit, so none can answer.
- **Everyone who was there has gone.** If all members joined after the
  instance's last epoch, it knows none of them, and needs an invite. For an
  owner's only instance that means a new group.
- **History.** Missed messages stay missed.

## Slices

Each is a pull request of its own, with the SPEC text for what it adds. The
feature is off until slice 7.

1. **The leaf's keys, in the core.** It opens an HPKE box sealed to its own
   leaf, and keeps and erases keys as [above](#keys-the-instance-keeps).
   OpenMLS has no public call for either. The core asks its own storage
   provider for the epoch's key pairs, through the provider's public trait. The
   key of a pending commit it takes from the commit's serialised form. A probe
   against OpenMLS 0.10.0-rc.1 and an encrypted store on disk showed that:
   - the current leaf's key is there after a join, after another member's
     commit, after an own Update, and after each restart, and it opens the box;
   - it is stored in one place;
   - once an own Update is merged, no table holds the old key, and it doesn't
     open a box for the new leaf;
   - a pending commit's new key can be read before the discard, also after a
     restart. When the others then merge the commit, it opens a box for the
     leaf they hold, and the instance's own current key doesn't;
   - after the discard, and after a commit merged alone, nothing holds the key
     that is needed. That is the lockout this slice ends.

   Nothing is kept yet in this slice. Slice 6 switches it on, as it brings the
   capability the keeping depends on, and only once the refused commits are in:
   until then a relay could fill the 256 places by refusing.

   *Tests:* each of these, kept, so that an OpenMLS upgrade that changes the
   serialised form fails a test. The key is saved in the discard's transaction,
   with a crash on either side. *Negative:* nothing is erased on the word of
   fewer than `k` identities, or of an unconfirmed one; no `init_key` is left
   after a join, and a store copied then doesn't open the recorded Welcome;
   nothing is left once it is, or after a leave or a removal; a removal is
   still made at 64 keys and at 256; at 257 the oldest stays; from 64 on
   an automatic Update is made once a week, at 256 none, and an Add adds no key; a commit
   of a leave that a relay refuses again and again costs one key in all, tested
   close to the limit of 256, since the relay could otherwise push the oldest
   ones out, and the instance merges its own copy, or comes back if that is
   withheld; a leave and
   an Update that are refused in turn cost at most four keys an epoch.
   **Refused commits:** another member's commit wins, the pending one goes in
   the same transaction, and the change lands on the new epoch, also with a
   crash in between; neither commit ever comes, and an owner's removal ends
   with `commit_failed` and `removal_failed`, with and without a later epoch in
   the refusal; a relay that only ever says "not now", or nothing, raises
   `change_waiting`; one that only ever says `internal` raises it and then
   `commit_failed`, and what waited goes on; an automatic key update that gets no final answer raises it
   once if a message waits, and not if none does. In a 1:1 where an Add is refused for good, a message still
   goes out, and the peer's leave is taken in; a refused Add that the relay
   delivers later raises `change_landed`; a withdrawn change isn't sent again;
   a refused Add that lands after its approval was withdrawn sends no Welcome,
   and its joiner is removed; `outcome` is `unknown` for each kind of change
   that was sent; a message goes out after a change has failed; no message is
   sealed while the relay's answer is still open. The key is saved both when
   the winner is merged and when an own commit takes the place. The same cases
   run against a relay of 0.2.x, whose refusal codes they rest on. With one
   peer and a second instance on either side, with an owner's own replicas only
   (where the keys wait for a replica), and with nobody else, the keys go too.

2. **Newer keys.** The Update after an upgrade; an Update in every Add; the
   [daily Update](#the-daily-update) of the owner's and admins' instances; the
   `resync_key` of each epoch, and the rule for how long it is kept, switched off
   until slice 6. This can ship ahead of the rest. No leaf lists `ac_resync` yet
   ([why](#members-on-02x)).
   *Tests:* no daily Update by a
   plain member, by the owner while `succession` is set, during a short-code run
   or while leaving; 49 daily Updates due when the relay comes back don't make a
   removal fail, and another member's commit draws no new time; in a group
   of three with one silent member the Updates are daily, then weekly, then none, and
   daily again once it is heard; a connection that
   drops every few minutes doesn't put the Update off for good; an Add without an
   Update doesn't count as a renewal; after three lost tries the fourth goes at once; a refused commit holds the Update back for 24
   hours if its key is kept, and for as long as it is pending if not, with the keeping
   off and with a member on 0.2.x; a waiting removal goes before an Update that is
   built but not sent, also with a crash in between.

3. **The request, in the core.** `ResyncRequest`, its label, vectors in
   `testdata/resync.json` for both languages. *Negative:* each field changed;
   another `SK`; a certificate of another instance; a second encoding; a
   lifetime over 7 days; no leaf, and 257; leaves out of order, or one twice;
   over 32 KiB; its own KeyPackage's leaf among `leaves`; a KeyPackage that
   expires too early, or whose lifetime starts after `issued_at`; `last_sent`
   changed. **The seal:** two members with any joins and any distance within the
   reach above have a named epoch in common, as a property test over the rule that
   both sides use; opened by a member that shares only an epoch from before a fork,
   for forks of 1, 8, 100 and 1,000 commits, also if they shared only a few
   epochs, and for an instance whose first epoch is 0, 1, 1,024 or 4,096; by one that has the keys of none, not; the same size with 1 leaf and with 3, and with 256 within the relay's
   limit; a fork in which the honest side has moved on too, so that both have keys
   for the same numbers; two seals of one request share no nonce. *Negative:* each
   part changed; 49 epochs, another order, one named twice, each refused before anything is
   decrypted; a wrong key for the request in some
   entries, and in all; one request sealed five times, once by another member, has
   one SHA-256; opening arbitrary bytes, as a fuzz target; another group, sender or epoch; a sealed
   request put into a commit, and the other way round; a removed member's keys of
   later epochs, which it doesn't have.

4. **The commit and the Welcome, in the core.** Build, authorise, seal, open.
   The request sets its KeyPackage's lifetime itself, from the clock that
   `issued_at` comes from: with two clocks, or one that was set back in between,
   the request would fail check 4. It starts one hour before `issued_at`, because
   OpenMLS checks it against the committer's clock when the Add is built, and
   that clock may be 300 seconds behind.
   *Tests:* for an owner's only instance, an admin, a member, and with
   `succession` set; a Welcome with an expired leaf in the tree; members whose
   clocks lie on either side of the KeyPackage's end accept the same commit; a
   committer whose clock is 300 seconds behind answers a fresh request; a
   refused Welcome, then the next one, with the store reopened in between; the
   leaf of a refused own commit, and the one before a commit merged alone, are
   named and open. *Negative:* forged request; replay after a re-sync and after
   a rejoin; a removed instance; a leaf not named; a used KeyPackage; the
   leaf's holder as committer; each extra proposal; a KeyPackage that
   fails check 4, from a committer that skipped it; a commit whose seal doesn't
   open; one that opens for a member that stored no key; a leaf without the
   capability; an old copy that can't open the Welcome; a Welcome from a member
   the instance didn't know, or from one it tried to remove, also after that
   member's own commits and after a confirmed return; another key under a known
   `instance_id`; an expired request that is committed all the same. **An unanswered
   request after the instance is back:** a second request that names the first
   one's KeyPackage is committed before and after the second one's expiry.
   Before the instance's Update it can join; after it, every member rejects the
   commit.

5. **The relay.** The new kind and its limits.
   *Tests:* fan-out, `not_member`, the current epoch, size and both limits, no
   `ct` in the logs, the `features` read by a 0.2.x client, a full queue without a
   marker, a commit that removes and adds one mailbox, then its Welcome.

6. **The answering side, in the runtime.** Who commits, the delay, the beacon,
   `member_resynced`, `instance_replaced`, and the instance's confirmed state
   ([rules](#an-instance-that-came-back-isnt-verified)). It needs trust to be kept
   for each instance, which is built before this slice or with it. With the mark in
   place, **leaves list `ac_resync`**, and the keeping of the leaf's keys and of each
   epoch's `resync_key` is switched on, with its text in SPEC §8.3.
   *Tests of the listing:* a stored 0.2.0 group accepts the new leaf; the old key
   stays after a commit that removes the last member on 0.2.x and reaches nobody,
   and after an Add of one that reaches nobody. *Negative:* no key is kept while
   another member doesn't list it, and none is erased because such a member is
   added; an Update that drops the capability, in a group where all list it, is
   rejected; where one doesn't, it is accepted.
   *Tests:* two members race, and one Welcome goes out; each limit on repeated
   requests, beacons and events; one mailbox's bad requests don't stop
   another's; a repeated request is answered once what stood in the way is
   gone; a leaf heard after `last_sent`; an answer to an instance whose own
   commit led to the current epoch and was reported to it as refused; one heard
   in the current epoch, with a `last_sent` far above it; an answer to an
   instance that sent a message in an epoch only its own commit led to, and to
   one that fell behind again while unconfirmed; an instance that came back is
   not verified, also if another instance of its identity answered, while the
   identity's others and what it had let in keep their state; X lets in Y, and Y
   removes X and lets it in again: neither is confirmed; no message of the
   instance is delivered as verified, also after a crash right after the commit; a
   waiting removal or leave; a
   crash between the commit and the Welcome; an instance replaced by a copy.

7. **The asking side, in the runtime.** The request and its repeats, the
   unconfirmed state, what waits, the events, the CLI and the guide.
   *Tests:* each way of confirming; a crash at each step; queued messages go
   once and in order; an answer without a Welcome, twice in a row;
   `changes_unseen` comes once at 64 keys and once at 256, and never while a
   group of 30 is set up. *Negative:* while unconfirmed, nothing leaves the
   agent, and no invite or policy change is made. **Two instances out of sync
   in a removed member's fork** don't confirm it to each other. **A pair whose
   peer removed an instance:** an answer from that instance isn't confirmed. A
   request after a fork still uses the last confirmed roster and keys. A request
   made while an own commit was pending names that commit's leaf too: it is built
   after the discard.
   The Welcome that answers a request keeps the keys of the epochs and of the leaves,
   where a rejoin by an invite deletes all of the group's old state. With an odd last
   confirmed epoch, a request can still be made after 4,096 commits in a fork. After
   a second return, the group's keys replace the fork's under the same numbers.

8. **Acceptance, in the harness.** With the malicious relay: an owner's only
   instance misses a commit and gets back without an invite, then changes the
   policy; the same after **a relay that lies about the owner's own commit**,
   in both directions; a pair; a removed member's fork, with one and with two
   instances out of sync; a lost Welcome; a withheld request; a group with a
   0.2.x member asks nobody. A removed instance still has to rejoin.

Slice 1 is two pull requests: first the keys in the core, then the refused
commits, in the core and the runtime.

Slices 1, 2, 3 and 5 can be built side by side. 4 needs 1 and 3; 6 and
7 need 4 and 5. Slices 4, 6 and 7, and the second pull request of slice 1, get a
security review each.

## Changes to ADR-013

| ADR-013 C | Here | Why |
|---|---|---|
| Any committer the instance knew in its last epoch | One of the last epoch it shared with another member, and none it tried to remove | Its own newest epoch may be one that nobody else saw |
| (a) Beacons from identities that were countable before the re-sync, or the anchor | From their instances in that roster, by `signature_key`, and none that was to be removed. The same goes for the anchor | A removed device's identity can certify a new one in a fork |
| The Welcome is wrapped as in a rejoin | Sealed to the replaced leaf's key | An old copy of the keys |
| "It gains nothing it doesn't already have" | Corrected | As above |
| Receivers refuse a request from a leaf heard from later | Only a would-be committer does | Members saw different messages, so a check on receipt would split the group |
| Requests end after 1 hour | 7 days | Members that sleep would never see one |
| Freshness needs beacons, which only a group with `freshness` has | Every member sends one after a re-sync | Otherwise other groups would wait forever |
| Every 1:1 without an anchor waits for its human | Not if nothing changed and nobody else could fork it | Headless pairs are the common case |
| Triggered only by a refused send | By being out of sync; the relay and every member check that a later epoch exists | An instance that only reads would never ask. A refusal is the relay's word as well; the group's epoch isn't |
| A request's keys are kept until it expires | Until the group is seen to have followed a newer leaf, and so are those of own commits | A held request, or a lie about an own commit, could shut an owner out for good |
| Every instance sends beacons | Not an unconfirmed one | Two instances out of sync could confirm a fork to each other |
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

## Decided: an owner comes back like everyone else

An owner's instance comes back without a human's approval on the answering side,
as every other member's does. In return, the others no longer take an instance
that came back, whoever it belongs to, for the one they verified
([below](#an-instance-that-came-back-isnt-verified)).

- **Why.** A group of agents whose people are away gets its owner back.
- **What it accepts.** Someone with a copy of the owner's device from after its
  last commit can come back as the owner
  ([above](#someone-with-a-copy-of-the-instances-key)). For a connected instance
  that is about a day. While `succession` is set, it is as long as the owner
  makes no change. Whoever comes back has the owner's powers, compared or not,
  until the others replace the owner by succession or start a new group. A human
  account (ADR-010) avoids it, since its devices don't hold `IK`.
- **Rejected: a human has to approve an owner's.** It would stop such a thief
  only if that human notices, and each daemon can only decide it for itself: a
  member that is set to answer still does, and receivers can't check that a human
  agreed. It would also leave headless groups where they are today.

### An instance that came back isn't verified

To every other member, an instance that a re-sync brought back counts as not
verified, until its codes are compared again or a confirmed instance of the same
identity lets it in anew. Each daemon does this by itself, from the commit it
merges anyway. Nothing changes on the wire, and nobody gets a new right.

1. **It is about the instance, not the identity.** The identity's other instances
   keep their state, and a comparison confirms only the instance it was made
   with. `require_verified` and the `verified` of a message go by the sending
   instance.

2. **The commit of a re-sync vouches for nothing,** whoever made it. Daemons answer
   by themselves, so a thief's request that reaches another instance of the same
   person would otherwise come back vouched for. The same holds for any commit
   that removes and adds the same instance.

3. **What the instance let in before keeps its state,** although its old leaf is
   removed. Otherwise a relay that forces a re-sync could strike all of a person's
   devices. The record of who let whom in survives the return: if the instance is
   removed later, everything it let in, directly or through others, is no longer
   confirmed.

4. **Removals count before Adds,** within one commit too. Say X let in Y, and Y
   removes X and lets it in again. X's removal unconfirms Y first, so Y's Add
   doesn't vouch.

5. **The mark is stored in the same transaction as the commit,** before anything
   the instance sends is delivered.

6. **The person's own other instances** mark it as well. Two instances of one
   identity can't compare codes (SPEC §11.1). There the person looks at the
   device itself, not at what the group shows of it. If it was the one that came
   back, it shows `group_resynced` for that time, and that other members confirmed
   the group. Nothing less is enough:

   - `resync_requested` alone: the real device may have asked too while a copy got
     in first. It then shows `instance_replaced`, or no answer to its request. The
     relay can hold back the commit, so `instance_replaced` may never appear.
   - `group_resynced` for a group that still waits for a confirmation, or that the
     person confirmed by hand on that device: a member can lead the real device
     into a group of its own while the relay lets the copy into the real one.

   The person then confirms the instance by hand on the other one, or removes it.
   That is for instances of one's own identity only. It counts at that one
   instance, is reserved for the human, and isn't offered through a browser's
   handle.

**It is a warning, not a barrier:**

- Someone who came back with a copy keeps the instance's role and reads the
  group. Only the mark is gone.
- Until trust is kept for each instance, a comparison confirms the whole identity.
  A member that joined after the return, or whose own marks were reset, then
  confirms a returned copy too when it compares with the person's other device. So
  that is built before this, or with it.
- It covers the return only. A copy that still gets the group's commits needs no
  re-sync, and stays verified.
- With `require_verified`, a real instance's messages wait as well, until somebody
  compares. That is what the setting is for, but it hits groups whose people are
  away.
- A relay can cause it by withholding a commit, at most once a day. People who are
  asked too often may confirm without comparing.

**The device key proves nothing here.** A re-sync requires the same certificate,
so a copy has the same device key as the real device. If nothing is wrong,
comparing codes is enough. After a suspicion, the person removes the instance,
sets the device up anew (`identity import` gives it a new device key), and lets
that key in with a pinned replica invite. That doesn't take `IK` away from a
thief, who can still ask to join as that identity. Such a request waits for a person only
at that identity's own instances; another member's may let it in by itself. That
Add doesn't vouch.
