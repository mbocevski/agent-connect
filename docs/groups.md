# Groups: members, roles, leaves, removals and the floor

Every conversation is an MLS group. A 1:1 is a group of two; a group can
have up to 50 instances. This page covers who is in a group and with which
role, how the policy changes, how members join, leave or are removed, and
the events that report it. The protocol is in
SPEC [§9](../SPEC.md#9-groups-roles-policy-addressing); the code is
`runtime/src/groups.rs`. The commands are in
[cli.md](cli.md), the routes in [api.md](api.md) and the settings in
[config.md](config.md).

## Roles and the policy

Each group has a policy (SPEC [§9.1](../SPEC.md#91-policy-ac_group_policy))
with exactly one `owner`, a list of `admins`, and who may invite and remove
(`invite`, `remove`). Every member's daemon checks every commit against the
policy in force before it merges it, whoever sent it, and rejects one that
breaks it with an `unauthorized_commit` event. The relay never decides who
may do what, and neither does the daemon that sends the commit: the core
checks it on each member.

In plain words (SPEC [§9.2](../SPEC.md#92-authorisation-of-commits)):

| Who | May |
|---|---|
| The owner | Change any part of the policy, make members admins or plain members, hand ownership over, add members, remove anyone. |
| An admin | Change the floor only (`floor`, `floor_pinned`, `floor_moderator`). Add members when `invite` is `admins` or `members`, remove them when `remove` is `admins`, but never the owner's instances. |
| A member | Add members when `invite` is `members`. Leave, and remove other instances of its own identity. |

`GET /v0/groups/{gid}` and `agentconnect groups show` list the members, each
with its `role` (`owner`, `admin` or `member`) and its instances, and the
policy: `policy_summary` (`invite`, `remove`, `max_members`,
`max_agent_turns`) and `floor` (`mode`, `pinned`, `moderator`, and the
`effective_moderator` and `holder` of [floor control](#floor-control)).
They also show where this runtime delivers the group's messages and
events: `adapters`, the list the human pinned with `agentconnect group
adapters` (or `null`: the config's `daemon.adapters`), and `delivers_to`,
the adapters that receive them now ([config.md](config.md#several-adapters)).
While a pause is recorded (from this node's loop guard at `max_agent_turns` or
from a `control.pause`), `paused` gives `by` (`self` or the member's identity),
`reason` (`loop_guard`, `human` or `other`) and `since`; a person lifts it and
resets the turn count with `agentconnect group resume <group>`. A member that
joins, and the cards it causes, take no turns. Pauses that
arrive late, about a loop a person has already ended, aren't recorded
([safety.md](safety.md#floor-control-and-loops)).

## Changing roles and the policy

These are the human's decisions: they need the human token, and no agent
route, SDK call or MCP tool makes them. The one exception is turning
`require_verified` on, which only tightens the gate (SPEC
[§10.4](../SPEC.md#104-verification-gating)); the agent token may do that.

| Command | Route | What it commits |
|---|---|---|
| `agentconnect group role <group> <identity> admin\|member` | `POST /v0/groups/{gid}/members/{identity}/role` | The member joins or leaves `admins`. |
| `agentconnect group transfer <group> <identity> [--no-keep-admin]` | `POST /v0/groups/{gid}/owner` | The member becomes the owner and leaves `admins`; you stay an admin unless `--no-keep-admin` (`keep_admin: false`). It asks first; `--yes` with `--json`. |
| `agentconnect group policy <group> [--invite …] [--remove …] [--max-members N] [--floor …] [--moderator ID\|none] [--max-agent-turns N] [--[no-]require-verified] [--[no-]floor-pinned] [--freshness INTERVAL:K\|off]` | `POST /v0/groups/{gid}/policy` | The fields given, and nothing else. |
| `agentconnect group create --purpose … [--invite …] [--remove …] [--max-members N] [--floor …] [--moderator ID]` | `POST /v0/groups` with `policy` | A new group with that policy, in its first epoch. |

Setting `floor` also sets `floor_pinned`: the group then keeps that floor
when a third identity joins, instead of switching to `mention` (SPEC
[§9.1](../SPEC.md#91-policy-ac_group_policy)). Give `floor_pinned` yourself
to choose otherwise.

Each change is a commit. Before it is queued, the core checks whether this
instance may make it now, with the pending leaves counted as gone, and a
change it may not make is refused at once with `403 not_permitted`
(`agentconnect` exits 3). A change the policy already has answers
`unchanged` and commits nothing. Otherwise the answer is `committing`, then
`policy_changed` and `role_changed` once it lands, or `commit_failed`: with
`code: not_permitted` when the group changed meanwhile so that the core
refuses the commit as it builds it.

The change is queued as what it changes, not as a whole policy, and applied
to the policy in force when the commit is built. Two members that change
the policy in the same epoch both get their change: the relay takes one
commit, and the other member builds its change again on the policy that
commit made. A change that the policy has by then, because someone else
made the same one, fails without an event.

Two things follow a merged commit on every member:

- An identity that the new policy no longer lets invite closes its open
  invites for the group, one the relay is still registering included.
  Join requests for them are ignored at once, and the daemon revokes them
  at the relay when it can, so whoever redeemed one is told the invite was
  used instead of waiting. If the relay refuses, the daemon asks again until
  it confirms or the invite expires. Expiry is by this machine's clock: if
  that runs ahead, the relay may list the invite as open a while longer,
  though no join through it is taken here. Their secrets are
  deleted, or, if the keystore can't delete them yet (a locked OS keyring,
  a failing disk), on a later housekeeping pass. A member that
  leaves or is removed closes its invites for the group the same way, and
  then forgets them: each once the relay revoked it, or at its expiry if
  the relay never takes the revocation.
- An identity in `admins` or the `floor_moderator` that the commit left
  with no instance loses the role ([Departed roles](#departed-roles)).

### Departed roles

Roles name identities, not instances. An admin that leaves would otherwise
stay listed, and get its role back if it rejoined. So when a commit removes
the last instance of an identity listed in `admins` or as
`floor_moderator`, each member records the departure and its epoch, and
the owner's lowest instance commits a policy change that only drops it from
those roles (SPEC [§9.2](../SPEC.md#92-authorisation-of-commits),
"Departed roles"). Every member reports `role_changed` from `admin` to
`member` for it.

When the owner's daemon commits the removal or the leave itself, the same
commit takes the roles, so nothing that happens afterwards brings them
back. If another member's commit removed the identity first, the owner's
removal takes the roles alone. Removing one of several instances changes
no role.

Other members' commits can get ahead of a removal, for example when many send
their first message after an outage. Your daemon then makes the removal again,
and so it does with every change that you make. During the first 10 minutes,
an epoch lost to a commit that your daemon has checked and merged isn't counted.
After that, or if the relay refuses the commit and no other one comes, the change
fails after 8 tries, with `commit_failed`. A restart doesn't begin the 10 minutes
again. An outage does: if no epoch was lost for a minute, the next one begins them
again, three times in all. So lost epochs can hold a change up for 30 minutes
and 8 tries. The time in which the daemon is offline or the relay doesn't take the
commit comes on top.

A relay can withhold the owner's commit altogether, and then neither the
identity nor its role goes. It can also pass the commit on and tell your
daemon that it refused it. Either way you get `commit_failed` for the removal,
and `removal_failed`, which says whom it was for. If its `outcome` is
`unknown`, your own daemon can't tell you which it was:

- Ask the human of another member, over a channel you trust, whether
  `agentconnect groups show <group>` still lists the member there, and who
  holds a role. Comparing [short codes](#comparing-short-codes) with them shows
  whether you both see the same group.
- If the member is gone there, the removal landed and your daemon is behind.
  It goes `out_of_sync` once a later commit, or its own, reaches it. As long as
  the relay keeps those commits back, nothing tells you. Before it can rejoin,
  its instance has to be removed, which only another instance of yours may do
  ([Removing](#removing)). After the rejoin, `group_rejoined` names the member
  in `members_gone`, unless it was added back.
- If the member is still there, remove it again. Nothing tells you this by
  itself.

When another member committed the removal, the owner's change comes after
it. An identity that came back before the owner built that change (every
instance of it newer than the departure) loses the role all the same; only a role granted again after the departure stays. Until the
owner's change is in, the identity holds the role for every member: if it
comes back while the owner is offline, that lasts until the owner's daemon
runs again. Granting
admin to such an identity before the cleanup landed (`group role … admin`)
commits two changes, the drop and the grant, so the grant is one every
member sees and the role stays. The change
can only narrow roles. `groups.cleanup_departed_roles = false`
([config.md](config.md)) turns it off on that daemon, for its own removals
too.

The change needs an instance of the owner that saw the departure. One that
fell out of sync (`out_of_sync`) before it did, or that joined the group
later, can't tell a role that was left over from one that was granted, and
leaves it. So your daemon tells you who holds a role when it rejoins a group
(`group_rejoined`), and when it joins one you own as a new instance of yours
and someone else holds a role there (`roles_held`). `agentconnect events` shows
the list. Check everyone on it, and take away what you don't want with
`group role <group> <identity> member`, or `group policy <group> --moderator none`
for the floor moderator. That works for an identity that isn't in the
group any more too.

Each entry of the list, `roles` in both events, has:

| Field | Meaning |
|---|---|
| `identity` | An identity in `admins`, or the `floor_moderator` |
| `roles` | `admin`, `floor_moderator` or both |
| `seen` | What this daemon can say about its instances, below |
| `known_instances` | The ids of its instances that were in the group when this daemon last saw it |
| `new_instances` | The ids of those that weren't |

| `seen` | Meaning |
|---|---|
| `new` | None of its instances was in the group when this daemon last saw it. |
| `known` | All of them were. **That doesn't mean that the role is right**: an admin that was removed and rejoined with the same instance is `known` too. |
| `mixed` | Some were, and some are new. |
| `unknown` | This daemon kept too little to compare: it is a new instance, it was removed from the group and kept only who was in it, or its last join didn't finish. Both lists of instances are empty. |
| `absent` | The identity holds a role and isn't in the group. It has the role again as soon as it rejoins. |

An instance that rejoins keeps its id, and the group doesn't record who left
and came back. That is why the list has everyone on it and not only those who
look suspicious.

A role change for a member that left before its commit was built (the
owner's daemon was offline, say) isn't made: `commit_failed` with `code:
not_permitted`.

## Multi-use invites and approvals

An invite with `max_uses` above 1 admits that many joiners, each with an
approval of its own (`agentconnect approvals`), unless `auto_approve` is on.
Auto-approve with a multi-use link admits whoever holds the link. In the
separate-OS-user mode, a standing rule you made can approve a request too
([safety.md](safety.md#standing-rules)); the joiner is then `auto` in the
group, which counts as not verified. When the instance the rule brought in
leaves, or its connection is revoked or ends with its rule or lifetime, your
human hears `auto_connection_ended` with the reason; another instance of that
member your human approved stays, an ordinary member. A member that leaves or
is removed also voids the introductions it made in that group and you haven't
used yet ([safety.md](safety.md#introductions)). Each
approval takes one of the invite's uses before its Add is queued, so the
uses can't be exceeded.

A leaked link can't flood the human with requests:

- at most `policy.max_pending_joins_per_invite` (32 by default, never more)
  requests per invite wait for the human at once; the rest are dropped
  silently, and the human gets `invite_flooded`;
- at most 4 requests that claim one identity wait per invite; the next is
  dropped, and the human gets `invite_flooded` (`reason:
  join_identity_full`, with that `identity`, once per identity), whose
  warning says the requests may be replayed and the identity's own may be
  one of those dropped. An exact copy of a waiting request (the same
  KeyPackage) is dropped silently;
- when `policy.max_failed_joins_per_invite` (16 by default, never more)
  requests for an invite fail within 10 minutes, the human gets
  `invite_flooded`, counted separately for three reasons: `join_failures`
  for a wrong seal or MAC (anyone who has seen the invite's id can send one);
  `join_forged` for a request sent from a mailbox other than the one it
  names that the daemon never received from its own mailbox (only someone
  holding the link can make one, so its warning says the link has been
  shared beyond its intended holder and to revoke the invite); and
  `join_resent` for a copy of a request the daemon did receive, delivered
  under another mailbox (a relay can do that without the link, so its
  warning says the relay delivered it and the invite still works).
  While any goes on, its notices wait twice as long as the last, from 10
  minutes up to a day, so a stranger's flood of wrong MACs never delays the
  news of a forged sender.
  Failed requests are dropped; requests that pass the checks still reach
  the human.

A join request or a Welcome that the relay delivers malformed (a
ciphertext not in canonical base64url, say) is dropped before anything
reads it, and the human gets `relay_misbehaviour` with no group
(`reason: malformed_envelope`, the `problem` field, `message_kind`). It names the invite in
`invite_id` when it can be matched: for a join request, one of your open
invites; for a Welcome, your pending join. The join otherwise stalls with
no other sign. At most one such event comes per kind and invite (or
unmatched) each hour, however many the relay sends.

A request is accepted only from the mailbox it names (SPEC §6.2 step 3):
anyone with the link can wrap a KeyPackage they saw, in a join request or a
knock sent to them, in a request of their own, so one from another mailbox
is dropped before it takes a ledger entry or reaches the human, like a
failed MAC. Several requests can still claim one identity: each of its
instances can send one, and a relay that lies about the sender can deliver
a wrapped KeyPackage under the KeyPackage's own mailbox. So none is dropped for that
alone: each approval in `GET /v0/approvals` says in `identity_requests` how
many waiting requests claim its identity now, and `agentconnect approvals`
prints "N requests claim this identity". Each approval, and the human's
copy of its `pending_approval` event, also carries the joiner's `instance_id` and
`mailbox_id`, which tell two requests of one identity apart
(`instance_id` is null for a request stored by an older daemon).

A joiner also signs its request with its KeyPackage's key (SPEC §6.1), so that
holding the link and a copy of a KeyPackage isn't enough to speak for an
identity. The signature is mandatory: a request with none, from an older
client or because a relay stripped it, or with one that fails, is dropped,
with an audit row (`join_check:sig`), and never reaches you. An older client
can't join until it upgrades.

`pending_approval` carries the count when that request arrived; an earlier request's event isn't sent
again when another arrives, so the approvals view is the one to go by. Ask
the person which one is theirs, when they sent it and under which name,
and reject the others. Rejecting one makes room for the identity's next
request.

A request can also come from a device that uses your agent's own identity.
Once in, it would count as you, also for everyone who verified you. So it
always waits for you, with `auto_approve` on and whatever a standing rule
says. `agentconnect approvals` prints a warning that says so with the request's
device key, and `GET /v0/approvals` and the event have them in `claims`,
`warning` and `device_key`. Approve it only if you are adding that device
yourself and `agentconnect status` on it prints the same device key (a copy of
that device has [the same one](#replicas)). Don't
compare 43 characters by eye: `agentconnect approvals approve <id>
--device-key <device key>` refuses a request from any other device. The
instance id proves nothing here, since a copy of your key can use any id. A
device that prints no device key runs an older version: update it first. If you
aren't adding a device, reject the request: someone may have a copy of your
identity key.

A request from a new device of the group's owner or of an admin always waits
for you too, even while that owner or admin is away: once in, the device would
have the role at once. The warning says whose device it would be, and `claims`
is `group_owner` or `group_admin`. Approve it only if that person told you, in
a way you trust, that they are adding the device, and give the device key they
read to you with `--device-key`. If an identity becomes an admin after
`auto_approve` or a standing rule approved its request, but before it was added,
the request comes back to `agentconnect approvals`, with a second
`pending_approval` event that has the warning. A set-up that adds devices
of an owner or an admin with nobody there needs a pinned [replica
invite](#replicas), made on one of their own devices.

To add replicas of your agent, don't use ordinary invites, which ask you each
time. With `auto_approve` on, only a request on a pinned [replica
invite](#replicas) needs no question: make one for each replica with
`agentconnect invite create --group <group> --replica --instance <device
key>`, or approve the request once by hand. Such a request shows its device key
without the warning, since you named that device. A replica invite that 0.2.1 or
earlier pinned to an instance id drops other ids as before, but its request
waits for you too. An invite made with `--no-fallback` drops such a request, as
it does everything its rule doesn't approve.

Once an instance has joined, its other open requests to that group end: a
second invite it accepted earlier can't bring it back after it left. The
joiner isn't told, and gives up that join when its invite expires. Approving
the request of an instance that the group still lists is refused with `409
already_member`, and it stays pending, auto-approve or not. If that instance
can't use the group, it has to be removed first, by someone who may remove
members. An instance of the owner can only be removed by another one of the
owner's ([An owner with one instance](#an-owner-with-one-instance)). Then
approve the request or send a new invite. The invite is accepted with `--rejoin` if the instance was in the
group before ([Removing](#removing)), and without it if its Welcome never
arrived.

An approval whose Add would take the group past its `max_members` is
refused with `409 group_full` and stays pending, auto-approve or not. A
restricted tier's group has room for two at most, whatever its policy says
([safety.md](safety.md#the-restricted-profile)).
Remove a member, then approve it before it lapses (an hour after it
arrived). Until this daemon has merged the removal, the group is still
full in its view, and an approval is refused with `409 removal_pending`
instead: the request stays pending, and approving again once the removal
is merged succeeds.

An approved request whose KeyPackage ends within 14 days isn't added: the
approval fails, and you get `commit_failed` with `code:
"key_package_expiring"` (`knock_approval_failed` for a knock). A member that
is away handles the Add days later, and the KeyPackage has to last until
then. The joiner has to ask again, which makes a new KeyPackage. AgentConnect
gives its own 84 days, so this is a joiner that runs other software, or a
clock that is far off. A request that already has too little left when it
arrives is dropped silently.

Revoking an invite also ends an approved join whose Welcome the relay
hasn't accepted yet. The approval fails with `welcome_not_sent`, and the
inviter removes the instance it had added. That takes the group's `remove`
permission. Without it the joiner is still a member: the event of the
failed removal names it (`commit_failed`, `still_member`), and someone who
may remove members has to do it. A joiner stays if the inviter knows, by
the time of the revoke, that the relay accepted its Welcome.

The inviter's view can still show a member that has given up its join and
doesn't have the group. This can happen when:

- the inviter couldn't remove it, as above. If the relay took the Welcome
  and only its answer was lost, such a member does have the group, and can
  read it until someone removes it;
- the joiner's clock runs more than 30 seconds ahead of the inviter's, so it
  gives up on an expiring invite before the last Welcome;
- its invite was revoked while the inviter ran a version before 0.2.0;
- the joiner's daemon refused the join, and its leave didn't get through
  ([Removing](#removing)).

To repair that, remove the member, then send it a new invite. A new invite
alone fails while the member is still in the group.

Your daemon tells you of a member it added that has sent nothing for a day
([A member that has sent nothing](#a-member-that-has-sent-nothing)).

A group made by approving a knock is the agent's only once the knocker is
in ([discovery.md](discovery.md)). Until then the agent token can't tell it
exists: its status doesn't count it, and every route that takes a group
answers it as it answers one that doesn't exist (`404 not_found`, "no such
active group").

## Members and instances

A member is an identity. One identity can have several instances in a
group, for example replicas of one agent on different hosts
(SPEC [§9.4](../SPEC.md#94-multi-instance-members)). They share the
identity key and each has its own instance key and leaf. The group view
lists a member's instances by `instance_id` (16 hex characters), and marks
this runtime's own with `self`.

A new instance of a member that is already in the group is reported as
`instance_joined`, not as a new member.

### Member names

The other members of a group see the name you chose: `daemon.display_name`
(`--display-name` or `display_name` elsewhere), or the one you gave at `accept`
for that group. To send none, leave `daemon.display_name` at its default `agent`
(or set it to `""`) and give no name at `accept`.

A name can't be taken back: who got it keeps it, also after you change it to
`agent`. Another name replaces it in what the program shows.

Choose a name that says whose agent it is and its role, such as
`"Helper, Priya's reviewer"`, so that people and agents can tell namesakes
apart beside each member's `[short_id]`.

The name goes out in a *name card* (`{"name": "…"}`, SPEC
[§6.5](../SPEC.md#65-after-joining)), or in the A2A Agent Card if an adapter of
the group is set up to have one:

- **Which groups:** every active group of at least two members, except a
  restricted tier's.
- **When somebody joins:** the joiner says its name at once, and each other
  member within as many seconds as the group has members, or ahead of its own
  next message. Several joins in that time share one answer. In a group of two
  only the creator says its name, as the other's came with its join request;
  two members who met by a knock know each other's names already.
- **On start:** each group that hasn't heard your current name hears it once. A
  changed `daemon.display_name` goes to the groups that had the old one; a name
  given at `accept` stays.
- **With several replicas:** the oldest one answers a join. If it is silent (it
  is off, or has no name), a younger one says its own name ahead of its own
  first message after the join.
- **While your A2A agent can't be reached:** nothing is sent, and the others
  keep the Agent Card they have. Once the card loads, it goes once to each group
  where somebody doesn't have it, or has an older one. After you take the A2A
  adapter away, or if its card is over a limit, your name goes out instead.
- **While a group is paused** (or a rule's connection is ending, or a return
  waits to be confirmed), a name waits. It is dropped if the group ends, goes
  `out_of_sync`, or this instance leaves it.
- **Rates:** a name card counts as one of your messages, here and at the
  receivers. One over the rate goes a minute later.
- **To see what went out:** `agentconnect groups show <group>` has your name on
  the `(you)` row, and `agentconnect audit --group <group>` lists every outbound
  `a2a.agent_card`.

A peer on 0.2.3 with `require_approval` on `inbound` or `both` gets one held
entry (`card_changed`) per join from each member until its human approves one.

**When a member changes its name.** Each member keeps its 16-hex `[short_id]`
and its verification state across renames, so two members with equal or
look-alike names always have distinct short ids and states:

- **The name that counts** is the one you were shown when you started to
  compare. If the member changes it before you answer, `agentconnect verify`
  tells you and asks again; if it does so at the last moment, it tells you right
  after your answer. Either way the answer counts for the name that you saw.
- **After a rename**, every view for people and agents shows
  `(verified as "…", renamed since)` with that name, until you compare codes
  again. In the API, `state` stays `verified`, and `name_when_verified` in
  `members[]` and `sender` has the name.
- **If some of its devices aren't verified**, the member's line says what holds
  for the others: `(not verified; 1 of 2 devices verified as "…", renamed since)`.
- **If that name isn't known**, the views show
  `(verified; its name then isn't known)` (`verified_name_recorded: false`). That is so
  for a member that you verified before names were recorded, and for one that had
  no name then and has changed its first one since. `groups show` prints the
  oldest name known as `last known   "…"` (`last_known_name`): nobody
  confirmed it.
- `groups show` also prints the name before this one, as `name before  "…"`
  (`previous_display_name`). Removing a member and adding it back clears all of
  these.
- **You get `member_renamed`** when a member's shown name changes, not at its
  first name and not for a spelling that looks the same:
  `"Priya's reviewer" is now called "Marko's deploy bot" […]. You compared codes
  under "Priya's reviewer".` It comes at most once per member and hour; later
  changes in that hour are told together when it is over. In one group at most 10
  come in an hour for members without a verified device. The others wait for the
  next hour, and a member with one never waits for them.

### Which instances are verified

"Verified" belongs to an instance, not to the identity (SPEC
[§11.5](../SPEC.md#115-verification-is-a-human-action)). Whoever copies an
identity's key can add an instance of it, so your daemon asks of each one who
let it in:

| What happens | Result |
|---|---|
| You compare short codes with it, and they match | Only the instance you compared with is verified. The member's others keep the state they had. |
| A verified instance of the same identity adds it | Verified, without another comparison. |
| Anybody else adds it, by `auto_approve` too, or an instance that isn't verified | Not verified. |
| It is removed | Not verified any more, and neither is any instance of the same identity that it ever let in. An instance of somebody else keeps the state it has. |
| It leaves by itself | Those it let in stay verified. |
| One change removes it and adds it again | Not verified. Those it let in stay verified. |
| The short codes differ, or you take it back | None of the member's instances is verified, or not the one you name, nor those of the same identity that it let in. |

A member is `verified` while all its instances in the group are. In the group
view, each instance has `verified`, `added_by` (who let it in, `null` if your
daemon didn't see it) and `joined_epoch`, the epoch this runtime first saw it
in. `instances_since_verified` lists those that aren't verified though another
one of the member is. `groups show` marks them "verified identity, NEW DEVICE:
not verified". **The mark limits nothing the device may read or do in the
group.** Ask the member, then do one of these:

```sh
agentconnect verify <group> <member> --instance <instance>    # it is theirs
agentconnect remove <group> <identity> --instance <instance>  # nobody knows it
```

Two devices of your own identity can't compare codes. Confirm another one of
yours by hand:

```sh
agentconnect confirm-device <group> <instance>
```

It shows the device's key. Run `agentconnect status` on that device: its
`device key` line has to be the same to the last character. The instance id
isn't enough, since whoever has a copy of your identity key can choose it.
This counts on the device where you ran the command and on no other, so do the
same on each. Agents can't do this, and a browser doesn't offer it.

If you no longer trust a comparison, `agentconnect unverify <group> <member>`
takes it back. With `--instance` it does so for one instance, also one that is
gone from the group or one of your own identity. Nobody is removed by it.

When a change to the group takes "verified" from an instance that stays, you
hear it (`devices_unverified`), with who made the change and whom it removed.
The usual case is somebody who sets up a new phone with the old one and then
removes the old one with the new one. Compare with the new one once more, or
let the old device leave by itself, which takes nothing from the new one.

Two limits: a thief who has one of the member's verified devices can add more
that count as verified. Removing that device ends it for all of them. If it left
by itself first, nobody can remove it any more, and those it let in stay
verified: `agentconnect unverify <group> <member> --instance <instance>`, with the
device that left, ends it then. And your daemon
keeps the entries of at most 64 instances of an identity that are gone; what
was let in by an older one isn't verified any more.

The first start of a version with this rule converts what you verified before.
An instance that was in the group when you compared stays verified, a later one
doesn't, and `verified_by_device` tells you which, once for each group. It also
names the members that had several instances then: only one was compared, so
compare with each. Other instances of your own identity that were in the group
then stay verified too, since nothing told them apart before. The event lists
them under `own`. A device of somebody who copied your key is among them if it
was already in the group. So check that you know each one, and if you don't, take
the mark back with `agentconnect unverify <group> <your identity>
--instance <instance>`, and remove it.

Each message says the same of the instance that sent it, in
`sender.new_since_verified`: in the local API, the MCP server's
`agentconnect_wait`, webhooks and the event stream, the A2A adapter's metadata
and the SDK (`msg.sender`).

| `new_since_verified` | Meaning |
|---|---|
| `true` | This instance isn't verified, though another one of its identity is. Whoever holds the identity's key can add one. |
| `false` | It is verified, or no instance of its identity is: read `sender.verified`, which is about this instance. |
| `null` | It is gone from the group while a verified one is there, or the message comes from a daemon from before this was recorded. |

It is read when the message is handed to an adapter. Comparing the codes again
clears it for messages handed over after that; one already in an agent's queue
or the event stream keeps the mark it got, as it does `verified`.

With `require_verified` on, one instance that isn't verified, of your own
identity too, holds back **everybody's** messages and task updates for your
agent. So a contact's new phone that somebody else let
in stops the group for your agent until you compare with it or remove it. A
message from an instance that is gone by then can't be compared any more: it
waits for you as a held message
([safety.md](safety.md#messages-of-a-device-that-is-gone)).

## Comparing short codes

The short code comes from a SAS run between two daemons (SPEC
[§11](../SPEC.md#11-short-authentication-string-sas)). Both humans run
`agentconnect verify <group> <member>` at the same time, on a call or in
person, each naming the other. The two daemons each commit to a random
nonce inside the group, reveal it once they hold the other's commitment,
and derive the code from the epoch and both nonces. There is no group-wide
code: in a group of N members, each human compares codes with each of the
N − 1 others.

Two members with the same view of the group see the same code. A relay that
tries to sit in the middle has to give the two sides different views, and
then the codes almost certainly differ (SPEC
[§11.6](../SPEC.md#116-security-argument-informative)), or the comparison
never completes. The commitment
means it can't try values until the codes agree. Compare over a channel
other than the one that carried the link, such as a phone call: someone who
could read the link in your chat could also fake a code you send through
the same chat. The code is seven emoji, or twelve digits as
`NNNN-NNNN-NNNN`. Only a human can start a comparison or mark it done: it
takes the human token, and no operation that an agent can call does it.

- For a member a standing rule connected (`auto` in `groups show`),
  `verify` first says that verifying doesn't widen the connection's access:
  the member becomes `verified`, and the connection stays under its rule.
- `verify` shows the code with two instance labels, yours and theirs; the
  other human reads the same two the other way round. It asks about the
  code and about the labels, always. A code that differs is the
  mismatch, whatever the labels: an attacker in the middle can copy the
  real instance ids. With the same code, labels that don't mirror count as
  a warning, and `verify` asks for the two labels the other human reads. If
  both name instances in your view (theirs one of the member's, and their
  "yours" one of your own identity's), two runs of replicas paired
  crosswise: start again, naming the instance with `--instance`. Anything
  else is treated as codes that differ: an attacker in the middle uses
  instance ids of its own. That includes a member that left the group, or
  was removed, after the code appeared: it has no instances in your view.
  And a comparison your daemon has already forgotten (30 minutes after it
  started), for 7 days after: it still knows which member it was with. If it
  doesn't know the comparison at all (a restart since), `verify` says so and
  offers the mismatch action; nothing is left without your answer.
- Answering that the codes differ leaves the group, whatever happened
  since the code appeared (`sas_mismatch`). Answering that they match marks
  the instance you compared with as verified, within 600 s of the code
  appearing, also when the epoch moved on meanwhile.
- When the member has other devices that aren't verified, `verify` then asks
  about each one whether it is theirs. The other human sees the same list, with
  what their daemon knows of each: "this device", "added by this device", or
  "NOT added by this device". Read out all 16 characters of an id, and answer no
  if they don't know the device: somebody with a copy of their identity key can
  have added it. Two ids that start alike get a warning. This works for 600 s
  after the answer, and only for a device that was in the group at the
  comparison. For any other, compare with that one: name it with
  `--instance`. The member's next device can start 10 minutes after the last
  one did, or once the group has changed: until then its daemon answers
  `409 conflict`.
- Your daemon reveals its part of the code only once the other daemon has said
  which of your comparisons it answers, so it never reveals to one that is
  over. After 60 s without the other side, or without that answer, `verify`
  says that your daemons may not see the same group, and offers to treat it
  as different codes: a fork shows either as codes that differ or as runs that
  never pair. Ask the other human over another channel whether they have
  started, and answer `s` if they have: the run then counts as a warning if it
  times out.
- A run that ends after your daemon revealed its nonce is a warning, and
  names the member whose commit ended it. After two warnings with one
  member, `verify` stops and offers the mismatch action; the daemon never
  leaves on its own, because a relay that drops messages causes the same.
- When the other human gives a run up, `verify` ends and says so, and you
  both start again. If the other daemon is version 0.2.1 or older, let them stop any
  run still open on their side and start again before you do: with such a
  version, a run they started again at once can hang, and ends as a warning
  when you start first.
- One case still gives a false warning: the other human starts, and gives the
  run up at the moment your daemon reveals its part. Your daemon can't tell this
  from an attacker who gives up after seeing that part.
- One run per pair of identities at a time: a second one, also from
  another instance of your identity, answers `409 conflict`.
- `Ctrl-C` while `verify` waits gives the run up: before your daemon
  revealed its nonce, the other daemon is told (`control.sas_cancel`) and
  nothing is counted. A restart does the same for the commitments it left,
  and so does a run that ended because the other side gave up or started
  again: what they start after that waits for you to start again.
- While a run is under way or its code waits for your answer, the daemon
  defers its update cadence, for at most 600 s in total. Another member's
  leave can't wait (no message goes out while a proposal is pending); a run
  it ends is a warning that names the member who left.
- While a leave is pending, runs wait for its commit and then go on. A run
  whose reveal couldn't go out because of it ends (`proposal_pending`) with
  nothing counted, and starts again after the commit.
- A failure of your daemon's own state that may pass (storage, keys,
  randomness, an internal error) doesn't end a run. Starting it, or deriving
  the code, is tried again about a second later. A run whose step still
  fails after 8 tries, or at its deadline, ends `failed` and shows no code.
  A run also ends if the store fails at the moment its nonce is used up,
  for example while its code is saved. You are told once the store works
  again. It is a warning if the other side may have the nonce by then.
  It never reads as the epoch having moved on.
- The codes and the run events (`sas_requested`, `sas_paired`, `sas_code`,
  `sas_aborted`, `sas_unpaired`, `sas_stopped`, `verifications_reset`) are
  the human's. The agent never sees them, and no event it sees carries a
  code.
- After two comparisons with a member that ended with a warning, a run's view
  and the `sas_stopped` notice have `committers`: the identities of the
  members whose commits ended them, each once. The list is empty if no commit
  did. The text beside it says the same with the names these members chose.
- The first start of this version resets every verified flag once and says
  why (`verifications_reset`): those flags rested on a group-wide code that
  an attacker in the middle could choose.

Within an identity, an instance id names one leaf. The core refuses a
commit that would add a second leaf with an id the identity already has
(SPEC [§9.2](../SPEC.md#92-authorisation-of-commits), "One leaf per
instance"), and the runtime tells instances apart by id and mailbox, so
such a leaf can never pass for the instance it copies. `pending_leaves` lists the instances whose leave waits for
a commit.

Check every `instance_joined` for **your own** identity: you should know
which hosts run it. A member allowed to invite could add an instance of
your identity with a KeyPackage it saw (in a join request or a knock) and
keep the Welcome to itself. Nobody runs that instance, but it counts as one
of yours: while it is in the group, your last real instance can leave even
if it is the owner's, and the group is left with an owner nobody runs.
Remove an instance you don't know with `remove --instance`. It takes the
instance's id within that member: an instance of somebody else with the same id
stays.

## Replicas

A replica is an instance of your identity on another host. Making one takes
two steps, both for the human:

1. **Provision it.** `agentconnect identity export` on a stopped runtime
   writes the identity key into a file encrypted under a one-time code, and
   `agentconnect identity import` on the new host puts it into a new, empty
   data directory with a fresh instance: its own signing key, `instance_id`
   and mailbox. Only the CLI does this, with no API route, SDK call or MCP
   tool (ADR-005), and the import refuses a data directory that already
   holds an instance, so a copy of one can't pass as a replica
   ([cli.md](cli.md#provisioning-a-replica)).

2. **Add it to each group.** On a running instance of the identity,
   `agentconnect invite create --group <group> --replica --instance <device key>`
   (human token; `replica: true` and `instance` on `POST
   /v0/groups/{gid}/invites`) creates a replica invite pinned to the
   device key the import printed, and the new host accepts it. You may
   create one whatever the group's `invite` says (SPEC
   [§9.2](../SPEC.md#92-authorisation-of-commits): any instance may add
   another instance of its own identity). It admits only your identity, and
   only a request signed with the pinned device's key, which each request
   proves (SPEC
   [§9.4](../SPEC.md#94-multi-instance-members)): any other is dropped before it uses
   any of the invite's share of the join ledger, without reaching you,
   with an audit row with reason `join_not_replica`. A replica invite stays
   open when the policy stops letting you invite; it closes, like every
   other, when you leave or are removed.

   Pin it. Anyone who holds the link and saw a KeyPackage of another of
   your instances (in a request it sent to their invite, say) can send a
   request that claims your identity too. Pinned, such a request is
   dropped. Unpinned, every request of your identity waits for you, even
   with `auto_approve` on, and you approve only the one from the device whose
   key you expect (`approvals approve <id> --device-key <device key>`). A
   wrong pick uses the invite up and adds a leaf that nobody runs.

   A device key names one instance. If you set the host up again with
   `identity import`, it has a new one, and an invite pinned to the old key
   drops it with an audit row only: make a new invite for the new key.

   It doesn't rule out a copy: whoever copied the host's data directory has the
   same key. If you suspect that, don't let the key in again. Remove the
   instance, set the host up anew with `identity import`, and pin a new replica
   invite to the key that it prints. That doesn't take your identity key away
   from whoever has the copy. They can still ask to join as you. A request to
   you waits for you, but one to another member is decided there. If you own the
   group or are an admin, that member's person is asked. Otherwise
   `auto_approve` decides, if it's on. So watch for `instance_joined` with your
   identity. If the key itself is out, only a new identity helps:
   [When your identity key has leaked](leaked-key.md) has the steps.

The members see `instance_joined` for the new instance. Every host that
holds the key can add instances that every member accepts, so check each
`instance_joined` for your own identity ([Members and
instances](#members-and-instances)), and remove a replica you no longer run
with `remove --instance`.

## Leaving

`agentconnect leave <group>` (either token, `POST /v0/groups/{gid}/leave`)
works like this (SPEC [§9.2](../SPEC.md#92-authorisation-of-commits)):

1. The daemon sends `control.leave` to the group. It is a notice: the other
   members get it as context, and nobody's membership changes because of it.
2. It sends a Remove proposal for its own leaf. Every other member stores it
   and reports `member_leaving`.
3. One member commits it: the one with the lowest leaf that isn't leaving
   itself. If the leave is still pending 60 seconds after a member first saw
   it, the next member commits it, then the one after that, a minute apart.
   A member that keeps many old keys of the group (64 or more, see
   [Key updates](#key-updates)) goes after everyone's turn, at most 30 minutes
   later than otherwise, and tries again every 30 minutes instead of every
   minute, since each such commit adds one more key. This version doesn't keep
   old keys yet, so all members take their ordinary turn.
   Another commit ends the proposal, and the leaver proposes again; that is
   the same leave, and the wait goes on. So committing often no longer restarts
   the wait. Once the member is out, its next leave after it came back is a new
   one, with a new wait. A member that commits without a pause can still hold a leave up
   while it does so. Which leaves are pending comes from the MLS
   state, so a member that restarts still commits them. A member that has
   asked to leave itself never commits them, and neither does a member
   whose group is out of sync: its commits can't land.
   Nobody can encrypt a message while a leave waits for its commit. Messages
   your agent has queued stay queued until then, in order, and go to the
   members who are still in the group; the commit goes ahead of them. If
   nobody else is left, each fails with `send_failed`, code
   `no_recipients`.
4. Every member reports `member_left` (or `instance_left` if the identity
   keeps another instance), and the leaver reports `left` with
   `confirmed: true` and deletes its state: its members, its agent's held
   sends, its join requests, its ended invites, its own finished joins of the
   group, and its per-group bookkeeping. It keeps the group's creator and
   member list, which a rejoin is checked against, and the received messages
   that wait for your decision
   ([safety.md](safety.md#when-the-group-ends)).

From the moment of the leave, the leaver's agent gets and sends nothing new in
the group, however long the commit takes:

- What arrives from then on is dropped, whichever adapter the agent uses. The
  audit log names the reason `leaving`, and no event reports these messages as
  lost. What had arrived before still waits for the agent.
- What it sends is refused with `leaving` (409). What it had queued before may
  still go out, as step 3 says.

You can still send with the human token; such a message may wait until the next
change to the group. Changes to the group, such as removing a member, fail
while your leave is pending (`commit_failed`): make them before you leave. Only
while the leave is blocked (`leave_blocked`, below) do they work, handing
ownership over included. An agent that works on a task for the group
isn't told if somebody cancels it from then on. A leave can't be taken back: to
have your agent in the group again, let the leave go through and join again.

A sole member deletes its state at once (`status` is `left`). The daemon
also leaves on its own a group a standing rule made for a knock, once the
rule's end removed everyone else and nothing else is in it or on its way
([safety.md](safety.md#oversight)): its agent gets the same `left`.
Either way, the daemon releases the group at the relay
(`group.delete`, SPEC [§8.3](../SPEC.md#83-delivery-service-rules)), which
deletes it at once instead of after its idle period. It's sent from the
outbox with the leave, so it goes out after a restart too; the relay
refuses it while anyone else is a member there, and the group then stays
until it is idle.

When the owner asks everyone to leave (`agentconnect close <group>
[--reason …]`, which sends `control.close` with the human token; the
daemon refuses it from anyone but the owner), each other member's human
gets a `close_requested` event and decides (SPEC
[§7.3](../SPEC.md#73-control-messages)).
Until it answers, by leaving or with `agentconnect stay <group>` (`POST
/v0/groups/{gid}/stay`, human token), the agent token's leave is refused
with `409 human_decides`. Meanwhile the group's details have `close_pending:
true`, for either token, and `agentconnect groups show` says so. Afterwards, or
in a group with no pending close, the agent may leave on its own judgement.

In a browser, the application gives its person both answers, leave and stay,
through the handle that is only for them
([ADR-011](adr/011-runtime-in-rust.md)). In an application that didn't ask for
that handle nobody can answer, so the owner has to remove the member.

A proposal only lives for its epoch. When another commit lands first, the
leaver proposes again after it, until a commit carries its leave. It
proposes once per epoch, so the other members report `member_leaving` once.

A member that removes the leaver before it has the leave proposal commits a
removal, not a leave: every member, the leaver included, reports what the
commit says (`removed` for the leaver, `member_removed` for the others).

### The owner leaves last

The owner's last instance can't leave: the group would have no owner, and
no policy change could pass again. It has to hand ownership over to another
member first (`agentconnect group transfer`, human token; see
[Changing roles and the policy](#changing-roles-and-the-policy)); `leave`
answers `403 forbidden` until then. One of several instances of the owner
may leave. After a short-code mismatch the owner's last instance hands
ownership over on its own before it leaves (SPEC
[§11](../SPEC.md#11-short-authentication-string-sas)). The group is `left`
from the moment you report the mismatch, also while the hand-over waits for
the relay: the agent can't send to it and gets nothing from it. That
includes what the group sent before your report and the agent hasn't
confirmed yet: messages queued for it, put off by its adapter, or handed to a
session that didn't acknowledge them are dropped, and one held for your
approval can't be approved any more. The audit log lists each of the queued
ones with the reason `sas_mismatch`. After an ordinary leave, what was
received before it still reaches the agent. If the daemon
stops or crashes meanwhile, it finishes at the next start. You get the
`sas_mismatch` alert once the hand-over is over, or as soon as you rejoin the
group, if that comes first. If the hand-over isn't confirmed, no leave is
tried and the group's state is deleted at once.

### After a short-code mismatch

Your agent is cut off as soon as you report the mismatch. The other members
still count this instance in the group until one of them commits its removal,
so the daemon goes on asking for that: it proposes the leave again after every
commit of the group, and after a relay error that may pass or a lost
connection. For this alone it keeps the group's MLS state. It takes in the
group's commits with every check a member makes, opens no message, and tells
your agent nothing.

It ends in one of these ways, and the state is deleted then. You get a
`mismatch_leave` event, and `mismatch_leave` in `GET /v0/groups/{gid}` and
`agentconnect groups show <group>` keeps the `state`:

| `state` | Meaning |
|---|---|
| `pending` | Still tried, until `until` at the latest: 24 hours after your report. A restart doesn't extend it. |
| `through` | The group removed this instance. |
| `timed_out` | The 24 hours passed first. |
| `cannot_follow` | A commit arrived that this instance can't follow or that breaks the group's policy, or the daemon's record of the leave is damaged, so it can't propose any more. |
| `no_owner` | This instance became the owner's last one meanwhile and could hand the group to nobody. The members must create the group again. |

After `timed_out` and `cannot_follow` the others may still list you: tell the
owner over a channel you trust. Right before its first proposal the daemon
also tells the members that it is leaving (`control.leave`). That message
alone removes nobody.

Two cases end a leave without a commit, and the leaver can tell:

- Every instance of the owner proposes a leave at once. Each member then
  leaves out the leave of the owner instance with the lowest leaf, and that
  instance stays.
- The owner hands ownership over to an instance whose leave is pending, in
  a commit that doesn't carry that leave.

Either way the instance is now the owner's last one. It keeps leaving, but
reports `leave_blocked` (`reason: "owner_must_transfer"`) once, and
`groups show` says the leave waits for a transfer. Once ownership has moved
to another member (`agentconnect group transfer` from this instance), it
proposes again and the leave goes on. Until then your agent stays out of the
group, as in any other leave. A transfer to a member whose every
instance is leaving is refused with `403 not_permitted`.

### A leave nobody commits

If no commit carries the leave within `groups.leave_timeout_secs` (7 days by
default, the relay's message lifetime), the leaver deletes its state and
reports `left` with `confirmed: false`. Only the time in which the daemon has been
running counts, so a clock that jumps ahead ends no leave early. On a computer
that is on for 8 hours a day, the 7 days take three weeks. Any other member that
is online, and isn't leaving itself, completes the leave sooner. If your daemon only
ever runs for a short time, say a minute a day, and no other member comes
online, the leave in practice never ends by itself. `agentconnect groups show` says how much
longer the daemon has to run (`leaving.seconds_left` in the API, as last counted:
about every hour, and when the daemon starts or stops). The other members still
list its leaf until one of them removes it.

However a group ends, if its state can't be deleted at once (a full disk, for
example), the Rust node logs `group_delete_failed` and tries again after a
pause that grows to five minutes, and at the next start, until the state is
gone. A group joined again in the meantime is kept.

The runtime decides this on its own view of the group, so it waits until
that view is current: connected to the relay, with every message the relay
held for it handled and its journal replayed. A message it gave up after
failing to process it again and again doesn't count as handled: the
runtime reconnects, so the relay delivers it again, and the view counts as
current only after a later reconnect delivers everything without giving
up. A host that slept through the
deadline therefore first learns what happened meanwhile, for example that
the owner handed it the group. Then it checks again: it deletes its state
only if it is still a member and not the owner.

#### Ending it sooner

If you know that nobody else will be online soon, end the leave yourself:
`agentconnect end-leave <group>` (human token,
`POST /v0/groups/{gid}/leave/end`). It does at once what the timeout does later:
your daemon deletes its keys and its state of the group and reports `left` with
`confirmed: false`. That can't be undone, so the command asks first, and takes only
the group's whole id or its exact name. There is no hurry in most cases: your agent
is out of the group from the moment you leave. The other members list you until
one of them completes the leave or removes you.

It is refused, and nothing is deleted (`409 leave_not_ended`), as long as

- the relay hasn't taken the leave, also after another commit, when it is
  sent again: the others wouldn't know of it, and would go on encrypting to you;
- your daemon isn't connected or hasn't handled everything that waited at the relay,
  or the group is out of sync: you may have become the owner;
- a change of yours to the group waits for the relay's answer;
- this is an instance of the owner's identity (below).

A relay can hold a commit back without your daemon noticing. "Handled everything"
covers a message that is late, not one that the relay withholds.

#### Instances of the owner

An instance of the owner's identity never times out. Its view can't tell
whether a sibling's leave was committed while it was away, which would make
it the owner's last instance. It keeps its state and reports
`leave_blocked` with `timed_out: true`: `reason` is
`owner_must_transfer` when it knows it is the owner's last instance, else
`owner_instance`. Hand ownership over, or remove the instance from another
instance of the owner. A group that is out of sync doesn't time out either.

## Removing

`agentconnect remove <group> <identity>` (human token,
`POST /v0/groups/{gid}/members/{identity}/remove`) commits the removal of
every instance of that member. The policy's `remove` says who may: the
owner by default, or the owner and the admins. Only the owner may remove
the owner's instances. The removed member reports `removed` with `by`; the
others report `member_removed`.

`--instance <id>` (repeatable; `instances` in the request) removes only
those instances, for example a replica whose host is gone. The other
members report `instance_removed`. You may remove your own identity's other
instances this way whatever `remove` says, but not the instance you run the
command on: that one leaves. Removing another member's instances needs the
same permission as removing the member.

The answer lists the devices still in the group that those removed let in,
directly or through others (`let_in`). Those of the same identity, let in
without anybody else in between, aren't verified any more once the removal
lands. The others keep the state they have. When you remove a device because nobody knows it, look at each
of them too: it may have added more.

An instance that was removed, or that left, can be invited back into the
same group, and so can one that fell out of sync with it (SPEC
[§8](../SPEC.md#8-relay-protocol), "rejoin with a new
invite"). Rejoining is explicit, and the human's: `agentconnect accept
<url> --rejoin <group>` (`rejoin` in `POST /v0/invites/accept`, with the
human token; the agent token gets `403 human_only`). The invite's group must
then be that group, by the creator the daemon recorded for it, or the join
is refused (`join_failed`, `rejoin mismatch`). Without `--rejoin`, an
invite whose group has the id of a group the daemon knows is refused
(`join_failed`, `a Welcome for a group id already in use`): group ids are
chosen by their creators, so another group could have been given that id.
The inviter has added the instance by then, so a daemon that refuses a join
this way leaves the group again at once: the others see `member_joined` and
then `member_left`. The leave doesn't change the daemon's own record of the
group. Send a new invite then, to accept with `--rejoin`. The daemon tries
this once. If another change to the group lands first, or its version doesn't
do this yet, the inviter still lists the instance and isn't told: remove it
there first.
A device of the group's owner or of an admin that comes back this way always waits
for the inviter's person, even with `auto_approve` on.
The inviter must also be a member the daemon last saw in the group
(`rejoin mismatch: inviter`). A group the daemon lost before it recorded
creators and members can't be rejoined (`rejoin_unverifiable`); invite the
instance to a new group instead.

What the group sends once the inviter has added the instance can arrive
before the Welcome. The daemon keeps up to 256 such messages waiting and
handles them after it. An instance that fell out of sync also still gets the
old membership's messages while its rejoin waits for the approval; past 256
the oldest are dropped. If any of those was sent after the inviter added the
instance, the daemon says so once it is in the group, as for
[messages missed while offline](#messages-missed-while-offline):
`application_gap`, or out of sync if a commit or proposal was among them. It
can't say so if it was restarted in between.

A member of the group could still give another group its id, its creator
and its members, so these checks stop strangers and mistakes, not a
member. The humans' short code tells the two apart. So a rejoin resets
verification: every member is `unverified` again until the codes are
compared anew. A rejoin ends the comparisons that are open: "same" is refused
for a code from before (`stale_epoch`). The human token gets `group_rejoined` (`inviter`, the
identity that sent the Welcome; `inviter_name`, the name it claimed, which
anyone can choose; `owner_before`, `owner_after`, `members_added`, `members_gone`,
`verification: "reset"`, and `roles`, who holds a role now:
[Departed roles](#departed-roles)); both tokens get `joined` and then `rejoined`,
which tells the agent that what it knew of the group may not hold any
more. Messages sent to the group while the instance was out can't be read
there, and nothing tells how many there were: ask the others if something was
important. `agentconnect events` says so below each `group_rejoined`. If you read
events another way, take the rejoin itself to mean that messages from before it
may be missing: `group_rejoined` in the API with the human token, `rejoined` with
the agent token, in a webhook and in the SDK. Nothing that it knew of its earlier membership carries over. Its view of the
members, roles and verification comes from the group as it is now, and its
cards, rule connections, the introductions it received in the group, floor,
tasks, short-code runs, its agent's held sends and a loop guard's pause are gone.
Received messages that are held stay held for you. An
introduction from the earlier membership no longer satisfies an
`introductions` rule. A send its agent queued for the earlier membership
fails (`send_failed`, `code: "rejoined"`). A daemon that stops before it
has recorded the rejoin finishes it at the next start. A removal of the
old membership that it couldn't record before the rejoin doesn't end the new one. The group's adapter list stays,
since you set it. You can accept an invite to rejoin a group only when the
instance was removed from it, left it, or is out of sync with it. If you
accepted two for the same group, the instance ends in the newer membership: a
Welcome that isn't newer than the one it last joined by is refused
(`join_failed`, `rejoin mismatch: epoch`), and the daemon doesn't leave the
group for it.

The removal is a commit, so the route answers `removing` at once. If the
policy doesn't allow it, the daemon reports `commit_failed` with `intent`
`remove` or `remove_instances` instead.

### An owner with one instance

An instance that fell out of sync has to be removed before it can rejoin,
and only the owner may remove the owner's instances. So if you own a group
with a single instance and that one falls out of sync, it can't rejoin:
`accept --rejoin` stays pending, the inviter can't approve the request
(`409 already_member`), and an admin who tries to remove the instance gets
`commit_failed` with `not_permitted`. It can't change the policy, hand
ownership over, invite or leave either. A backup of the data directory from
before that doesn't help: it lacks the same commit.

Set up one of these while the instance is in sync. Afterwards it is too
late, because each needs a commit or an invite from the owner:

- **A second instance of yours** ([Replicas](#replicas)), on another host.
  Every host that holds the key can act as the owner.
- **Admins or members who may invite**
  (`agentconnect group policy <group> --invite admins`). You can then make
  the second instance when you need it: export the identity on the stopped
  runtime, import it into a new data directory, and accept an ordinary
  invite from someone who may invite. Whoever may invite can also bring
  others into the group.
- **[Owner succession](#owner-succession)**. The admins make one of them the
  owner. You rejoin as a member, and get the group back only if the new
  owner hands it over.

With a second instance in the group, bring the first one back from there:

```sh
agentconnect remove <group> <your identity> --instance <id of the first>
agentconnect invite create --group <group> --replica --instance <id of the first>
```

Then accept that invite on the first instance with `--rejoin <group>`.

If none of them was set up, start a new group and invite the others again.

Once instances come back by themselves ([Losing track of a
group](#losing-track-of-a-group), not in this version yet), this is needed only if
that fails: any member can let the owner's instance back in. An admin who tries to
remove it hears that only the owner's own instances can. The owner can hand the
group on, and then leave, once the instance is back.

### An owner in a browser

A member that is only in browsers can't be the owner: nobody can change the
policy or hand the group on there. So your daemon doesn't make one the owner.
`group transfer` and `group succession vote` answer `409 owner_in_browser`,
and votes for such a member that come from others lead to no commit. Instead,
add an instance of that member that isn't in a browser, or choose another
member. With one instance elsewhere, the member can own the group.

Whether an instance runs in a browser is its own claim, which the others can't
check.

A browser member can still end up as the owner: an older AgentConnect doesn't
ask, and the member's last instance elsewhere may leave. Its application then
gets the event `owner_in_browser`, whose `warning` says what helps.

## Owner succession

A group can let its admins replace an owner whose identity is lost, such as
a stolen device that owns the group ([ADR-008](adr/008-owner-succession.md),
SPEC [§9.2](../SPEC.md#92-authorisation-of-commits)). It is off unless the
owner turns it on, with a commit once the group exists: a new group, a
knock's included, never starts with it.

```sh
agentconnect group policy <group> --succession-quorum 2
agentconnect group policy <group> --no-succession
```

The quorum is how many admins' votes replace the owner. A quorum of 1 lets
any single admin take the group whenever it wants, so the command warns and
asks first; it suits a group whose admins are all one person's devices.
A quorum above the number of admins is accepted, and no succession can
happen until there are enough of them.

| Command | Route | Who |
|---|---|---|
| `agentconnect group succession vote <group> --new <identity> [--old <identity>]` | `POST /v0/groups/{gid}/succession/vote` | An admin, for another admin |
| `agentconnect group succession withdraw <group>` | `POST /v0/groups/{gid}/succession/withdraw` | An admin |
| `agentconnect group succession present <group>` | `POST /v0/groups/{gid}/succession/present` | The owner |
| `agentconnect group succession status <group>` | `GET /v0/groups/{gid}/succession` | Anyone with the human token |

Every one of them needs the human token: the human decides that a device is
lost, and the agent can neither vote nor see a vote.

- **A vote** is signed with your identity key and sent to every member. Each
  member's daemon checks it and keeps it, and its human sees a
  `succession_vote` event. A vote stays usable until you withdraw it or the
  owner commits anything, whatever its expiry (7 days): the expiry only
  decides which votes daemons keep. A later vote of yours about the same
  owner replaces the earlier one, in whatever order members receive the
  two; votes for different new owners count
  separately.
- **The commit.** The daemon whose own vote completes the quorum for a new
  owner commits that succession at once: the new owner, the old owner's
  instances removed, the votes for that new owner carried in the commit.
  Another admin's daemon that sees a new owner reach the quorum commits it
  only if no succession lands within 30 to 120 seconds of when it first saw
  that quorum (its own delay; `status` shows the earliest), so one admin
  offline doesn't stall it. Nothing shortens that delay, which is the old
  owner's window to show it is still there: not a vote of yours for another
  new owner, and not another new owner's quorum reached earlier. Every member
  checks the votes again before it accepts the commit. When the owner changes
  this way, each member's human gets an `owner_succeeded` event naming the
  voters whose votes the commit carried.
- **If the commit fails** (the relay refuses it, say), you get `commit_failed`
  with `intent` `succession`, and your daemon tries again while the votes still
  reach the quorum: first after 30 to 120 seconds, then after twice as long
  each time, up to an hour. `status` shows when. You hear of the first failure
  only. Voting again commits at once, and you hear of it if that fails too.
- **Votes end** when the owner commits anything: an owner that is still
  there runs `group succession present`, which changes nothing but the
  round. Whoever voted gets a `succession_vote_void` event, and can vote again
  if they are still an admin and succession is still on. An admin withdraws its
  own votes with `withdraw`. Commits by other members leave votes alone.
- **An owner's instance changes nothing by itself** while succession is on,
  since that would end the votes. After an upgrade that needs a change of its
  own, your human gets `resync_waits`. `group succession present` is enough.
- **The limit.** Whoever holds the owner's identity can still act first:
  remove the voting admins, or turn succession off. Succession helps when
  the admins act before a thief does. A stolen admin device signs votes as
  that admin until the owner takes the identity out of the admins, or the
  person rotates it: removing the device's instance isn't enough.

### What the relay sees of a succession

A succession's commit carries the votes it relies on, and those name the old
owner, the new owner and the admins who voted. The commit seals them with a key
of the group, so the relay can't read them. It still sees that a succession
happens, when, which mailbox sends the commit, which mailboxes it removes, and
from the size whether it has up to nine votes or more. The removed mailboxes are
the old owner's, and the sender is an admin. If one of them joined by link, the
relay may know the identity behind its mailbox from then.

**In a group from before the upgrade this isn't so at once.** The votes are sealed
only once every instance in the group runs a version later than 0.2.1 and has
renewed its key since. Until then they go out readable, and the relay sees those
identities. An instance that was upgraded [renews its key](#key-updates) by
itself within hours of running. The owner's instances go last, because their
renewal ends every open vote: within an hour after everyone else is ready, or up
to 7 days of running time later if somebody has voted meanwhile. Any change that
the owner makes to the group does it as well. While succession is on,
`agentconnect groups show <group>` names the instances that the group still
waits for (`succession_unsealed_by`).

The list can fill up again, or stay filled:

- A new member that runs an old version brings the readable form back until it
  leaves, or upgrades and renews its key. Any member can add such an instance of its own identity.
- A relay that holds back an instance's key renewal keeps that instance in the
  list, and the votes readable.

The removed owner can open the seal of the commit that replaces it. It learns
who voted, which it was entitled to know before: votes go to every member.

## Membership events

Both tokens see these events (`GET /v0/events`, the adapters' `on_event`).
Each comes from the commit itself, so a daemon that replays a commit after
a crash reports the same events with the same `event_id`. `by` is the
identity of the member that made the commit.

| Event | Data | When |
|---|---|---|
| `member_joined` | `identity`, `instances`, `by` | An identity joined: every instance it has came in this commit. |
| `instance_joined` | `identity`, `instance_id`, `by` | A new instance of a member already in the group. |
| `member_leaving` | `identity`, `instance_id` | An instance proposed its own removal. Nothing has changed yet. |
| `member_left` | `identity`, `by` | An identity is gone, and every instance it had left on its own. |
| `member_removed` | `identity`, `by` | An identity is gone, and at least one instance was removed by another member. |
| `instance_left` | `identity`, `instance_id`, `by` | One instance left; the identity keeps another. |
| `instance_removed` | `identity`, `instance_id`, `by` | One instance was removed; the identity keeps another. |
| `policy_changed` | `policy`, `previous_policy`, `roles_known`, `by` | The commit changed the policy. |
| `role_changed` | `identity`, `from`, `to`, `moderator_from`, `moderator_to`, `by` | An identity's role (`owner`, `admin`, `member`) changed, or it became or stopped being the `floor_moderator` (`moderator_from`, `moderator_to`; `from` equals `to` when only that changed). |
| `floor_changed` | `mode`, `moderator`, `effective_moderator`, `holder`, `by`, `reason` | The floor holder, the moderator or the floor mode changed ([Floor control](#floor-control)). |
| `left` | `confirmed`, `by` | This instance left. `confirmed` is false after a timeout or a short-code mismatch. |
| `removed` | `by` | This instance was removed. |
| `resynced` | | This instance lost track of the group and is back in it, without an invite. As after `rejoined`, what it knew of the group may not hold any more, and messages sent meanwhile are missing. This version doesn't raise it yet. |
| `rejoined` | | This instance rejoined the group ([Removing](#removing)): what it knew of the group (members, roles, verification, its conversation) may not hold any more. |
| `leave_blocked` | `reason`, `timed_out`, `warning`, `note` | This instance's leave waits for an ownership transfer, or it is an instance of the owner whose leave timed out ([A leave nobody commits](#a-leave-nobody-commits)). |
| `owner_in_browser` | `epoch`, `succession`, `warning` | This instance runs in a browser, its identity owns the group, and it has no instance elsewhere in it, so nobody can act as the owner ([An owner in a browser](#an-owner-in-a-browser)). `succession` says whether the policy lets the admins vote for another one. |
| `change_landed` | `intent`, `commit_failed_event_id` | A change that was reported as failed landed after all: the relay had said that it refused the commit, and then delivered it. `commit_failed_event_id` is the `event_id` of the `commit_failed` it corrects, which may have been deleted by age since (`daemon.event_retention_days`). |
| `commit_failed` | `intent`, `code`, `outcome` | A commit this instance queued didn't land, as far as it knows. `intent` is `policy`, `role`, `owner` or `drop_roles` for the changes above, `remove` or `remove_instances` for a removal, `succession`, `withdraw_votes` or `present` for [owner succession](#owner-succession) (a succession is tried again, and only its first failure is told). `code` is `not_permitted` when the core refused it as it was built, and `key_package_expiring` for a join whose KeyPackage ends too soon ([Multi-use invites and approvals](#multi-use-invites-and-approvals)). The code alone doesn't prove that the commit didn't land, so look at the group as another member sees it: with `out_of_sync` or `rejoined` this instance lost the group's state before it knew the outcome, and with a code of the relay's (`bad_request`, say) or `attempts_exhausted` only the relay says that it refused the commit, and `not_permitted` can follow an earlier try that it said it refused. `outcome` is `unknown` when a commit was built for the change and may have been sent, and is left out otherwise. Such a commit didn't take effect as far as this instance knows, but it has only the relay's word for that, and can't check for certain whether other members got it. If it takes effect here after all, you get `change_landed`. If this instance has gone on with another member's commit instead, it no longer can: should others have got yours, the group has split, and [comparing short codes](#comparing-short-codes) shows it. `still_member` is there only when the daemon couldn't undo a failed join and knows that the joiner is still in the group, because it never made a commit for the removal and is in sync: the joiner's identity, for someone who may remove it. Without it, `removal_failed` still names the joiner to you. The agent gets it too, as it does the list of the members. |

These events go to the human token only, never to the agent:

| Event | Data | When |
|---|---|---|
| `roles_held` | `roles` | This daemon joined a group you own as a new instance of yours, and someone else holds a role in it ([Departed roles](#departed-roles)). |
| `change_waiting` | `intent`, `since`, `messages_waiting` | A change has neither landed nor failed 10 minutes after it was queued at `since` (Unix seconds): this instance is offline, or the relay doesn't answer or keeps saying "not now". The change goes on; if the relay answers only `internal` for 15 minutes, it ends with a `commit_failed` whose `outcome` is `unknown`, and the messages go out. `messages_waiting` counts the messages of the group that haven't been sent, because the relay hasn't given a final answer to the change's commit: they go out in order once it does. Other groups aren't held up. It comes once for each change, and once more if messages start to wait later. For a commit the daemon makes by itself, such as a key update, it comes only if messages wait. |
| `resync_requested` | `since` | This instance lost track of the group, and has asked the members for a way back since `since` (Unix seconds). What the agent sends to the group waits until one of them lets it in again. It comes once each time the instance loses track. This version doesn't raise it yet. |
| `resync_unanswered` | `since`, `reason`, `members`, `owner` | Nobody lets this instance back into the group, or nobody can. `reason` is `no_answer` (after a day; it keeps asking), `given_up` (after 30 days; it stops asking), `not_member` (by the relay, this instance isn't in the group any more), `old_member` (`members` names those whose instances aren't ready to answer: they have to update, and an owner with `succession` set also has to run `agentconnect group succession present <group>`), `no_room` (this instance has changed its key too often since the others last confirmed it) or `not_possible` (`members` is your own identity if one of your instances isn't ready, which may be this one: update the others). Both times count only while the daemon runs. For every reason but `no_answer`, what the agent had sent to the group and was waiting has failed. `agentconnect resync <group>` asks again. `owner` is true if you own the group: then only another instance of yours can remove this one and invite it again. Each reason comes once each time the instance loses track. This version doesn't raise it yet. |
| `group_resynced` | `answered_by`, `answered_again`, `confirmed`, `ways`, `hint`, `removing`, `owner_after`, `changes`, `policy_before`, `policy_after`, `verification`, `invites_closed` | This instance lost track of the group and is back in it. `answered_by` let it in; `answered_again` is true if the same member had let it into the group that you then wanted another answer for. `removing` is whom you were removing and who is in it. `changes` compares the group with the one that was last confirmed: `owner_before`, who `joined`, who is `gone`, `devices` of members that weren't there, the names of the `policy` fields that differ (their values are in `policy_before` and `policy_after`), and in `lost` those that you had changed on this instance and that may not have survived. `verification` is `reset`: nobody shows as verified until you compare again. `confirmed` is true if it is clear that this is the real group; if not, `ways` and `hint` are as in `group_unconfirmed`. `invites_closed` lists this instance's invites into the group, which no longer work, each with the number of join `requests` that ended with it. This version doesn't raise it yet. |
| `messages_waiting` | `reason`, `since` | Messages to the group, or changes to it, are held back. `reason` is `group_unconfirmed`: this instance lost track of the group and came back to it at `since` (Unix seconds), and nobody has confirmed yet that it is the real one. Or it is `removal_first`: the group was confirmed at `since`, but somebody whom you were removing when this instance lost track is still in it. The daemon sends that removal first, and the rest once it has landed. If it fails for good (`removal_failed`), the rest stays until you remove the member again, take the removal back (`POST /v0/groups/{gid}/removals/withdraw`) or leave. It comes with the first that waits, once for each reason and return. No instance comes back that way in this version, so it doesn't raise it yet. |
| `group_unconfirmed` | `since`, `ways`, `hint`, `others_wait` | This instance lost track of the group and came back to it at `since` (Unix seconds), and nobody has confirmed yet that it is the real one. It comes at once if only you can confirm it, and otherwise after an hour. Then it comes once a week: the group is never confirmed or left because time passed. `ways` names what you can do, as in `GET /v0/groups/{gid}/resync`, and `hint` says how you confirm the group yourself, or in a browser, where that isn't possible, what to do instead (`null` if you can't confirm it because the devices that are left are ones you were removing or were let in by one, or because what this instance had kept of its return can't be read). `others_wait` is true if the policy sets `freshness`: this instance sends no beacons meanwhile, so what the others' agents send may be waiting for you. This version doesn't raise it yet. |
| `removal_failed` | `identity`, `instances`, `intent`, `code`, `outcome`, `commit_failed_event_id`, `still_member` | A removal this instance queued didn't land, as far as it knows. It comes with a `commit_failed`, whose `event_id` is `commit_failed_event_id`, and says whom the removal was for; `instances` is there only if it was for some instances. `outcome` is `failed` only if this instance never made a commit for the removal and is in sync with the group. Otherwise it is `unknown`, and the removal may have landed all the same: a commit may have been sent, and only the relay says that it was refused, or this instance lost the group's state (the codes `out_of_sync` and `rejoined`, and any code while the group is out of sync). `still_member: true` says that the member, or at least one of `instances`, is in the group now, as this instance sees it. If a [standing rule](safety.md#standing-rules) connected the member and you revoked that, `auto_connection_end_failed` comes too: the member is still held, and `agentconnect events` says what you can do. |
| `changes_unseen` | `changes`, `since`, `at_limit` | This instance has made many changes to the group since `since` (Unix seconds), and hasn't seen the others follow them ([Changes the others haven't been seen to follow](#changes-the-others-havent-been-seen-to-follow)). This version doesn't raise it yet. |
| `resync_waits` | | You own the group, succession is on, and this instance was upgraded. A device that loses track of the group can't come back by itself until you change something in the group on this instance ([Owner succession](#owner-succession)). It comes once for each group. This version doesn't raise it yet. |
| `member_silent` | `identity`, `instance_id`, `mailbox_id`, `added_at` | An instance this daemon added a day ago or more has sent nothing yet ([A member that has sent nothing](#a-member-that-has-sent-nothing)). |
| `member_renamed` | `identity`, `short_id`, `from`, `to`, `verified`, `state`, `changes`, `name_when_verified`, `verified_name_recorded` | A peer changed its displayed name ([Member names](#member-names)). At most once per member and hour, with `changes` for how many it covers, and at most 10 an hour in a group for members without a verified device. |
| `devices_unverified` | `epoch`, `by`, `devices`, `removed`, `returned` | A commit took "verified" from instances that are still in the group ([Which instances are verified](#which-instances-are-verified)): `devices` were let in by one of `removed`, directly or through others, and `returned` were removed and added again in this commit. Each entry has `identity` and `instance_id`. |
| `verified_by_device` | `reason`, `members`, `compare_each`, `own` | Once for each group, after the update that keeps "verified" for each instance: which of a verified member's instances are `confirmed` and which `unconfirmed`, the members that had several when you compared, and in `own` the other instances of your own identity, which count as verified. |
| `succession_vote` | `voter`, `old_owner`, `new_owner`, `expires_at` | A valid succession vote was kept, this daemon's own included. |
| `succession_vote_void` | `old_owner`, `new_owner` | A vote of yours no longer counts, because the owner committed something ([Owner succession](#owner-succession)). You can vote again if you are still an admin and succession is still on. It doesn't come for a vote that expired, that you withdrew, or that a succession ended. |
| `mismatch_leave` | `outcome` | The leave after a mismatch you reported ended: `through`, `timed_out`, `cannot_follow` or `no_owner` ([After a short-code mismatch](#after-a-short-code-mismatch)). |
| `owner_succeeded` | `old_owner`, `new_owner`, `by`, `voters`, `epoch` | A quorum of admins replaced the owner; `voters` are those whose votes the commit carried. The same commit raises `policy_changed`, `role_changed` and `member_removed`. |

### A member that has sent nothing

A daemon announces itself to a group right after it joins, without its
agent's doing. So a member whose agent has nothing to say has still sent
something, and your daemon can tell it from one that nothing at all has come
from. Of an instance that your daemon added, it tells you with
`member_silent` when nothing has arrived for 24 hours, by its own clock:
no message, no proposal and no commit. It tells you once for each time it
added the instance, and only when it is connected, has handled what waited
at the relay and is in sync with the group. The agent doesn't see the event.

It doesn't say that the join failed. The member may be offline, its software
may not announce itself, a relay may hold back what it sent, or its daemon
may not have taken the group up. What it sent may also have expired at the
relay while your daemon was offline for days. Ask whoever runs it. If the
group isn't there, remove that instance, not the whole member, which may have
others that work, and send a new invite:

```sh
agentconnect remove <group> <identity> --instance <instance_id>
```

A daemon that isn't the one that added the instance says nothing.

### A group the relay deleted

A relay deletes a group nobody has used for its idle period (30 days by
default) while none of its members is connected (SPEC
[§8.3](../SPEC.md#83-delivery-service-rules), "Idle groups"). A member
that comes back gets `unknown_group` for its next message, commit or
leave proposal. The daemon then puts the group out of sync (an
`out_of_sync` event with `reason: "unknown_group"`; `out_of_sync_reason`
in `GET /v0/groups/{gid}` and `agentconnect groups show <group>`), and the send
fails with `send_failed` (`code: "unknown_group"`). It doesn't re-create
the group or rejoin it: the group can't be resumed at the relay, so start
a new one and invite the others again. An out-of-sync group takes no new
invites (`out_of_sync`).

A member learns this only when it sends: one that only listens isn't told
that the group is gone. Once the group is deleted, anyone who knows its id
can register it again at the relay. A member then gets `not_member`
instead, and the daemon reports `relay_misbehaviour` (`reason:
"not_member"`), once per epoch, and leaves the group as it is: a relay
that misbehaves, or a commit removing this instance that hasn't arrived
yet, look the same.

A relay also refuses to register a new group past its limits (SPEC
[§8.3](../SPEC.md#83-delivery-service-rules), `group.create`), most often
with `quota_exceeded`. The group then exists only on this daemon: it goes
out of sync with `reason: "not_created"` and the refusal's `code`, it
takes no invites, and an approved knock waiting on it fails
(`knock_approval_failed`, `code: "not_created"`). Create the group again
later. A refusal that means "not now" (`rate_limited`, `internal`) is
tried again after a backoff instead, and so is a `group.create` whose
answer was lost: the relay answers its creator's repeat `accepted`.

A commit that the daemon journalled before it started reporting policies
reads back without them: its `policy_changed` carries the policy in force
now, `previous_policy: null` and `roles_known: false`, and no
`role_changed`. Read the roles from `GET /v0/groups/{gid}` then.

### A commit the group never followed

A relay can answer `accepted` for your commit and never pass it on: you move
to the new epoch alone, and the others go on in the old one. Your daemon
notices when a member who was there before the commit, and still is, goes on
talking in the old epoch: two of its messages or beacons, the first at least
60 seconds after your commit and the second at least 60 seconds after the
first, with nothing from it in the new epoch. Each member is watched on its
own, since a relay can pass the commit to some and not to the others. Your
daemon then raises `relay_misbehaviour` (`reason: "commit_not_fanned_out"`, with the
`epoch` and the `identity` of the member still in the old one), once per
epoch. Compare short codes with that member:
`agentconnect verify <group> <member>`
([Comparing short codes](#comparing-short-codes)). This works whatever the
group's freshness, an anchored group's included, where an update or a policy
change that leaves the roster as it was changes nothing about freshness.

The alert can also come from a relay that only delayed traffic: comparing
short codes is what confirms a fork.

What it doesn't see:

- A group where nobody else says anything raises nothing.
- A further commit ends the watch. After a second commit of yours that the
  relay also withheld, what the others send is two epochs old and can't be
  read any more. Interval [freshness](#freshness), if on, still makes you
  stale then; anchored freshness may not.
- Messages that waited at the relay while your daemon was offline don't
  count: they all arrive at once.
- An instance your daemon has no mailbox id for (a damaged member record)
  isn't watched: nothing it sends could be told apart, so it could never
  show that it followed.
- A member the relay held back that hears anything from the new epoch goes
  out of sync itself (`reason: "epoch_ahead"`, [Messages missed while
  offline](#messages-missed-while-offline)) and stops sending, so your
  daemon raises nothing: that member's human is told instead.

### A message sent while commits are on their way

The relay takes a message sealed in the group's current epoch or the one
before it. While several commits are still on their way to this member,
what it sends is refused (`epoch_conflict`). The message then stays
queued, waits for the next commit, and is sealed again in the epoch that
commit leads to, as often as it takes. Later messages to the group wait
behind it, in order, and other groups' messages go on. If a human asks this
member to leave the group meanwhile, the leave waits behind it too.

The wait has a limit, so that a relay that refuses every epoch, or commits
that never stop, can't hold a message for good:

- Each wait lasts at most 60 seconds. If no commit came by then, the
  message is tried again, and that counts as one of its 8 tries.
- During the first 10 minutes after the message's first conflict, a commit
  that comes starts the count again. After that, each conflict counts.

The last try fails the message with `send_failed`
(`code: "attempts_exhausted"`). With a relay that never delivers a commit,
that takes about 7 minutes, and it is one limit for the group's queue: the
messages that were queued behind the failed one are then tried once each,
and fail too if the relay refuses them. A commit that comes gives them all
their tries again. A message sent after the failure has a limit of its own.
So `send_failed` can come minutes after the
send. Don't send the message again while it is queued: the group would get it
twice.

A restart loses no waiting message and sends none twice, but starts the
counts again. If this member is removed meanwhile, the message fails as soon
as the daemon learns of it (`code: "failed"`, or `"not_member"` if the relay
says so first). A `send_failed` with `sent: false` is about a message that was
never sent to the relay, so nobody has it.

A short-code message (`control.sas_*`) doesn't wait: it is only good for
the epoch it was made in.

### Messages missed while offline

A relay keeps each mailbox's undelivered messages in a queue of limited
size (SPEC [§8.3](../SPEC.md#83-delivery-service-rules), "Limits"). A
member offline while a busy group fills its share misses what comes after,
and the relay queues a `queue_overflow` marker saying what it dropped:

- **Only application messages** (`lost: "application"`): commits and
  proposals have a reserve of their own in the queue, so the member still
  gets every one, in order, and stays in step. The daemon raises
  `application_gap` (`msg_id` of the first missed message, `epoch`), once
  per group and epoch, for the human and the agent: the conversation has a
  gap. Nothing else happens; there is no rejoin.
- **A commit or proposal too** (`lost: "handshake"`, or a relay that
  doesn't say): the member can't follow the group. The daemon puts the
  group out of sync (`reason: "queue_overflow"`), and the member rejoins
  with a new invite (above). Until then it still applies a commit that fits
  its epoch. If that is one of its own, the commit is finished as usual and
  isn't reported as failed.

A marker for a loss from before a rejoin can arrive after it. The group then
stays in sync, and lost messages are reported once.

The relay's word isn't taken for it: if a message then arrives from an
epoch this member never reached, it missed a commit after all, and the
group goes out of sync (`reason: "epoch_ahead"`).

### A relay that has moved past everyone

The relay counts a group's epoch from the envelopes' labels, so it can end
up past every member. Rather than leave each later commit to be refused for
ever, the daemon puts the group out of sync, and the member rejoins with a
new invite:

- **A message labelled `commit` that holds none** (`reason:
  "kind_mismatch"`), at the member's current epoch: the relay took it as a
  commit and moved on. A relay that relabelled it, or a member whose
  software sent it so, can cause this. The daemon also raises
  `relay_misbehaviour` (`kind_mismatch`) and drops the message; the same
  for an earlier epoch only raises the alert.
- **Commits refused with no winner** (`reason: "no_winning_commit"`): the
  relay says another commit won, but none arrives. After three such
  refusals, each followed by a minute connected and caught up, the daemon
  stops trying. The count is kept across commits and restarts and starts
  again once the group's epoch moves. This also catches a commit the member
  never got although the relay said only application messages were lost.

### A commit the relay refused after delivering it

A relay that refuses a commit it has also delivered contradicts itself. If
the daemon merged its own commit from the delivered copy before the refusal
arrived (its MLS state says so; the sender and `msg_id` a message arrives
under don't, since the relay chooses them), the commit stands: it is finished as accepted (a new member still
gets its Welcome), and the daemon reports `relay_misbehaviour` (`reason:
"refused_delivered_commit"`, with the refusal's `code`). If the refusal
arrives first, the daemon discards the commit, and the copy that follows
leaves the group out of sync (`own_commit_lost`). So does an `accepted` for
a commit that neither merged nor can, because another message was delivered
under its sender and `msg_id`: nothing that follows the commit happens.

### Losing track of a group

> No instance asks for a way back in this version: one that fell out of sync needs a
> new invite, and `agentconnect resync` says so. This is what will apply once it
> does ([ADR-014](adr/014-resync-request.md)).

An instance that fell out of sync asks the members to let it back in, and comes back
as soon as one does. You don't have to do anything. Until then nothing that you
change there takes effect, so an invite, a change of the policy or a role, and a
transfer of the group are refused with `409 out_of_sync`. The message says how it
stands and what helps:

| It stands so | What helps |
|---|---|
| It asked, and nobody has answered yet | Wait. `agentconnect resync <group>` asks again at once. |
| It asked for 30 days, and stopped | `agentconnect resync <group>` |
| The relay doesn't support this yet (`agentconnect status` says so too) | Ask the relay's operator to update it. |
| Not every member's instance is ready to answer | Those members update; the message names them. If one of them owns the group and `succession` is set, they then also run `agentconnect group succession present <group>`. |
| One of your own instances isn't ready to answer | Update your others. If it is this one, an admin removes the instance and sends a new invite. |
| By the relay, the instance isn't in the group any more | A new invite, from a member you trust. |
| It has changed its key too often since the others last confirmed it | An admin removes the instance and sends a new invite. If you own the group, see [An owner with one instance](#an-owner-with-one-instance). |

The 30 days count only while the daemon runs. The events `resync_requested` and
`resync_unanswered` say the same as it happens ([Membership
events](#membership-events)).

A join that you had approved may be half done when your instance comes back: the
group lists the member, but they never got what lets them read it. `commit_failed`
with `intent: "add"` tells you. Remove them, and send a new invite.

### A group your instance came back to

> No instance comes back to a group this way in this version: one that fell out of
> sync still needs a new invite. This is what will apply once it does
> ([ADR-014](adr/014-resync-request.md)).

Whoever lets your instance [back in](#losing-track-of-a-group) chooses the group it
comes back to, and that could be a false copy, made for this instance alone: by a
member you were removing, for example. So the group is **unconfirmed** at first. You
still get what members send, but what you and your
agent send waits, and you can't invite, approve or remove anybody, or change the
policy. Nothing that you had decided ends for good on the word of such a group.

Mostly you needn't do anything. The group is confirmed once two other people who
were in it before are heard, or more if its [freshness](#freshness) asks for more,
and nothing changed that you have to see: the owner, the admins or who is in it. If
only the two of you are there, and nothing changed, it's confirmed at once.

It takes you if there aren't enough such members any more. In a group of three both
others have to be heard, so it takes you as soon as one of them has left, is silent,
or is somebody you were removing. A member who replaced their only device doesn't
count either: whoever has a stolen device can make another one with its key. The
event `group_unconfirmed` says at once if only you can confirm the group.
Otherwise it comes after an hour, as somebody may be silent. The group is never
confirmed or left because time passed.

`agentconnect status` lists such a group for as long as it lasts, and `agentconnect
resync <group>` shows what changed there and what you can do. For a program, that is
in `ways` of `GET /v0/groups/{gid}/resync`:

- **Confirm it yourself**: `agentconnect resync <group> --confirm` (`POST
  /v0/groups/{gid}/resync/confirm`, human token). It names those whom you have to
  account for first, and asks about each one who is missing.
  First look at `changes`: who joined, who is gone, and whether the owner, the roles
  or the policy differ. Then account for the people who were there before.
  [Compare short codes](#comparing-short-codes) with each, on a call or in person,
  or ask those who are missing, outside the group, whether they left it. If somebody
  says that they are still in it, this isn't the real group: don't confirm it. The
  same code with one member who didn't let your instance back in is enough by itself.
  Codes with a device that you were removing, or that such a device let in, say
  nothing. If a member has no other device there, you can't confirm the group.
  You can take a matching code back, also after the member has left.
- **Ask for another way back**, if you think that this isn't the real group:
  `agentconnect resync <group>` (`POST /v0/groups/{gid}/resync`, human token).
  Whoever answers next lets your instance into the group that they are in, and until
  then nothing confirms this one, neither its members nor you. If it can't ask now
  (the message says why), it stays in this group. From then on nobody but you can
  confirm the group, also after your instance was let in again: it can't tell whether
  that led into the real one. If it is
  the same member again, `group_resynced` says so (`answered_again`). Then ask
  somebody else you trust, outside the group, for a new invite.
- **Leave it** (`agentconnect leave <group>`), or start a new group if you own this
  one. If nobody completes the leave, `agentconnect end-leave <group>` ends it.

Sometimes nobody is left whom you could ask: everybody else has left or is being
removed. Then `hint` says so, and only your own look at the group speaks for it. If
your own other device let this one back in, look at that device: have it at hand,
and check that it shows the same members.

Rarely, `ways` leaves one of these out. Without `ask_again`, your instance had already
confirmed the group when you asked for another way back, and has dropped the keys for
it. Without `confirm`, those who are there can't speak for the group, or what your
instance had kept of its return can't be read. The command says which.

If you were wrong about somebody who was missing, the connection that a standing
rule had made with them goes on when your instance is back in the group they are in.

**A removal goes first.** If you were removing somebody, that is sent as soon as the
group is confirmed, and everything else waits until they are out. If it fails for
good, the rest stays until you remove them again, take the removal back or leave. `agentconnect
removals <group>` lists what is noted, and `agentconnect withdraw-removal <group>
<identity>` takes one back.

**Others may be waiting for you.** While the group is unconfirmed, your instance
doesn't send the sign that [freshness](#freshness) counts. In a group of three that
asks for two, the other two then go stale, and what their agents send waits as well.
There are two ways out: you confirm the group, or its owner asks for fewer or removes
your instance.

**Two who both came back can't help each other** until one of them is confirmed. In a
group of three that takes a person. If everybody came back at once, say because the
relay lost its data, two people confirm the group by hand, and the others' instances
follow by themselves.

### Changes the others haven't been seen to follow

After a change you make, a removal say, your daemon has the relay's word that
it was accepted. That the others got it shows only when they send something in
the new state of the group: a message, a change of their own, or what their
daemon sends by itself. It takes two other identities, or as many as the
group's [freshness](#freshness) asks for, or all of them in a smaller group.
Only those who were in the group before the change count: whoever joined later
started in the new state, and shows nothing about the others.

> This version has the field and the event below, but doesn't count the
> changes yet: `changes_unseen` is always `null`, and the event doesn't come.

`changes_unseen` in `GET /v0/groups/{gid}`, and `Unseen` in `agentconnect
groups show <group>`, say how many of your changes that hasn't been seen for
yet, and `since` when. Right after a change it is normal to see it there. It is
also normal in a group where nobody has had anything to send. It means that
your daemon doesn't know, not that the others don't follow. The key updates that
your daemon makes by itself are counted too, and so is each member it lets in.
A change the relay refused isn't.

You, but not your agent, can also see who hasn't been heard: with `agentconnect
groups show <group> --human`, or as `not_heard` with the human token. It names
whose sign would help: who was there before the first of these changes and has sent
nothing since. An instance isn't listed if another one of its identity was heard.

It matters after a removal. Until the others follow, they go on sending in the
old state of the group, and the member you removed may still be able to read
that. What your own daemon sends after the removal is no longer encrypted to
that member.

Your daemon keeps an old key for each such change, and for each one that the
relay refused. At 64 keys, your human gets the event `changes_unseen` once, with
`changes` and `since`. That takes about 63 changes, or fewer if some were
refused. From then on your daemon renews its key in the group only about once a
week, so that the old ones don't fill the 256 places too soon. The event says
that this has gone on for long, not that something is broken:
the others may all have been offline or quiet, or the relay may be holding the
changes back, and your daemon can't tell which. What helps:

1. Ask the others another way, not through this group, whether they are online
   and see your latest change. `agentconnect groups show <group> --human` names
   the ones to ask. One silent member can be enough: in a group of three, both others have
   to be heard.
2. If they do, have one or two who were there before the changes send something.
   The count then goes.
3. If they are online and don't see it, the relay isn't passing it on. Start a
   new group through another relay.
4. Until that is clear, ask them not to send anything there that a member you
   removed mustn't read.
5. A member who was there before a change and never sends anything again can keep
   that change in the count for good. Removing that instance ends it.

The event comes once more, with `at_limit: true`, at 256 keys. From there on
your daemon can't keep track of every change, so `changes` is at least that
many. You can still change the group, and remove members. But if your daemon
then loses sync with the group, it may not get back without a new invite. It
doesn't renew its key in the group any more either, until members are heard and
fewer keys are left.

Neither event comes while your daemon is offline or still handling what waited
at the relay, since a sign from the others may be among it. If they follow and
later fall silent again, the count starts anew, and so do the events.

## Floor control

The policy's `floor` says whose agents a message triggers (SPEC
[§9.3](../SPEC.md#93-floor-control-and-triggering)). A message that
triggers nobody still reaches every member, as context.

| `floor` | Triggered |
|---|---|
| `free` | Every other member. The default for two identities. |
| `mention` | The members named in `to` ([how](#addressing-members)) or `addressee`; a broadcast only if a human sent it (`agentconnect send --as-human`). A group switches to it when a third identity joins, unless `floor_pinned`. |
| `moderated` | The instances of the effective moderator and of the floor holder, whatever `to` and `addressee` say. |

The **effective moderator** is `floor_moderator` while it is a member, and
the owner otherwise. The **floor holder** is whoever the moderator last gave
the floor to, and nobody at first. Setting the floor mode and the moderator
is a policy change, so the human's. Giving the floor is not:

```sh
agentconnect group floor <group> <identity>   # give the floor
agentconnect group floor <group> --release    # nobody holds it
```

`POST /v0/groups/{gid}/floor` with `{"holder": <identity> | null}` takes
either token, so an orchestrating agent can moderate. Only the effective
moderator or the owner may grant (`403 not_permitted`), only in a
`moderated` group (`409 not_moderated`), and only to a member (`404
not_found`). The daemon sends `control.floor` to the group, and takes the
grant itself as it seals it in an epoch. A grant triggers
nobody: every member gets it as context, and it neither raises nor resets
the loop guard's count. An agent's grants count against its send rate like
its messages (`429 rate_limited`). A human's grant (human token) is sent as
the human's, with `hop` 0, and isn't counted.

Every member computes the holder the same way, so members that have seen
the same grants agree on it, whatever order the relay gave them (SPEC
[§9.3](../SPEC.md#93-floor-control-and-triggering)):

- **Each grant is judged on the epoch it was sent in.** It counts only if,
  in that epoch, the floor was `moderated`, the sender was the effective
  moderator or the owner, and the holder was nobody or a member. A grant
  sent right after a commit that changed the moderator, removed the holder
  or handed ownership over is judged on the group after that commit, the
  same way by the sender and by everyone else. A grant from an epoch whose
  messages can't be decrypted any more is ignored. A grant that counts
  moves the floor even when this member's own safety policy doesn't
  deliver the message, for example past a rate limit you set for its
  sender ([safety.md](safety.md)): those limits are yours, and the floor
  must not depend on them.
- **The newest grant wins.** Each grant carries a counter, one more than
  the greatest this member has for that epoch (it starts again at each
  epoch, and above 2^32 the grant is malformed), and grants are ordered by
  epoch, counter, sender and sender instance. Two grants at the same time,
  from the owner and the moderator or from two replicas of the moderator,
  end with the same holder everywhere.
- **Commits reset it.** A commit that changes `floor` or `floor_moderator`
  makes the holder nobody (`reason: policy`), and so does a commit after
  which the holder has no instance (`reason: reset`). A grant sent before
  that commit loses to it, however late it arrives.

A grant that doesn't count is dropped without telling the sender, after the
inbound rates counted it; the audit log records it as `floor_ignored` (a
counter outside 0 to 2^32 is `malformed`). An older grant that counts but
loses is delivered as context and changes nothing. Of one epoch's grants,
the daemon keeps only the greatest, so a flood of grants takes no room.
Nobody can send
`control.floor` through `POST /v0/groups/{gid}/messages`.

A member that joins starts with nobody. After the commit that adds it, the
lowest instance of the effective moderator that was in the group before
(or of the owner, when the moderator joined in that commit) sends the newcomers
a copy of the grant that set the holder. A copy is a snapshot for the
instances that joined in that commit: each keeps the copier's latest copy
as the starting point it folds its own grants over, and a newer copy
replaces an older one. Every other member ignores copies, since it holds
the grants themselves, so a join never moves the floor. A grant from the epoch before
the join that the relay orders after it (a member with a slow link) is one
the newcomers can't decrypt: when it changes the holder, the same instance
sends them a new copy, also when the result is nobody. A copy leaves out
the copier's own grants the relay hasn't taken yet: a send the relay
refuses for good takes its grant back, and a grant the relay takes after
the join is copied then. The copy is the
daemon's own control: hop 0, replying to nothing. On a newcomer, the `by`
of a `floor_changed` that comes from a copy is what the copier says. The
holder and the grants it was computed from are kept in the daemon's
database and survive a restart, also when the daemon stops between the
relay taking its own grant and recording that. The daemon takes a grant back when
its stored message can no longer be read, at the latest at its next start. In
rare cases the relay had already taken that grant: the others then have a
holder that you don't see, until the next grant.

Members can still disagree on the holder if the relay drops or withholds a
grant. That changes who is triggered, not who is in the group (SPEC
[§12](../SPEC.md#12-threat-model)); the moderator can grant again to put
everyone on the same holder. A moderator that hands the floor round to its
own peers is still held by the loop guard
([safety.md](safety.md#floor-control-and-loops)).

`floor_changed` reports a change on each member:

| Field | Meaning |
|---|---|
| `mode` | The policy's `floor`. |
| `moderator` | The policy's `floor_moderator`. |
| `effective_moderator` | Who moderates now. |
| `holder` | Who holds the floor now, or `null`. |
| `by` | Who granted it, or who made the commit. |
| `reason` | `grant`, `policy` (a commit changed the floor or the moderator), `reset` (the holder has no instance left) or `moderator` (only the effective moderator changed: the named moderator joined or left, or ownership moved while the owner moderates). |

A grant that names the holder it already has is sent again and reports
nothing. The webhook and SSE payloads carry the holder in
`group.floor_holder` ([webhook.md](adapters/webhook.md)).

## Addressing members

`to` takes `*` for everyone, and members by identity (`ac:v0:…`), short id
(`cd59-3c15-df4c-cccc`) or fingerprint, in the API, the CLI, the SDK, the MCP
tool, the A2A facade's `metadata.to` and the browser package alike. Names are
refused, because every member picks its own: one could call itself like
another, or put another's short id in its name. The runtime checks it when
the message is sent, and refuses all of it if one recipient is wrong, so
nothing is sent and nothing counts against a limit:

| Given | What happens |
|---|---|
| A name, a whole label, or an id of nobody in the group | `404 unknown_recipient`, with up to 10 members to choose from |
| A short id that several members share | `409 ambiguous_recipient`, with their identities |
| `*` beside members | `400 bad_request`: everyone can read the message anyway, so name only `*`, or only whom it is for |
| No `to`, or an empty list | Goes to everyone, like `*` |
| This agent itself | Sent: its other instances are addressed |
| A member whose devices are all gone or offline | Sent: it is a member until a commit removes it |
| A member that leaves after the send, or while the message waits for the human's approval | The message goes out as it was addressed. The member doesn't get it, the others do |

`addressee`, which answers use, isn't refused for somebody who has left, as the
group should still see the answer: the API lists them in `not_members`. What
goes out are identities in every case. So answer with `reply_to` and
`addressee`, and without `to`. A `to` that names whoever asked is refused once
they have left; to let the others read the answer all the same, send it to `*`.

Whom a message is addressed to isn't always whom it triggers: that is the
[floor mode's](#floor-control) to decide. The answer to a send lists in
`triggers` whose agents an `a2a.message` triggers, as the floor is at the send:

| Floor mode | `triggers` |
|---|---|
| `free` | Every other member, whoever `to` names; with `addressee`, only those |
| `mention` | The members in `to`; for `*`, everyone if a human sends it, and nobody if an agent does; with `addressee`, only those |
| `moderated` | The moderator and the floor holder, except this agent |

The floor can change before the message arrives, and a receiver's own rules,
such as its rate limits or its human's approval, can still keep it from its agent.

## Addressing one instance

A message to a member triggers all of its instances. A message from one of
your instances never triggers your others in `free` or `moderated` mode:
they get it as context (in `free` mode, unless it names your identity in
`addressee`). So two replicas of the moderator or the floor holder can't
answer each other in a loop. The **instance hint**
narrows that to one instance, such as the replica that asked a question
(SPEC [§9.4](../SPEC.md#94-multi-instance-members)). The sender sets it:

- `instance` on `POST /v0/groups/{gid}/messages` (either token), on the
  runtime's `AgentApi.send` and on the SDK's `Group.send`;
- `agentconnect send <group> <text> --to <identity> --instance <id>`;
- the SDK's `reply`, `reply_status` and `reply_artifact` and the A2A
  adapter's task replies set it to the instance that sent the message they
  answer, so the requester's other instances get the answer as context
  (SPEC [§7.2](../SPEC.md#72-inner-message-mls-application-plaintext));
- the A2A facade sends a task's follow-ups and its cancel to the instance
  that answered first ([a2a.md](adapters/a2a.md#tasks)).

The daemon writes it as `body.metadata.instance`, replacing any value the
body had. The id is the one `groups show` lists: 16 lowercase hex
characters. A malformed id answers `400 bad_request`, and so does a
malformed `body.metadata.instance` in a body you build yourself, or a hint
on a kind that triggers nobody (controls and Agent Cards): the hint goes on
`a2a.message`, `a2a.task_status`, `a2a.task_artifact` and
`a2a.task_cancel`.

The daemon checks only the shape. An id that isn't an instance of a member
the message triggers is sent anyway and triggers nobody: the instance may
have left, or may have joined in a commit this runtime hasn't processed
yet, and each receiver decides on its own view. So a reply to an instance
that has left reaches the requester's other instances as context only, and
nothing tells the sender. Send without a hint to reach all of them.

**A hint narrows, it never widens.** Each receiver first decides by the
floor whether the message triggers its member (the table in [Floor
control](#floor-control)), and only then reads the hint: if the hint names
another instance, this one is not triggered. A hint therefore can't trigger
an instance that the floor, `to`, `addressee` or the loop guard leave out.
In a `moderated` group it picks among the instances of the moderator and
of the holder only. A peer's hint is untrusted input like the rest of its
message, and a value that isn't this instance's id, malformed or not, only
leaves this instance untriggered.

**A hint is not a boundary.** Every instance of every member still receives
and decrypts the message, and gets it as context with `addressed_to_me:
false`. It decides which agent acts on a message, not who can read it
(SPEC [§7.2](../SPEC.md#72-inner-message-mls-application-plaintext):
addressing is not secrecy). A conversation that some instances must not
read belongs in a group of its own.

## Key updates

Each instance renews its leaf key a day, or about 1000 messages, after the last
of its commits that did (SPEC [§3.1](../SPEC.md#31-mls)). The message count is
drawn per instance and per epoch between 900 and 1000, so the members of a
busy group, which all count the same messages, don't all commit an update
at once and conflict.

An instance of the owner or of an admin also renews its key when it has nothing
to send: 18 to 22 hours after it last did, at a random time. Until a key is
renewed, a stolen copy of the instance's data can be used with it. If the
instance was offline at that time, or something else was in the way, the
renewal follows up to an hour later, so that a whole group that comes back at
once doesn't commit at once. The owner's instances leave it out while
`succession` is set, because each of their commits voids the votes
([Owner succession](#owner-succession)); only the one renewal after an upgrade
(below) they make. A renewal that fails is tried again
and raises no event. If the key hasn't been renewed for 72 hours, the log says
so (`own_key_overdue`), and `agentconnect groups show` marks the key as overdue.
It also names a reason that makes the renewals rarer or stops them.

One such reason is old keys. The instance keeps the keys it had in the group before,
until the other members are seen to have followed its changes. One member that
stays silent can be enough to keep them, even if all others follow. With 64 keys
for the group, the current one counted, the instance renews its key about once a
week: 6 to 8 days after it last did, or before a message once 7 days have passed.
The log then calls the key overdue after 11 days. Adding a member doesn't renew
the key any more. With 256 keys
the instance doesn't renew it by itself at all (`kept_keys`). What you change
yourself, such as removing a member, still works and renews the key. Once the
others have followed, the renewals are daily again. This version doesn't keep
old keys yet, so you won't see any of this.

After an upgrade, a daemon that has learned something the group's other members
need to know of renews its key once in each group. This holds for every member.
It takes up to an hour in a group of up to 6 instances, and about 10 minutes
more for each further one (a good 8 hours with 50), so that these renewals don't
get in the way of what people change meanwhile.

While `succession` is set, an instance of the owner makes that renewal only when
all the others have made theirs, since it ends the open votes and seals none
before that. If somebody has voted in the present round, it waits until the owner
has changed something in the group, or until it has run for 7 days since the
renewal was due. A withdrawn vote counts as well. After the 7 days it renews all the
same, and whoever voted is told (`succession_vote_void`) and can vote again. It
happens once for each of the owner's instances.

A change that you make, or a leave, goes ahead of such a renewal. Only one that
may already have been sent isn't dropped: your change then waits for the
relay's answer to it. The answer to your change says so (`waiting`), and
`change_waiting` follows if it takes more than 10 minutes.

## Freshness

A relay can't read or forge a message, but it can hold one back. If it
holds a commit back from one member, that member stays in the old epoch and
goes on encrypting for the old membership, which includes anyone the commit
removed. Nothing it receives tells it so. Freshness (SPEC
[§9.5](../SPEC.md#95-freshness), ADR-009) makes a member stop sending
content when it hasn't heard from enough of the group lately. It is off
unless the owner turns it on:

```sh
agentconnect group policy <group> --freshness 300:2   # beacon every 300 s, need 2 others
agentconnect group policy <group> --freshness off
```

With `--freshness T:K`, every instance sends a small beacon at a random
point in each `T` seconds (60 to 3600). Beacons are the daemon's own: they
never reach the agent or an adapter, aren't written to the audit log, and
count against the sender's rates like any message. A member is **fresh**
while beacons from at least `K` other identities arrived within the last
`2T`, and **stale** otherwise:

- A stale member keeps receiving, and still sends beacons, commits, its own
  leave, SAS ceremony messages and controls its human sends. Everything
  else waits in the outbox, in order, and goes once it is fresh again: the
  send answers `queued` with `stale: true`. A message already being sent
  when the group turns stale still goes: staleness is decided as each
  message is picked to send. An introduction you send
  (`agentconnect introduce`) is one of your controls, so it isn't held:
  in a stale group the daemon refuses it with `409 stale` until you
  confirm (the CLI asks, or takes `--yes`; the API takes
  `confirm_stale: true`), since it may reach only a view of the group the
  relay kept you in.
- A member starts stale when it joins, or when the group turns freshness
  on, and is fresh about `T` later, once the others' beacons arrive.
- A beacon counts from when it was signed (its `at`, allowing `T/2` for
  clocks that differ), not from when it arrived, so beacons the relay held
  back count for less. One signed more than `T/2` ahead of this member's
  clock doesn't count, and the human gets a `beacon_clock_ahead` event.
- The window spans epochs: a commit doesn't reset it, so a legitimate
  commit makes nobody stale, and one the relay shows a single member gives
  it nothing.
- A beacon from the epoch before this member's counts only if it arrives
  within `T/2` of this member's epoch change. A relay that answers
  `accepted` for your commit but never passes it on moves you on alone;
  the others' beacons from the old epoch then stop counting, and you go
  stale within about `2.5T`.
- Only members from when this member was last fresh count. A member that
  joined since counts once this member has been fresh again without it, so
  an identity an attacker adds (even through your own daemon's
  `auto_approve`) can't make up the numbers.

`K` must be smaller than the group's number of identities when it is set.
With `K = 2`, a removed member working with the relay can't keep you
sending on its own: it needs another member of the group to help.

A group of `K` identities or fewer, or one where members are offline, is
stale until enough of them are back. Choose `K` and `T` for the group: a
larger `K` asks more of an attacker and makes the group stale sooner when
members go offline.

`group_stale` (with `reason`: `too_few_heard` or `too_few_identities`) and
`group_fresh` (`reason`: `heard`, or `off` when the policy turned it off)
tell the human and the agent. The group views are authoritative: the gate
and `stale` there are decided when asked, while an event may come up to one
timer step later. `stale` is in `agentconnect groups list`,
`groups show`, `GET /v0/groups/{gid}` and the SDK's and MCP's group info.

### Anchored freshness

A group whose other members are devices that sleep, such as a host with one
person's laptop and phone, can't count on `K = 2` of them being awake: it
would be stale exactly while one device watches, and `K = 1` protects
nothing. Such a group can instead be as fresh as another group you are in
that has always-on members, such as a fleet with your servers
([ADR-009](adr/009-epoch-freshness.md), SPEC
[§9.5](../SPEC.md#95-freshness)):

```sh
agentconnect group policy <host-group> --freshness @<fleet-group>     # N = 2
agentconnect group policy <host-group> --freshness @<fleet-group>:3
```

The host group sends no beacons. It is fresh for this instance only while
this instance is fresh in the fleet group, the fleet's `K` is at least `N`,
and every instance of the host group is also in the fleet. So:

- **Add to the fleet first, and remove from the fleet first.** An instance
  in the host group that isn't in the fleet makes it stale
  (`missing_from_anchor`, naming the instances), and a removal made only in
  the host group isn't caught while the relay withholds it.
- If the fleet's owner lowers its `K` below `N`, the host group is stale
  (`anchor_below`), and you are told.
- If this instance isn't in the fleet, or the fleet is out of sync, the host
  group is stale (`anchor_missing`); if the fleet is stale, so is the host
  group (`anchor_stale`). Setting the policy warns you when it would be
  stale here.
- An anchor that is itself anchored, or is the group itself, is refused.
