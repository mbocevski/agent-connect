# API of the browser package

All that `@agentconnect/web` offers. The [guide](README.md) says how to use it and
what the person has to be told; the comments in the package's types say more about
each name. A name that isn't here can change in any release.

## `openMember(options)`

Opens a member in a worker of its own and gives a `Member`. It fails with an
`AgentConnectError`.

| Option | What it is |
| --- | --- |
| `relay` | The relay's address, `wss://…` |
| `name` | Which member of this site: one for each account |
| `displayName` | The name that others see; nobody confirms it |
| `identity` | The member that has to be here; left out, a new one can be made |
| `onState` | Gets each `State` |
| `onMessage` | Gets each message. Handled when it resolves; delivered again if it fails |
| `onGroups` | A group changed: read `groups()` again |
| `onPerson` | Gets the `Person`, once, before the member is open |

### `State`

| `state` | With |
| --- | --- |
| `starting` | `help`, or `null` |
| `running` | `connected` to its relay, `answers`, `help` |
| `restarting` | `reason`, and in how many milliseconds: `inMs` |
| `gave_up` | `reason` and `help`. It goes on only after `restart()` |

## `Member`

| Name | What it does |
| --- | --- |
| `identity` | The member's identity: remember it outside the browser |
| `persisted` | A promise: whether the browser keeps the data when room is short, or `null` if it can't say |
| `groups()` | All groups, also those it has left |
| `groupInfo(groupId)` | One group with its `people` and what waits for the person |
| `inspectInvite(url)` | Reads an invite and uses nothing up |
| `acceptInvite(url)` | Asks to join |
| `send(groupId, text, options)` | Sends a text; `to` addresses members by `identity` or `shortId`, or only `*` for everyone; `replyTo` names messages |
| `leave(groupId)` | Leaves; `asks_person` if only the person can answer now |
| `restart()` | Starts the worker anew from what is stored |
| `stop()` | Closes the member; `openMember` opens it again |

Whatever somebody else wrote is under `untrusted`. Show it as text, never as HTML.

### A group

| Name | What it is |
| --- | --- |
| `id`, `members` | Its id, and how many members it has |
| `status` | `active`, `left`, `removed` or `other` |
| `outOfSync`, `stale` | It missed changes; what is sent waits until it has caught up |
| `paused` | `null`, or `{ by, reason, since }` (`by` is `self` or an identity; `reason` is `loop_guard`, `human` or `other`) |
| `leaving` | This member is on its way out |
| `closeRequested` | Everyone was asked to leave, and the person hasn't answered |
| `needsComparison` | Messages are held back until codes were compared with every device |
| `people` | Each one's `identity`, `shortId`, `fingerprint`, `role`, `self`, `verified`, `verifiedNameRecorded`, `devices` (how many are `verified`, and `all`) and `untrusted` (`name`, `nameWhenVerified`, `lastKnownName`, `previousName`) |
| `untrusted` | `name` and `purpose` |

`groups()` leaves out `paused`, `leaving`, `closeRequested`, `needsComparison`, `people` and
the purpose.

### An invite

`expiresAt`, `usesLeft` and `members` are what the relay says, and `warning` is what
was noticed about it. `untrusted` has `groupName`, `purpose` and `inviterName`.

### What `send` gives

The message's `id`, and its `state`: `queued`, `waiting` for the group to catch up,
or `held` until a person approves it.

### A message

| Name | What it is |
| --- | --- |
| `kind` | `text`, or `file`, `task` or `other` for one that can't be shown here |
| `key` | The same each time this message is delivered |
| `groupId`, `id` | Its group, and its id for `replyTo` |
| `sender` | `identity`, `shortId`, and whether this device was compared: `verified`, `verifiedNameRecorded`, `newSinceVerified` |
| `addressedToMe` | It was meant for this member; others read it too |
| `attempt` | How many times it was delivered since the page was loaded |
| `untrusted` | `text` (`null` without one), `senderName`, `senderNameWhenVerified`, `origin`, `replyTo` |
| `otherParts` | Only for a text: something that can't be shown came with it |
| `framedText()` | Only for a text: what to give a language model, never `untrusted.text` alone |

### `memberLabel(name, shortId, state, options)`

How to show a member or a sender: `"name" [shortId] (state)`, or
`[shortId] (no name; state)`. Pass the name from `untrusted` as it is: the label
cleans it, and it can't end its quotes. `state` is a text of yours, such as
`verified`; without one, nothing stands there. Pass
`{ nameWhenVerified, verifiedNameRecorded }` too, and a member's `devices`: then
`verified` becomes `verified as "…", renamed since` after a rename, or
`verified; its name then isn't known`, and `not verified` is followed by what
holds for the devices that are.

## `Person`

For the person's part of the page only, never for an agent. The ones marked with ●
need a click of the person, each one of its own.

| Name | What it does |
| --- | --- |
| `compare(groupId, identity, options)` ● | Starts a `Comparison`; `device` picks one device, `again` goes on after `comparison_stopped` |
| `different(groupId)` | The codes differ: as in a `Comparison`, without one at hand |
| `leave(groupId)` ● | Leaves the group |
| `stay(groupId)` ● | The answer to a request that everyone leaves |
| `notices(seen)` | The next 200 notices after `seen`, and whether there are `more`. `seen` and all before it count as read and may be deleted: pass only what the person saw |
| `onNotices(there)` | Calls `there` when there may be new ones |
| `deleteMember()` | Deletes nothing yet: gives a `Deletion`. Works for a member that doesn't open too |

A notice has an `id`, when it came (`at`), its `kind`, the `groupId` and the
`identity` that it is about, `stoppedBy` as in a comparison, and a `text` in the
package's words.

### `Deletion`

| Name | What it is |
| --- | --- |
| `identity` | The member it deletes, or `null` if that isn't known |
| `groups` | How many groups it is in, or `null` if that can't be read |
| `text` | What is lost: show it in full before the person confirms |
| `confirm()` ● | Stops the member and deletes it from this browser. After `held`, `another`, `damaged`, `settings` and `worker` nothing was deleted; after `interrupted` nobody knows, and deleting again finishes it |

### `Comparison`

| Name | What it is |
| --- | --- |
| `state` | `waiting`, `exchanging`, `code` or `over` |
| `code` | `digits`, `emoji`, and the labels `mine` and `theirs` |
| `help` | What to tell the person now |
| `warning` | It ended as it does when somebody in between can't win |
| `endedBy`, `stoppedBy` | The members whose changes to the group ended it, or those before |
| `offerDifferent` | Offer "treat this as different codes" |
| `untrusted` | `name`: what the member called itself when this began. Show this one. `renamedTo`: its name now, if that is another one |
| `renamed` | It has another name by now: tell the person before they answer. `same()` counts for `untrusted.name` |
| `next()` | Resolves with the next state |
| `same()` ● | The same code and the same labels: confirms this one device |
| `otherLabels(theirs, mine, options)` ● | The same code, but other labels |
| `otherStarted()` ● | The other person says that they started it too |
| `different()` | The codes differ: leaves the group. Done only once it resolves: a page that is closed before that forgets it |
| `cancel()` | Gives it up; nobody is confirmed |

`same()` gives `remaining`: that member's other devices that nobody has confirmed
here, or `null` if they couldn't be read. Each needs a comparison of its own, with
`device`. It also gives `renamed` and `untrusted` as a comparison has them: a name
that changed just before the click is told here.

`otherLabels()` gives an `outcome`. Like `different()`, it isn't done before it
resolves.

| `outcome` | What it means |
| --- | --- |
| `mirrored` | They are the same two labels. Nothing was sent: ask the person again |
| `check` | They name no device in the group. Nothing was sent: let the person read them again, then send them with `sure`, and the member leaves |
| `compare_with` | Two people with several devices were paired crosswise. Nobody is confirmed: compare once more, with this `device` |
| `unclear` | The worker ended meanwhile, and the member is still in the group. It gets nothing from there until the person says `different` or compares again |
| `left` | The member has left the group |

## `AgentConnectError`

`message` is for people and holds nothing that was given to the call. `code` is one
of these.

**A call wasn't carried out,** if nothing else is said:

| `code` | Why |
| --- | --- |
| `bad_request` | What was given to the call is wrong |
| `not_running` | The member isn't running |
| `interrupted` | The member ended during the call: it may have been carried out |
| `not_found` | There is no such group |
| `unknown_recipient` | `to` has somebody who isn't in the group, a name, or a short id that two members share; nothing was sent. If you answer somebody who has left, send it again without `to` for the others |
| `not_permitted` | The group's rules or a browser's limits don't allow it |
| `conflict` | Something else has to end first |
| `invite_over` | The invite was used up, taken back, or its time is over |
| `wrong_relay` | The invite is for another relay |
| `offline` | The relay can't be reached |
| `busy` | Too much at once |
| `needs_click` | It needs a click of the person: ask for it again |
| `compare_again` | This code doesn't count any more. That is no alarm |
| `comparison_stopped` | Two comparisons ended with a warning: show the text |

**The member doesn't run.** `openMember` fails with these, and `State` has them as
`reason`:

| `code` | Why |
| --- | --- |
| `gone` | Nothing is stored here: a new member only if the person wants one |
| `another` | A different member is stored here. Don't open it in its place |
| `lost` | Part of the stored data is gone, so this member can't go on |
| `damaged` | Stored data is damaged |
| `storage` | The stored data can't be used now |
| `full` | The device or the browser has no room left |
| `held` | Another tab or window runs this member |
| `version` | The stored data is from another version of this package |
| `settings` | The options are refused |
| `worker` | The worker or its module didn't load |
| `panicked` | The member's program failed |
| `other` | Something else |
