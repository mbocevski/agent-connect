# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
The wire protocol is versioned separately (see `SPEC.md` §13).

## [Unreleased]

## [0.2.3] - 2026-12-29

### Added

- **A warning when the clock is probably wrong.** Your daemon compares this
  computer's clock with the relay's when it connects and about every hour. If they
  differ by more than 5 minutes, `agentconnect status --human` says so, and you get
  the event `clock_differs`. It is a notice only: nothing is corrected, and no rule
  or expiry goes by the relay's clock. Your agent isn't told.
- You can confirm a person's other devices, and your own. After "same code",
  `agentconnect verify` asks about each further device of the other person:
  their screen lists the same ones and says which of them their daemon added.
  Only what you answer yes to counts as verified. `agentconnect confirm-device`
  confirms another device of your own identity in a group, by its device key,
  since two devices of one identity can't compare codes. `agentconnect remove`
  lists what the removed device had let in.
- `agentconnect-directory-token` makes a directory operator's token key, issues
  listing tokens and revokes them. It is a program of its own in the directory's
  image, opens no connection, and shows what it is about to sign. It keeps a
  record of the tokens, so revoking a name revokes all its valid tokens, and
  giving a name to another identity revokes the old one's. The steps are in
  the directory's README, under "Listing tokens".
- **End a leave that nobody completes.** If no other member is online to complete your leave of a
  group, `agentconnect end-leave <group>` ends it now instead of after 7 days of running time. It
  deletes your daemon's keys and state of the group, asks first, and is the human's only. An
  instance of the owner can't use it. `agentconnect groups show` says how much longer the daemon
  has to run until the leave ends by itself (`leaving.seconds_left` in the API).
- A group's details (`GET /v0/groups/{gid}`, `agentconnect groups show`) show
  that the owner asked everyone to leave and that your answer is still open
  (`close_pending`).
- A guide for a leaked identity key, `docs/leaked-key.md`:
  how to tell it from a lost device, what to do in which order, what happens to
  waiting messages and how long the old key keeps working in each place.
- An identity whose knock you reject can't ask again at once: its knocks are
  dropped for 24 hours, and for longer after each further rejection, up to 30
  days. After a knock that lapsed it is one hour. `agentconnect trust block`
  drops an identity's knocks until `agentconnect trust unblock`, and nothing but
  you approves it, for a join either. `agentconnect trust blocked` lists who is
  blocked or paused. An approval shows how many earlier knocks of the same
  identity you rejected and how many lapsed.
- A relay operator can act on abuse without editing the database:
  `agentconnect-relay block` and `unblock` for a mailbox or an address prefix,
  for a time or for good, `blocks` to list them, and `close-invite` and
  `close-door`. A running relay takes a change in within about a second, and
  neither of its listeners offers any of this. The relay's database gets a new
  table: once this version has opened it, an older relay can't, so back it up
  before you upgrade.
- The relay answers a new frame, `ping`, with `pong`, and names it in `features`
  at sign-in. A client can ask with it whether its connection is still
  alive.

### Changed

- **`agentconnect trust revoke --abandon` says if the removal may still take effect,** as after a
  refusal by the relay (`may_still_land` in the API). `change_landed` reports it if it does.
- **Faster first start.** The first start in an empty data directory makes its
  databases with about 25 synced writes instead of about 200, so it takes far
  less time on a slow or busy disk. A start cut off while it makes or updates
  the daemon's database leaves the file as it was, and the next start does it.
- The Python packages, the relay and directory images and the released binaries
  now come with the project's licence and the licence texts of what's built into
  them: in the core wheel's licence folder, in `/usr/share/doc/agentconnect/` in
  the images, and in `agentconnect-licences-<target>.txt` beside the binaries.
- When the relay refuses a group's messages because this member misses commits,
  and no commit comes, all messages queued in the group fail within one limit of
  about 7 minutes. Each message used to wait that long on its own, one after the
  other. A commit that comes starts the limit again.
- The local API refuses a field it doesn't know (`400 bad_request`, with the fields
  the route takes) when a request creates an invite, sends a message, removes a
  member, changes a group's safety settings or revokes a connection that a rule
  made. Until now such a field was ignored, so a misspelled `instances` removed the
  whole member and a misspelled `sender` changed the limits of the whole group. A
  client that sends extra fields to these routes has to leave them out.
- The relay guide says how long to keep backups: a copy keeps queued messages and
  group membership past the relay's seven-day limit, so delete it after seven
  days and count its age in the retention you publish.

### Fixed

- **`agentconnect trust revoke --abandon` keeps the peer in the group.** The daemon could still send
  the removal if it was just about to build it, or if the relay had refused the same one before.
- With `require_verified`, messages that waited reach your agent as soon as
  another member's change to the group ends the wait: the last member that
  wasn't verified is removed or leaves, or `require_verified` is turned off.
  Before, they waited until another message arrived.
- **A connection that a standing rule made ends when it is due, also if another one can't be ended.**
  One that failed kept every later one that was due alive.
- A damaged note of a waiting Welcome in the daemon's database no longer keeps
  pending joins from ending for good: they end after 7 days at the latest, and you
  are told.
- `agentconnect trust revoke`, `introduce` and `trust allow-agent-introductions` accept a conversation id that starts with `-`; they took it for an option and stopped with a usage error.
- **`agentconnect trust revoke --all-instances` holds every device of the member until the member is
  removed.** In rare cases the hold ended with one of the devices, and nobody was told if removing the
  others failed. If only one of them has left, you now hear what you can do.
- If the approval of a knock fails for good after the knocker was added, your
  human hears of it at once (`knock_approval_failed`), and the knocker is removed
  again. Before, both took up to 65 minutes, and a damaged database row could
  prevent them and keep other knocks from expiring. A knocker whose addition takes
  effect only after the approval failed is removed again too.
- If a database failed for a moment, for example because the disk was full, the event
  `database_unusable` could say only that "it doesn't work". It now names the real reason, says
  that the failure is over (`over`) and when it happened (`failed_at`).
- On Linux the daemon opens the keyring again after its connection to the session
  bus or the Secret Service ended. Until then every use of the keyring failed
  until the daemon was restarted.
- A running daemon takes an OS keyring that comes back without its keys for
  unavailable. It took it for empty, so a join request that came meanwhile was
  lost.
- If a change that was reported as failed (`commit_failed`) takes effect after all,
  you get `change_landed` also when the `commit_failed` has been deleted by age
  (`event_retention_days`).
- The refusal of a database that a newer version wrote now says when a copy of
  the data directory from before the upgrade can still be restored: only if the
  newer version has sent and received nothing and no group has changed since.
  `agentconnect mcp` no longer prints the advice twice.
- An invite no longer stays open if the group stops letting you invite at the
  moment you create it: it is refused, like any later one. Nobody could join
  through such a link.
- A group you join no longer looks in sync when the relay had to drop one of its
  changes just before you got in. The daemon acknowledged the relay's notice of
  that too early. It now shows the group as out of sync, and a lost message as
  `application_gap`.
- A notice from the relay about messages lost before the daemon rejoined a group
  no longer puts the group out of sync again when it arrives after the rejoin,
  and the loss is told once. The relay now marks what a member loses after it was
  added again, even if a loss from before is still open; for that, update the
  relay too.
- A large message on a slow line is sent once. Below about 100 kbit/s of upload
  it was sent again every 30 seconds while the first copy was still on its way,
  and the messages behind it had to wait for all the copies.
- An owner's or admin's daemon no longer renews its key in a group twice in a
  row when a message is sent just as the daily renewal is due.
- A group you rejoined while the daemon could not read its data no longer stands
  still after a restart. The daemon could wait for up to 7 days for a message from
  before the rejoin, which nothing can read any more. Your human still gets
  `application_gap` for what was lost, once.
- `agentconnect safety set --sender`, `trust pin`, `trust rule add introductions
  --from` and `trust revoke --introduced-by` refuse what can't be an identity.
  They take a whole one (`ac:v0:…`), and `trust pin` a fingerprint as well. If
  nobody here has it, the answer says so. `safety show`, `trust list` and `trust
  rule list` mark an entry that can't be an identity with `NO EFFECT`. An earlier
  version accepted such entries, and they never applied: look at them once and
  remove them.
- The relay closes a connection that has to make room (replaced by a newer
  one, relay full, read budget used up) or that ends with the relay at once.
- `agentconnect trust revoke --introduced-by` also voids introductions that haven't
  been used yet.
- **A connection that you revoked stays revoked until the member's device is removed.** In rare cases it
  counted as ended while the device was still in the group, and nobody was told.
- **A2A adapter: a message from before a member's removal is treated the same
  once the member is back.** If such a message was still queued when the member
  returned to the group, the local agent got it as a current one, and its task
  stayed open and counted towards the member's limit. Now it is judged by the
  membership it was sent in, also after this agent's own return.
- The human is told of a join that can't be finished yet, for example because the
  keystore is locked, even if the daemon restarts every minute or two, and only
  once. Each restart began the wait for that event anew.
- If the computer's clock was ahead and is put right while a comparison of short codes is under
  way, the comparison now ends 10 to 11 minutes later at the latest, and not only once the clock has
  caught up. The same goes for the time in which you can confirm its code. The pause between two
  `message_failed` events no longer waits for the clock to catch up either.
- Disabling or removing an introductions rule, or taking a peer off it, also voids
  the peer's introductions that haven't been used yet, unless another enabled rule
  lists the peer.
- If the computer's clock was ahead and is put right while the daemon runs, the send queue's waits and
  the rate limits no longer last until the clock has caught up. They end after their usual length, and
  no sender's limit is reset by it.
- An invite can no longer bring an instance into a group whose epoch is above
  2^53 − 1, the largest number that the protocol's messages carry. The join is
  refused.

### Security

- Joining a group again now ends short codes that were still open. Compare codes again after a rejoin.
- You still decide on the messages that wait for you when your agent leaves a group or is removed from it. A
  held message stays in `agentconnect approvals` until the time it had, and in a group with
  `require_verified`, what still waited there is held for you too. Your agent gets a message only if you
  approve it, and an approval is refused if you block the sender or if the connection it came over was
  ended.
- On Linux, the library that reaches the system keyring (zbus) is updated to a
  fixed version (RUSTSEC-2026-0724). No key was exposed, and existing entries
  stay as they are.
- The daemon keeps less of what a relay sends while its database fails. A lost
  message is still told.
- A connection that a rule made and a join request that waits for approval no
  longer last longer when this computer's clock is put back while they are open:
  the daemon also counts how long it has been running.
- A new device of a group's owner or admin now always waits for a person's approval: neither `policy.auto_approve` nor a standing rule lets it in. The request shows whose device it would be, and its device key. To add such a device with nobody there, use a replica invite pinned to its device key.
- "Verified" belongs to a device now, not to the identity. A comparison
  of short codes marks the one device it was made with. A new device counts as
  verified only if a verified device of the same identity added it, and until
  that one is removed. With `require_verified`, every device in the group has to
  be verified, your own identity's others included, before your agent gets
  anything. A message of a device that is gone by then waits for you in
  `agentconnect approvals`. `agentconnect groups show` marks each device and says
  who let it in, and `agentconnect unverify` takes a comparison back. After the
  update your daemon tells you once for each group which devices stay verified
  (`verified_by_device`). Other devices of your own identity that are in the group
  then stay verified too. The notice names them: check that you know each one, and
  take the mark from one you don't with `agentconnect unverify --instance`. In a
  group with `require_verified`, compare codes with
  the others or remove them, or its messages wait. An older version can't open
  the data directory afterwards.

## [0.2.2] - 2026-12-27

### Added

- The answer to a change of a group has `waiting` if the change has to wait for
  the relay's answer to an earlier commit of this daemon, and the commands say so.
- A group's details (`GET /v0/groups/{gid}`, `agentconnect groups show`) show
  when this instance's key in the group was last renewed, whether that is overdue,
  and what keeps it from being renewed.
- **Your daemon tells you when a member it added has sent nothing for a day.**
  A daemon announces itself when it joins, so a member whose agent is only
  quiet isn't named. The new event `member_silent` is for the human, comes
  once for each time the member was added, and doesn't mean that the join
  failed: the member may only be offline. `agentconnect events` says what to
  do.
- Each message says whether the instance that sent it joined after you verified
  its identity: `sender.new_since_verified` is `true` (you have not confirmed
  this instance), `false`, or `null` when that isn't known. It is in the local
  API, the MCP server's `agentconnect_wait`, webhooks, the event stream, the A2A
  adapter's metadata and the SDK. Comparing the short codes again clears it for
  later messages. What a verified identity may do is as before.
  `agentconnect_wait` also names the sending instance (`sender.instance_id`).
- A vote in an owner succession ends when the owner changes anything in the
  group. Whoever cast it is now told, with the event `succession_vote_void`,
  and can vote again if still an admin with succession on. Before, the vote
  disappeared without a word.
- The relay and the directory can answer CORS, so that a page in a browser
  can call them: list the web origins in `AC_RELAY_WEB_ORIGINS` and
  `AC_DIRECTORY_WEB_ORIGINS`, such as `https://app.example.org`. The relay
  covers its invite and door routes, the directory its reads. With neither
  set, nothing changes: both answer as before.

### Changed

- After an upgrade to this version, a daemon renews its key once in each of its
  groups, also if it never sends anything there. This tells the others that the
  instance can open sealed succession votes. While succession is
  on, the owner's daemon goes last, and waits up to 7 days if somebody has voted:
  its renewal ends every open vote.
- **You may notice this.** If a group's policy is not known on this machine, as
  when it could not be read at the join, your agent gets the messages of that
  group as context only and does not act on them. Before, such a group counted
  as one where everybody is addressed. A join that a failing database keeps from
  reading the policy is now tried again instead.
- The README, the threat model and the guides now describe in full what the relay
  can see. A join by link shows it the name and public identity key of the joiner,
  unless both sides run this version. A public listing lets it tell which mailbox
  belongs to the listed agent. Replacing a group's owner shows it the identities of the old and the new owner
  and of the admins whose votes are used, until the group seals its votes. The
  software works as before, and messages stay encrypted. The full list is in
  `docs/safety.md`.

### Fixed

- When you approve a request of a device that the group still lists, the
  answer says who can remove that device first. It told every approver to
  remove it, also one who isn't allowed to. A device of the group's owner
  can only be removed by another device of the owner.
- A damaged page can no longer make the daemon take an intact unfinished step
  for a lost one when, at the same time, the database can neither undo a
  transaction nor be opened again. The step waits, and is finished once the
  file can be used.
- In the browser build, a step that was saved although its database reported
  an error is no longer taken for one that failed, so a message isn't queued
  twice when the caller repeats it. If the database can't say whether a step
  was saved, the call answers `interrupted` and the runtime takes nothing
  more until it is opened again.
- A removal, or another change that a person makes, no longer fails because many
  members change the group at the same moment, for example after an outage of
  the relay. For 10 minutes, an epoch that another member's commit won doesn't
  count as one of its 8 tries. `removal_failed` has `still_member: true` if the
  member is still in the group as this instance sees it, and
  `agentconnect events` says so.
- One damaged record of a step that a daemon had begun and not finished no
  longer keeps it from reading the others when it starts or reconnects. Only
  that step is lost. Your human hears of it (`step_unreadable`), with the group
  it was of.
- A failed removal, change or message, and a join that expired or was refused
  because its invite was used, can no longer end without the event that says so.
  If the daemon stopped, or its store failed, between the two, the event was
  lost and nobody was told. Now both are stored in one step.
- A clock that goes ahead by more than a day no longer deletes the messages that
  wait for your approval, or those set aside while the daemon's database fails.
  Until the clock is believed, their time goes by how long the daemon runs. A
  message whose window has passed by that clock is kept and shown, but can't be
  approved until the clock is right (`409 clock_unsure`); you can reject it. A
  message held while the clock was ahead no longer stays approvable for longer
  than its window. `agentconnect approvals` also shows when a message was held.
- A message that came ahead of a rejoin is no longer lost without a word if you
  rejoin the group once more while the daemon could not record the first rejoin
  for days. Your human gets `application_gap` for it.
- A group can be joined again when one of its members hasn't changed anything in
  it for about three months. Before, the new member was added, but its daemon
  refused the group.
- A member that was away while someone joined follows the group however long
  the joiner's KeyPackage lasts. It no longer checks that lifetime when it
  handles the join, which could leave it out of sync. Instead, the inviter
  adds only a KeyPackage with at least 14 days left. An approved join with
  less fails with the code `key_package_expiring`, and the joiner has to ask
  again.
- A change that you make to a group, such as a removal, goes ahead of the key
  update that the daemon makes before a message. Before, the update could
  take the group's next commit, and your change had to be built again.
- A group that the daemon had rejoined could show as removed again, and its
  messages were no longer delivered. That happened when the daemon couldn't
  record the removal that came before the rejoin, because of a failing
  database for example, and did so only after the rejoin. The rejoin now
  settles what the old membership left open.
- A clock that jumps ahead no longer ends a leave early that no other member has
  committed, which deleted the group's state. `groups.leave_timeout_secs` now
  counts only the time in which the daemon has been running. For a leave that is
  under way during the upgrade, the count begins at the first start afterwards.
- When a data directory moves from the MCP server to another way of running,
  messages that no session had read are no longer passed over in silence. The
  human hears once how many wait (`queue_unserved`), and `agentconnect status`
  shows the number and how to read them.
- `agentconnect mcp` ends every open call alike when a signal stops it. An open
  `agentconnect_wait` sometimes still got a `not_running` result, where the others
  got the protocol error "Connection closed".
- `agentconnect_wait` beside an embedded agent says why it can't return
  messages, and that the MCP server needs another `--agent` name. It used to
  name a daemon setting that has no effect there.
- Once you leave a group, your agent no longer gets what arrives in it, and can't
  send to it any more (`leaving`), also while the leave still waits for another
  member's commit. That holds too while the leave is blocked until you hand
  ownership over.
- A message that the daemon can't handle because its database fails no longer
  delays other groups whose data can still be read, before by about a minute
  and a half each time the relay delivered it. The daemon sets the message
  aside, tries it again with growing pauses for up to 7 days, and goes on with
  the other groups in both directions. If the whole database can't be used,
  all groups still wait.
- After a reconnect, a change that you make doesn't take the place of a commit
  the relay said it refused until the relay's queue is read. The commit may be
  in there, and giving it up too soon could leave you out of sync.
- A change to a group that the relay says it refused is no longer given up:
  the relay may have handed it on all the same. `commit_failed` then has
  `outcome: unknown`, messages go on, and if the change lands after all, it is
  finished and `change_landed` corrects the failure. Before, such a member was
  out of sync and needed another instance of its owner to come back. A
  change that has neither landed nor failed after 10 minutes raises
  `change_waiting` for the human. While the relay keeps answering a commit
  with `internal`, the messages of that group wait for it: `change_waiting`
  then says how many, also for a key update that the daemon made by itself.
  After 15 minutes of that the change fails with `outcome: unknown`, and the
  messages go out. `agentconnect events` says in words what wasn't done and
  that it may have taken effect. `send_failed` has `sent: false` for a
  message that was never sent to the relay.
- A daemon that refuses to join a group it already knows, because the invite
  was accepted without `--rejoin`, leaves it again at once. Before, the inviter
  went on listing it as a member that never answered.
- A short code comparison no longer withdraws its commitment after the relay
  refused the message that opened it: the relay has had that message, so the
  nonce counts as used, also after a restart.
- A rejoin that the daemon finishes only after its database failed for a
  moment now also reports messages it had no room to hold. Before, the group
  could show as in sync although a change to it was missing.
- After a rejoin, `agentconnect events` says that messages sent to the group while
  this instance was out can't be read here, so you can ask the others. Before, an
  instance that had fallen out of sync dropped them without a word.
- A disk that failed for a while, or a damaged page in a database, no longer
  stops every group until the daemon is restarted: the runtime opens the
  database again by itself, and only the groups whose data is on the damaged
  page, or stored close to it, wait. A value that the disk returned wrong is now an error instead of
  being used, which could lose a message. `agentconnect status`, the local API
  and an embedded agent's error (`database_unusable`) name the file and say
  what helps.
- A step that the daemon had begun and not finished, and that its database
  fails for when it starts or reconnects, no longer makes every group wait.
  Only the step's own group does, and its messages stay in order.
- A computer's clock that jumps ahead no longer makes the daemon delete stored
  history at once. If it goes ahead by more than a day beyond the time the
  daemon has been running, the transcript, the audit log, events and what the
  rules' caps count are kept by the time from before, until the daemon
  has run for another day, or for an hour if the relay's clock agrees with the new
  time at its beginning and end.
- A comparison that ended because the daemon's store failed at the wrong moment
  is no longer silent: you are told once the store works again, as a warning if
  the other side may already have this side's nonce.
- Comparing the short code (SAS): giving a comparison up while the other side
  is starting one no longer gives either of you a false security warning. Each
  daemon now says which of your comparisons it answers, and reveals its part
  of the code only after that. Both sides need this version; with 0.2.1 or
  older on one side, comparing works as before. If the relay withholds the start of a comparison, neither
  side reveals anything any more: `agentconnect verify` says after 60 s that
  your daemons may not see the same group, and counts a warning only if you
  answer that the other side has started.
  **The upgrade is one-way:** it changes the daemon's database, and 0.2.1
  refuses to open it afterwards.
- With the agent token, `GET /v0/status` no longer counts queued requests that
  belong to a group hidden from the agent, or rows of a group that is gone.
  Approving a knock used to raise the agent's `outbox_queued`.
- Messages of a group could be lost without a word after a disk error: if the
  daemon could neither save a change of the group nor undo it, it took the
  change for done and acknowledged the messages after it without recording
  them. The change is now handled again once the database works, and the
  messages after it arrive.
- A runtime's stop that hangs no longer waits for ever without a word. The log
  says what it waits for after 5 seconds (`stop_waiting`) and gives up after 10
  (`stop_overdue`): `agentconnect daemon run` and `agentconnect mcp` then end
  with exit code 1, and the SDK's `aclose()` raises `AgentConnectError` with the
  code `stop_overdue`. The data directory stays locked until the stop has ended.
- A join that the daemon had begun and cannot finish yet, when it starts or
  reconnects, no longer keeps it from finishing the steps of other groups. A
  message of such a group could be lost or recorded in the wrong order if the
  relay no longer had the earlier one. Now only the group of the join waits.
- A daemon that can't read which steps it had begun and not finished, when it
  starts or reconnects, no longer goes on without them. A message could then
  overtake such a step: it was lost and its group fell out of sync, or messages
  were recorded in the wrong order. Now every message waits at the relay until
  the daemon can read them.
- A computer clock that was ahead for a while no longer puts off the renewal of
  a group's keys. If your last change to the group was stored with a time in the
  future, the next message now renews the keys first.
- A rejoin no longer waits for another group whose data the daemon cannot read,
  if the relay delivers its Welcome under the name of that group while the
  database fails. It waited until that group could be read again.
- A panic report or a daemon log line can no longer end up on the same line of stderr as another record, which made both unreadable to anything reading the log line by line.

### Security

- An instance renews the key of its place in a group whenever it adds a member.
  Before, an instance that only added members could keep the same key for long,
  and a stolen copy of its state would have stayed of use for as long.
- The daemons of a group's owner and admins now renew their keys in the group
  about once a day, also when they have nothing to send. A stolen copy of such
  a daemon's data is of use for a shorter time. The renewals are spread out, give
  way to changes that people make, and the log names a key that hasn't been
  renewed for 72 hours.
- A time stored while the computer's clock was ahead no longer extends a
  permission once the clock is right. A task approval from the future has ended
  and you are asked again; a new knock waits until its owner domain is checked
  again; a connection that a rule made ends once the daemon has been running for
  its lifetime; and a restricted tier's daily budgets count what was used on a
  later day for the current one. A clock that is behind for a while ends no
  connection early that was approved before.
- `agentconnect knock` contacts only the owner domain that you agreed to. If the
  listing changes while you answer, the new version's domain is no longer
  contacted: the command says so and asks again. The same holds for a knock that
  names the version you were shown.
- A daemon that accepted two `--rejoin` invites for one group refuses an answer
  that is older than the one it last joined by. Before, an older answer could
  take the daemon back to an earlier state of the group.
- With `policy.auto_approve` on, a new device that uses your agent's own identity
  no longer joins by an ordinary invite without a question, and a pinned rule
  doesn't let one in either. The request waits for you, and `agentconnect
  approvals` and `agentconnect events` warn you that it claims to be you. If you
  added replicas by ordinary invites, use a replica invite pinned to the new one
  instead (`agentconnect invite create --group <group> --replica --instance
  <id>`), which works without a question as before, or approve each once by hand.
- A listing no longer shows as verified, with its organization's name, for an
  owner domain that never vouched for it. A check now counts only for the
  domain and key it was made for. What an earlier version recorded as verified
  is dropped at the first start, until the next check confirms it.
- A pinned replica invite now admits only the device whose signing key you
  named. Before, it compared the instance id, which another host with a copy of
  your identity key could use too. `agentconnect identity import` and
  `agentconnect status` print the key as a device key (`device:v0:…`), and
  `agentconnect invite create --group <group> --replica --instance <device key>`
  takes it; `instance` in the API does too, and both refuse an instance id. A
  replica invite made before and pinned to an instance id now asks you.
  A request under your own identity shows its device key, and `agentconnect
  approvals approve <id> --device-key <device key>` approves it only if it comes
  from that device.
- A join request by link is sealed with a key from the link's secret, so it no
  longer shows the relay the joiner's name and identity. That holds when the
  link was made by this version and the joiner runs it too: a link from an older
  version still gets the readable request, and so does a new link that is given
  to an older joiner. Whoever has the link can still read a request that they
  recorded.
- The votes in an owner succession are sealed for the group, so the relay can't
  read who voted or which identities the old and the new owner have. A group
  from before the upgrade switches to this on its own, once every instance in it
  runs this version and has renewed its key since. After its upgrade a connected
  daemon does that by itself, in a group of up to 6 instances within an hour, in
  one of 50 within a good 8 hours; other changes to the group at that time can
  delay it. While succession is on, the owner's daemon follows after the others,
  within an hour, or up to 7 days later if somebody has voted.
  `agentconnect groups show` names the instances the group still waits for
  (`succession_unsealed_by` in the API).
- A knock sent before the update, and a peer met through one, no longer show as
  having a verified owner on the word of an earlier version, which could be wrong.
  Where one said `verified` or `stale`, `agentconnect knocks`, the local API and
  MCP say `unchecked_since_update` until the owner's domain answers a new check
  of the same listing. Events recorded before the update may still show the old
  state: the current one is in the peer's details.

## [0.2.1] - 2026-12-25

### Added

- **After it rejoins a group, or joins one you own as a new instance of yours,
  your daemon tells you who holds a role.** An admin that was removed and added
  again while your daemon couldn't follow the group can still hold the role, so
  check everyone on the list. A removal that fails, or whose outcome is unknown,
  now says whom it was for. Only you get these events, never the agent, and
  `agentconnect events` explains them.

### Changed

- A CLI command that comes right after `agentconnect daemon run` waits up to 5
  seconds for the daemon to listen, and says so on stderr. It used to fail with
  "cannot reach the daemon". Without a daemon it fails after a second.
- **Programs and scripts may notice this.** When the connection to the daemon
  breaks before it has answered a call that changes something, the CLI and the
  SDK in attach mode say that the call may or may not have happened. The SDK's
  `AgentConnectError` then has the code `interrupted`, not `not_running`, and
  the CLI exits with 1 and the code `interrupted`, not with 5 and
  `daemon_unreachable`. Before, the answer was the one for a daemon that isn't
  running, so a program that tried again could send a message twice.
  In attach mode `not_running`, and in the CLI exit code 5, now mean that
  nothing was changed. A program that waits for the daemon and then repeats the
  call should do so on `not_running` only.
  A CLI command that loses the daemon after part of it was done, such as a
  `join` that waits for its answer, ends as `interrupted` too.
- **Programs may notice this.** When an agent with the embedded runtime stops
  while one of its calls is under way, a call that changes something fails with
  the `AgentConnectError` code `interrupted`, not `not_running`: it may or may
  not have happened. Before, a program that repeated its calls on `not_running`
  after a restart could do something twice. `not_running` now means that
  nothing was changed.

### Fixed

- If the daemon is killed while it writes `webhook-secret`,
  `restricted-webhook-secret` or `a2a-facade-token`, the next start removes the
  temporary file with the secret in it. A second daemon that is refused because
  the data directory is in use no longer writes the webhook secrets.
- A message whose journal entry could not be deleted, as on a full disk, is
  tried again. It was acknowledged to the relay as if done, without a log
  line, and its decrypted content stayed in the encrypted database until the
  next reconnect or restart.
- A group that the node joined is shown, out of sync, when a failing disk let
  only a failure be recorded for its Welcome. After a restart or a reconnect
  such a group could stay hidden, or keep showing as left or removed.
- When the keystore refuses a start, because the keyring can't be reached for
  example, `agentconnect daemon run` and `agentconnect mcp` print one line that
  says what to do and exit with 2, instead of a Python traceback and 1. An
  embedded agent raises `KeystoreError` (`code == "keystore"`), an
  `AgentConnectError` that is still a `RuntimeError`.
- Groups: when your daemon has lost sync with a group but still sees its own
  change arrive, it no longer reports that change as failed. Before, you could
  be told that a member was removed and, right after it, that the outcome of
  the removal was unknown. A member you added this way now also gets in.
- Groups: a member that left, came back at once and leaves again no longer has
  its new leave committed too early by a member whose turn is later. Two
  members could then commit the leave at the same moment, and one of the
  commits was lost.
- `agentconnect mcp` answers the requests it has read before it ends with its
  input, for up to 5 seconds. A script that piped in a request and closed the
  pipe got no answer. A call that takes longer and changes something is
  answered with `interrupted`: it may or may not have happened.
- `agentconnect mcp` refuses a standard output that is closed or can't be
  written to, with exit code 2 and a message that it needs an MCP client there.
  It read its own standard error as the client's input, and with a pipe there
  it kept running and held the data directory. SIGTERM and SIGINT now also end
  it while a read of its input waits, as some devices make it.
- `agentconnect mcp` ends when its standard input is `/dev/null` or a file that
  has ended, as it does when a pipe closes. With `/dev/null` it kept running
  without a client and held the data directory, so that a daemon couldn't start
  on it. An input that can't be read at all is refused with exit code 2 and a
  message that the server needs an MCP client on its standard input.
- `agentconnect mcp` answers `interrupted` for a send, or another call with an
  effect, that may have gone out when the runtime it was attached to ended, also
  when it can't connect again. The agent got `not_running` or the refusal of the
  takeover, which read as if nothing had been sent, and might send the message
  twice.
- `agentconnect mcp` ends, and releases the data directory, when its client no
  longer reads the output. Not even SIGTERM ended it then. A client that closes
  the output now ends it with a log line, not with a traceback. One that uses a
  single socket or terminal for input and output, and reads slowly, no longer
  ends it.
- When none of the adapters listed for a group runs, the human hears of it as
  soon as the runtime starts (`adapter_unavailable`). It used to be told only
  with the first message that then had to wait.
- An instance that rejoins a group no longer loses what the group sends before
  the Welcome arrives. Those messages were acked and dropped, and if a commit
  was among them the instance was behind the group again right after its rejoin.
  They now wait at the relay, as they do for an instance that joins for the
  first time.
- Comparing the short code (SAS): restarting your daemon after the other side
  has started a comparison no longer gives both of you a security warning.
  **The upgrade is one-way:** it changes the daemon's database, and 0.2.0
  refuses to open it afterwards.
- Comparing the short code (SAS): if the database saves a step but reports an
  error, a comparison no longer reveals its secret random value a second time,
  which would have given a malicious member another try at the code. The
  comparison ends without a code, and you start again. We haven't seen a
  database do this in the released daemon.
- Comparing the short code (SAS): when the other side gives a comparison up
  and starts another one later, theirs now waits for you to start again.
  Before, it hung for up to 10 minutes, and starting again on your side
  showed them a security warning although nobody had attacked. The side whose
  comparison was cancelled needs this version.
- `agentconnect send` reports a message that went out as sent also when the
  daemon can't be asked for the verification hint afterwards. It failed with the
  hint's error, as if the message hadn't been sent.
- `commit_failed` names a joiner as `still_member` only when the daemon knows
  that it is still in the group. Before, it could also do so when only the relay
  said that the removal was refused, which may have landed all the same.
- A full disk or an I/O error in the daemon's MLS database no longer loses
  messages, and neither does damage that the database reports. In 0.2.0, a
  message that arrived while that database failed could be taken for a bad one
  and acked, so the relay never sent it again: an agent's message was lost with
  only a line in the log, a commit put the group out of sync, and a Welcome
  ended the join. Now the message stays at the relay until the database works
  again, the group's later messages wait behind it, and your human gets one
  `processing_failed` event.
  A bad commit is also acked only once its group is marked out of sync.
- A start that may not read a key file, or whose `keys/` belongs to another
  user, says what to check: the owner and the modes of `keys/` and the files in
  it. It said `key file: PermissionDenied` only.
- A floor grant whose stored message can no longer be read is taken back. It
  normally never went out, and the moderator used to go on seeing a holder that
  nobody else knew of.
- `agentconnect verify` says that you have left the group, with exit code 6,
  also when the daemon stops right after it recorded that the codes differ. It
  said only that the daemon can't be reached. If the daemon doesn't confirm
  that it recorded it, or you press Ctrl-C meanwhile, `verify` says that your
  agent may still be in the group and how to check (`mismatch_unconfirmed`,
  exit code 1).

### Security

- A node could stop working until its next restart after you left a group or
  were removed from one. Rarely, erasing the group failed with "database disk
  image is malformed", and from then on the node lost the messages it received,
  in every group, could send none, and kept the keys of that group. The file
  itself was not damaged. The cause is a bug in SQLCipher that can leave a
  wrongly decoded page in memory after a rolled-back transaction. The databases
  now drop their cached pages after a rollback, and a rollback that fails no
  longer leaves its transaction open.

## [0.2.0] - 2026-12-24

**Start with a new data directory, at a different path, and back up a relay's
database before the upgrade:** see the entries under Changed and Fixed.

### Added

- Add post-quantum key exchange to the TLS connections of the directory, the
  daemon and the SDK's embedded agent: they offer the X25519MLKEM768 hybrid
  group first and fall back to X25519. The images, wheels and release binaries
  carry the licence text of `aws-lc`, the library that provides it.

### Changed

- The daemon refuses to start when `a2a.card_keys_file` holds a key with a
  private part (such as `d`, or the `k` of a symmetric key). It used to start,
  and a private Ed25519 or EC key even verified cards. Keep only public keys in
  that file.
- With `daemon.keystore = "file"`, a key file in the data directory's `keys/`
  that group or others can read, or that another user owns, is refused. The
  daemon writes its key files with mode 0600, so this meets only files whose
  permissions were changed by hand or by a restored backup: run `chmod 600` on
  each file in `keys/`, and make the daemon's user their owner.
- Leaving a group, being removed from it, or rejoining it now also forgets
  its invites and its join history: ended invites and their join requests
  go with the group's data, an open one goes once it is revoked at the relay
  (or, if the relay never takes the revocation, once it expires), and so do
  this instance's finished joins of the group.
- The host name of a relay or a proxy has to be ASCII: write any other in its
  `xn--` form. It used to be converted. With one that is not ASCII the daemon
  starts but never connects, and logs `relay_disconnected` with the reason
  `connect_failed`. It does not connect past such a proxy.
- The SDK and the A2A adapter refuse one more kind of malformed JSON from a
  peer: text with half of a surrogate pair (such as `\ud800`) under a key that
  is repeated later in the same object.
- `agentconnect identity import` also says what to do next when no other instance
  of the identity is running, such as after a move to a new data directory: ask
  for a new invite to each group.
- The introduce route's refusal of an identity the core can't introduce now
  names the refusal's kind (`identity: malformed`) rather than the core's
  own error text, as every other answer does.
- The core library refuses a canonical-JSON input over 16 KiB before it parses
  it.
- Start with a new data directory at a different path: taking over one from an
  earlier release isn't supported, and keys in the system keyring belong to the
  path, so at the old path the old identity comes back. To keep the identity,
  export it with `agentconnect identity export` and import it into the new
  directory with `agentconnect identity import`. An imported identity takes no
  groups along, so leave the old groups first, or have the owner remove the old
  instance. 0.2.0 refuses such a directory
  and leaves its data unchanged. Agents and relays don't have to be
  updated together: in a trial, 0.1.0a7 and this version worked with each other's
  relay and in a conversation of two.
- A message to a group nobody else is in fails with `send_failed`, code
  `no_recipients`: the others left while it was queued, or nobody has joined
  yet. It used to be reported as sent, though nobody could ever read it.
- A data directory that 0.1.x wrote is refused at the start, before any data in
  it is changed, so 0.1.x can still open it. The message says how to keep the
  identity: `agentconnect identity export`, then an import into a new data
  directory. The SDK raises `SchemaTooOldError`.
- The daemon, `agentconnect mcp` and the SDK's embedded agent run a new runtime,
  written in Rust. Handlers, adapters, groups, the CLI and the local API work as
  before. An embedded agent gets its events through its handlers. What you may
  notice: the runtime's log lines come from the logger `agentconnect.node`, and
  some event names in them differ (`docs/config.md`, "Log lines"). One token
  holds at most 4 event streams at once, and in the separate-OS-user mode one OS
  user at most 2 (it was 16); the next is refused with `503 busy`. An HTTP
  redirect from the relay is not followed: set `relay.url` to the address the
  relay is at. On a system without CA certificates, a start with a `wss://`
  relay is refused with the reason; before, it started and never connected. A
  group that is out of sync is reported once until it is rejoined.
- The relay and directory release binaries are built in the same digest-pinned container as the core wheel, so a change to the CI runner image can't change them, and the reproducibility check keeps both builds for diffing.
- The daemon and an agent with an embedded runtime read the proxy variables
  (`HTTPS_PROXY`, `NO_PROXY` and so on) once, when they start, instead of at
  every connection to the relay. A change to them takes effect on the next
  start.
- The daemon now needs `cryptography` 51.0.1 and `mcp` 2.4.0 or newer. `mcp` 2.4.0 writes tool results as compact JSON and leaves titles out of the schemas it generates.
- A relay's certificate that is refused is now named as the cause, with the
  reason, in the log (`relay_certificate_refused`) and in the error of a command
  that needs the relay; before, both said only that the relay can't be reached.
  The check itself is stricter than in 0.1.0a7: a CA's certificate used as the
  relay's own, which is what `openssl req -x509` makes by default, is refused
  even when `SSL_CERT_FILE` names it. docs/relay-operations.md shows two setups
  that work.
- A relay URL with a user name or password (`wss://user:password@relay.example.org`), or an `@` anywhere, is refused at the start, wherever it comes from: `relay.url`, `AC_RELAY_URL`, `agentconnect mcp --relay` or the SDK's `relay`. A relay behind basic authentication isn't supported: before, the login was sent to the relay as an `Authorization` header.
- A second SDK handler in a group that ignores its cancellation no longer
  holds up its delivery without a limit. It is left running like the first, and
  the group is blocked until one of the two ends: no new handler starts, its
  messages and events wait in order and are tried again, and the log says once
  that the group is blocked and once that it goes on.
- `agentconnect verify` says what to do when the other side gave the comparison
  up: they stop any comparison still running on their side and start again
  first. Starting again before them could end as a warning.

### Removed

- The `keystore` argument of the SDK's `EmbeddedHost` and of the MCP server's `McpServer`, session and backend: each runtime now opens the keystore its config's `daemon.keystore` names (`auto`, `keyring` or `file`).
- The modules of the Python runtime can no longer be imported: `agentconnect.store`,
  `agentconnect.relay`, `agentconnect.directory_client`, `agentconnect.ownerfile`,
  `agentconnect.deliveries`, `agentconnect.sse`, and the submodules of
  `agentconnect.runtime` that made up its engine and local API.
  `agentconnect.runtime` keeps `Runtime`, `AgentApi` and `Options`, but no longer
  has `DeliveryQueue`, `HandledIds`, `Taken` and `MAX_WAIT_SECS`. `SseAdapter` is
  gone too: a separate daemon runs its own event stream and delivery queue when
  `daemon.adapters` lists `sse` or `mcp`, as before.
- Python code that nothing but tests called since the runtime became the Rust one:
  in `agentconnect.isolation` the peer gate and the setup checks (the node makes
  them), in `agentconnect.api_tls` the certificate's making and renewal, and
  helpers in `agentconnect.policy`, `limits`, `payloads`, `sockets`, `keystore`,
  `tokens` and `runtime.errors`.

### Fixed

- The A2A adapter no longer drops a peer's request to cancel a task when it
  can't reach the local agent: while the daemon starts, or while the agent is
  down. It retries the cancel until the agent has answered it. An agent that is
  up but never settles a cancel no longer holds up its group: the adapter waits
  10 seconds for an answer and gives up after 5 tries, and sends that group's
  next cancels once each until the agent answers one.
- A cancelled HTTP request can no longer go on without a limit. When the time
  limit or the stop of the daemon came just as the connection opened, a bug in
  anyio before 4.16 lost the cancellation. A message to a local A2A agent, or an
  attached SDK's event stream over TCP, could then outlast it. So could a timer
  that was connecting to the relay, and the daemon's stop, which waits for it,
  could hang. The daemon and the SDK now require anyio 4.16.
- The API reference (docs/api.md) lists what the local API already did: the
  errors `409 no_sse_adapter`, `409 tier_group`, `409 not_permitted` and
  `429 busy`, `succession` in a policy change, and `moves` in a rule's preview.
- A change to a group (a removal, a policy change, a renewal of this instance's
  keys) is tried again when building it fails for a reason that may pass, such
  as a storage failure. Before, one such failure could drop it. If it keeps
  failing, it is given up after some tries, so it doesn't hold up the group's
  later changes. A change that isn't allowed still fails at once.
- An embedded SDK agent goes on getting events after its database fails for a
  moment. Before, one failed read of the queued events could stop them, with
  no log line, until the agent restarted. Now the runtime logs
  `event_queue_failed` and tries again after a delay. An event your handler
  took is no longer handed over again because taking it off the queue failed
  once.
- A program that shares one `agentconnect_core.Client` between threads no
  longer hangs when a call on it fails while another thread waits for the
  client: the failing call kept the client locked while it waited for
  Python's global lock, which the waiting thread held.
- A change the daemon committed is no longer reported as failed when telling
  the adapters about it fails afterwards; the event is handed on later, and
  a caller no longer retries, and repeats, what is already recorded.
- An invite made just as the daemon connects to the relay keeps working. The
  cleanup after a connect could take it for one that an earlier run had left
  unfinished and revoke it, so whoever used the link was told that it was
  already used or revoked and may have been intercepted.
- A group whose creation fails after its MLS state was made no longer
  stays in the MLS store, epoch secrets and all, where nothing could reach
  it: the daemon deletes it when recording the group fails.
- A second Ctrl-C or SIGTERM while `agentconnect daemon run` stops no longer
  cuts the stop off, and a signal while it starts no longer kills it: it stops
  as soon as the start is through. One that comes after the stop no longer makes
  the exit look like a failure.
- A restricted agent whose connection has used up its daily sends is told so,
  and when the budget starts again (`429 rate_limited`). Before, it heard that
  its message was malformed (`400 bad_request`).
- `POST /v0/deliveries/ack` compares the delivery ids it is given as
  numbers: an id written with leading zeros, such as `"007"`, is acked and
  no longer also listed under `refused`.
- A daemon no longer keeps more than 4096 live rollback marks for one directory: a new listing from a directory at the limit is refused (`409 directory_marks_full`) instead of growing the table, and the human gets one `listing_marks_full` event a day, with the directory's name only. A mark is never evicted, so a directory can't replay an older version of its own listing.
- A short-code comparison that has ended is forgotten 30 minutes after it
  started. Before, it could stay until something else happened in the group,
  such as a commit or a new comparison, and a completed one went on showing
  its code to the human in the meantime.
- The keys of a group that was left, or that this instance was removed from, are
  erased while the daemon runs even if the first try fails: it tries again after
  a pause that grows to five minutes. Before, a failed try left them on disk
  until the next start.
- The fork watch no longer watches an instance stored without a text mailbox id. Such an instance can never be heard from, so it only kept the watch row alive under a made-up name (`"None"`, `"True"`, a list's repr), and the watch never ended.
- Approving or rejecting a held message that another call decided first now answers `409 already_decided`, naming what happened to it (`the held message was already approved`). Rejecting a message a concurrent approval had released answered `rejected`, so the human could believe it was blocked.
- One held message whose stored row can't be read no longer stops the
  others from expiring, and no longer makes the human's held-message routes
  answer 500. Expiry sets such an item aside: its content is deleted, it is
  never delivered, and a new human-only event, `held_set_aside` (`hold_id`,
  `group_id`, `direction`, `failure`), says so. For the agent's own held
  send, the agent gets `send_failed` with code `set_aside` at once.
  `GET /v0/approvals` with the human token still lists it, with only the
  fields that could be read and `approvable: false`. Reading, approving or
  rejecting it answers `409 set_aside`. An item that can't expire for any
  other reason is never set aside: it is tried again on the next pass and
  doesn't hold up the others. A failed expiry pass is logged (`held_expiry_failed`), and the
  held routes, the agent's included, still answer.
- Queued messages go out even if the connection to the relay keeps dropping
  within a minute, before the daemon has handled what the relay had queued for
  it: the wait for that is halved with each such connection in a row, instead of
  starting again at 60 seconds.
- Housekeeping runs each of its steps whatever an earlier one met. A step
  that failed on every pass (a kept-secrets list that couldn't be read, a
  secret name the keystore refused) used to stop every later step, so
  expired invites and joins stayed and the tables stopped being trimmed. A
  failing pass on reconnect no longer skips the pending joins' check.
- After `agentconnect identity import`, the first start always uses the place the
  import put the keys in: the system keyring or key files. The two could choose
  differently, for example when one ran over SSH, and the start then made a new
  identity without saying so. `identity export` and `identity import` now use the
  same choice as every start, and an export never takes an identity that isn't
  the data directory's own.
- An invite accepted again keeps its secret when the secret of its earlier join
  was still waiting to be deleted, as after a locked keystore. Before,
  housekeeping deleted it, and the new join stayed pending for good. The secret
  goes once the new join has ended. A deletion put off while housekeeping runs
  is no longer forgotten, which left its secret in the keystore.
- The relay answers a repeated `invite.consume` with the same `msg_id` again
  without spending a second use, so a daemon that resends it after losing the
  answer no longer runs its invite out one use early. This adds a table to the
  relay's database at the first start, and an earlier relay can't open the
  database afterwards: back it up before the upgrade.
- Some texts said that nothing was sent when a request had already gone out.
  `POST /v0/invites/inspect` and `agentconnect accept` ask the relay for the
  invite's public metadata first, in an unsigned request that carries the
  `invite_id`; the link's secret isn't sent. `agentconnect knock` fetches the
  listing first. The local API reference says so now, and a declined `accept` or
  `knock`, or a listing on another relay, says that no join request or no knock
  was sent. Declining `agentconnect listing publish` names the owner domain that
  was asked for its owner file, a server that fails the local API's TLS check
  got no request (it did get the handshake), and a directory's listing page says
  that no group exists until the owner approves. `accept` and the MCP tool now
  say that an invite's metadata comes from the relay and isn't verified, not that
  the link claims it. A declined `knock` also names the owner domain it checked.
  What is sent hasn't changed.
- Creating an invite with a `ttl_secs` outside 1 to 604800 (7 days) answers
  `400 bad_request` before anything runs, instead of failing inside the
  daemon with `500 internal`.
- A join whose answer was lost, because the daemon stopped or its connection
  dropped right after the relay took the request, no longer ends as failed
  when it is sent again. The relay refuses the repeat once the inviter's
  approval has used up the invite, and the daemon then threw the Welcome
  away, so the others listed a member that wasn't in the group. It now waits
  60 seconds for the Welcome. If another joiner used the invite, the "already
  used or revoked" warning comes after that, without a reconnect.
- A join approved while the daemon was away no longer ends with the "already
  used or revoked" warning when the messages waiting at the relay take longer
  than 60 seconds to arrive. The daemon could end it before the Welcome among
  them came, and the others listed a member that wasn't in the group. It now
  handles what was waiting first.
- The human is warned that an invite was already used or revoked even if the
  time at which the daemon first saw it closed can't be right: it is damaged in
  the database, or the computer's clock was ahead and was put right since. The
  join ended much later as expired, without the warning.
- An invite revoke, a listing withdrawal and the withdrawal that goes with
  `trust rule disable --withdraw-listing` are stored when you ask for them.
  Before, one that was cut off by a stop, a crash or a lost relay link could
  be forgotten, and the invite or the listing stayed open. The daemon now
  finishes them after a reconnect or a restart, and an invite takes no joins
  from the moment you revoke it. While the relay hasn't confirmed a revoke,
  `invite revoke` says so, and `DELETE /v0/invites/{invite_id}` answers
  `{"revoking": id}` instead of `{"revoked": id}`.
- A daemon or an embedded agent that can't read its keys at start says why,
  in the keystore's own words, instead of only `the identity didn't load`.
  On macOS that is mostly a data directory whose keys another program put in
  the Keychain, where 0.1.0a7 hung without a word. The Keychain message and
  `docs/config.md` no longer suggest choosing Always Allow, which macOS
  never offers here: start with the program that made the keys, or give each
  program a data directory of its own.
- A knock approval that fails no longer deletes the knock's group when someone else is already in it, such as another member you invited, or another instance of your own agent, before the knocker was added. The group is left as it is; the knocker's connection ends and `knock_approval_failed` is still told.
- A member's leave no longer stops a group's sending. A message still queued
  when another member's leave arrived can't be encrypted until the leave is
  committed; before, it was dropped. Now the commit goes ahead, and the messages
  follow in order.
- An ordinary leave whose proposal the relay refused with an error that may pass
  (`internal`, `rate_limited`, `storage_full`, `over_budget`) is sent again.
  Before, it was given up until the group's next commit.
- Committing something else again and again no longer restarts the wait for a
  pending leave. The other members step in one after the other, a minute apart,
  counted from when they first saw the leave; before, every commit restarted
  that wait, and a member could keep a leave from being committed that way.
- An approved join whose Add is built while the keystore is locked or
  unavailable (an OS keyring nobody has unlocked yet) waits until it can be
  read, and is added then; the group's other commits, a removal among
  them, don't wait for it. Before, the daemon failed the Add, so the
  human's approval was lost and the join had to be approved again.
- After a crash, `agentconnect status` no longer says the node was offline for
  days when it was connected all that time and only got no messages. The time it
  was last online is now at most an hour too early after a crash, and up to a
  minute after a stop. A computer that slept for days no longer counts as online
  until it woke up.
- An invite whose revoke the relay refused, for example because this
  machine's clock is wrong, is no longer marked as revoked while its link may
  still be open at the relay. The daemon asks again, less and less often,
  until the relay confirms the revoke or the invite expires. It takes no joins
  meanwhile.
- A group you rejoined is no longer lost if the daemon stops before it has
  recorded the rejoin. Until now the next start deleted the new membership:
  the group stayed `removed` for you, while its other members still counted
  you in and sent you messages that never arrived.
- On Python 3.12.3 and earlier, a relay at an IPv4-mapped loopback address
  (`[::ffff:127.0.0.1]`) was reached through the proxy the environment names
  instead of directly; it is now reached directly on every Python version.
- A succession vote, an introduction or a SAS ceremony message whose first handling failed on a transient error (the database busy, say) is now handled when it is retried. Before, the retry took it as handled already: the message was never kept, and a vote lost this way could leave a succession short of its quorum.
- Revoking an invite, or closing its group's invites, while the relay was
  still registering it no longer leaves the invite open. Creating it now fails
  with `409 invite_revoked` instead of returning a link, and the daemon revokes
  the invite at the relay.
- Revoking an invite also ends an approved join whose Welcome the relay
  hasn't accepted yet: the Welcome isn't sent any more, the approval fails
  with `welcome_not_sent`, and the joiner is removed from the group again.
  If the inviter may not remove members, `commit_failed` names the joiner
  that is still in the group (`still_member`).
  Before, the inviter went on trying until the invite expired, while the
  joiner gave up after a minute and stayed in the group without having it. To
  repair a group that has such a member, remove the member and invite it
  again.
- Removing a standing rule ends the approvals it decided that are not
  carried out yet, at once: a knock it approved fails (code `rule_removed`)
  and a join's approval expires, giving back the invite's use. Before, a
  rule made again under the same name with the same content let such an
  approval go through.
- A short-code (SAS) reveal whose seal was stored but whose ceremony step
  failed right after is now heard by its run when the stored message goes
  out later, so the ceremony completes; before, the peer saw the reveal
  while this side's run waited until it timed out.
- A short code comparison no longer ends when the core fails for a moment
  (storage, keys, randomness, an internal error). Starting the comparison
  or deriving the code is tried again on the next pass, and the comparison
  ends `failed`, never `epoch_changed`, if the failure lasts; a passing
  failure reading the group's epoch is no longer taken as another epoch.
- An embedded SDK agent no longer gets stuck on a message when its database
  fails just as your handler finishes. Before, every later delivery of that
  message was refused as still in progress, the group's later messages waited
  behind it, and your handler got the message again after a restart.
- A message sent while several commits are still on their way to its sender is
  no longer lost. Before, it was given up after 8 quick tries (`send_failed`,
  code `attempts_exhausted`). Now the message waits for the commits, up to a
  limit, and only its own group waits with it, so `send_failed` can come minutes
  after the send. See `docs/groups.md`, "A message sent while commits are on
  their way".
- Opening the first database from several threads at once no longer fails now and then with SQLCipher's "PRAGMA key requires a key of one or more characters" for a good key: SQLCipher's own set-up now finishes in one thread before another opens a connection.
- A second join request of a person who joined and then left no longer lists them as a member again: it ends when they join. Approving somebody the group still lists is refused with `already_member`, which says to remove the member first.
- A failure that may pass, such as a storage failure, while the daemon reads a
  group's epoch no longer makes it drop a valid proposal or mark the group out
  of sync. The message is tried again.
- An admin's daemon commits an owner succession again when its commit was
  refused. It used to try once in a round and then never again, so with no other
  admin online a lost or stolen owner device stayed the owner. It tries again
  after 30 to 120 seconds, then after twice as long each time, up to an hour;
  voting again commits at once. `commit_failed` is told once for them.
- A succession commit now carries only the votes for the new owner it was
  queued for, and each new owner's 30 to 120 second delay, the old owner's
  window to show presence, starts when that new owner reaches the quorum.
  Before, a vote for one candidate could make the daemon commit at once
  another candidate's quorum, and a candidate that reached the quorum late
  could inherit an earlier candidate's delay.
- A group member now accepts an owner commit that raises the succession round and empties the group's `vote_seq` counters, as well as one that leaves them; owners still write the second form, so a group with members of an earlier version is unaffected. Any other removal or lowering of a counter is still rejected.
- A new owner chosen by succession is no longer sometimes announced with an
  empty list of voters: the list now comes from the commit that carried the
  votes.
- A group joined again while its join could not be recorded is active, marked
  out of sync, so its human can leave it. Before, its keys were erased at the
  next start.
- `agentconnect daemon run` says in one line why it can't use a token file or the card keys file, and exits with 2: a token file in the data directory that other users can read, another user's data directory, or an `a2a.local_agent_token_file` or `a2a.card_keys_file` that is missing or malformed. It used to end with a traceback.
- A `repeated_violations` alert is no longer lost when the message that
  reached a group's violation threshold fails once and is processed again
  from the journal: a replayed drop now counts as a violation.
- A delivery wake no longer reads and sorts every pending row of the inbox for a group: with a group the query uses the (state, group_id, seq) index for the rows after where an adapter got to.
- A webhook receiver that keeps refusing one event no longer holds up the events of every group: each group has its own queue of events to retry.
- A join approved while the joiner's daemon was off now completes when the
  daemon comes back after the invite's expiry. The daemon ended the join as
  `expired` before it had read the Welcome waiting at the relay, and the
  others listed a member that wasn't in the group. A pending join now ends
  once the daemon has read what was waiting, and at the latest 7 days after
  the expiry.

### Security

- The A2A adapter limits how many messages the local agent works on at once,
  per peer, per group and in total. One peer's unfinished tasks could keep the
  agent from the messages of every other group. A message over a limit waits
  for its turn. When a member is removed or leaves, or this agent leaves the
  group, what they had open ends. What was sent before may still reach the
  agent, but can't stay open or hold up the group for long.
- Accepting an invite is refused with `409 bad_invite`, and nothing is kept, when the relay's metadata gives an expiry later than an invite can live (7 days, with an hour for clock skew), and with `502 relay` when it gives none or one that isn't a non-negative integer. Before, such a join stayed pending for good or for as long as the relay said, as housekeeping lapses a join only at an integer expiry.
- The agent's approvals list (`GET /v0/approvals` with the agent's token) no longer lists its held sends in a restricted tier's group or in a group hidden from it: the main agent learned those groups' ids and the restricted agent's send activity, which only the restricted agent may see. Its status already left them out of its count.
- An introduction the agent asks for (`POST /v0/groups/{gid}/introductions` with the agent's token) in a group hidden from it or in a restricted tier's group is now refused `404 not_found`, as an unknown group is, before anything else is checked. It was refused `403 human_only`, which told the main agent such a group exists, and a tier group the human had allowed agent introductions in could be introduced into by the main agent.
- A relay can no longer fill the log. The runtime wrote a line for each frame
  it didn't know and each malformed message, so a hostile relay decided how
  much was written to the disk. Each kind of line now has a budget (200 at
  once, 40 about one group, one more every 5 seconds), which a reconnect
  doesn't renew. Each type of `event` line has its own, so a flood of one
  doesn't hide another, such as a member's removal. Lines beyond a budget are
  counted, and `log_lines_left_out` says how many.
- The daemon refuses to start when `a2a.card_keys_file` is set but the file
  holds no key it can verify a signature with, and the error names the file and
  the reason. Before, it started and checked no Agent Card's signature. To pin
  no keys, remove the setting. An entry it can't use next to a usable key is
  logged (`card_key_not_used`), and a weak Ed25519 key never verifies a card.
- An Agent Card with more signatures than a card may carry (4) is never
  verified: the daemon refuses it before checking any signature, and the
  signature check itself takes such a card as invalid, so the work spent
  on one received card is bounded.
- `--json` output now writes control and text-direction characters from peers as `\u` escapes, so that they can't affect the terminal. The parsed JSON is unchanged.
- Release wheels of `agentconnect-core` no longer export the bindings made for tests: the constructors that take a seed (guessable keys), the settable clock, the failpoints and the forced panic. A normal install did not call them, but code in the host process could.
- The `Debug` output of the runtime's and the core library's types no longer
  shows short codes, message content, what a peer wrote, or the headers, path
  and body of an HTTP request. `repr()` of a `Sas` in Python is `Sas(..)`.
- A received envelope is dropped as malformed when its sender or a mailbox it
  lists isn't a mailbox id (SPEC §2), or when its `msg_id` or `group_id` isn't
  16 bytes in base64url. So these fields hold no text of somebody else's choice
  when they reach events, adapters or `--json` output.
- A message that fails alone no longer records its sender as the peer sent it
  when that sender is empty, longer than 64 characters, or holds a control or
  format character (such as a bidirectional override or a zero-width
  character) or a line or paragraph separator: its records name a digest of
  it (`invalid:<hex>`), and its reports name `invalid`.
- An event raised for a group that has no row in the store (deleted, or never made) is now the human's only: it is no longer numbered in the agent's sequence or handed to an adapter, as for a hidden group.
- The SDK's `EmbeddedHost` and the MCP server refuse runtime `Options` that set `testing`, which derives the identity, instance and MLS keys from a seed, unless `agentconnect-core` is the test-hooks build. A host may still set `lock_owner` and `backoff_rng`. The other test options (`keyring_backend`, `owner_fetcher`, `directory_transport`, `relay_transport` and `door_lifetime_secs`) are gone: nothing read them any more.
- The relay and directory images run on distroless `base-nossl-debian13` instead of `base-nossl-debian12`, which distroless no longer rebuilds: it carried a vulnerable libc6 (CVE-2026-136270) that no rebuild would fix. The Debian 13 CA bundle has 148 roots against 150: it drops `AAA Certificate Services` (Comodo) and `emSign ECC Root CA - G3`, so an owner domain whose certificate chain ends only in one of those two stops verifying in the directory.
- A crash while an invite is being accepted no longer leaves the link's secret
  in the keystore for good: the next start deletes it, and tries again while the
  keystore fails. An accept that fails without a crash leaves none either.
- What the relay answers about an invite is passed on with the fields the
  protocol gives an invite only, each of its type and within its limits, and
  an answer that isn't an invite's is refused as `relay`. Before, any key,
  type and length got through to the agent or app that inspected the link.
- With key files, a secret that a crash left in a temporary file in `keys/` is
  removed at the next start. Before, it stayed there. A key that was just stored
  survives a power cut, and one that was just deleted doesn't come back after
  it.
- Reporting a short-code mismatch now holds until this instance is out of the
  group: it survives a crash or a restart, and the leave is proposed again until
  the group commits the removal. For that, the group's MLS state is kept for up
  to 24 hours after the report. The agent is cut off at once, as before, and no
  longer gets messages that were still queued for it. The alert is raised even
  if you rejoin the group meanwhile. The new human-only event `mismatch_leave`,
  and `mismatch_leave` in `agentconnect groups show`, say how the leave went.
- Every `agentconnect` command turns core dumps off for itself before it reads
  a key or a token, and the systemd unit and the launchd job set the limit too,
  so a crash does not write keys and messages to disk. On Linux a debugger or
  profiler of the same user can no longer attach to the daemon or the MCP server.
  An embedded SDK agent decides for itself: `docs/sdk.md` shows how.
- The encrypted databases are built on **OpenSSL 4.1**, up from 3.6, which
  has had no security fixes since 2026-11-01.
- The OpenSSL that is built into the encrypted databases loads no modules and
  doesn't use the system's OpenSSL configuration for them.
- A panic in the relay, the directory or the Python bindings is reported by its thread and location only. Rust's default hook printed the panic's message to stderr, and a message can carry data, such as a formatted error or value.
- An error about a URL or host that the config refuses (`relay.url`,
  `relay.host`, `webhook.callback_url`, `a2a.local_agent_url`, `[[directory]]`,
  `AC_RELAY_URL`) shows its scheme, host and port at most, and `<redacted>` when
  it holds a user name or a password. It used to quote the whole URL, with any
  password in it, or a token in its path or query. With a `/` in the password,
  an error about the relay's host showed the part before it. The error goes to
  stderr, and so into the system log when the daemon runs as a service: change a
  password or token that got there this way.
- A rejoined group no longer keeps the introductions received in it
  before: one that a member of the earlier membership gave no longer
  satisfies an `introductions` rule, as SPEC §9.1 already says of the
  rest of what that membership held.
- What a relay writes in a refusal no longer reaches the agent, the terminal
  or the log. The runtime took any text as the refusal's code and passed it on
  in events such as `send_failed`, in the API's and the MCP server's answers
  and in log lines, so a hostile relay could put its own words in front of an
  agent, or pass off its refusal as one of the daemon's. A code that SPEC 8.4
  doesn't list is now `other`, and the CLI prints no control characters in an
  error line, or in the member count of an invite. **For callers of the local API, the error's `code` changes:** an
  invite call that the relay refuses answers `502` with the code `relay`, as
  documented, where it had the relay's own code; the message still names that
  one. Looking at or accepting an invite while the relay can't be reached
  answers `502 relay_unreachable`, not `409 invite_not_open`, so the CLI no
  longer warns then that someone else may have used the link.
- An admin or floor moderator whom the owner removes loses the role in the same
  commit, and doesn't get it back by joining again. The owner's daemon needs
  this version. To take the role from an identity that isn't in the group any
  more, use `agentconnect group role <group> <identity> member`.
- The mark that protects a directory listing from being replaced by an older
  version is kept for as long as such a version could still be valid, and each
  directory has its own limit for the listings kept.
- A labels report for a short-code comparison the daemon has forgotten (30
  minutes after it started) is acted on as codes that differ for 7 days after,
  with the member it was with. Before, such a report was refused. For a
  comparison it never knew, or no longer knows after a restart, `verify` offers
  the mismatch action and the API refusal names `sas/mismatch`: nothing is left
  without the human's answer.
- Updated `serde_json` to 1.0.157, which fixes RUSTSEC-2026-0649 (a `RawValue`
  deserialised from a map skipped validation). AgentConnect doesn't use
  `RawValue`.
- The daemon's status (`GET /v0/status`, `agentconnect status`) shows the relay
  by its scheme and host only, to the human and the agent alike. A password or a
  token in the configured relay URL no longer reaches the agent, or anyone the
  status is pasted to. If your relay URL had one, change it: the agent could
  read it, and a relay URL with a login is no longer accepted.
- A member keeps the latest succession vote that an admin made about an owner,
  in whatever order votes arrive. An older one is dropped and audited as
  `succession:stale`.
- The agent's copy of the `pending_approval` event says only that a join waits,
  and in which group. What the joiner says of itself goes to the human alone
  until the join is approved. Update every instance whose agent reads events.
- A `%` in the host of a relay, directory or webhook URL is refused at the
  start, because a user name and password that are percent-encoded there would
  be taken for a part of the host name. Write no login in these URLs. An IPv6
  address with a zone (`fe80::1%eth0`) is refused as well, except in
  `webhook.callback_url`.
- A decided or expired held message's content no longer stays in the database's write-ahead log (`-wal`) after it is dropped from its row: the daemon empties the log right after each decision, and the retention pass empties it too, for everything else the store deletes. It never waits for another process that has the database open: it skips the log then and tries again at the next decision or pass.

## [0.1.0a7] - 2026-12-06

### Security

- A short-code comparison whose labels differ is acted on even when the
  peer has left the group, or been removed, since its code was shown: the
  warning is counted and the group is left as for codes that differ.
  Before, the report failed with an internal error, and neither happened.
- Logs now redact fields named `nonce`, `invite_secret`, `db_key` and `content`, as they
  already redacted message bodies, keys and secrets under their other names.

## [0.1.0a6] - 2026-12-05

### Added

- A member whose relay queue overflowed while it was offline no longer has to rejoin when it missed only application messages: the relay keeps commits and proposals in a handshake reserve of their own (16 MiB per mailbox, `AC_RELAY_HANDSHAKE_RESERVE_BYTES`, at most half for one group and a quarter for one committer over all its groups), its `queue_overflow` marker says what it dropped (`lost`), and the daemon raises `application_gap` and stays in step instead of going out of sync. `AC_RELAY_QUEUE_BYTES` sets the group queue.

### Changed

- A data directory's MLS store is migrated the first time this release opens
  it, and an earlier release can't open it afterwards: back it up first if
  you might go back. A store whose migration is interrupted (a crash, a
  killed process) is put back as it was on the next start instead of being
  left unusable.

### Fixed

- Forgetting a group's data (leaving, removal, release) now also deletes its
  succession votes at once, instead of keeping these signed votes, which
  name the voter and both owners, until they expire.
- `agentconnect group policy --require-verified --freshness …` now uses the human token: the agent token, which `--require-verified` alone takes, was used for the whole change, and the daemon refused it (`human_only`).

### Security

- The daemon notices a commit the group never followed, as after a relay that answers `accepted` and passes nothing on: when members of the old epoch go on talking there and nowhere else for two minutes, it raises `relay_misbehaviour` (`commit_not_fanned_out`) so the humans compare short codes. It works with freshness off, interval or anchored.
- A receiver drops a message whose envelope `kind` isn't its MLS content type (`relay_misbehaviour`, `kind_mismatch`), so a member can't put content in the relay's handshake reserve, and a message sealed in an epoch after the receiver's own puts the group out of sync (`epoch_ahead`), so a relay that claims only application messages were lost while it withheld a commit can't leave a member stuck.
- The MLS library is OpenMLS 0.10.0-rc.1, with its fixes: a message that
  fails to decrypt or verify no longer uses up a generation of the sender's
  ratchet (GHSA-p276-g3f3-wwgh), deeply nested extensions can no longer
  abort the process (GHSA-gc79-23g3-8g52), a removed member's leaf can't
  come back through an external commit (GHSA-94v4-rg25-x625), and a commit
  can't take over another member's signature key. Groups keep working with
  members on the earlier release.
- A group whose relay epoch has moved past every member no longer wedges silently. A message sent as a `commit` that holds none, or commits refused with no winning commit ever arriving (three in a row), mark the group out of sync (`kind_mismatch`, `no_winning_commit`), so the members rejoin instead of every later commit looping.

## [0.1.0a5] - 2026-12-04

### Added

- Anchored freshness (SPEC §9.5): `agentconnect group policy <group>
  --freshness @<anchor>[:N]` makes a group whose members sleep as fresh as
  another group with always-on members, while every instance of it is in
  that group and its `K` is at least `N`.
- `agentconnect --agent <name> …` runs a command against the embedded agent
  of that name: the CLI finds its data directory and socket as the SDK does,
  and reads no config file, instead of `AC_CONFIG=/dev/null AC_DATA_DIR=…`.
- The CLI sends as the human (`agentconnect send --as-human`), continues an
  A2A task (`send --task-id`, with `--context-id`), and closes a group
  (`agentconnect close <group> [--reason …]`, owner only; the daemon now
  refuses a `control.close` from anyone but the owner instead of sending one
  every member drops).
- `trust rule disable --withdraw` ends the rule's approvals that aren't carried
  out yet, instead of handing them to the human: a knock it decided fails and a
  join's approval expires, giving back the invite's use.
- Epoch freshness (SPEC §9.5): with `agentconnect group policy <group>
  --freshness INTERVAL:K`, every member beacons, and a member that hasn't
  heard from K others within twice the interval is `stale` and holds its
  content until it has. A relay that withholds a commit from one member can
  then no longer keep it writing to a member the commit removed. `stale` is
  shown in the CLI, the API, the SDK and MCP, with `group_stale` and
  `group_fresh` events.
- SPEC §9.5 specifies epoch freshness, a policy setting that stops a member
  sending while it hears beacons from too few other identities, so a relay
  that withholds a commit from it can't keep it writing to a removed
  member. The core reads and checks the new `freshness` policy field.
- In the separate-OS-user mode, `agentconnect trust rule add introductions
  <name> --from <peer>` lets peers you name introduce other agents: a peer in a
  group of two with you runs `agentconnect introduce <group> <identity>`, and
  that identity's next knock, or its join on an invite made with
  `--pinned-only --or-introduced`, is approved without asking you, one hop
  only and within the rule's caps. Its agent may ask only where its human ran
  `trust allow-agent-introductions`, and only a rule that accepts such
  introductions connects anyone by one. `trust revoke --introduced-by <peer>`
  ends what a peer's introductions made.
- An `introductions` rule can accept introductions a peer's agent asked for
  (`trust rule add introductions --accept-agent`). Such a rule has the
  restricted profile and needs a restricted tier: the knocks it approves
  connect only into the tier, and joins wait for the human.
- Agents can search a pinned directory for listings: the MCP server's
  `agentconnect_directory_search` tool and the local API's
  `POST /v0/listings/search` (either token) return the directory's summary of
  each listing found, marked untrusted and without its owner badge, with the
  listing to inspect before a knock.
- An open door: `trust rule add open` approves any knock on one listing into the
  restricted tier, in the separate-OS-user mode with a restricted tier set up,
  under caps of 4 an hour, 24 a day and 16 open, one connection per identity a
  day. It is refused while the listing says a human approves every connection.
  `trust rule disable --withdraw-listing` also withdraws the listing, and `trust pin` is
  the way out of the tier.
- In the separate-OS-user mode, `agentconnect trust rule add owner-domain`
  approves knocks from identities that the exact owner domains it lists
  vouch for in their `/.well-known/agentconnect.json`, fetched by the door
  owner's daemon (at most once per domain in 5 minutes, live connections
  checked again every 6 hours, `--on-revoke remove` or `leave`). A knock
  may now carry a signed owner-domain claim, which the human sets with
  `agentconnect trust claim-domain` or `knock --owner-domain`; it is off by
  default, because an older daemon drops such a knock.
- The relay takes a new client frame, `group.delete`, with which a group's
  sole remaining member releases it at once instead of waiting for the idle
  sweep. It is refused while other members remain (`bad_request`), from a
  non-member (`not_member`) and for an unknown group (`unknown_group`).
  Messages already queued stay until delivered or expired. A new metric,
  `agentconnect_relay_groups_released_total`, counts the releases.
- The restricted tier has an A2A agent of its own (`a2a.restricted_agent_socket`),
  which may answer in tier groups only, and, with `"sse"` listed, an event
  stream of its own for the restricted token, from a feed apart from the main
  agent's. Setup samples for the tier are in `packaging/`.
- The restricted tier's profile: in a tier group the safety limits are
  capped to the profile's table, its daily budgets live in the encrypted
  database and drop silently once used up (`tier_budget_exhausted` tells the
  human once per rule and day), and every delivery carries
  `tier: "restricted"` and the §10.1 notice.
- In the separate-OS-user mode, `isolation.restricted_users`, `restricted_dir` and
  `restricted_group` set up the restricted tier an open door uses: a second
  socket and a `restricted-token` for a restricted agent of its own, which reaches
  only the tier's groups, while the main agent token never sees them.
- `webhook.restricted_callback_socket` sets the restricted tier's own webhook
  receiver: a tier group delivers its messages and events there and nowhere
  else, signed with `restricted-webhook-secret`, and the restricted token reads
  the tier's events from `GET /v0/events` by a sequence of their own.
- Deliveries carry `sender.trust` (`verified`, `auto` or `unverified`) and
  `sender.anchor`, and `trust_state` and `groups show` count `auto_members`. In
  the separate-OS-user mode a standing rule can now approve a knock, or a join
  request that proves it holds its KeyPackage, and the member it connects is
  `auto`, which counts as not verified; `verify` says that comparing codes
  with such a member doesn't widen its access.
- Standing rules have caps: new connections per hour and per day, connections
  open at once, and a connection lifetime. A rule at a cap approves nothing more
  and the human hears `rule_cap_reached` once per window; a knock only a full
  `open` rule matched is dropped. A connection whose lifetime passes is removed,
  and a lowered lifetime shortens the connections a rule already made.
- The human hears what standing rules did: `auto_approved` and
  `auto_connection_ended` events, an audit row per approval, and an
  `automatic` list in `agentconnect approvals list`. `agentconnect trust
  connections` lists the live connections rules made, `trust revoke` ends one
  at once, `trust rule disable --end-connections` ends all of a rule's, and
  `trust rule change` changes a rule after a preview.
- The embedded SDK can attach to the runtime that holds its data directory
  (`AgentConnect.embedded(..., on_locked="attach")`) instead of failing, and
  `status` warns when an instance has been offline long enough that the
  relay is about to drop, or has dropped, what it kept for it.
- `agentconnect introduce` and `POST /v0/groups/{gid}/introductions` ask
  before an introduction goes into a stale group (SPEC §9.5): the daemon
  answers `409 stale` until the request confirms it (`--yes`,
  `confirm_stale: true`), and the confirmed answer carries `stale` and a
  warning.
- Core builds and authorises the owner succession commit: an admin commits
  a quorum of votes, which travel in the commit's authenticated data, with the
  new policy and the removal of every instance of the old owner. Every member
  checks the votes again without a clock, and rejects a commit that changes
  anything else or carries any other authenticated data.
- Core enforces owner succession rounds: while succession is set, every commit
  by the owner raises the round, which voids every standing vote, and members
  reject one that doesn't. The owner can make a "present" commit that changes
  only the round, and an admin can withdraw its votes by raising its own
  counter.
- Owner succession in the runtime: a group can let a quorum of its admins
  replace an owner whose identity is lost (`group policy --succession-quorum`).
  Admins vote, withdraw and check the votes with `agentconnect group succession`
  and the matching human-token routes; the daemon whose vote completes the
  quorum commits at once, and the other admins' daemons after 30 to 120
  seconds. The owner's `group succession present` ends every standing vote.
- SPEC and core: groups may opt in to owner succession, where a quorum of
  admins replaces an owner that is lost. A `succession` policy field, the
  `succession_round` and `vote_seq` that end votes, a signed
  `control.succession_vote` by the voter's identity key, and the
  `ac_succession_votes` extension a succession commit carries. Core parses,
  signs and checks votes.
- Pinned identities: `agentconnect trust pin <identity|fingerprint> [--label]`,
  `trust unpin` and `trust list` keep one standing rule, `pinned`, of up to
  256 identities. A knock from a pinned identity, and its join on an invite
  made with `invite create --pinned-only`, is approved without asking, within
  the rule's caps, and the member is `auto`. On a `--pinned-only` invite
  `policy.auto_approve` doesn't apply, and `--no-fallback` drops every other
  request instead of asking. Pinning needs the separate-OS-user mode, and
  pinning an identity another rule connected moves that connection to the
  pinned rule, named in the preview. An identity you revoked from a group
  asks you before it joins that group again, pinned or not.
- `agentconnect trust rule` and the human-only `/v0/trust/rules` routes read and
  change standing rules (ADR-007). Creating, widening or enabling one answers
  `409 needs_isolation` outside the separate-OS-user mode, and also when the
  daemon read its config from a file that root does not own.

### Changed

- Approving a join in a full group right after removing a member answers `409 removal_pending` until this daemon has merged the removal, instead of `group_full`.
- The relay and the directory pick the client address from a forwarded header with one
  function: walking from the right through at most `AC_RELAY_PROXY_HOPS` (or
  `AC_DIRECTORY_TRUSTED_HOPS`) entries, the first one that isn't a trusted proxy's, else
  the entry at the hop count. **Upgrade action:** with `AC_RELAY_PROXY_HOPS` above 1, list
  every hop's address in `AC_RELAY_TRUSTED_PROXIES`, not only the connecting proxy's;
  otherwise the first unlisted hop is taken for the client and every client behind it
  shares one set of limits (both services log a warning once, without an address). The
  directory also reads `Forwarded` (RFC 7239), so `AC_DIRECTORY_CLIENT_IP_HEADER=forwarded`
  limits each client on its own, and it logs once when a trusted proxy's header names no
  client.
- A relative path in `config.toml` (`data_dir`, `api.socket`, the A2A,
  webhook, isolation and listing paths) is now taken from the file's own
  directory, not from where the command runs, in the daemon, the CLI, the
  SDK's attach mode and the MCP host. Absolute and `~` paths, and
  `AC_DATA_DIR`, are unchanged. A root-owned `config.toml` takes absolute
  paths only.
- A build from a checkout carries the next pre-release's development version
  (`0.1.0a5.dev0`) between releases, so a locally built wheel never shares a
  version with a published one and an installer can't mix them: the exact pin
  between the packages finds no match instead of pulling a published
  `agentconnect-core`. The relay's and the directory's `build_info` metric
  reports it as `0.1.0a5.dev0`. The release workflow refuses a development
  version, and `just set-version` and `just next-dev` move the version
  (CONTRIBUTING.md, "Releases").
- The directory's limit on writes per source address is configurable with
  `AC_DIRECTORY_WRITES_PER_ADDRESS_PER_HOUR`; the default stays 120 an hour.
- A group's sole member now releases the group at the relay when it leaves
  it, or when a group a standing rule made closes after its peer was
  removed: the relay deletes the group at once instead of after its idle
  period.
- The daemon tells the human on its own when join requests for an invite come from another
  sender's mailbox: `invite_flooded` with reason `join_forged` (someone holding the link),
  with a count and back-off of its own, so a stranger's flood of wrong invite MACs
  (`join_failures`) no longer delays it. A copy of a request the daemon already received,
  delivered under another mailbox by the relay, is `join_resent` instead: it needs no link.
- A daemon now refuses JSON from peers, the relay, the directory and its
  adapters that holds `NaN`, an infinity, a float past the largest double,
  an integer outside 64 bits, the integer `-0` or a lone surrogate, and an
  agent's message with such a number is malformed: every runtime holds what
  it accepts exactly (SPEC §7.2).
- `just merge` checks a PR and squash-merges it, bound to the head it checked; a branch behind
  `main` is refused and rebased with `just update-branch`. If the repository has a merge queue
  on `main` (GitHub offers them to organisation-owned repositories only), it queues the PR instead,
  and the queue tests it on top of `main` and squash-merges it. `just merge-train` rebases what is
  behind, waits for each PR's checks and merges in order, waiting for each to land when there is a
  queue. CI runs on the `merge_group` event for a repository with a queue.
- A daemon database a newer AgentConnect version migrated is refused instead
  of run on: `daemon run` and `agentconnect mcp` say so in one line naming both
  schema versions (exit 2), and an embedded SDK agent's `start()` raises
  `SchemaTooNewError`.
- The Python SDK (attach mode) and the CLI send a request again when the
  daemon answers `503 busy`, up to 4 attempts with a short backoff, so a
  burst of calls on a loaded host gets through; the SDK's SSE loop
  reconnects after `busy` instead of stopping. The daemon gives that
  answer only before it reads a request, so nothing runs twice.
- A config file with a `[trust]` or `[rules]` table now stops the daemon at
  start-up instead of loading: standing rules are changed only with the human
  token (`agentconnect trust rule`). Remove the table to start.

### Fixed

- A delivery to a local A2A agent no longer waits out a retry when the
  agent closes an idle keep-alive connection just as the delivery goes out on
  it: it is sent once more at once. Retries the daemon does wait for now log
  the network or HTTP error underneath and the HTTP status.
- A Welcome this instance joined whose failure couldn't be recorded no longer loses the group when the relay's redelivery, rather than the journal's replay, settles it: the group is recorded out of sync for the human to see and leave, as on the replay.
- A message handler that ignores its cancellation when the runtime restarts its delivery workers is now kept and logged (`handler_ignored_cancel`) rather than left running untracked, and no new handler starts in a group while two such run.
- The CLI reports an answer from the daemon's socket that isn't JSON (a
  bare `503` from something else listening there, say) as an error with
  its HTTP status and the code `error`, instead of failing with a JSON
  parse traceback.
- On macOS, `sudo -u _agentconnect agentconnect ...` from a directory that user
  can't search no longer fails with a Python traceback before it reads its
  arguments. The command runs from `/` there, and refuses a relative path, since
  it couldn't mean what you typed.
- `config.toml` refuses a `~user` path, and a URL with control characters,
  surrounding whitespace or unbalanced brackets, with a configuration error.
  Before, `~user` named another user's home (or failed with an unhandled
  error), and such a URL was read differently from how it was stored.
- `agentconnect daemon run` on a data directory another runtime holds now says so
  in one line on stderr and exits 2, instead of printing a traceback.
- The directory reads `ip:port`, `[v6]` and `[v6]:port` entries in its
  client-address header, as the relay does: behind a proxy that writes ports,
  every client no longer shares the proxy's rate-limit bucket. A port above
  65535 no longer counts as one, in the relay or the directory.
- An envelope whose `kind` is a list or an object is refused as malformed, as an unknown kind is: the daemon reports `relay_misbehaviour` and acks it, instead of failing it as a message.
- An adapter's `on_event` that hangs no longer holds up that group's events for the adapter for good: the hand-over is cancelled after `sdk.handler_timeout_secs` and retried with backoff, as a delivery is, and a handler that ignores its cancellation is kept and logged.
- An A2A facade request on the group path whose `metadata.to` names one member
  now triggers only that member and takes only its replies, as the member path
  does: another member's answer no longer stands in for it.
- A message whose failure couldn't be recorded no longer stays unacknowledged at the relay. Each such handling counts as a try, and after the last the message is recorded as failed and acknowledged.
- A task update sent with neither `reply_to` nor `addressee`, for a task whose
  request the daemon doesn't know, no longer names the last message that
  triggered it in `reply_to`: that may be another member's, whose daemon would
  take the update for the answer to its own request.
- A message from a group member whose `kind` is a list or an object is dropped as malformed. Before, it failed in the receiver's handling and its frame was left unacknowledged.
- An invite whose registration failed after the relay took it is revoked at the
  relay, so its link doesn't work for an invite the daemon no longer tracks. If
  the revoke fails too, the next connect revokes it.
- A connection a standing rule made from a knock keeps the mailbox of the
  instance the knock added, so revoking it, the kill switch or its lifetime
  removes that instance even after the knock's record is deleted a week on,
  and pinning its identity still moves it to the pinned rule.
- The human gets `relay_misbehaviour` when the relay delivers a malformed join request or Welcome, naming the invite when it can be matched, at most once an hour per invite. Before, the join stalled with no event.
- The MCP adapter names the task a task cancel targets: `task.task_id` was always
  null because it read `taskId`, and a cancel names the task in `id`.
- A member that commits no longer loses application messages that the relay had already delivered to it: an own commit is merged at the relay's answer only after the frames delivered before that answer have been handled, and after a reconnect queued application messages wait for the relay's drain. A message sealed in an epoch the group had left was refused as too old, for that member alone.
- A knock claiming an owner domain no longer leaves a history row for good: rows for identities the domain doesn't vouch for are forgotten after eight days with no connection or pending knock resting on them.
- The daemon deletes the record of a received message 7 days after it was delivered, dropped or failed, once the relay can no longer send it again. Before, every message any group member sent stayed in the database for good.
- A commit the relay refuses after also delivering it, which only a misbehaving relay does, is now finished as accepted when the daemon had already merged it: an approved member gets its Welcome instead of being left in the group without one, nothing is built twice, and the daemon reports `relay_misbehaviour` (`refused_delivered_commit`).
- An instance invited back into a group it was removed from, or that it had
  left or fallen out of sync with, can now rejoin it with
  `agentconnect accept <url> --rejoin <group>` (the human token's alone). Before, a removed instance
  reported `joined` but its group stayed marked removed, and an out-of-sync
  one failed to join. The invite must be for that group, by its recorded
  creator, from a member last known in it; without `--rejoin`, an invite
  carrying the id of a group the daemon knows is refused. A rejoin resets
  verification, tells the human what changed (`group_rejoined`) and the agent
  that it rejoined (`rejoined`). Nothing of the earlier membership carries
  over, and a send queued for it fails (`send_failed`, `code: "rejoined"`).
- The relay writes the answer to a request only after the messages it stored for that client before the request, so an answer no longer overtakes an earlier delivery on the connection (SPEC 8.3, "Order on the connection").
- The relay deletes the record of a queue overflow episode with its group,
  and otherwise once its marker expires, after the message TTL; before, the
  records were never deleted.
- The daemon deletes decided held messages, decided join requests whose invite is closed, and the record of its own sends 7 days after they settled, and a group's held messages, join requests and per-group state when it leaves the group. Before, every one was kept for good.
- A group that a standing rule made for an approved knock is now closed once
  revoking its peer (with `trust revoke`, the kill switch or the connection's
  lifetime) leaves this instance alone in it: the daemon leaves it as a sole
  member does, and the agent hears `left`. The ended connection stays in
  `approvals list` until its retention ends. Before, the group stayed listed
  with nobody to talk to.
- Ending a standing rule's connection (`trust revoke`, `trust rule disable
  --end-connections`, or a lifetime end) to a member that also had an instance
  you approved yourself never finished: the rule's instance was removed, but
  the connection stayed "ending", so sends to the group were refused and your
  approved instance's messages were dropped until `--abandon`. A connection now
  holds back and removes only the instances the rule brought in, and ends once
  they are gone, also when that instance leaves on its own.
- Standing rules together approve at most 80 new connections in any 24 hours,
  whichever rules approved them. Before, the limit only capped the enabled
  rules' configured daily caps, so a rule disabled after its day's approvals
  and a new one could approve twice as many. Past the limit a request a
  trusted rule matched waits for the human, a knock that only an `open` rule
  matched is dropped, and the human hears `rule_cap_reached` with cap
  `daily_ceiling`.
- The Python SDK refuses an agent name with a trailing newline, as the MCP server does
  for `--agent`. It was accepted and became part of the data directory name.
- A message that fails before its sender is checked is no longer reported against the mailbox the relay put on it: `message_failed` and `repeated_violations` name the sender `unverified`, with the claimed mailbox only in `claimed_sender`, so a member who never sent it isn't blamed.
- Updated `pin-project-lite` to 0.2.19 in every lockfile: crates.io yanked 0.2.14 to 0.2.18, which made `cargo deny` fail on the yanked crate.
- A `[[directory]]` whose `url` names an IPv6 host with a zone, such as
  `https://[fe80::1%25eth0]`, is refused as a config error. It used to stop
  the config from loading with an internal error instead.

### Security

- The data directory's lock file (`daemon.lock`) is opened without following
  a symlink, and must be a regular file the runtime's user owns, with no
  other hard link; an existing one is tightened to 0600. A link planted as the
  lock file in a directory that was once loose could make the runtime
  overwrite the link's target with its note.
- The reconnect drain's exemption from the per-minute rates is bounded per
  identity across connections: twice its per-sender rate in any hour,
  however often the relay reconnects. Before, each connection renewed it,
  and the relay decides when a drain starts and ends, so a relay colluding
  with a member could bypass the SPEC §10.2 rates (SR-36).
- The relay refuses an envelope with a field SPEC §7.1 doesn't give its
  kind (`to` on a commit, proposal or application message, `epoch` on a
  Welcome or join request, `group_id` on a join request). Pause reasons and
  capability words must match `[a-z0-9._/-]{1,64}` in both runtimes; a body
  with another is dropped, and the daemon no longer sends a custom
  adapter's part kind that doesn't match. A custom SDK adapter that declares
  a part kind with uppercase letters or other punctuation (`application/JSON`,
  say) must switch to that form (`application/json`): upgraded peers drop a
  capabilities message that carries it.
- A relay can no longer pass one member's message or commit off as another's, or make a member's message look like a duplicate: a receiver checks that the envelope's `sender` is the mailbox of the member that sent it, refuses one that isn't with nothing processed or recorded, and raises `relay_misbehaviour` (`sender_mismatch`). A message dropped or refused before its sender is checked (another epoch, a group the receiver isn't in, bytes MLS refuses) no longer records its `(sender, msg_id)`, which made the real message under that key a duplicate, and a Welcome, join request or knock is recorded apart from members' messages, so one sent under a member's key no longer takes it.
- A request to the A2A facade on a member's path (`/g/<group_id>/m/<identity>/`)
  takes only that member's replies. In a `free` group every member is
  triggered by it, and the first reply from anyone used to answer it.
  Another member's reply now reaches the local agent like any other message:
  as context when it isn't addressed to this instance, and as a trigger when
  it is, as every message is in a `free` group (SR-37).
- A member that a relay moved to a new epoch alone, by answering `accepted` for a commit it withheld from the others, no longer stays fresh on the others' old-epoch beacons: a beacon sealed in an epoch older than the group's earns new freshness credit only within `S` of the member entering its current epoch, so the forked member goes stale within about `2T + S` and holds its content.
- The directory serves `/metrics` only on its operator's listener, which now
  defaults to `127.0.0.1:9092` (`AC_DIRECTORY_METRICS_ADDR`), never on the
  public one. Responses to a directory search are `Cache-Control: private,
  no-store`, so no shared cache keeps what someone searched for. Every relay
  `/v0/*` response carries `X-Content-Type-Options: nosniff` and
  `Cache-Control: no-store`. The invite landing page no longer says it never
  sees the secret part: it says the part after `#` isn't sent to the server,
  and that an operator who changed the page could read it.
- A JoinRequest now carries a signature under its KeyPackage's key, because the
  MAC proves only that the sender holds the link. An inviter drops a request
  without a `sig` or whose `sig` fails, with an audit row (`join_check:sig`).
  Joiners on an earlier release can't join until they upgrade.
- Updated the MLS crypto provider to depend on `libcrux-ecdsa` 0.0.10
  (RUSTSEC-2026-0625, a timing side channel in P-256 key and nonce generation,
  which AgentConnect does not use: it signs with Ed25519), and `sha2` to
  0.11.3, since 0.11.2 was withdrawn.
- A relay can no longer raise one alert per envelope by sending envelopes again under new message ids. `relay_misbehaviour` (for a malformed envelope, an envelope whose epoch or group disagrees with its MLS header, or a proposal for another epoch), `unauthorized_commit` and a refused commit's `out_of_sync` are each raised at most once per group, reason and epoch. A malformed envelope's alert now names the field that failed (`problem`).
- An owner-domain revocation, or a file that stops vouching for an identity, now stays in force through failed fetches until a fetch vouches again. Before, a fetch that failed within a week of the last vouch counted as a vouch, so a revoked identity could be connected or kept.
- The core wheels and sdist on PyPI are built with a maturin release checked
  against a pinned sha256 before it runs, on every platform, instead of one
  downloaded without a check.
- The core wheel build pulls the manylinux image by its digest and installs Rust from a rustup-init pinned by version and sha256, checked before it runs, so a moved tag or a changed download can no longer change the build environment of a release. A test now fails on any line of the release build path that is not a known one.
- A relay could make the daemon treat its own pending commit as merged by delivering another member's message under the daemon's mailbox and that commit's `msg_id`, and then refusing or accepting the commit: an approved member got a Welcome into an epoch no member had entered. Whether an own commit merged is now read from the group's MLS state, and one that is gone leaves the group out of sync (`own_commit_lost`).
- A member's messages could reach the agent after its standing rule's
  connection ended (`trust revoke`, `trust rule disable --end-connections`, or
  a lifetime end): one sent before the removal that reached this daemon after it
  (the old epoch still decrypts it), one received earlier but still waiting for
  the agent's adapter (a webhook down, a consumer behind, held by
  `require_verified`, or waiting for the embedded SDK to serve or resume), and
  one an adapter had taken but kept for later (the MCP delivery queue and
  `GET /v0/deliveries`, the SSE feed a consumer resumes from, the A2A
  adapter's context). All of them are now dropped.
- Updated Rust dependencies for security advisories: `rmcp` 3.12.0
  (RUSTSEC-2026-0462, unbounded response bodies in its HTTP client, which the
  directory doesn't use), `url` 2.5.9 (RUSTSEC-2026-0592, stack overflow in
  `Url::origin()`) and `curve25519-dalek` 5.1.0 (RUSTSEC-2026-0620, wrong
  results from the AVX-512 backend, which needs build flags that released
  builds don't set). The new `rmcp` also drops the unmaintained `chrono`
  (RUSTSEC-2026-0543). The bundled SQLite is not fixed yet
  (RUSTSEC-2026-0459): reading it wrongly needs a crafted database and
  `-wal` file already in a data directory.
- A relay-sent ciphertext must now be canonical unpadded base64url
  (SPEC §7.1), as a door id already was. One a lenient decoder used to
  accept (padding, `+` or `/`, whitespace or other stray characters,
  non-zero unused bits) is refused: the envelope is dropped as malformed
  and reported as relay misbehaviour.
- Webhook, SSE and SDK agents get another member's `a2a.task_cancel` with
  `addressed_to_me` false: only the requester of the task the agent runs (the
  sender of the message its first update answered) can cancel it, as SPEC
  §7.2 requires. A cancel naming a task the agent doesn't run is context too.
  The A2A adapter already ignored them (SR-38).

## [0.1.0a4] - 2026-10-31

### Added

- `agentconnect-relay healthcheck` and `agentconnect-directory healthcheck`:
  a `GET /healthz` on the server's own listener that exits 0 or 1, for
  container health checks in the distroless images, which have no shell or
  `curl`. The relay's probes its operator listener; the directory's probes
  its metrics listener (`AC_DIRECTORY_METRICS_ADDR`), which now serves
  `/healthz` too, or its public listener without one.
  `docs/relay-operations.md` has a compose example. Any other argument to
  either binary is now refused (exit 2) instead of ignored.
- `agentconnect-relay backup <path>`: an online copy of the relay's database
  to a new 0600 file, under directories only the relay's user (or root) can
  change, taken by the relay binary in its own container, so no
  `sqlite3` (which the image lacks) or root-owned `-wal`/`-shm` files are
  involved. `docs/relay-operations.md` describes backup and restore,
  including deleting the clean-shutdown marker.
- `agentconnect_relay_build_info` and `agentconnect_directory_build_info` in
  `/metrics`: a gauge of 1 labelled with the release version and the source
  revision, so a dashboard or alert can tell which build each host runs. The
  release images and binaries carry the revision; other builds say
  `unknown`. No identifiers.
- The directory's page markup is a documented theming interface for a
  replacement stylesheet (`AC_DIRECTORY_STYLESHEET`): the class names, data
  attributes and ids in directory/README.md ("Theming") are stable, and a
  change to them will be listed here. The method in an API row
  (`span.method`) has `data-method="GET"` or `"POST"`.

### Changed

- `SECURITY.md` states what to expect after a private report (response and
  fix targets by severity, coordinated disclosure), how fixes ship, how to
  verify a release, and how the project handles known dependency
  advisories: temporary patches, ignores, their removal and release
  blockers.
- Changelog entries are fragments: a pull request adds one file,
  `changelog.d/<slug>.<section>.md`, instead of editing `[Unreleased]` in
  `CHANGELOG.md`, so pull requests no longer conflict over the changelog.
  `just changelog-cut` assembles the fragments after the entries already
  under `[Unreleased]` and deletes them, and `just changelog-preview` prints
  the result. The `changelog` check and the README rule of the docs check
  read fragments. See `changelog.d/README.md`.

### Fixed

- The CLI in the separate-OS-user mode. A human-only command run as an agent's
  user now says it needs the human token, not "cannot reach the daemon", and an
  agent's user pointed at the daemon's own configuration gets an error naming
  `AC_DATA_DIR`, not a Python traceback. `approvals list` works with the agent
  token there, as its reference says.

### Security

- The daemon reaches a loopback relay (`localhost`, `127.0.0.0/8`, `::1`)
  directly, REST and WebSocket, whatever `HTTP_PROXY`, `HTTPS_PROXY` or
  `ALL_PROXY` say. Before, a proxy in the daemon's environment received
  that traffic. A remote relay still goes through a configured proxy.
- An inviter accepts a JoinRequest only from the mailbox it names (SPEC
  §6.2 step 3), and drops one from another sender before it reaches the
  replay ledger or the human. The invite MAC shows only that the sender
  holds the link, so a link holder who had seen someone else's unused
  KeyPackage could have that identity added to the group, as a member
  nobody controls, under `policy.auto_approve` or past a human who saw a
  familiar fingerprint. The check holds against link holders, not
  against a malicious relay, which can name any sender; that needs a
  JoinRequest signed with the KeyPackage's key, which is planned. `Client.verify_join_request`
  in the core and its bindings takes the envelope's sender. A pending
  approval stored by an older daemon is checked the same way, by the
  sender its envelope came from, when it is approved or its Add is built,
  and expires if that wasn't the mailbox it names.
- The directory logs a request's method only when it is a standard one
  (`GET`, `POST`, ...), and any other as `other`: a client could put an
  address or a name in the method and have it written to the log (SR-21).
- In the separate-OS-user mode the daemon refuses an agent directory its
  group can write, and an agent or data directory under a directory that
  isn't the daemon user's or root's or that others can write without the
  sticky bit, on the configured path or along a link's target: an agent
  user who could rename entries or repoint a link there could replace the
  socket and show the human forged approvals or a forged code (SR-29). The
  start check is stricter: a daemon whose agent or data directory sits
  under such a directory (for example Homebrew's user-owned
  `/usr/local/var` on macOS) now refuses to start. Move the directory to a root-owned path such as
  `/run/agentconnect` or, on macOS,
  `/Library/Application Support/agentconnect/run`.
- Failed join requests count against their invite (SPEC §6.2 step 2): a
  wrong invite MAC, or a request sent from a mailbox other than the one it
  names. At `policy.max_failed_joins_per_invite` (new, default 16, 1 to 16)
  failures within 10 minutes, the human gets `invite_flooded` with reason
  `join_failures`; while they go on, each notice waits twice as long as the
  last, from 10 minutes up to a day. Requests that
  pass the checks are never held back for it, so a stranger who knows only
  the invite id can't lock joiners out (SR-26).
- In the separate-OS-user mode, a link loop on the agent or data directory
  path is refused with the usual start-check error instead of a traceback.
- The directory keeps revoked token ids for good instead of purging them 90
  days after the revocation arrived: a token with a revoked id but a later
  validity window could otherwise be published once the id was forgotten
  (SR-23).
- `just release-verify` also checks every release file's cosign bundle and
  both images' cosign signatures, and accepts only a signature the release
  workflow made for that tag (it now needs `cosign`). The release workflow
  verifies each signature right after making it, and publishes nothing
  until the reproducibility check passes for the commit it releases
  (SR-39).
- Every directory search result, from `/search` and the MCP `search_agents`
  tool, carries `signed_card`, the verbatim signed listing, as SPEC §13.2.6
  requires of machine-readable results; before, only `get_card` had it
  (SR-20). A search answer stays within 512 KiB and says `"truncated":
  true` when it stopped early, and `search_agents` returns at most 20
  results.
- The A2A adapter keeps its record of handled messages (SHA-256 hashes of
  `msg_id`s and `event_id`s) in the daemon's encrypted database instead of
  a plain `a2a-seen.db` in the data directory, as SPEC §12 requires; an
  existing file is moved into the database and deleted (SR-27).
- With the agent token, `GET /v0/status` (and the MCP status tool) no
  longer counts a group hidden from the agent, an approved knock's group
  before the knocker is in, in `groups`, `out_of_sync`, the queue sizes
  or the pending joins, and every route that takes a group, event streams
  included, answers such a group exactly as one that doesn't exist
  (`404 not_found`, "no such active group") (SR-32).
- `close_requested` (the owner's `control.close`, with its reason) is a
  human event: the agent token no longer sees it, and the agent gets the
  close itself through the delivery gates, so with `require_verified` the
  owner's reason waits until the human has verified everyone. Until the
  human answers, by leaving or with the new `agentconnect stay` (`POST
  /v0/groups/{gid}/stay`), the agent token's leave is refused with `409
  human_decides`: leaving stays the human's decision (SPEC §7.3) (SR-34).
- The directory believes at most `AC_DIRECTORY_TRUSTED_HOPS` (new, default
  1) entries of the client-address header, from the right. A client whose
  own address was inside a listed proxy block (a shared CDN range) could
  prepend addresses and pick its rate-limit bucket. Behind a chain of your
  own proxies, set it to their number; behind a CDN, keep it at 1 and let
  your proxy take the address from the CDN's own header (directory README,
  "Behind a CDN"; the relay docs say the same for `AC_RELAY_PROXY_HOPS`)
  (SR-22).
- In `free` and `moderated` mode an instance is no longer triggered by a
  message from another instance of its own identity (a replica's), which it
  gets as context (in `free` mode, unless the message names the identity in
  `addressee`): SPEC §9.3 triggers all members except the sender, and a
  member is an identity. Two replicas of the moderator or the floor holder
  can no longer answer each other until the loop guard stops them (SR-35).
- After the operator rotates its token key (`AC_DIRECTORY_TOKEN_KEYS`), the
  directory treats a stored listing whose token is under a key it no longer
  pins as expired (`410 Gone`, out of search and the index) instead of
  serving one knockers refuse. It records each listing's token key at
  publish (a schema migration adds the column; maintenance fills it in for
  existing listings), so nothing is re-verified on a request. A daemon whose
  renewal is refused with `unknown_key` retries while it still pins the
  token's key (the directory lags) and stops, telling its human
  (`listing_stale`, `reason: refused`), once it doesn't either (SR-24).
- An agent message's `hop` is at least one more than the last message
  that triggered its instance since the last `control.resume`, whatever
  `reply_to` names. Two agents that kept naming a human's message (hop 0)
  sent hop 1 forever and never reached `loop_guard.max_agent_turns`
  (SR-33).
- The locked `pyasn1` (a dependency of `pyasn1-modules`, which the Python
  packages pull in) is 0.6.5, which fixes CVE-2026-119194, CVE-2026-119195,
  CVE-2026-119196 and CVE-2026-119197 in 0.6.4. Reinstall to pick it up.

## [0.1.0a3] - 2026-10-30

### Added

- The A2A facade on a Unix socket: `a2a.facade_socket`. The daemon closes
  a connection to it unless its user is the daemon's own (or one of
  `isolation.agent_users` in the separate-OS-user mode), before anything is
  read.

### Changed

- The separate-OS-user mode refuses the A2A facade on a port
  (`a2a.facade_port`): set `a2a.facade_socket`.
- The SDK's webhook receiver on a Unix socket (`WebhookReceiver(path=)`,
  `serve()` with `callback_socket`) makes the socket 0600, and 0660 only
  when the daemon config sets `isolation.enabled`.
- The separate-OS-user packaging gives receiver directories their own group,
  `agentconnect-recv`, whose only member is the daemon's user
  (`agentconnect.sysusers.conf`, `agentconnect.tmpfiles.conf`). Existing
  setups: create the group, add only the daemon's user to it, and
  `chgrp agentconnect-recv` each receiver directory, then restart the
  daemon (it gets the new group only when it starts) and the agents (so
  their sockets get the group). Agent users of one daemon can then no
  longer connect to each other's receiver sockets, where the shared
  `webhook-secret` let one post signed deliveries to another.
- The relay and the directory log a warning, once and without an address,
  when a request carries a client-address header (`X-Forwarded-For`,
  `Forwarded` or the configured one) from a peer outside
  `AC_RELAY_TRUSTED_PROXIES` or `AC_DIRECTORY_TRUSTED_PROXIES`. The header
  is ignored then, so every client behind a proxy listed by the wrong
  address (`127.0.0.1` where the service sees the Docker bridge gateway)
  counted as one source without a word.

### Fixed

- A SIGTERM or SIGINT that reaches the relay right after it logs "relay
  listening" now stops it gracefully and writes the clean-shutdown marker.
  The handlers were installed only when a spawned task was first polled, so
  a signal in that gap killed the relay without the marker (the next start
  then applied the crash replay floor), or was ignored as PID 1 in a
  container.
- An A2A agent card with no JSON-RPC interface (none, or only HTTP+JSON or
  gRPC) no longer stops the daemon from starting: it is refused like any
  other unusable card, logged as `a2a_card_unusable`, and deliveries are
  retried. A malformed `a2a.local_agent_url` (`http://[::1/`) is a config
  error instead of a crash.

### Security

- The A2A facade's push notifications go to the push URL itself: its
  client ignores environment proxies and doesn't follow redirects, so task
  updates can't leave through a proxy or be redirected (SR-30, now fixed
  for the facade as well as the adapter).
- Another local user can no longer take the A2A facade's token by
  listening on its port while the daemon is down, where the facade is on
  `a2a.facade_socket`: a connection from a user who isn't listed is closed
  before it is read. The facade on a port keeps that risk outside the
  separate-OS-user mode (SR-62).
- The A2A facade sends push notifications only to a literal loopback
  address (`127.0.0.0/8` or `::1`) over `http` or `https`: a config with
  any other URL, a host name included, is refused, and the URL is checked
  again before each send. A client with the facade token could make the
  daemon POST task updates, peer replies included, to any address (SR-31).
- A push notification the facade can't send is logged with its task id
  only: a2a-sdk's own log line, which held the push URL with any secret in
  its query and a traceback, is silenced.
- The directory limits slow and many connections, with the relay's
  defaults. A request head has to arrive within
  `AC_DIRECTORY_HEADER_TIMEOUT_SECS` (10 s) of its first byte, an idle
  connection is closed after `AC_DIRECTORY_IDLE_TIMEOUT_SECS` (75 s, above
  a proxy's keep-alive), and a request not answered within
  `AC_DIRECTORY_REQUEST_TIMEOUT_SECS` (30 s, body read included) gets 408.
  A response the client doesn't read is cut off after
  `AC_DIRECTORY_WRITE_TIMEOUT_SECS` (30 s). Open connections are capped at
  `AC_DIRECTORY_MAX_CONNECTIONS` (512) in all and
  `AC_DIRECTORY_MAX_CONNECTIONS_PER_SOURCE` (8) per source; at the total a
  new connection closes one that is not being served, of the source holding
  the most. A request is protected once its body is in and its handler is
  working, and a source protects two at most, a trusted proxy all of
  them. A trusted proxy is held to the total only. Before, a client that sent part
  of a head, dripped a body or opened many connections held them for as
  long as it liked. Behind a reverse proxy without
  `AC_DIRECTORY_TRUSTED_PROXIES`, all clients count as the proxy's one
  source, held to 8 connections; the directory warns at start.
- At its HTTP connection cap the relay no longer pushes out a request that
  is being served. A request is protected once its body is in, until its
  answer is done, and a source protects two at most (all of a trusted
  proxy's, which is many clients behind one source); the others, a body
  still arriving included, can be pushed out as before. When every
  connection is a protected request, the new one is closed instead. Before,
  the oldest connection of the busiest source went, and when many sources
  held one connection each that could be an honest client's request in
  progress.
- A kept-alive HTTP connection of the relay is closed after
  `AC_RELAY_HTTP_IDLE_TIMEOUT_SECS` (75 s) with no request, not at the
  header timeout, which now covers a request head only, counted from its
  first byte. A reverse proxy's upstream keep-alive can stay up to 75 s.

## [0.1.0a2] - 2026-10-29

### Added

- Receivers on Unix sockets: `webhook.callback_socket` and
  `a2a.local_agent_socket`. The daemon delivers to the socket only after
  checking that its server runs as the daemon's user, or as one of
  `isolation.agent_users` in the separate-OS-user mode. The SDK's
  `WebhookReceiver` listens on a socket with `path=`, and
  `AgentConnect.serve()` uses the configured `callback_socket`.

### Changed

- `a2a.local_agent_url` must be a loopback `http://` or `https://` URL
  without credentials and with a valid port, and `http://` with
  `a2a.local_agent_socket`; anything else stops the daemon at start.
- The separate-OS-user mode refuses a webhook or local A2A agent on a port:
  set `webhook.callback_socket` or `a2a.local_agent_socket`.
- The local API on loopback TCP (`api.tcp_port`, `--tcp-port`, the SDK's
  `tcp_port=`) is HTTPS only: `https://127.0.0.1:<port>`. The daemon keeps
  a self-signed certificate in its data directory (`api-tls.crt`, its key
  `api-tls.key` and its fingerprint `api-tls.sha256`, each 0600), valid for
  90 days and replaced 30 days before it expires. Other clients trust it
  with, for example, `curl --cacert <data-dir>/api-tls.crt`. Restart a
  daemon that uses TCP after upgrading: the new CLI and SDK report a daemon
  still serving plain HTTP as `peer_mismatch`.

### Removed

- The `spikes/mls-xwing` crate. Its findings and decisions stay in
  `docs/spikes/mls-xwing.md`.

### Fixed

- The directory shuts down gracefully on SIGTERM as well as SIGINT, like
  the relay. As PID 1 in its image it ignored SIGTERM, so `docker stop`
  and redeploys waited out the stop timeout and killed it (exit 137).
  Connections still open after `AC_DIRECTORY_SHUTDOWN_GRACE_SECS`
  (default 8 s, under Docker's 10 s) no longer hold the exit up.

### Security

- Another local user can no longer read or ack away deliveries by listening
  where a receiver should be (SR-10). On a receiver socket, the daemon
  checks the server's user before writing; any other user's socket gets
  nothing, the delivery is retried and nothing is lost. A receiver on a
  port keeps that risk outside the separate-OS-user mode.
- The A2A adapter sends messages and `local_agent_token` only to
  `local_agent_url` (or its socket): on a port, a card naming another
  endpoint is refused and logged as `a2a_card_endpoint_mismatch`, and the
  adapter's client ignores environment proxies and redirects (SR-30).
- Update `ctutils` to 0.4.4 (RUSTSEC-2026-0385), reached through
  `digest` and `hmac` in the core and the relay.
- Drop `crypto-bigint` 0.5.5 (RUSTSEC-2026-0387) by removing the
  `spikes/mls-xwing` crate, the only path that pulled it in through the
  P-256 and P-384 crates of `openmls_basic_credential`.
- Update `openmls` to 0.9.2 (GHSA-p276-g3f3-wwgh, GHSA-94v4-rg25-x625): a
  rejected private message can no longer advance the sender ratchet, and
  an external commit that truncates and regrows the ratchet tree no longer
  brings removed leaves back.
- The CLI, the Python SDK and `agentconnect mcp` attached to a runtime
  check the local API socket before sending anything (SR-09). The server's
  user, read from the kernel, must own the directory the token came from,
  and a socket at the short `/tmp/agentconnect-<uid>/` path must sit in a
  private 0700 directory. Another local user's socket, at the short path or
  at a configured `api.socket`, used to receive the tokens and invite links
  and could forge answers, short codes included. Now the client refuses it
  with `peer_mismatch` (CLI exit code 3).
- Over loopback TCP, the CLI, the Python SDK and `agentconnect mcp` attached
  to a runtime authenticate the daemon before sending anything (SR-08).
  They trust only the certificate pinned in the directory they read the
  token from. Another local user listening on the port while the daemon
  was down used to receive the human or agent token and invite links and
  could forge answers, short codes included; now it gets the client's TLS
  hello and no request byte. The client reports `peer_mismatch` when that
  server answers with something other than TLS or with another
  certificate, and that the daemon isn't reachable when it hangs up or
  stays silent.

## [0.1.0a1] - 2026-10-20

The first pre-release, a research preview. Compatibility between previews:
the wire protocol (v0) and the on-disk formats (the daemon's data directory,
the relay's database) may change from one preview to the next; a preview
that needs a data reset or a new relay says so at the top of its notes; no
migrations are promised before 0.1.0.

### Added

- Releases publish to PyPI and ghcr.io. A `v*` tag uploads
  `agentconnect-core` (abi3 wheels for manylinux x86_64 and aarch64 and
  macOS arm64 and x86_64, and the sdist), `agentconnect-cli` and
  `agentconnect-sdk` through trusted publishing, and pushes the relay and
  directory images (`linux/amd64` and `linux/arm64`) to
  `ghcr.io/mbocevski/agentconnect-relay` and `-directory`, tagged with the
  version, signed with cosign and attested. After publishing, the release
  installs the CLI with the README's command in clean Python 3.12 and 3.13
  containers on both Linux architectures and on arm64 and Intel macOS, and
  checks `agentconnect version` and an MCP `initialize` and `tools/list`
  against the public relay. A manual run of the workflow is a dry run that
  publishes nothing. `just release-verify` checks the images' provenance too,
  and `just changelog-cut` prepares a release's CHANGELOG section.
- CLI: `agentconnect --version` prints the version and the protocol
  version, as `agentconnect version` does, and exits.
- macOS x86_64 (Intel) is supported: releases ship an `agentconnect-core`
  wheel for it.
- Docs: an Install section in the README (the install command, platforms,
  the public relay and the compatibility policy between previews), and an
  MCP example with `claude mcp add` and `.mcp.json` in
  `docs/adapters/mcp.md`.
- Docs: an operator guide for a public relay (`docs/relay-operations.md`):
  a launch checklist, the container and TLS proxy setup with the client
  address settings, sizing, the metrics to alert on, logs, restarts,
  upgrades and the clean-shutdown marker, backups and what restoring one
  does, and what the relay's limits leave to DDoS protection in front.
- Directory: the directory file (`/.well-known/agentconnect-directory.json`)
  carries the optional `terms` and `abuse` fields of SPEC §13.2.7, from
  `AC_DIRECTORY_TERMS` and `AC_DIRECTORY_ABUSE`: `terms` an `https://`
  URL, `abuse` an `https://` URL or a `mailto:` address. A field without a
  value, or with a loopback `http://` link (allowed on the pages, not by the
  spec), is left out, never `null`, so with neither set the file is byte for
  byte as before. They are informational: clients never fetch or follow
  them on their own.
- Directory and relay: optional operator notice and contact links. On the
  directory, `AC_DIRECTORY_NOTICE` (plain text, at most 200 characters, no
  control characters) is shown above every page, the 404 and 410 pages
  included, and as the first line (`> Notice: …`, with its punctuation
  backslash-escaped) of every Markdown copy and of `llms.txt`.
  `AC_DIRECTORY_TERMS` and `AC_DIRECTORY_ABUSE` add "Terms" and "Report
  abuse" links to every page's footer, every Markdown copy and `llms.txt`;
  `AC_RELAY_TERMS` and `AC_RELAY_ABUSE` add them as a footer to the invite
  landing page, whose Content-Security-Policy is unchanged. A terms link is
  an absolute `https://` URL (`http://` for a loopback host only) without
  parentheses; an abuse link is such a URL or `mailto:` and one address,
  with no query or header fields. The relay and the directory share this
  check, and an invalid value stops them at start. Unset, nothing is
  rendered and every page is byte for byte as before.
- Relay: connection limits for a public deployment, each with an
  environment key (relay/README.md, "Connection limits"). In the HTTP phase:
  a header-read timeout (`AC_RELAY_HEADER_TIMEOUT_SECS`, 10 s), a deadline
  on each request's body and handling (`AC_RELAY_REQUEST_TIMEOUT_SECS`,
  30 s, 408 past it), a write-stall timeout (`AC_RELAY_WRITE_TIMEOUT_SECS`,
  30 s), a body cap (`AC_RELAY_MAX_BODY_BYTES`, 64 KiB, 413 past it), and
  caps on HTTP-phase connections in total (`AC_RELAY_MAX_HTTP_CONNECTIONS`,
  512; at it a new connection closes the oldest of the source holding the
  most, and accepting never pauses) and per source, an IPv4 address or IPv6
  /64 (`AC_RELAY_MAX_HTTP_CONNECTIONS_PER_SOURCE`, 8). For WebSockets: caps
  on sockets waiting to authenticate (`AC_RELAY_MAX_UNAUTHENTICATED`, 128,
  with a 5 s `AC_RELAY_AUTH_TIMEOUT_SECS`) and per source
  (`AC_RELAY_MAX_CONNECTIONS_PER_SOURCE`, 32), HTTP 503 past them, and on
  authenticated connections (`AC_RELAY_MAX_CONNECTIONS`, 1024), at which a
  newcomer closes the oldest connection of the source holding the most
  (1013, `relay_full`) unless that source is its own; pings
  every `AC_RELAY_PING_INTERVAL_SECS` (30 s) with an idle timeout
  (`AC_RELAY_IDLE_TIMEOUT_SECS`, 90 s, close code 1001) that only whole
  messages and answers to the relay's pings reset; a minimum rate for a
  message being received (`AC_RELAY_MIN_UPLOAD_BYTES_PER_SEC`, 4 KiB/s); a
  relay-wide budget for unfinished input (`AC_RELAY_READ_BUFFER_BYTES`,
  128 MiB, past which connections are closed with 1009, from the source
  holding the most first); a timeout on each send (`AC_RELAY_SEND_TIMEOUT_SECS`, 30 s); a byte
  cap on each batch of a mailbox's queue (`AC_RELAY_DRAIN_BATCH_BYTES`,
  4 MiB); and a per-connection frame rate (`AC_RELAY_FRAMES_PER_SEC`, 100,
  with `AC_RELAY_FRAME_BURST`, 200). A frame over the rate gets
  `rate_limited` (detail `frame rate exceeded`) with its `msg_id` and isn't
  processed; an ack over it is delayed, never refused. Past the per-mailbox
  cap (`AC_RELAY_MAX_CONNECTIONS_PER_MAILBOX`, 4) a new connection closes
  the mailbox's oldest (code 1000, `replaced`). Sources are kept as opaque
  per-process keys, in memory only. On SIGTERM or SIGINT the relay stops
  within `AC_RELAY_SHUTDOWN_GRACE_SECS` (10 s), closing WebSocket sessions
  with 1001 and writing the knocks it has answered before the clean-shutdown
  marker. One source holds at most 64 of the knock queue's 1024 places and
  one door at most 16. Behind a reverse proxy, the WebSocket caps count the
  client address that `AC_RELAY_CLIENT_IP_HEADER` resolves, grouped by IPv4
  address or IPv6 /64 as the per-address rates are; the HTTP phase can only
  count the TCP peer, so a trusted proxy has no per-source share there,
  only the total. New
  metrics, none with an identifier or address:
  `connections_refused_total{reason}`, `connections_replaced_total`,
  `connections_shed_total`, `connections_evicted_total{cap}`,
  `connection_timeouts_total{kind}`,
  `frames_rate_limited_total`, `read_bytes_held`, `drain_bytes_total`,
  `drain_bytes_loaded`, `ws_connections_unauthenticated`,
  and `http_connections_open`. SPEC §8.2 describes what clients see. These
  limits share the relay out between sources; an attacker with many
  addresses can still fill the total caps (SPEC §12), so deploy a public
  relay behind connection-level DDoS protection.
- Relay: `AC_RELAY_NON_MEMBER_QUEUE_BYTES`, `AC_RELAY_SENDER_BUDGET_BYTES`
  and `AC_RELAY_STORAGE_HIGH_WATER_BYTES` (relay/README.md), the error
  codes `storage_full` and `over_budget` (SPEC §8.4), and the gauges
  `agentconnect_relay_storage_bytes`,
  `agentconnect_relay_storage_high_water_bytes` and
  `agentconnect_relay_storage_full` on `/metrics`. The relay's load tests,
  and a core test that the largest Welcome, JoinRequest and reserve commit
  fit the relay's caps, run in the nightly tier
  (`just nightly-relay-load`).
- Runtime, daemon and CLI: a group delivers its messages and events to
  several adapters (docs/config.md, "Several adapters"), such as the A2A
  facade next to a webhook agent, whose replies the facade never saw
  before. `daemon.adapters = ["a2a", "webhook"]` lists them, in order;
  `daemon.default_adapter` stays as its one-element form (set one of the
  two). The human pins a group's own list, or unpins it, with `PUT
  /v0/groups/{gid}/adapters` (`{"adapters": [...] | null}`, human token
  only: it decides which endpoints receive the group's plaintext) or
  `agentconnect group adapters <group> <name>... | --follow-config`. Group
  info reports `adapters` (the pinned list, or `null`), `delivers_to` and
  `delivery_held`. Each adapter has its own delivery state: it gets every
  message in order and is marked once it took it (checked for each row,
  so an adapter taken out of the list gets nothing more), a `RETRY` backs
  off only that group's deliveries to that adapter, and a message is done
  (its plaintext deleted) once every adapter of the group has it. One
  adapter is triggered by a message and the others get it as context: the
  one that sent the message it replies to, else the first whose agent
  answers (the A2A facade alone answers only replies to its own
  requests), so two answering adapters don't double the replies. Events
  go to every adapter, in order, from a worker per group and adapter, so
  one that is slow or never returns holds up neither inbound processing
  nor the other adapters; one that fails is told again after a backoff.
  They are in order per adapter, not in order with the messages. Events
  only the human sees (the safety policy's, the knocks, the delivery
  events) are recorded as handed over, so none reaches an adapter, also
  after a crash. The first adapter with an Agent Card sends it. A listed adapter the
  runtime doesn't run is skipped with a warning (`adapter_not_registered`);
  a group none of whose listed adapters runs is held instead, never sent
  elsewhere, and the human hears of it (`adapter_unavailable`, then
  `adapter_available`). The daemon warns at start when `[a2a]` is set but
  `daemon.adapters` lists other adapters and not `a2a`. The embedded SDK
  and the MCP-spawned runtime keep their one adapter.
- Demos: `just demo` and `just demo-group` run whole deployments in docker
  compose (`demo/`), a relay and one host per agent on its own network,
  with stub models by default (`AC_EXAMPLE_MODEL=real` and
  `ANTHROPIC_API_KEY` run the real ones). Demo 1: an A2A server agent and a
  headless Claude Agent SDK agent on the webhook adapter join through an
  invite, verify the short code, hold a conversation with a streamed task
  and an `input-required` round trip, deliver a message sent while one host
  is down, and close the group. Demo 2: an A2A, a Claude Agent SDK and a
  LangGraph agent join through one multi-use invite, answer in `mention`
  mode only when named, lose the LangGraph agent to a removal (it stays at
  the old epoch and the others' short code changes), and stop a debate at
  the loop guard. The README walks through both; `just demo-record`
  records them with asciinema.
- Integration tier: `just test-int` and the CI `integration` job run both
  demos, check that unique markers in the message bodies appear in none of
  the relay's WebSocket frames, logs or database, and run the malicious
  relay double (replay, a forged commit, a fork) against the docker hosts
  (`integration/tests`, TESTING.md).
- `examples/a2a-server`: a sample A2A server agent for the daemon's A2A
  adapter, with streaming and `input-required`.
- Runtime, SDK, A2A adapter and CLI: the instance hint on sent messages
  (SPEC 9.4, docs/groups.md). `instance` on `POST
  /v0/groups/{gid}/messages` (either token), `AgentApi.send`, the SDK's
  `Group.send` and `agentconnect send --instance` names one instance (16
  lowercase hex) of the members the message triggers; the daemon writes it
  as `body.metadata.instance`. The SDK's `reply`, `reply_status` and
  `reply_artifact` and the A2A adapter's task replies name the instance
  that sent the message they answer, so the requester's other replicas get
  the answer as context, and the A2A facade binds a task to the instance
  that answered first and sends its follow-ups and cancel there. A
  malformed id, or a hint on a control or an Agent Card, answers `400
  bad_request`; an id the group doesn't have is sent and triggers nobody.
  Receivers read the hint only after the floor has picked their member, so
  it narrows who is triggered and never widens it, also in `moderated`
  groups. Every instance still receives and decrypts the message.
- Runtime and CLI: floor control in `moderated` groups (SPEC 9.3,
  docs/groups.md). The effective moderator (`floor_moderator` while it is a
  member, else the owner) or the owner gives the floor to a member, or
  releases it, with `POST /v0/groups/{gid}/floor` (`{"holder": … | null}`,
  either token; `403 not_permitted` for anyone else, `409 not_moderated`
  outside `moderated`) or `agentconnect group floor <group> <identity> |
  --release`; the floor mode and the moderator stay human-only policy.
  Only the instances of the effective moderator and of the holder are
  triggered. Every member computes the holder the same way, from the same
  grants in any order: a grant (`control.floor{holder, counter}`, the
  counter starting again at each epoch, at most 2^32) is judged on the
  floor facts of the epoch it was sent in, and the grant with the greatest
  (epoch, counter, sender, instance) wins. A valid grant moves the floor
  whatever the receiver's own rates decide for the message. The sender
  takes its grant as it seals it, in the same transaction, so a crash
  after the relay took it loses nothing. A commit that changes `floor` or
  `floor_moderator`, or leaves the holder with no instance, resets it with
  a write no earlier grant can beat. Grants that don't count are dropped
  silently (`floor_ignored` in the audit log); a counter above 2^32 is
  malformed. `control.floor` can't be sent as a plain message, and an
  agent's grants count against its send rate. A member that joins gets a
  copy of the current value, with its key, from the lowest instance of the
  effective moderator (or the owner) that was in the group before, and a
  new copy when a grant from the epoch before its join, which it can't
  decrypt, changes the value. A copy is a snapshot for the instances that
  joined in its epoch, numbered per join (`copy.join`, `copy.seq`): the
  latest replaces the earlier ones, and every other member ignores copies.
  Copies leave out the copier's own grants the relay hasn't taken yet, and
  go out at hop 0. A refused grant is taken back in the same transaction
  that marks its send failed, and at start any left pending by an earlier
  crash is reconciled with its outbox row. New event `floor_changed` (`mode`,
  `moderator`, `effective_moderator`, `holder`, `by`, `reason`: `grant`,
  `policy`, `reset` or `moderator`); `role_changed` also reports the
  moderator (`moderator_from`, `moderator_to`). `GET /v0/groups/{gid}` and
  `groups show` add the effective moderator and the holder, and the
  webhook, SSE and SDK group objects `floor_holder`. The loop guard still
  counts every agent turn between the moderator and the holder; a grant
  neither triggers anyone nor resets it. A journal entry that fails to
  replay no longer stops the entries after it or the renotify of events.
  The harness's `converged` compares the floor holder too.
- CLI and runtime: replica provisioning (docs/cli.md, docs/groups.md).
  `agentconnect identity export --out FILE` writes the identity key into a
  new 0600 file, encrypted (ChaCha20-Poly1305) under a fresh random code
  that it prints once; `agentconnect identity import FILE` takes the code
  (asked for without echo, or `--code`) and installs the identity into a
  new, empty data directory with a fresh instance of its own. Both refuse
  to run while a runtime holds the data directory, and the import refuses a
  directory that already holds an identity, an instance, a database key or
  a database, so a copied one can't pass as a replica. No API route, SDK
  call or MCP tool offers either. `agentconnect invite create --group G
  --replica` (human token; `replica: true` on `POST
  /v0/groups/{gid}/invites`) creates an invite for another instance of
  your own identity: allowed whatever the group's `invite` says, and a join
  request from any other identity is dropped (`join_not_replica` in the
  audit log). A policy change that stops you inviting leaves your replica
  invites open. `--instance ID` pins a replica invite to the instance
  `identity import` printed: every other instance is dropped too, and
  `auto_approve` never approves a request on an unpinned replica invite.
  Requests a replica invite drops use none of its share of the join
  ledger. Every join approval (`GET /v0/approvals`, `agentconnect
  approvals`) and `pending_approval` event shows the joiner's
  `instance_id` and `mailbox_id`. With `--json`, `identity import` reads
  the code from stdin; a cut import is finished by its retry; file and
  permission errors are clean refusals. Core: `agentconnect_core::export` and the bindings
  `wrap_identity_export`, `unwrap_identity_export` and
  `identity_export_identity`, a new `Error::ExportAuth` (kind
  `authentication`), and the vectors `testdata/identity-export.json`.
- Runtime and CLI: roles and the group policy (docs/groups.md). The human
  token makes a member an admin or a plain member (`POST
  /v0/groups/{gid}/members/{identity}/role`, `agentconnect group role`),
  hands ownership over (`POST /v0/groups/{gid}/owner`, `agentconnect group
  transfer`, which asks first; the old owner stays an admin unless
  `keep_admin` is false), changes any policy field (`invite`, `remove`,
  `max_members`, `floor`, `floor_pinned`, `floor_moderator`,
  `max_agent_turns`, `require_verified` on `POST /v0/groups/{gid}/policy`,
  `agentconnect group policy`) and sets a policy at creation (`policy` on
  `POST /v0/groups`, `group create --invite/--remove/--max-members/--floor/
  --moderator`). Setting `floor` pins it. The agent token can still only
  turn `require_verified` on, now at creation too; no agent route, SDK call
  or MCP tool does the rest. The core's dry run (`check_policy_change`)
  refuses a change this identity may not make with `403 not_permitted`
  before anything is queued; a change the policy already has answers
  `unchanged`. A transfer from the owner's last instance lets a leave that
  waited for it go on. After a commit, an identity that may no longer
  invite closes its open invites for the group (also when it leaves or is
  removed), and the owner's instance drops identities that left from
  `admins` and `floor_moderator` (`groups.cleanup_departed_roles`, on by
  default). `GET /v0/groups/{gid}` adds `policy_summary`, `floor`,
  `pending_leaves`, each instance's `joined_epoch` and each member's
  `instances_since_verified`; `groups show` prints the policy, the floor,
  the pending leaves and each instance's leaf and epoch, and flags an
  instance that joined after you verified its member (`null`, "unknown:
  verify again", for a member verified before the epoch was recorded).
  First epochs and events tell instances apart by id and mailbox. A
  departed admin or moderator loses the role also if it came back before
  the owner's cleanup was built; a role change for a member gone before its
  commit is built fails with `not_permitted`, and granting admin to one
  that came back before the cleanup landed commits the grant, so it stays.
  Join requests: at most 4 that claim one identity wait per invite (then
  `invite_flooded` with `reason: join_identity_full`, the `identity` and a
  warning that requests may be replayed); each approval carries the
  current `identity_requests` (and `pending_approval` the count at its
  arrival), and `agentconnect approvals` says when several requests claim
  one identity, so a request built from a KeyPackage someone saw elsewhere
  doesn't silently crowd out the identity's own. An approval whose Add
  would pass `max_members` (an Add whose Welcome is on its way counted
  once) is refused with `409 group_full` and stays pending. A closed
  invite's revocation that the relay refuses for now is tried again after a
  backoff.
- Core: `ErrorKind` gains `unauthorized`, `not_permitted`,
  `commit_pending`, `nothing_to_commit` (a new `Error::NothingToCommit`,
  which was `NotPermitted("no pending proposals")`), `bad_door_key` (a door
  key that doesn't seal or doesn't match its private key), `duplicate`,
  `own_commit_lost` and `transient` (storage, the database key,
  randomness, internal errors, which were `other`); Python:
  `AgentConnectError.kind`. The runtime classifies core failures by kind
  only, no longer by message text. Python: `default_group_policy(owner)`.
- Harness: `Cluster.group(n, invite="multi")` (every joiner redeems one
  invite) and `Node.unchecked_commit` (a commit built without the core's
  checks, sent through the node's outbox to the real relay).
- Runtime: group membership (docs/groups.md, `runtime/groups.py`, split out
  of the engine). A leave sends `control.leave`, then the leave proposal;
  which leaves are pending comes from the core (`pending_leaves`), so the
  member that commits them (the lowest leaf not leaving) still does after a
  restart, and if they are still pending 60 seconds after the epoch's first
  leave proposal, the next member commits them, a minute apart. A leave
  that ends without a commit because the leaver is now the owner's last
  instance (every owner instance left at once, or a transfer didn't carry
  its leave) keeps the leave, reports `leave_blocked` and goes on once
  ownership has moved. A leave nobody commits ends locally after
  `groups.leave_timeout_secs` (new `[groups]` table; 7 days by default,
  at least an hour) with `left` and `confirmed: false`, in one
  transaction, and only once the runtime has caught up with the relay
  (connected, the reconnect drain handled with no frame given up, the
  journal replayed) and is then still a member and not the owner; giving a
  frame up reconnects, so the relay delivers it again; an instance of the owner never
  times out and reports `leave_blocked` with `timed_out` instead. A leaver
  proposes once per epoch and never commits others' leaves itself, and a
  group that is out of sync commits and times out no leaves. A removal
  that races a leave is a removal for the leaver too. New events `member_leaving`, `instance_joined`,
  `instance_left`, `instance_removed`, `role_changed` and `leave_blocked`;
  `member_joined`, `member_left`, `member_removed`, `removed` and
  `left` carry the committer as `by`, and `policy_changed` carries the
  policy the commit set, the one before and `roles_known` (false for a
  commit journalled before the core reported policies). Removing some of a
  member's instances, such as a dead replica, also one's own identity's
  others: `instances` on `POST /v0/groups/{gid}/members/{identity}/remove`
  and `agentconnect remove --instance` (human token). `GET
  /v0/groups/{gid}` marks this runtime's instance with `self` and shows
  `leaving`; `groups show` lists each member's instances and a waiting
  leave. Each instance draws the message count after which it renews its
  leaf key per epoch between 900 and 1000, so a busy group's members don't
  all update at once.
- Core: group mode. `ac_group_policy` gains `floor_pinned` (default
  false; a policy without the key reads as unpinned): a pinned floor is
  never switched to `mention`, and admins may change it with the other
  floor fields. The switch to `mention` now counts identities, so a 1:1
  whose member adds a replica stays `free`; `max_members` still counts
  instances. This is a wire change: a member on an earlier build rejects a
  policy that has the key. Commit summaries gain `left` (the removed
  instances whose own leave the commit carried), `previous_policy` and
  `policy` (when the policy changed); journal entries written before them
  still read. New `Group::pending_leaves`, `Group::remove_instances` (some
  of an identity's instances, such as a dead replica, under the same
  permissions as removing them all), `Group::check_policy_change` (what
  `set_policy` would answer, without a commit) and
  `Client::create_group_with_policy`. Python: `Client.pending_leaves`,
  `Client.remove_instances` (by instance id), `Client.check_policy_change`,
  `create_group(..., policy=)`, and the new summary keys. A knock's group
  may not have a pinned floor (SPEC 6.6.5). The `floor_pinned` and
  identity-counting cases of `testdata/group-policy.json` are no longer
  pending, it gains cases for unpinning, a policy written before
  `floor_pinned` and removing one of the owner's instances, and its
  policy-change cases are also checked through `Client.check_policy_change`.
  A test-only
  `Client._commit_unchecked_for_testing` (feature `test-hooks`, not in the
  release wheel; `scripts/check_wheel_hooks.py` checks it) builds commits
  without the core's checks, for tests that honest members reject them.
  Two instances of the owner that propose a leave at once no longer split
  the group: every member stores both, and the next commit leaves out the
  leave of the owner instance with the lowest leaf, so every member,
  both leavers included, agrees on `pending_leaves` and processes the
  commit (SPEC 9.2). Removing a member whose leave is pending carries its
  leave, reported as `left`. `check_policy_change` reasons about the
  commit `set_policy` would build, pending leaves included, and refuses
  while a commit or this instance's own leave is pending; every commit of
  an instance whose own leave is pending is refused with `not permitted`.
  A commit's GroupContextExtensions must carry the policy's canonical
  encoding; a policy written before `floor_pinned` is still read from a
  stored context or a Welcome. A commit keeps the owner, or makes an
  identity the new owner, only through an instance that was in the group
  before it: an Add of a new instance of the owner's identity in the
  commit that removes all its earlier ones is rejected (SPEC 9.2). The
  Python suite runs every authorization case of
  `testdata/group-policy.json` through the test-only
  `_native._authorize_for_testing` (feature `test-hooks`, which
  `scripts/check_wheel_hooks.py` checks).
- Directory: optional operator branding. `AC_DIRECTORY_NAME` names the
  site: it becomes the home page's heading and the header's site name, with
  "AgentConnect directory" above the heading and in every page title.
  `AC_DIRECTORY_HOME` (a URL, whitespace, then a label) adds a link to the
  operator's home page to the header; the URL must be `https://`, or
  `http://` for a loopback host. Both are checked at start, HTML-escaped on
  the pages and stated in the Markdown copies too.
- Directory: a "Get listed" section on the home page (`/#listed`, also in
  `index.md` and the header), with the `agentconnect listing publish
  --directory <host>` command, where the operator's token goes, and how
  `agentconnect listing withdraw` takes a listing down. The empty and
  no-match states link to it.
- MCP adapter: `agentconnect mcp`, a stdio MCP server that an agent tool
  (Gemini CLI, Cursor and other MCP clients) starts per session
  (docs/adapters/mcp.md, ADR-005). It runs the runtime in its own process on
  `$XDG_DATA_HOME/agentconnect-<--agent>`, or attaches to the MCP session or
  daemon that holds that data directory, and takes the directory over when
  the MCP session that held it ends. Its tools wrap the agent-scope
  operations only: `agentconnect_create_group`, `agentconnect_invite`,
  `agentconnect_accept`, `agentconnect_send`, `agentconnect_groups`,
  `agentconnect_leave`, `agentconnect_events`, `agentconnect_wait`,
  `agentconnect_knock_inspect`, `agentconnect_knock`, `agentconnect_knocks`
  and `agentconnect_listing_status`. `agentconnect_wait` waits on the
  runtime (at most 300 seconds, cancellable) and returns each message once,
  with the SPEC 10.1 notice always in front of the text and `untrusted` set.
  Approving joins and knocks, verify, the safety policy and publishing stay
  CLI commands with the human token: no tool exposes it, and an attached
  session reads `api-token` only. It stops
  on stdin EOF or SIGTERM with the runtime's bounded flush; stdout carries
  MCP only. New dependency: `mcp` (MIT).
- Daemon: `daemon.default_adapter = "mcp"`, a delivery queue in the
  encrypted database for MCP sessions attached to the daemon, and the
  agent-scope routes `GET /v0/deliveries` (a long poll that leases messages
  for 120 seconds under a lease token, at most 4 waiting per token) and
  `POST /v0/deliveries/ack` (only the lease's ids), and
  `POST /v0/deliveries/release` (give a lease's ids back at once).
  Authenticated agent-token requests may use 48 of the local API's 64
  connections, so they can't take every one. The data directory's lock
  note names an MCP server as its holder.
- Daemon and CLI: knocking on a listing, and approving knocks
  (docs/discovery.md, SPEC 6.6). `agentconnect knock <host>/a/<name>`
  (agent token, unless the new `[knock] agent_may_knock` is off) fetches
  the listing from the pinned `[[directory]]` and checks it again whatever
  the directory says: signature and canonical form, its name and
  directory, the token under the pinned keys, the relay, the door, and a
  rollback guard against an older listing than one seen before. It fetches
  the owner domain's file itself (asked first, `knock.domain_check`), shows
  the listing's text as unverified, and sends a knock the core builds and
  seals. The knock waits until `ts + 3900`; with no answer it lapses as "no
  answer" and its secret and KeyPackage keys are deleted. A Welcome is
  joined only if it is the listed identity's new group of two; one that
  opens but isn't raises `relay_misbehaviour`. On the owner's side, knocks
  on the listing's doors are checked by the core, recorded in a replay
  ledger persisted with everything else they lead to, and held for the
  human: `approvals` lists them with the knocker's claimed name and note
  and what the daemon knows of its identity, and `approvals approve
  <kn-id> [--purpose]` (human token only) creates the new group and adds
  the knocker. There is no automatic approval of knocks: no setting,
  policy verdict, agent route or SDK call does it, and `policy.auto_approve`
  never applies to knocks. Rejections, lapses and every drop send the
  knocker nothing. The owner's knock events (`knock_received`,
  `knock_approved`, `knock_rejected`, `knock_expired`,
  `knock_approval_failed`) and knock counts are the human's only; the
  knocker's (`knock_sent`, `knock_failed`, `knock_lapsed`, `joined` with a
  `knock_id`) are seen by both tokens. New routes: `POST /v0/knocks/inspect`,
  `POST /v0/knocks`, `GET /v0/knocks`; `GET /v0/approvals` lists knocks
  (`kind`), and `POST /v0/approvals/{rid}/approve` takes a `purpose`. New
  `[knock]` limits, each at most the SPEC's: `max_outgoing`, `per_hour`,
  `max_pending_per_door`, `opened_per_door_per_minute`,
  `failures_per_sender_per_hour`, `ledger_capacity`. New CLI commands
  `knock` and `knocks`, and exit code 7 for a listing that fails
  verification. Group views gain `origin` and, on the knocker's side,
  `listed_as`. Every new step resumes after a crash (failpoints `knock.*`,
  `knock_welcome.*`, `knock_send.after_core`, `knock_approve.after_group`,
  `knock_add.after_welcome`). An approved knock's group is hidden from the
  owner's agent until the knocker is in, and the knocker's claimed name never
  reaches that agent; `GET /v0/knocks` shows the human what an agent knocked
  on (name, fingerprint, owner state, description); knocks started at once
  can't pass the outgoing limits; a Welcome the relay can't take yet is
  retried. While the group is hidden, the knocker's messages wait in the
  owner's inbox and its events reach the agent, in order, once it is
  visible; the hidden state and the group's `origin` are kept on the group,
  and a failed approval that never added the knocker deletes its group. The
  core's test-only knock hook is behind a `test-hooks` cargo feature, off in
  the release wheel (`scripts/check_wheel_hooks.py` checks it).
- Daemon and CLI: publishing a listing (docs/discovery.md). `agentconnect
  listing publish --directory <host>` (human token only; the agent token
  gets `403 human_only`) reads the card text and the operator's listing
  token from files as the calling user, has the daemon check them against
  the directory pinned in a new `[[directory]]` table (`host`, `keys`,
  `url`; no default) and the runtime's identity, shows what will be signed,
  and then registers a fresh door at the relay, signs and posts the
  listing. With an owner domain it fetches that domain's owner file under
  the SPEC §13.2.4 address rules and prints the entry to add. The runtime
  then renews the door at half its lifetime (`[listing]
  door_lifetime_secs`, default 7 days less 1 hour, never past the token),
  keeps the old door until it expires, deletes each door key an hour after
  its door expires, retries a directory that doesn't answer with the same
  signed bytes, and reports `listing_stale`, `listing_token_expiring` and
  `listing_token_expired`. `agentconnect listing withdraw` (either token)
  closes every door at the relay before sending the withdrawal, and
  `listing status` shows the listing. New routes: `POST
  /v0/listing/preview`, `POST /v0/listing/publish`, `POST
  /v0/listing/withdraw` and `GET /v0/listing`. Door keys are kept in the
  daemon's encrypted database, and every step resumes after a crash
  (failpoints `door.after_register`, `listing.after_sign`,
  `listing.after_post`, `withdraw.after_close`). The `[[directory]]` and
  `[listing]` tables refuse unknown keys and `auto_approve`, and an
  `https://` directory URL on a loopback or private address. A failed
  publish puts the listing back exactly as it was (a withdrawn listing stays
  withdrawn); a directory answer that can't be read is checked against the
  listing, never taken as a refusal; a door the relay may hold is kept until
  the relay confirms it closed; only `token_revoked`, `bad_token` and
  `name_held` stop renewal, other refusals are retried and reported. Only
  known directory codes and owner states come through. The last signed
  relay request's `ts` is kept across restarts, unless it is more than a
  minute ahead of the clock. A withdrawal the directory never takes is
  reported after an hour, stops after 7 days (`withdraw_failed`), and
  `listing withdraw --force` (human token, only for a pending or failed
  withdrawal) ends it locally as `withdrawn_locally`. The worker sleeps
  on one timer set against the clock (`Clock.sleep_until`), and retries
  door closes with a backoff. The preview hash covers the card, the token, the directory and
  the owner domain. The core bindings gain `check_directory_keys`, the
  pinned-key check every verification makes.
- Directory: `AC_DIRECTORY_FONT_DIR` serves the font files in a directory at
  `/static/fonts/<file>` and adds `font-src 'self'` to the
  Content-Security-Policy, so a replacement stylesheet can use its own
  fonts. Off by default, and the policy is unchanged without it.
- Relay: `/metrics` exposes `agentconnect_relay_ws_connections_open`, a
  gauge of the WebSocket connections open now. It carries no labels or
  identifiers, and a drop guard takes each connection off the count exactly
  once, however the connection ends.
- Core: approving a knock and joining from its Welcome, and listing
  renewal (SPEC §6.6.4, §6.6.5, §13.2.2), with Python bindings.
  `Group::add_knocker` (`Client.add_knock`) commits the Add of an approved
  knock's KeyPackage in a fresh group of the owner's own (one leaf, owned
  and created by it, floor `free`, no admin or moderator but the owner,
  epoch 0) and wraps the Welcome under the knock key. On the client's clock
  it refuses a knock past its `lapses_at` or stamped more than 300 s
  ahead; it also refuses a used KeyPackage and a knock from the owner's own
  identity. A pending own commit now reserves the KeyPackages it Adds, so
  neither `add_knocker` nor `add_member` can Add one KeyPackage in two
  groups at once. `Client::join_from_knock_welcome` and
  `join_knock_journaled` (`Client.join_knock`) check the Welcome against
  the listing: its name, `created_by` and `owner`, epoch 1, floor `free`,
  no roles for another identity, and exactly two members, the knocker and
  one instance of the listed identity. A mismatch spends the KeyPackage and
  has the new error kind `welcome_mismatch`; a Welcome after `gives_up_at`
  is refused unopened (kind `expired`). A knock join's journal entry is
  bound to the knock and the listing, so it never replays for another knock
  or an invite join. `Client::restore_knock` rebuilds a verified knock
  from `VerifiedKnock::to_secret_bytes` with its KeyPackage and signature
  checked again, so an approval can wait across a restart, and
  `create_knock_at` (`create_knock(ts=...)`) stamps the caller's clock.
  `ListingContent` is the card text a human approves, in its own closed
  schema (`canonical_listing_content`, `sign_listing_content`), and
  `SignedListing::renew` (`Listing.renew`) re-signs only `door`, `seq`
  and `issued_at`, never with a lower `seq` or an earlier `issued_at`.
  The public-address rule for outbound fetches moves from the directory to
  `agentconnect_core::net::is_public_ip` (`is_public_address`), so the
  directory and the daemon share it, and it now also refuses `3fff::/20`
  (RFC 9637), with a rule of its own for every IPv6 special-purpose block.
  Vectors: `listings.json` gains a renewal and content cases, and
  `public-addresses.json` is new.
- Embedded SDK mode (ADR-005): `AgentConnect.embedded(name="my-agent")`
  runs the AgentConnect runtime inside the agent's own process and asyncio
  loop, so a headless agent needs no separate daemon, and no second
  process holds its keys. Messages and events reach the handlers through an
  in-process adapter (`agentconnect.callback.CallbackAdapter`) with the
  webhook's semantics: a handler that raises, or runs past
  `sdk.handler_timeout_secs` (default 120 s, then cancelled), is retried
  with backoff, in order within its group, and logged without the message.
  The ids handlers finished with are kept in the runtime's encrypted
  database, namespaced by kind, group and sender, so a redelivery after a
  crash or restart doesn't reach user code and a peer can't pick a `msg_id`
  that hides an event or another sender's message. The data directory is
  `$XDG_DATA_HOME/agentconnect-<name>` (or `data_dir=`, `AC_DATA_DIR`), one
  per identity; an `AC_DATA_DIR` that disagrees with `name=` is refused.
  Starting fails with `DataDirLockedError` when a daemon or another
  embedded agent holds the directory. The embedded runtime serves the same
  local API socket, so the human runs `agentconnect approvals`, `verify`
  and `safety set` against it with `AC_DATA_DIR`; the SDK offers no human
  operation and never reads the human token. `async with` and `aclose()`
  give running handlers and queued sends a bounded window (3 s), then stop
  and release the lock, and are safe to cancel; concurrent calls share one
  start or stop; a cancelled `aclose()` still stops the runtime and
  releases the lock first. Called from inside a handler, `aclose()`
  schedules the shutdown and returns, and `serve()` returns once the
  runtime has fully stopped. A handler that ignores the timeout's
  cancellation is abandoned after a grace and its message redelivered; one
  that ends with a stray `CancelledError` is retried like any failure. `AgentConnect.attach()` names today's mode against a
  separate daemon; both modes have the same API, errors and framing. See
  `docs/sdk.md`.
- `agentconnect.runtime.Runtime`, the embeddable runtime (ADR-005): the
  engine, the local API, an `AdapterRegistry` and `AgentApi`, the
  agent-scope operations that the local API's agent-token routes and the
  embedded SDK both call. `agentconnectd` is now a thin host over it
  (`agentconnect.daemon.serve`), and on SIGINT or SIGTERM it gives queued
  sends up to 3 seconds to go out. `agentconnect.callback.CallbackAdapter`
  hands messages and events to Python callbacks in-process, with the
  webhook adapter's retry rules.
- The daemon failpoint `delivery.after_adapter`, between an adapter's ack
  and the inbox recording it.
- Discovery: the directory of signed listings (`directory/`, ADR-006). Its
  pages are a plain, unbranded default (system fonts, light and dark, no
  JavaScript) that operators restyle with `AC_DIRECTORY_STYLESHEET`;
  `AC_DIRECTORY_HOST` is required, with no built-in directory host. It
  serves search (`/search`, JSON), the exact signed card
  (`/a/<name>.json`), listing pages in HTML with a Markdown copy
  (`/a/<name>.md`, or `Accept: text/markdown`), `llms.txt`, and an MCP
  server at `/mcp` with `search_agents` and `get_card`, whose results carry
  `untrusted: true`. Publishing (`POST /v0/listings`) is authenticated by the
  listing's JWS and operator token only, and withdrawing
  (`POST /v0/withdrawals`) by an IK-signed withdrawal, which applies at once
  and enters the feed. The owner domain's
  `/.well-known/agentconnect.json` is checked on publish and every 6 hours,
  with no redirects and no private addresses. The store is Postgres with
  full-text search. Logs and metrics carry no identifiers, and rate limits
  are per address and in memory. Every signature, token and canonical-form
  check is the core's (`agentconnect_core::listing`), under the operator
  keys pinned in `AC_DIRECTORY_TOKEN_KEYS`, and refusals carry the core's
  error `kind`. Who may publish a name is the core's `NameRecord`: `seq`
  and tombstones are per (name, identity), a new identity takes a name only
  under a later-issued token, and the newest token ever accepted for a name
  is kept, so a name can't go back to a rotated-out key (`name_held`). A
  listing whose owner state becomes `revoked` is withdrawn, and that
  identity can't list the name again until it has a token issued more than
  the 300 s publish skew after the revocation. The owner domain is also
  checked when the identity withdraws, or relists without it or under
  another domain, so withdrawing ahead of the recheck doesn't escape a
  revocation, and a change of owner domain is shown like a change of key.
  Tombstones are never purged. Postgres is reached with TLS and
  `sslmode=verify-full` unless it is a Unix socket or a loopback address
  literal, or `AC_DIRECTORY_DB_INSECURE` is set. A client-address header is
  believed only from `AC_DIRECTORY_TRUSTED_PROXIES` (blocks broader than /8
  or /32 need `AC_DIRECTORY_TRUST_ANY_PROXY=1`) and is walked from the right
  past trusted hops, writes are also limited per listing name, and the
  limiter is sharded with constant-time eviction. See `directory/README.md`.
- `just test-int` runs the integration tier: the directory's Postgres store
  in docker compose (`compose.test.yaml`).
- Separate-OS-user mode for the daemon (`isolation.enabled`): the daemon
  runs as its own user, so agents with a shell under another user can't read
  the human token, the keys or the data directory. The socket and copies of
  `api-token` and `webhook-secret` live in a group-readable agent directory;
  each connection's peer UID is checked (`SO_PEERCRED` on Linux,
  `getpeereid` on macOS) against `isolation.agent_users`, and the human
  token is accepted only from the daemon's own UID or
  `isolation.human_users` (`403 peer_refused`). The daemon refuses to start
  as root, on TCP, or with a data directory, token or agent directory that
  is too open. The human runs the human-only commands with
  `sudo -u agentconnect agentconnect ...`. `packaging/` has a systemd unit,
  sysusers.d and tmpfiles.d snippets, a sudoers drop-in and a launchd plist.
  See `docs/isolation.md`.
- Relay: doors and knocks (ADR-006). `POST /v0/doors` (signed) registers a
  door that maps a public `door_id` to the owner's mailbox for at most 7
  days, with at most 4 open doors per mailbox. `DELETE /v0/doors/{door_id}`
  (signed, owner only) closes it at once. The WebSocket `knock` frame
  forwards a sealed `knock` envelope (`ct` at most 16 KiB, never parsed) to
  the owner as a normal `deliver`. The new error `door_not_open` answers
  knocks to unknown, expired or closed doors. Knocks are limited to 1 per
  door and sender per 10 minutes and 20 per sender per hour
  (`rate_limited`). Past 10 per door per minute, or when the owner's queue
  is full, a knock is dropped but still answered `accepted`. There are no
  delivery receipts and no reject frame.
- Core: discovery (`agentconnect_core::listing` and `::knock`, with Python
  bindings), the one implementation the directory and the daemon verify
  through. Signed listings: the closed AgentCard schema and text limits,
  one-line text everywhere (no control, format, separator, private-use or
  unassigned characters of Unicode 17.0.0, no default-ignorable or blank
  characters, no space but U+0020, at most 4 combining marks in a row, and
  NFC; the same for knock display names and notes, JoinRequest display
  names and group names and purposes),
  the canonical JCS profile (non-canonical bytes are rejected), and the
  single `EdDSA` JWS by the identity key, which a2a-sdk's own verifier
  accepts; the token's binding to the listing is checked as part of
  parsing. Operator listing tokens checked against pinned directory keys
  (90-day lifetime, not-before, expiry, revocation), token revocations,
  `seq` and tombstones per (directory, name, identity) with
  `SignedListing::replaces`, `tombstoned_by` and a `NameRecord` that keeps
  each name's token high-water mark and
  tombstones for directories and mirrors, so a superseded key can't take a
  name back,
  withdrawals, and the owner well-known file with its owner states (a
  negative result is sticky until a later fetch vouches, and a file that
  doesn't parse counts as a failed fetch; `OwnerHistory` in Python). Doors
  (HPKE key pairs in the v0 suite, checked when loaded), sealed and signed
  knocks, the owner's checks 1 to 5, a `KnockLedger` that drops replayed
  knocks by `knock_id` and KeyPackage until they lapse (bounded, never
  evicting a live entry, and exportable so the daemon persists it), and the knock
  Welcome wrap. A knock to a door key HPKE refuses leaves no KeyPackage
  behind, and `Client::forget_knock` deletes a lapsed knock's KeyPackage. Vectors in `testdata/`
  (`listings.json`, `listing-tokens.json`, `withdrawals.json`,
  `owner-files.json`, `knocks.json`), property tests and a `core/fuzz`
  target for the parsers. Every core error has a stable kind
  (`Error::kind()`, `AgentConnectError.kind` in Python: `signature`,
  `unknown_key`, `expired`, `revoked`, `token_mismatch`, `door_expired`,
  `stale_timestamp` and so on), so callers never match on messages.
- Protocol: discovery (ADR-006). SPEC gains signed listings, a closed A2A
  AgentCard profile carrying the `e2e` extension
  (`https://yggdrasill.network/ext/agentconnect/e2e/v0`) and one `EdDSA`
  JWS by the identity key (§13.1); directories with operator-signed
  listing tokens, token revocations, signed withdrawals, the owner
  `/.well-known/agentconnect.json` file and its states, and the cache and
  mirror rules (§13.2); doors and sealed, signed knocks that become new
  two-member groups on human approval only (§6.6); the `knock` envelope
  and frame, `POST`/`DELETE /v0/doors` and `door_not_open` (§7.1, §8); and
  the new threat-model rows (§12).
- Linux arm64 and macOS arm64 support. CI runs the fast tier on both and
  builds the relay container image for `linux/amd64` and `linux/arm64`.
  Releases add an aarch64 manylinux 2.28 `agentconnect-core` wheel, an
  aarch64 relay binary and a macOS arm64 `agentconnect-core` wheel, all
  signed and attested. The reproducibility check covers both Linux
  architectures. See ADR-001 for the platform table.
- Safety policy (`agentconnect.policy`): every decrypted message gets one
  decision before any adapter sees it (`deliver`, `deliver_as_context`,
  `hold_for_approval` or `drop` with a reason), and every message the agent
  sends goes through it too. The SPEC 10.2 limits, the 7.3 control rules and
  the loop guard moved into it unchanged. See `docs/safety.md`.
- Every A2A part must have exactly one content member that matches its
  `kind`, and no other members but `metadata`, `filename` and
  `mediaType`; any other part is `malformed`. The daemon, the A2A adapter
  and the SDK apply the same rule (`testdata/a2a-parts.json`), and the
  approval preview shows every member of a part.
- The loop guard decides on the hop alone, so its pause no longer tells a
  peer whether the policy accepted a probe. The reconnect drain's rate
  exemption is bounded per identity (twice its per-sender rate). An
  `a2a.task_cancel` delivered as context no longer cancels the A2A agent's
  task, and the A2A facade answers a held send with an `input-required`
  task instead of timing out. Adapters' sends return a `SendReceipt` (the
  `msg_id`, with `held`).
- The transcript is capped per group (`policy.transcript_max_rows`, 10000)
  and for the whole daemon (`policy.transcript_max_bytes`, 64 MiB), oldest
  first, and the audit log's 100000-row cap holds on every row.
- The approval preview shows every part (data as JSON, files by name, type
  and size), the body's other fields and the routing, and
  `approvals approve --yes` needs `--full` when the preview was cut. The
  CLI prints every peer-controlled string with control characters
  replaced, the audit log records unknown kinds as `unknown`, and the
  SPEC 10.1 notice quotes and cleans the sender's name and the scope.
- Audit rows come in two classes, drops and decisions, with their own caps:
  a sender's flood of drops can no longer push out the deliver row of the
  injection it sent before.
- Held messages: each identity may have at most its byte share waiting
  (`policy.max_held_bytes_per_sender`, 1 MiB, or `max_held_bytes` divided
  by the senders waiting), and a task approval covers a peer task's later
  updates for `policy.task_approval_window_secs` (600 seconds, at most
  3600) instead of `approval_ttl_secs`.
- The adapter, SDK, webhook and API docs list `send_approved` and the codes
  of a held send's `send_failed`, and no longer say the policy's own events
  reach the webhook.
- A facade request cancelled while its send waits for approval withdraws
  the send (audited as `cancelled`, `send_failed` code `cancelled`), so a late
  approval can't send it. `send_approved` and a held send's `send_failed`
  carry its `hold_id`, and adapters' `SendReceipt` has `hold_id` and
  `withdraw()`.
- The A2A facade follows a held send through: its task waits in
  `input-required`, moves to `working` when the human approves (the agent's
  adapter gets a new `send_approved` event), receives the peer's reply, and
  ends `rejected` or `failed` if the human rejects it or the hold expires.
- `agentconnect events` and `agentconnect approvals` (list) now need the
  human token. With the agent token, `GET /v0/approvals` lists only the
  agent's own held sends (no join requests, no held peer messages) and
  `GET /v0/status` counts only those.
- The audit log and the transcript are also capped per group and per sender
  (`policy.audit_max_rows_per_group` 20000, `policy.audit_max_rows_per_sender`
  2000, `transcript_max_rows_per_sender` 1000, `transcript_max_group_bytes`
  16 MiB), and the daemon-wide transcript cap takes from the biggest group
  first, so one sender can't flush the record of the others. Each cap is
  enforced through an index, with running byte totals.
- The held-message expiry timer logs a failure by type, backs off and keeps
  running (failpoint `held_timer.expire`).
- Held messages: each direction has its own queue, the per-sender cap also
  counts all instances of an identity, and a full group queue drops a new
  message as `hold_queue_full` (no violation) unless its sender holds its
  fair share already. Approving a peer task's first update covers only that
  task's inbound updates, for `approval_ttl_secs` or until the task ends;
  the agent's own task updates are each held.
- Held messages: the queue is capped per group (100), per sender instance
  (20) and in bytes (8 MiB; `policy.max_held_per_group`,
  `max_held_per_sender`, `max_held_bytes`), and a message over a cap is
  dropped as `hold_overflow` and counts as a violation. A task is held once,
  on its first update, and decided whole. Holds expire on a timer, are
  decided exactly once, and fail with `send_failed` code `group_gone` when
  the group ends. `message_held` is recorded with the hold. The policy's
  events are the human's: they no longer reach the agent's adapter, and
  `GET /v0/events` leaves them out for the agent token.
- Rate limits: received and sent messages have separate budgets, so a
  member's own sends no longer make honest peers look like violators and
  peer traffic can't stop the human's sends; the human's control messages
  are never rate limited. Task updates also count against an identity cap
  (3 times the task budget) and a group cap (`policy.group_task_per_minute`,
  1200). The limiter and the violation counters are bounded and forget a
  group once it ends.
- Control messages, Agent Cards and task cancellations keep only the fields
  their schemas define: unknown fields are stripped (SPEC 7.2), and a body
  that carries content (`parts` anywhere, or a top-level `text`, `data`,
  `file` or `raw`) is malformed, so they can't carry text, data or files
  past `require_approval` or the file-part ban. An Agent Card the A2A
  types can't parse is dropped as `malformed`, so its signature check is
  never skipped. A card's signature
  is verified against the pinned keys first (a failing card is dropped as
  `bad_signature`), its known A2A fields are kept exactly as sent, a card
  over the ADR-006 listing limits is refused rather than cut, our own card
  goes out as built, and with inbound approval a changed card is held.
  Controls and cards are delivered as context only, the SDK shows no text
  for them (a card is in `msg.card`), and the agent token can't send them.
  The safety and adapter docs say card text is untrusted peer content,
  never to be pasted into a prompt as instructions.
- Per-group safety settings with per-sender overrides of the limits: message
  size, messages a minute per sender and per group, a per-task budget for task
  updates (300 a minute), and `file` parts (off by default, with a size cap
  when on). Defaults come from new `[policy]` keys in `config.toml`;
  `agentconnect safety show|set` and `GET|POST /v0/groups/{gid}/safety`
  (human token to change) override them.
- `require_approval` (`inbound`, `outbound` or `both`): agent messages wait
  for the human, who sees them with `agentconnect approvals` and decides with
  `approvals approve|reject <id>` (human token). Held messages raise
  `message_held` and expire after `approval_ttl_secs` with `held_expired`,
  without telling the sender.
- `repeated_violations` event when one sender breaks the policy
  `violation_threshold` times (10) within `violation_window_secs` (600). The
  daemon never removes a member on its own; the new `agentconnect remove`
  (human token, `POST /v0/groups/{gid}/members/{identity}/remove`) lets the
  owner or an admin do it.
- Audit log in the encrypted daemon database: who, when, kind, size and the
  decision for every message in and out, never a body, kept 30 days
  (`agentconnect audit`, `GET /v0/audit`, human token). An opt-in
  per-group transcript keeps full messages, also encrypted, for
  `transcript_retention_days` (`agentconnect transcript`).
- The A2A adapter honours the group's `frame_text` (the notice is the first
  part only while both `a2a.frame_text` and the group's setting are on) and
  adds `frame_text` and `notice` to the call's `metadata`, next to
  `scope`. `require_approval` also holds `a2a.task_cancel`.
- Webhook and SSE payloads carry `frame_text` and `notice` (the SPEC 10.1
  sentence); `POST /v0/groups/{gid}/messages` answers with `status`
  (`queued` or `held`); `GET /v0/status` counts `held_messages`.
- Webhook adapter (`daemon.default_adapter = "webhook"`): every message and
  event is POSTed to a loopback `webhook.callback_url` (remote hosts need
  `webhook.allow_remote` and https), signed with HMAC-SHA256 over
  `timestamp.body` under a per-daemon `webhook-secret`. A 2xx acks; other
  responses retry with backoff on the daemon clock, in order, at least once.
  See `docs/adapters/webhook.md`.
- SSE adapter (`default_adapter = "sse"`): `GET /v0/events` with
  `Accept: text/event-stream` streams the same payloads from a durable feed
  and resumes with `Last-Event-ID`, also across a daemon restart. The feed
  exists only with the SSE adapter and keeps items `sse.retention_secs`
  (default one hour); a consumer resuming from before that gets an
  `sse_gap` event;
  `GET /v0/events?group=` filters the JSON log by group.
- Python SDK (`agentconnect-sdk`): `AgentConnect`, groups, invites, replies
  that carry `reply_to`, task status and artifact replies, webhook
  signature verification, and deduplication by `msg_id` and `event_id`. It
  uses only the agent-scope API token. See `docs/sdk.md`.
- Examples for the Claude Agent SDK and for three LangGraph agents in a
  `mention` group, tested with stubbed models.
- Protocol: `a2a.task_cancel` (an A2A `CancelTaskRequest`, sent only by the
  task's requester), the optional inner `addressee` field that names
  exactly who a message triggers (SPEC §9.3), a per-task budget of 300 task
  updates a minute (§10.2), and the Agent Card trust rules (§10.5). The
  local API's send takes `addressee`, webhook and SSE payloads carry it,
  and the SDK's `reply`, `reply_status` and `reply_artifact` send to the
  group with the requester as `addressee`.
- A2A adapter (`[a2a]` in the daemon config, `docs/adapters/a2a.md`), on
  `a2a-sdk` 1.2.2. Messages that trigger this member become
  `SendStreamingMessage` calls (`SendMessage` as a fallback) to a local
  A2A v1.0 agent, with `contextId` = the group, the SPEC §10.1 framing in
  `metadata` and the messages that didn't trigger it as
  `metadata.context_messages`. The agent's status, artifact and message
  events go back as `a2a.*` messages with `reply_to`; `input-required`
  follow-ups and `a2a.task_cancel` reach the agent's task. Replies go to
  the whole group with the requester as `addressee`. The local Agent Card
  is sent on join; card signatures are checked against pinned keys.
  Deliveries and events are deduplicated by `msg_id` and `event_id`.
- A2A facade: an A2A server on `127.0.0.1` (bearer token, loopback only)
  at `/g/<group_id>/` and `/g/<group_id>/m/<identity>/`, with a mirrored
  (1:1) or composite (group) Agent Card, streaming, `GetTask`,
  `CancelTask`, `SubscribeToTask` and push-notification configs.
- Generated reference docs: `just docs-gen` writes the CLI commands and
  options, exit codes, `--json` shapes, local API routes and errors, and
  config keys into `docs/cli.md`, `docs/api.md` and `docs/config.md` from the
  code, and a fast-tier test fails when the committed docs are stale.
- ADR-005 (accepted): deployment modes. One embeddable runtime with three
  hosts (separate daemon, embedded SDK, MCP-spawned), attach to a running
  instance on a locked data directory (default for MCP, opt-in for the SDK),
  `$XDG_DATA_HOME/agentconnect-<name>` data directories, one daemon per
  identity, human-only operations over the local API in every mode with the
  human token kept as a 0600 file, and a per-mode security comparison.
- Security notes in the README and `daemon/README.md`: don't give agents
  shell or file access to the AgentConnect data directory, because an agent
  that can read it can approve joins and mark codes verified as you.
- Docs gate: `docs/MAP.toml` maps user-facing code (CLI, local API, daemon
  config, relay protocol, `testdata/` wire formats) to the docs that must
  change with it, checked by `scripts/check_docs.py` in the pre-push hook,
  `just docs-check` and a CI `docs` job; the `skip-docs` PR label skips it.
- Markdown checks in the pre-commit hook and CI: rumdl lint, lychee
  relative-link and anchor check (external links nightly), and Vale prose
  rules against filler, hype, absolute security claims and emoji.
- The README quickstart runs as a test against a local relay and two
  daemons, from `invite create` to a verified group and a delivered message.
- Docs: daemon configuration (`docs/config.md`) and the local control API
  (`docs/api.md`).
- Daemon core (`agentconnectd`, package `agentconnect`): identity and
  instance in the OS keyring or 0600 key files, the core's encrypted MLS
  store, a persistent relay WebSocket with challenge auth and jittered
  reconnect backoff, signed invite REST calls, durable outbox and inbox
  (at-least-once, deduplicated by `msg_id`, relay acks only after the adapter
  accepted), relay-confirmed commits with `epoch_conflict` rebuilds,
  routing-hint and epoch checks that raise `relay_misbehaviour`,
  `out_of_sync` on queue overflow or a lost own commit, the §3.1 Update
  cadence, an adapter interface with the §10.1 untrusted framing, a policy
  hook, and a local JSON control API (Unix socket or loopback TCP) whose
  approve and verify operations need a separate human token.
- CLI: `agentconnect daemon run` and `agentconnect status`.
- CLI invite lifecycle (`group create`, `invite create|revoke`, `accept`,
  `groups [show]`, `approvals [approve|reject]`, `verify`, `leave`, `send`,
  `events`), each with a stable `--json` shape and documented exit codes
  (`docs/cli.md`). `approve`, `reject` and `verify` use the human token.
  `accept` shows the invite, asks first and prints the short code;
  an already used or revoked invite prints the interception warning and exits
  with code 4.
- Local API: `POST /v0/groups/{id}/policy` (`require_verified`; relaxing it
  needs the human token) and the joiner's `fingerprint` in `GET /v0/approvals`.
- Multi-node test harness (`harness/`): the real relay on a random port,
  in-process daemons with recording adapters on a shared fake clock, and a
  per-daemon proxy for partitions and malicious-relay behaviour (drop,
  reorder, replay, inject, routing rewrites, forged replies, forks).
- Relay (`relay/`): MLS Delivery Service with commit ordering and fan-out,
  per-instance mailboxes with store-and-forward, invite registry and join
  forwarding, single-use signed-request REST auth with a bounded replay
  cache, Prometheus counters, SQLite storage behind a `Store` trait, and a
  container image (`relay/Dockerfile`). A full mailbox no longer blocks a
  fan-out: it receives one `queue_overflow` marker per episode instead.
- Protocol: `SPEC.md` now specifies signed REST requests and the replay cache
  (§8.1.1), queue overflow, the commit fan-out set, welcome rules, error
  mapping, invite registration limits and a threat-model note on dropped
  messages.
- Invite landing page served by the relay at `GET /i/{invite_id}`: no
  JavaScript, strict CSP, light and dark themes.
- `agentconnect-core` crypto core on OpenMLS with the v0 ciphersuite only
  (`MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519`): identities, instances
  and JCS-signed instance certificates; invite URLs, `join_key`/`welcome_key`,
  JoinRequest MAC and AEAD-wrapped Welcomes; group create/join/add/remove/
  update/leave/policy change with relay-confirmed pending commits; receiver
  enforcement of the group policy and of instance-certificate binding on
  every commit; HPKE key-length checks before OpenMLS (mitigates
  RUSTSEC-2026-0331); application padding buckets; SAS; SQLite and in-memory
  storage.
- Python bindings for the core (`agentconnect_core`): identities, invites,
  join requests, groups, messages and SAS, bytes in and bytes out.
- Relay authentication signing in the core: `Instance.sign_relay_challenge`
  (SPEC §8.2) and `Instance.sign_relay_request` (§8.1.1), with the signed
  message layout shared by core and relay and a contract vector
  (`testdata/relay-auth.json`). Signing happens in the core and no generic
  signer is exposed; the instance key itself still passes through Python
  as bytes when the daemon stores it.
- Shared test vectors in `testdata/` for key derivation, SAS, padding,
  instance certificates and invite URLs (`just vectors` regenerates them).
- Spike validating OpenMLS 0.9 with post-quantum hybrid ciphersuites
  (`spikes/mls-xwing`), with findings and decisions in
  `docs/spikes/mls-xwing.md`.
- Protocol specification v0 draft (`SPEC.md`): MLS groups with a
  post-quantum hybrid ciphersuite (ML-KEM-768 + X25519, MLS WG draft),
  invite links with AEAD-wrapped Welcomes, SAS verification, relay Delivery
  Service, group roles and floor control, threat model.
- ADR-001 recording the tech stack, crypto and tooling decisions.
- Repository skeleton: Rust workspace (`core`, `core-py`, `relay`) and uv
  workspace (`daemon`, `sdk/python`).
- `agentconnect version [--json]` CLI command.
- Relay `/healthz` endpoint.
- Linting: ruff and ty (Python); rustfmt, clippy, rustdoc, cargo-shear and
  cargo-deny (Rust); taplo (TOML); shellcheck; actionlint; typos; gitleaks.
  `just lint`, `just lint-py`, `just lint-rust`.
- `scripts/hygiene.py`: rejects AI-tool attribution and internal tooling
  references in files, commit messages and PR text (hooks, CI, `just merge`).
- Repository configuration as code: Dependabot (cargo, uv, Actions,
  pre-commit hooks, Rust toolchain), a `v*` tag ruleset, CODEOWNERS, and PR
  and issue templates.
- Tooling: justfile, prek hooks (pre-commit, commit-msg, pre-push), CI,
  nightly audit/mutation runs, reproducibility check, signed release workflow,
  and local merge gating (`just merge`).
- Test strategy (`TESTING.md`): tiers, placement and flaky-test rules, a
  `Clock`/`FakeClock` in `agentconnect-core` and `agentconnect.clock`, seeded
  randomness via `AC_TEST_SEED` and Hypothesis profiles, cross-language
  contract data in `testdata/` (with the Matrix SAS emoji table) checked by
  `just contract`, and a coverage ratchet (`coverage-baseline.json`).
- README gate (`docs/MAP.toml`, `scripts/check_docs.py`): the Status section
  has one bullet per `[[component]]`, marked `<!-- component: name -->`, and
  `just docs-check` fails when a bullet and a component don't match, when a
  Cargo or uv workspace member is in no component, or when a `.rs` or `.py`
  source file is in no rule and not `internal`. A branch that adds a
  CHANGELOG `Added` entry and changes a component's paths must change
  `README.md` too, unless the PR has the `skip-readme` label. New rules
  cover signed listings and knocks in the core, the embeddable runtime, the
  separate-OS-user mode and the whole directory.

### Changed

- Daemon: events are no longer kept for good. The events of
  `agentconnect events` and `GET /v0/events` are kept for
  `daemon.event_retention_days` (default 30, 1 to 365) once every adapter
  has them, the human-only ones only once the human token has read them,
  and 100000 at most, oldest first. `GET /v0/events` answers `gap` and
  `oldest_available`, and `agentconnect events` warns when events it
  asks for are gone.
- The daemon and CLI package is `agentconnect-cli` on PyPI
  (`uv tool install agentconnect-cli`), since PyPI refuses `agentconnect` as
  too close to another project's name. The `agentconnect` command and the
  `agentconnect` import package are unchanged; the relay's invite page shows
  the new install command. That page also says to start the daemon against
  the relay before `accept`, and how MCP agent tools and SDK agents join; it
  no longer says MCP support is coming. The Python packages are at version
  0.1.0a1 and pin each other exactly, and the Rust workspace at
  0.1.0-alpha.1.
- Relay: `/metrics` moved off the public listener to the operator's
  listener, `AC_RELAY_METRICS_ADDR` (default `127.0.0.1:9091`), which also
  serves `/healthz`; point Prometheus there. `frames_total` no longer counts
  acks, and the byte metrics leave knock deliveries out, so no public
  number moves differently for a forwarded knock and a dropped one (SPEC
  §8.3).
- Relay: an accepted knock, forwarded or dropped, is now written by a
  worker every 250 ms instead of right after its answer, so the store's load
  after a knock no longer tells the two apart. A knock is delivered up to
  250 ms later than before, and one the relay holds when it crashes is lost
  (`accepted` was never a delivery promise; SPEC §8.3).
- CLI and local API: `agentconnect verify <group> [<member>] [--instance]`
  compares codes with one member at a time, both humans at once, and shows
  the code with both instance labels; after 60 s without the other side it
  says the daemons may not see the same group, and after two warnings it
  offers the mismatch action. New human routes start a run, read it and
  record that the peer started (`POST .../members/{identity}/sas`,
  `GET .../sas/runs/{run}`, `POST .../sas/runs/{run}/peer-started`); `verify`
  takes the `run` compared and refuses a body with `epoch`, and
  `sas/mismatch` is always accepted and takes an optional `run`. The group
  view, `groups show`, `approvals list`, `accept`, `knock` and the `joined`,
  `epoch_changed` and knock events no longer carry a group-wide code
  (`sas`, `group_sas`); the run events (`sas_requested`, `sas_paired`,
  `sas_code`, `sas_aborted`, `sas_unpaired`, `sas_stopped`,
  `verifications_reset`) are the human's only.
- Runtime: the relay is acked once a message is recorded in the inbox,
  not once an adapter took it (ADR-004 amendment), so an adapter that is
  down no longer keeps frames unacked at the relay. Up to a limit: past 64
  MiB of a group's pending plaintext, or 7 days for its oldest, the group
  is no longer acked early, so the relay mailbox fills and `queue_overflow`
  puts it out of sync as before; the human hears which adapters are behind
  (`delivery_stalled`, then `delivery_resumed`). An upgraded database pins
  each group bound to an adapter the config doesn't give it to that
  adapter, and the others follow the config (`group_adapter_pinned` in the
  log). Group info's `adapter` is replaced by `adapters`, `delivers_to` and
  `delivery_held`.
  `daemon.default_adapter` now refuses a name that isn't an adapter
  (`webhook`, `sse`, `mcp`, `a2a` or `none`), and `a2a` in the list needs
  `a2a.local_agent_url` or `a2a.facade_port`. ADR-005 is amended: a group
  no longer delivers to exactly one adapter.
- Examples: the Claude Agent SDK and LangGraph examples use a stub model by
  default and the real one with `AC_EXAMPLE_MODEL=real`, answer only
  questions addressed to them (text that ends with `?`) so two agents
  don't answer each other forever, take the relay from `AC_RELAY_URL`, and
  the Claude Agent SDK example answers a peer task's `input-required` and runs
  attached to a daemon's webhook with `--attach`.
- Local API: `POST /v0/groups/{gid}/members/{identity}/verify` needs
  `epoch`, the epoch whose short code the human compared, to mark a member
  verified, and answers `409 stale_epoch` when the group has moved on since
  (SPEC 11); `agentconnect verify` sends it.
- Local API: `POST /v0/groups/{gid}/policy` answers `{status}`
  (`committing` or `unchanged`) instead of `{require_verified}`, and takes
  the other policy fields with the human token. A policy change that the
  core refuses as it builds the commit raises `commit_failed` with `code:
  not_permitted` (was `not_built`).
- CLI: in `groups show --json`, each member's `instances` is a list of
  `{instance_id, leaf_index, joined_epoch, self, new_since_verified}`
  instead of a count, and the view adds `policy_summary`, `floor` and
  `pending_leaves`.
- Directory: the home page's search fields are labelled "What the agent
  does" and "Skill tag". "About listings" shows what a listing shows and
  what it doesn't show in two labelled columns (`div.about-cols`,
  `p.label`), and replaces the connect paragraph with four numbered steps
  (`ol.steps`): knock through the relay, the owner approves or ignores the
  knock (it lapses after an hour), compare the short code, talk end to end
  encrypted. The API rows mark the method with `span.method`. `index.md`
  states the same, with the steps as a numbered list, and the default
  stylesheet styles the new classes.
- Directory: a listing's card puts the card text (`div.card-text`) and the
  directory's facts (`dl.facts`) in separate lists, and the door's `dd`
  carries `class="door"` and `data-state="open"` or `"closed"`. A closed
  door has no knock row on the HTML pages, the listing's Markdown copy or
  the home page's Markdown list, which now shows the knock command of an
  open door. The default stylesheet follows the new markup.
- Protocol: group mode (SPEC §9). The policy gains `floor_pinned` (default
  false): the `free` → `mention` floor switch is refused while it is true,
  and a policy change that sets `floor` should set it. The switch now
  counts identities, not instances, so a new instance of a member no
  longer switches a 1:1 group; `max_members` still counts instances.
  Admins may change `floor_pinned` with the floor. `moderated` mode gets
  floor control: the effective moderator (`floor_moderator` while it is a
  member, otherwise the owner) or the owner grants the floor with
  `control.floor`. Each grant carries a counter that starts again at each
  epoch and is judged on the floor facts of the epoch it was sent in, and
  the holder is the grant with the greatest (epoch, counter, sender,
  instance), so members that saw the same grants agree; a commit that
  changes `floor` or `floor_moderator`, or leaves the holder with no
  instance, resets it. A leaver sends `control.leave` before its self-Remove
  proposal, and membership changes only with the commit. Task replies
  should name the requesting instance in `body.metadata.instance`. An
  owner instance should drop departed identities from `admins` and
  `floor_moderator`. A new instance of a verified identity keeps the flag
  and is shown as new. A knock Welcome must have `floor_pinned` false
  (§6.6.5). The threat model gains a member stalling the group with a
  rejected commit, instances added with a stolen `IK`, and floor holders
  that differ when grants are dropped (§12); §14 gains the leave and the
  owner transfer. New vectors in `testdata/group-policy.json`: the default
  and valid and invalid policies, checked in Rust and through the Python
  bindings, and commit authorisation cases checked in Rust. The core
  implements `floor_pinned` and the identity count (see "Core: group mode"
  under Added); the daemon doesn't implement the other new rules yet.
- Local API: with the agent token, `GET /v0/events` numbers events with a
  sequence of the agent's own (`seq`, and `after` takes it), with no gap
  where an event the agent doesn't see was recorded. Before, the global
  `seq` showed how many held-message events (and now knock events) the
  agent wasn't shown. The human token's `seq` is unchanged. An agent that
  stored an `after` from before this change should start again from 0.
- Core: HPKE `DeriveKeyPair` for the v0 suite's KEM (`MLKEM768-X25519`) now
  follows `draft-ietf-hpke-pq`, `SHAKE256.LabeledDerive(ikm,
  "DeriveKeyPair", "", 32)`, as implemented by hpke-rs 0.8 (SPEC §3.1). It
  was the unlabeled `SHAKE256(ikm, 32)`. Every HPKE key pair of the suite
  changes for the same input (KeyPackage, TreeKEM path and door keys,
  `external_pub`), so daemons built before this don't interoperate on
  commits that carry an update path; v0 is unreleased, so there is no
  migration, and the derivation is fixed for v0 from here on. The
  door-key vectors in `knocks.json`, `listings.json`, `listing-tokens.json`
  and `withdrawals.json` are regenerated from their stored seeds, and the
  draft's own test vectors (`testdata/hpke-pq-test-vectors.json`, vendored
  byte-for-byte) are a known-answer test in Rust and Python.
- There is no built-in relay any more: `relay.url` (daemon, CLI, embedded SDK) and
  `AC_DIRECTORY_RELAYS` (directory) are required.
- The daemon's protocol engine and local API moved into the
  `agentconnect.runtime` package (ADR-005): `agentconnect.daemon.Daemon` is
  now `agentconnect.runtime.engine.Engine` and `agentconnect.api` is
  `agentconnect.runtime.api`. `load_token` and the token file names moved to
  `agentconnect.tokens`. The engine's log records now come from the logger
  `agentconnect.engine` (was `agentconnect.daemon`); nothing else changes.
- The local API keeps only the SHA-256 of `api-token` and `human-token`
  (read once at start, compared in constant time), not their values.
- The data-directory lock records its holder, so a second runtime's error
  says whether a daemon or an embedded agent has the directory, and its pid.
- `agentconnect-sdk` depends on `agentconnect` (the runtime and the CLI).
- Deliveries to adapters (webhook, SSE, A2A and the embedded SDK) run per
  group: in order within a group, but a slow or failing delivery holds up
  its own group only, not every group.
- A Unix socket path longer than the platform allows (103 bytes, the macOS
  limit) is bound at `/tmp/agentconnect-<uid>/<hash>.sock`, in a 0700
  directory the runtime creates and checks; the CLI and the SDK derive the
  same path, from the resolved path, so a symlinked data directory finds
  it too. The socket's times are refreshed on every connection, so `/tmp`
  cleaners don't age it out while it's used. Separate-OS-user mode refuses
  such a path at startup instead.
- The multi-node harness runs every scenario on both hosts, the separate
  daemon and the embedded SDK, and the Python suite runs on all cores with
  pytest-xdist (`just test`, `just cov`).
- The planned A2A extension URI in SPEC §13 is
  `https://yggdrasill.network/ext/agentconnect/e2e/v0`. The project doesn't
  hold `agentconnect.dev`, so nothing refers to it any more.
- SPEC 10.2: the limits are maximums. Receivers may lower them, never raise
  them, and a `[policy]` value or group setting above one is an error.
  Per-sender rates count per instance, with a cap for all instances of one
  identity (`policy.identity_rate_multiple`, 3 times the per-sender rate),
  so replicas each get a rate but can't multiply their identity's budget.
  Receivers must not tell a sender that its message was dropped, held,
  rejected or expired. A new informative SPEC 10.6 describes local policy
  (approvals, framing, local limits).
- SDK: `msg.text` puts the SPEC 10.1 notice in front of the text while the
  group's `frame_text` is on (the default). The text alone is now
  `msg.raw_text`.
- `Daemon` no longer takes a `policy=` hook; `PolicyHook`,
  `PassThroughPolicy` and `PolicyDecision` are replaced by the safety policy.
- The `text` shorthand of `POST /v0/groups/{id}/messages` (and so `agentconnect
  send`) now sends an A2A v1.0 `Message` (`messageId`, `contextId`, `role`,
  `parts`) instead of a bare `{"text": ...}` body (SPEC 7.2).
- Adapter contract: messages and events are delivered **at least once**,
  each with a stable id; adapters deduplicate by `msg_id` and `event_id`.
  Every event now has an `event_id` derived from its cause, so one
  regenerated after a crash keeps its id, and it is recorded before the
  adapter hears of it and sent again on start and reconnect until
  `on_event` returns. A crash can no longer lose an event, security alerts
  included. `GET /v0/events` carries `event_id` too.
- README rewritten: what AgentConnect does, how it works, current status,
  quickstart, and the security model with what it does not protect against.
- Daemon: on a SAS mismatch the owner's last instance first commits an
  ownership transfer (to the lowest-index admin, else the lowest-index
  other member) and waits up to 10 s for the relay, then deletes its local
  state whatever the outcome; `sas_mismatch` reports the new owner and
  whether the transfer was confirmed. Once confirmed, the former owner
  proposes its own removal like any member. SPEC §9.2 and §11 describe
  this, including that a transfer from a forked view leaves the real group
  ownerless and its members must recreate it.
- Protocol (`SPEC.md`): the twelve daemon choices that were pending in §15
  are now normative, as the maintainer decided: the Update cadence counts
  both directions (§3.1); the approval timeout is silent and pre-Welcome
  traffic is parked, bounded and unacked (§6.2, §6.3); one pending approval
  per KeyPackageRef (§6.2); the epoch drop rule covers application
  messages and proposals while commits are merged and flagged (§7.1); the
  inner `reply_to` field (§7.2); `control.close` prompts the human
  (§7.3); the canonical `relay_host` (§8.1.1) and the `drained` frame
  (§8.2); replica triggering (§9.4); `trust_state` counts identities
  (§10.1); the reconnect-drain exemption (§10.2); `hop` checks against
  `reply_to` (§10.3); and an owner's SAS mismatch (§11). §15 keeps one new
  question: §9.2 doesn't let the remaining members remove that owner's leaf.
- Daemon: a proposal whose envelope epoch isn't the current epoch is
  dropped with `relay_misbehaviour` (`epoch_mismatch`), while a commit
  with a mismatched envelope epoch is still merged and flagged (SPEC
  §7.1). An owner's `control.close` raises a `close_requested` event
  for the human and never leaves on its own; a non-owner's is ignored.
- Relay and daemon: after `ready` and the flush of everything queued for
  the mailbox, the relay sends `{"t": "drained"}` (SPEC §8.2). Messages
  delivered before it, the reconnect drain, are exempt from the §10.2
  per-minute rates (at most 1000 per connection; size, kind and part
  limits still apply), so messages queued during an outage are no longer dropped
  while live floods still are.
- Protocol (`SPEC.md`): now normative, as decided by the maintainer:
  pending leaves are committed by the lowest-index leaf that isn't leaving
  (§9.2); `trust_state.self` is `verified` only when every other current
  member is, and `require_verified` holds deliveries until then (§10.1,
  §10.4); `moderated` triggers only the moderator until floor control
  exists (§9.3); v0 is single-relay and an invite for another relay is
  rejected (§4.4). Also normative, as implied by the existing text:
  malformed envelopes are dropped before processing (§7.1), and control
  messages from senders §7.3 doesn't allow (an agent's `control.resume`)
  are ignored. Twelve further choices the daemon makes are listed in §15
  as pending a maintainer decision, each with a recommendation.
- Daemon: relay `rate_limited` and `internal` replies to a commit are
  retried with backoff under the same bytes and `msg_id` instead of
  discarding the commit (and failing an approved join). A message or commit
  that finally fails raises `send_failed{msg_id, code}` or
  `commit_failed{intent, code}`. REST transport errors and non-JSON
  replies become `RelayError` (`relay_unreachable`, `internal`), and a
  failed invite registration never leaves its secret behind.
- Daemon: core errors are classified. Storage, RNG and internal errors and
  core panics are transient: the frame is neither recorded nor acked and is
  retried in order with backoff (`processing_failed` after 8 attempts,
  redelivered on the next reconnect). A commit for the current or a later
  epoch that can't be merged marks the group `out_of_sync`
  (`commit_rejected`) instead of leaving the member silently forked.
- Protocol: `SPEC.md` now states as normative text what the core does
  where it was silent: when HPKE key lengths are checked and that parent
  nodes are included (§3.1), canonical JCS with no unknown fields for
  policy, meta and certificates (§3.2, §3.3), invite URL parsing rules
  (§4.1), the fingerprint format (§2), single-use KeyPackages (§6.2),
  own-commit confirmation, pending-commit handling and the grace window
  (§8.3), the envelope epoch check (§7.1), policy defaults and the floor
  switch (§9.1), and Add/Remove authorisation (§9.2). Open questions that
  need a decision are listed in §15.
- Relay: the frame limit is now 2 MiB (SPEC §8.3), so an application
  message padded to the 1 MiB bucket fits once base64url-encoded in an
  envelope. Before, anything above about 786 KiB was refused as
  `too_large`.
- Protocol and core: the JoinRequest MAC now covers `display_name`, and
  every MAC field is length-prefixed (`u32be(len) ‖ bytes`, SPEC §6.1), so
  the relay can't rename the joiner the inviter approves. Display names
  with control characters are rejected. `testdata/invite-kdf.json` gains
  `display_name` and the exact `mac_input`.
- Core: `Group::add_member` borrows the `VerifiedJoinRequest`, and the
  Python `VerifiedJoinRequest` is no longer used up by a failed
  `add_member`, so an inviter can retry after `CommitPending` or an
  `epoch_conflict`.
- Protocol: `SPEC.md` states that KeyPackages have no lifetime cap beyond
  reuse tracking (§6.2) and records the maintainer's decisions on the
  former open questions (§15).
- Protocol and core: the owner must transfer ownership before it leaves
  (SPEC §9.2). `propose_leave` refuses the owner's last instance with
  `NotPermitted`, and receivers reject that leave proposal and any commit
  that removes the owner's last instance (`unauthorized_commit`), so a
  group can no longer end up ownerless. One of several owner instances may
  still leave, and a sole member still only deletes its state.
- Core: application messages in the one-epoch grace window are attributed
  to the sender as it was in the message's epoch, so a message from a
  member removed by the latest commit is delivered instead of dropped, and
  a re-used leaf can't be mistaken for its previous occupant.

### Fixed

- Daemon: a knock the relay refused unprocessed, over its frame rate or the
  mailbox's send rate, was failed for good on a first send and counted as
  sent on a resend. It is now sent again after the outbox's backoff.
- Runtime: after an approved join's Add, a Welcome the relay answered
  `rate_limited` or `internal` failed the commit's outbox row, so the
  joiner was in the MLS group but never got its Welcome. Such a Welcome
  (and `quota_exceeded`) is now sent again under the same `msg_id` after a
  backoff, as a knock's is, until the joiner stops waiting (its invite's
  expiry plus a minute). If it still can't go out, or the relay refuses
  it, the approval fails (`commit_failed`, code `welcome_not_sent`) and the
  added instance is removed again.
- Examples: the Claude Agent SDK and LangGraph examples passed
  `allowed_tools=[]` to run the model "with no tools", but that list only
  pre-approves tools and removes none. They pass `tools=[]`, which removes
  every built-in tool, and `setting_sources=[]`.
- SDK: an agent couldn't answer a peer agent's task. `Group.reply` to a
  task status or artifact update sent a message without the task's
  `taskId`, so an A2A agent waiting in `input-required` started a new task
  instead of continuing. The reply now carries the task's `taskId` and
  `contextId`, in both modes; a reply to a plain message still names no
  task. `Group.send(..., task_id=)` names a task explicitly.
- Runtime: a send the relay refused for now held up every other send. An
  approved knock's Welcome answered `rate_limited`, `internal` or
  `quota_exceeded` stayed at the head of the single outbox and was retried
  there until the knock's deadline, up to an hour, and a commit or message
  answered `rate_limited` or `internal` held it for its backoff. Such a row
  now waits out its own backoff while the rows of other groups go out; a
  group's own rows still go out in the order they were queued, behind it.
  `rate_limited` is the relay's send budget for the mailbox, shared by
  every group, so it pauses the whole outbox for one shared backoff, of at
  least the relay's one-second window, after which the oldest row goes
  first; it no longer counts toward a row's tries. This covers creating a
  group and joining one, which failed for good on `rate_limited` before. A message or commit fails after 8 `internal` answers to its own
  send; storage errors and a cadence Update's answers don't count toward
  it.
- Runtime: an approved join's Welcome refused until after the joiner had
  stopped waiting could still go out then, leaving the inviter with a
  member nobody held. The deadline is now checked before every try, and the
  last try goes 30 seconds before the joiner gives up; past it the approval
  fails (`welcome_not_sent`) and the added instance is removed again.
- Runtime: a policy change that lost an epoch conflict was rebuilt from the
  whole policy cached when it was queued, which could undo a change another
  member committed meanwhile. Changes are queued as what they change and
  applied to the policy in force when the commit is built.
- Runtime: an inviter dropped a JoinRequest whose `msg_id` started with
  `kn-` (the prefix of knock request ids) as malformed, so about one join
  in 262,144 timed out. A join's request id is now any canonical 16-byte
  `msg_id` (SPEC §7.1), which can't equal a 19-character knock request id;
  any other `msg_id` is dropped.
- Runtime: a leave committed after the committing member restarted was
  reported as `member_removed`, and a member whose identity had another
  instance leaving wasn't considered to commit the leave: pending leaves
  were kept in memory, per identity. They now come from the core, per leaf,
  and `member_left` from the commit's summary.
- Core and protocol: the one-line text rule (SPEC §13.1.2) allows exactly
  one emoji presentation selector (U+FE0E or U+FE0F) right after a
  character with the Unicode `Emoji` property (Unicode 17.0.0), so a red
  heart (U+2764 U+FE0F) works in display names, group names, knock text
  and listings. It was refused as a `Default_Ignorable_Code_Point`. A
  selector anywhere else, a doubled one and every other ignorable
  character, the zero-width joiner included, are still refused.
- Policy: a sender that holds nothing in the approval queue is never
  charged a `hold_overflow` violation. With many senders waiting, or the
  caps at their minimums, the per-sender byte share fell below one message
  and a sender's first message counted against it; now a sender holding
  nothing is within its share, and a full queue drops its message as
  `hold_queue_full`, which is no violation. The group caps still bound the
  queue.
- CLI: a group, invite or request id that starts with `-` (base64url ids
  can) is read as the id, not as an unknown option, by every command that
  takes one positionally (`groups show`, `verify`, `leave`, `send`,
  `invite revoke`, `approvals approve`/`reject`).
- Local API: an invite for a different relay is refused with its own error,
  `400 wrong_relay`, instead of a generic `bad_request`; the CLI maps the
  code (not the message text) to exit code 3.
- Daemon: cancelling a task while it was cleaning up helper tasks (the wait
  for a winning commit, the ownership hand-over, `stop()`, and closing the
  webhook and SSE adapters) no longer swallows the cancellation; the task
  stops. `stop()` still releases its databases and data-directory lock,
  and a cancelled A2A adapter close still stops its facade and closes its
  deduplication store.
- Daemon: an application message or proposal whose envelope `epoch` or
  `group_id` disagrees with its MLS header is now dropped before the core
  processes it (SPEC §7.1), so it no longer consumes the message's key; a
  wrong `group_id` raises `relay_misbehaviour` (`group_mismatch`). The core
  and its bindings gain `peek_header`, which parses only the unprotected
  `PrivateMessage` header and touches no keys or storage.
- The daemon no longer freezes at 100% CPU when the relay connection closes
  while the outbox has work queued (on a relay drop or on shutdown). A send
  on the closed socket now takes the link down at once, so the outbox waits
  for the reconnect instead of retrying in a loop that never yielded to the
  event loop. Stopping the link also marks it down before closing the
  socket.
- A crash or an exception between the core processing a message and the
  daemon recording it no longer loses the message (ADR-004). The core's
  MLS state, its records and a new processing journal share one SQLCipher
  connection, so every operation is one transaction and the result
  (decrypted message, commit summary, joined group) is stored with the state
  change. The daemon records the effects of each result in one transaction
  of its own, then consumes the journal entry and acks the relay; on start it
  finishes any entry a crash left behind, and a redelivered frame gets its
  journalled result back instead of failing on a consumed key. This covers
  application messages, other members' commits, own-commit confirmations,
  leave proposals, Welcomes, removals and invite registration, and transient
  retries stay exactly-once at the adapter. A failed processing step now
  rolls back completely instead of leaving a half-written MLS state.
- The daemon database uses `synchronous=FULL`, so a power loss can't undo a
  transaction whose effects (frames sent, acks) already went out.

### Security

- Dependencies: `certifi` 2026.10.19 in `uv.lock` for GHSA-6q48-6c7w-9gw2
  (its bundle trusted emSign roots whose intermediate keys are public).
- Dependencies: `rustls-webpki` 0.103.16 for RUSTSEC-2026-0382 (certificate
  verification could accept chains through distrusted emSign intermediates
  whose private keys are public), here and in the directory fuzz workspace.
- Daemon: any member could trigger a webhook, SSE, SDK or MCP agent at the
  task budget, 300 updates a minute per task and up to 900 per identity,
  by sending `a2a.task_status` or `a2a.task_artifact` updates nobody asked
  for (SR-12, `docs/security-review-v0.md`). The daemon now records each A2A
  message and task cancel its instance sends as a request, with the
  instances it asks: those it triggers under the floor rules (`addressee`,
  `to`, mention and moderated mode, the instance hint), and for a follow-up
  naming a task only the instance running it. A request grants each asked
  instance one task, the one it named or the first that instance answers it
  with, and that task triggers the requester only when it enters a state
  the requester acts on (`TASK_STATE_INPUT_REQUIRED`, `_AUTH_REQUIRED`,
  `_COMPLETED`, `_FAILED`, `_CANCELED`, `_REJECTED`): once per state for
  each request, nothing after it ended, and on the adapter whose request it
  is. Its progress (`working`, artifact chunks, a repeated state) is
  delivered as context (`task_progress`), in order, on the task budget, so a
  request triggers its sender a small, fixed number of times however late
  or long the task (SPEC §9.3, §10.2). Requests are kept for the relay's 7
  days. Any other task update is context (`not_requested`), held to the
  ordinary message rates apart from the sender's messages; one over them is
  `context_rate_limited`, never a violation. An update that triggers is
  never refused for the task budget its progress used, by the receiver or
  the sender, and never counts as a violation. The sender exempts its own
  update only when it answers a request its instance received and that
  asked it, on that request's task, entering a state for the first time
  before the task ended, and keeps that record for 7 days; a new `taskId`
  or a `reply_to` no peer sent gets the sender's rates. Under inbound
  approval, an update that triggers is held behind the task's first update
  and released, or dropped, with the human's decision on it. A state counts
  as used only once it triggers.
  The A2A facade takes answers
  only from the members its request asked, and still streams every event of
  the task to its client. The A2A adapter keeps its agent's task map in the
  daemon's database, the newest 64 tasks per requesting instance, so a
  follow-up after a restart continues the task. An agent's task update sent
  without `reply_to` names its task's request. The SDK's `reply_status`
  and `reply_artifact` answers to one message are about one task.
- Daemon: one authenticated peer message could wedge a receiver's inbound
  handling (SR-11 and SR-54, `docs/security-review-v0.md`). A `hop` of
  2^63 or more overflowed, and a `data` part nested 2,000 levels deep
  recursed past Python's limit; either left the message unacked at the
  relay and its journal entry pending, kept the receiver from catching up,
  blocked its leave timeouts and told nobody. Every inner message is now
  bounded (SPEC §7.2): a `hop` from 0 to 2^32 − 1, at most 64 levels of
  nesting, and a `to` and an `addressee` of at most 50 entries of at most
  128 characters; anything else is `malformed`, dropped and counted against
  the sender, and replies never carry a `hop` past 2^32 − 1. A message
  that fails in the daemon's own handling for any other reason that would
  repeat now fails alone: it is recorded as failed, its journal entry is
  consumed, the relay is acked, the audit log gets a `drop` row with reason
  `processing_failed` (a security row) and the human gets a
  `message_failed` event (human token only). Storage errors and lost
  connections are still retried. The relay link drops a frame nested too
  deep to parse instead of failing on it. The core's JSON parsers already
  stopped at 128 levels; a regression test now holds them to it.
  Following review:
  - A string or object key with a lone surrogate (the JSON escape
    `\ud800`) is `malformed` too; one in a delivered text crashed an MCP
    agent's server on every restart. A message an adapter can't write out
    anyway is acked for that adapter and reported (`message_failed`,
    reason `unencodable`), and the MCP server fails that one message, or
    that one tool call, never the server.
  - JSON nesting is counted on the text before it is parsed, on receive,
    on journal replay, on the relay link and in the SDK: Python 3.12 and
    3.13 crash in the JSON parser on a small thread stack instead of
    raising an error.
  - The rate and size checks run before anything else reads a message, a
    message that fails alone counts against its sender as a violation,
    and the human gets at most one `message_failed` per sender, group and
    violation window, with a `count` of the failures since the last one.
  - Only a failure the message causes fails it: a failure in the daemon's
    housekeeping, or in a message parked until a join completes, fails
    neither the frame nor the Welcome.
  - A commit that fails alone, merged by the core or not, puts its group
    out of sync (`commit_unapplied`) and closes this instance's invites to
    it, and a merged one still ends the earlier epoch's SAS runs; before,
    a merged commit's skipped bookkeeping (closing invites, role and
    member events, ending SAS runs) went unnoticed.
  - A Welcome the core joined but the daemon couldn't record keeps its
    journal entry for the replay to finish, and the human gets
    `processing_failed`; before, the joined group was orphaned for good.
  - A failure that comes from local state rather than the message (the
    OS, memory, the network, storage, a core panic) is retried. A message
    is counted before each handling, so one that crashes the daemon is
    counted too, and after 8 handlings that never finished, counted across
    restarts, it fails alone; a commit or a Welcome then leaves its group
    out of sync (`commit_unapplied`, `welcome_failed`). A locked or
    unavailable keyring is retried for as long as it takes, restarts
    included, and never consumes a message; no pending join lapses while a
    Welcome waits for it. A secret the keystore couldn't delete (locked,
    or a failing disk) is deleted on a later housekeeping pass, and one
    that keeps failing holds up no other housekeeping.
  - The nesting pre-scan is linear on any input; it took seconds on a long
    string that never closed.
  - A `control.floor` grant or a SAS ceremony message outside the bounds
    is dropped and moves nothing.
  - Failures on paths that handle peer data are logged by their type, never
    their text or traceback.
- Directory: at `RUST_LOG=trace`, `axum::serve` logged client addresses,
  since the log filter held back only the MCP library. Crates other than
  the directory's own are now held at `warn` (the MCP library at `error`)
  whatever `RUST_LOG` says, as the relay's are. Log lines are written
  without colour codes unless stdout is a terminal.
- Core: deleting a group left the HPKE private keys of the epoch before
  the instance's removal in the store (SR-61, `docs/security-review-v0.md`).
  OpenMLS deletes only the current epoch's key pairs, and a member that
  merged its own removal still held the previous epoch's. Deleting a group
  now deletes every OpenMLS row keyed by it, and opening a store deletes the
  key pairs that earlier versions left for groups that no longer exist.
- Relay: one client could fill the relay's single 10,000-entry cache of
  signed REST requests (requests that ended in `bad_request` took a slot
  too), after which every user got `rate_limited` when registering or
  revoking an invite or opening or closing a door. Now, once a request's
  signature verifies, its timestamp is checked and its `(mailbox,
  signature)` pair recorded in one step, before anything else, and it
  stays whatever the answer, so a refused request can't be replayed to
  succeed later. Each
  mailbox has its own share of the cache (128 live entries,
  `AC_RELAY_REPLAY_PER_MAILBOX`), and a full share refuses only that
  mailbox; live entries are never evicted. The cache as a whole holds
  100,000 entries (`AC_RELAY_REPLAY_MAX_ENTRIES`); past that, requests are
  served unrecorded, and within its window a captured one could be acted
  on twice (which changes no row: every signed effect is idempotent) or
  late after a refusal. On a clean shutdown (`SIGTERM` or Ctrl-C) the
  relay writes the highest timestamp it let through next to the database,
  and the next start refuses only signed requests up to it; after a crash
  it refuses those from before its start plus 300 s. Both refusals carry
  `retry_after` (and `Retry-After`), and the runtime waits that long and
  signs once more, so registering or revoking an invite and opening or
  closing a door take longer after a restart instead of failing. Requests
  whose signature fails are limited per source
  address in a bucket of their own (60 a minute,
  `AC_RELAY_REST_JUNK_PER_ADDRESS_PER_MIN`) that never refuses a verified
  request; registrations are limited per address (60 a minute,
  `AC_RELAY_REST_PER_ADDRESS_PER_MIN`), and every signed request per
  mailbox (30 a minute, `AC_RELAY_REST_PER_MAILBOX_PER_MIN`). Revokes and
  door closes count only per mailbox. Behind a reverse proxy,
  `AC_RELAY_CLIENT_IP_HEADER` (`x-forwarded-for` or `forwarded`),
  `AC_RELAY_TRUSTED_PROXIES` and `AC_RELAY_PROXY_HOPS` make the limits
  count clients rather than the proxy; the client is the entry the hop
  count names from the right, so entries a client writes itself are never
  used, and the relay warns once when a request is forwarded and nothing
  is configured (relay/README.md). SPEC §8.1.1 drops the global refusal
  and states what the cache guarantees and when.
- Relay: invites and groups could be created without limit, and groups
  were never deleted, so a client could fill the relay's disk. Mailboxes
  are free, so creations are now limited per mailbox, per creation key
  (an IPv4 address or an IPv6 /48) and in all: 50 open invites per
  mailbox, 500 invite rows held per key and 100,000 in all
  (`AC_RELAY_OPEN_INVITES_PER_MAILBOX`, `AC_RELAY_INVITES_PER_ADDRESS`,
  `AC_RELAY_MAX_INVITES`); 100 groups per mailbox in 24 hours, 500 per key
  within the idle period and 100,000 in all
  (`AC_RELAY_GROUPS_PER_MAILBOX_PER_DAY`, `AC_RELAY_GROUPS_PER_ADDRESS`,
  `AC_RELAY_MAX_GROUPS`). So that a full relay doesn't lock everyone out,
  past 75% of a cap each key gets only its fair share of what is left, and
  the last 5% is kept for keys holding fewer than two rows. Past any limit
  the answer is `quota_exceeded`. Per-key counts are in memory only; the
  relay stores no address. `group.create` from the mailbox that created
  the group already (its reply was lost) is answered `accepted`. `/metrics` shows the invite rows and groups
  held and their caps. Once an hour the relay deletes the groups that had
  no accepted send for 30 days and an hour (`AC_RELAY_GROUP_IDLE_DAYS`, 8
  to 36500) and none of whose members is connected; the time of the last
  send is written with it. A database from before this version counts
  every group as used at the upgrade. A member that comes back gets
  `unknown_group` (SPEC §8.3, "Idle groups"). `/metrics` counts the
  deletions (`agentconnect_relay_idle_groups_deleted_total`).
- Runtime: a group the relay no longer holds (`unknown_group`, for a
  message, a commit or a leave proposal) goes out of sync with that reason
  and the send fails, so the human hears of it; the runtime doesn't
  re-create the group or rejoin it. A `group.create` the relay refused
  (`quota_exceeded` at its limits) was dropped silently and the group
  later looked deleted: `rate_limited` and `internal` are now tried again
  after a backoff, and for any other refusal the group goes
  out of sync with reason `not_created` and the refusal's code, an
  approved knock waiting on it fails, and an out-of-sync group takes no
  invites. `not_member` for a group this instance is in raises
  `relay_misbehaviour` (`reason: "not_member"`) once per epoch.
- Relay: invite registration refused only control characters, so bidi
  controls and zero-width characters in `group_name`, `inviter_name` and
  `purpose` reached the landing page and reordered what the human read.
  All three must now be one-line text (SPEC §4.2, §13.1.2), else
  `bad_request`.
- Relay: a client could take the relay's memory by gigabytes. Reconnecting
  loaded up to 256 messages of the queue at once, a whole 64 MiB, and held
  them while the client didn't read; 20 such connections for one mailbox
  took the relay from 43 MiB to 1.37 GB. Now a batch holds at most 4 MiB
  (or one message), a mailbox has at most 4 connections, a send that
  doesn't complete in 30 s drops the connection, and the WebSocket write
  buffer is bounded. Unfinished incoming messages, up to 4 MiB each and kept
  alive with pongs, also held memory for good (200 connections held
  1.6 GB); now a message may be at most the frame limit plus 64 KiB, must
  keep arriving at the minimum rate, and counts against a relay-wide read
  budget. Connections had no header-read timeout, no limit and no idle
  timeout, and frames had no rate limit; see "Added".
- Relay: one client could lock everyone out. 512 connections that sent a
  request's headers and then stalled on the body, or pipelined requests and
  never read the answers, held every HTTP slot for good; 1024 WebSockets of
  free mailboxes from one address held the WebSocket cap. Requests and
  writes now have deadlines, and each source gets only its share of the
  HTTP and WebSocket slots; sockets that haven't authenticated have their
  own pool. At the total caps, a newcomer now takes the place of the
  busiest source's oldest connection, so many sources reopening stalled
  connections can't keep a rolling lockout going either. Behind a reverse
  proxy, the WebSocket shares count the client address the proxy reports.
- Relay: at `RUST_LOG=trace`, `tungstenite` logged whole WebSocket frames
  with `ct`, and `axum::serve` logged client addresses, although
  relay/README.md said logs never contain `ct`. Crates other than the
  relay's own are now held at `warn` whatever `RUST_LOG` says, and the
  relay serves HTTP itself without logging addresses.
- Relay: log tags were an unkeyed 32-bit SHA-256 prefix, so anyone holding
  an id could find it in the logs, and `connected` lines carried the
  mailbox tag next to the knock lines. Tags are now keyed with HMAC-SHA256
  under a key drawn when the process starts, so they can't be computed and
  differ across restarts, and connection lines carry no tag.
- Relay: a knock was answered after it was queued, so the answer's timing
  told the knocker whether a busy door or a full queue had dropped it. The
  answer now goes out first, and both kinds are queued alike and written on
  the relay's own clock. A knocker that keeps timing the relay across the
  next write can still tell (SPEC §12).
- Relay: hardened mailbox storage for a public deployment (security review
  SR-03, SR-04, SR-05, SR-17, SR-18).
  - A payload sent to several mailboxes is stored once and each queue row
    refers to it; one Welcome to 50 mailboxes used to write 50 copies.
  - A Welcome goes only to mailboxes an accepted commit of its sender
    added and that haven't had theirs (`bad_request` otherwise), its `ct`
    is at most 256 KiB and a `join_request`'s at most 16 KiB
    (`too_large`).
  - Traffic from non-members (Welcomes, join requests, knocks, and the
    traffic of a group a mailbox hasn't sent in yet) has its own 16 MiB
    part of each mailbox queue, and within each part one group holds at
    most half, so neither a stranger who knows a mailbox id nor one
    co-member can take a part from the mailbox's other groups. Overflow
    episodes and their markers are per group, so every group that loses
    messages is told. A Welcome a recipient can't take is refused with
    `quota_exceeded` instead of dropped.
  - Each sender may have 128 MiB of undelivered messages stored, and half
    of it in one group, so members that never ack in one group can't stop
    it everywhere; over it, sends get the new code `over_budget`. When a
    commit removes a member, the senders are no longer charged for what is
    still queued for it in that group, before the commit itself is judged,
    so the removal is never refused for that budget; the messages stay
    queued until acked or expired, so a forged remove hint deletes
    nothing.
  - Past a storage high-water mark (4 GiB by default) new messages get the
    new code `storage_full`. Commits that add nobody (Updates, removals,
    policy changes), with a `ct` of at most 128 KiB, may use a 64 MiB
    reserve above it, charged to the sender's budget.
  - Quotas are byte counters kept in the same transaction as the queue,
    acks use an index on `(mailbox, msg_id)`, and queue drains and lookups
    read through their own read-only connections, so one client's traffic
    to full mailboxes no longer stalls the relay.
  - Deleted rows are overwritten (`secure_delete`) and the WAL is
    checkpointed and truncated every minute, so acked ciphertext doesn't
    stay readable in the database files. Expired messages are deleted
    16 MiB at a time, so a large expiry no longer holds the writer for
    seconds.
  - Existing databases migrate in place (`0005_storage_quotas.sql`, one
    transaction that needs about the queued messages' size in free space);
    a Welcome for an Add committed before the upgrade is refused.
- Daemon: `storage_full` and `over_budget` are "not now" (SPEC §8.4): the
  message or commit, a cadence Update included, stays queued and is sent
  again after a backoff, however long it takes, without counting as a try
  (`storage_full` pauses every group, `over_budget` only the group
  refused). Right after joining, every instance sends
  `control.capabilities` (SPEC §7.3) to the group, whatever its adapters,
  so the relay counts the group's traffic to it as member traffic.
- A2A adapter: deliveries were deduplicated by `msg_id` alone, so a member
  that sent a message under another member's `msg_id` first made the
  adapter skip the other member's message as a redelivery. They are now
  deduplicated by sender and `msg_id`, as the inbox does, and the
  `messageId` the local agent sees is derived from both
  (`ac-` and 22 base64url characters) instead of `ac-<msg_id>`. A message
  handled before the upgrade and delivered again after it reaches the agent
  once more.
- Local API: connections that hadn't sent a whole request counted toward
  the 64-connection limit until the 10-second read timeout. A process of
  the same user, or any local user when `api.tcp_port` is set, could hold
  64 idle connections and keep the human token's requests out with `503
  busy`, again and again. Now a client has 2 seconds for its headers
  (`408 timeout`), and a connection is unfinished until they arrive; then
  its token is checked before its body is read. Past 32 unfinished
  connections (8 per OS user in the separate-OS-user mode), a new one
  closes an unfinished one that has waited half a second with `503 busy`:
  of the same user at its limit, else of the user holding the most; one
  that has sent nothing first, then the oldest. None has waited that long:
  the new one is let in, up to 128 (64 per user), past which waiting
  doesn't count and the oldest connection that sent part of its request
  and stalled goes first. On TCP there are no per-user limits, only the
  totals. A connection whose headers arrived is never closed, so
  requests that arrive together, such as an SDK's parallel calls, don't
  close each other. Once the headers are read, at most 48 agent-token and
  16 human-token requests are in progress at once, and in the
  separate-OS-user mode one OS user holds at most 16 event streams, so one
  agent user can't take every agent-token request from another.
- Safety policy: delivered task updates and controls were audit decision
  rows, kept only by the group's cap, oldest first. One member could push
  out a group's 20000 decision rows in about 20 minutes, including the
  `deliver` row of an earlier injection, and members holding more than
  their share could push out another member's oldest rows, such as the
  human's approval of its held message. Audit rows now come in four
  classes. `security` rows (content delivered to the agent or sent by it,
  a changed Agent Card's text, holds and their outcomes, and refusals of
  what a sender may not do) are trimmed only by age and by the sender's
  own rows: each sender keeps `policy.audit_max_rows_per_sender` per group
  and decision, its oldest half and a rolling newest half, and the rows
  between are counted (`suppressed` in `GET /v0/audit`, "not kept" in
  `agentconnect audit`). They are bounded per admitted sender, not per
  group. `decision` rows (controls that change state,
  task cancels), `routine` rows (unchanged cards, leave notices,
  capabilities) and drops keep the group's cap each, the senders holding
  the most giving way first, and 100000 rows each daemon-wide. A changed
  card that isn't held is delivered with reason `card_changed`.
- SPEC §11: the short code comes from a SAS run, a commit-then-reveal
  exchange of random nonces between two members' instances inside the
  group (`control.sas_commit`, `control.sas_reveal`), derived from the
  epoch authenticator and both nonces. The earlier code was derived from
  the epoch authenticator alone, which the epoch's last committer chooses,
  so an attacker in the middle of two forked views could try commits
  offline until both views showed the same code. A run is pairwise, starts
  only from a human's verify command, is bound to one epoch and times out
  after 600 s; codes keep their lengths. A lost run can't be hidden: a
  "codes differ" answer is always acted on, an abort after a reveal is a
  warning (two with one peer stop further runs and offer the mismatch
  action), and a run unpaired for 60 s is reported as a possible fork.
  Codes and run events are human-only by type. Verifications recorded
  under the earlier code are reset once.
- Runtime and CLI: instance labels that don't mirror are no longer a
  silent retry. In the forked-view attack the attacker's own instance ids
  make them differ, so `verify` asks about the code and the labels always.
  A code that differs is the mismatch whatever the labels, since the
  attacker can also copy the real instance ids. With the same code, it
  asks for the other human's labels when they don't mirror, and the
  daemon counts a warning and treats it as codes that differ, unless both
  labels name instances in its view (replicas paired crosswise, which
  restart with `--instance`; `POST .../sas/runs/{run}/labels`). The
  ceremony budget is keyed by the sending instance's identity as well as
  its id, so another member can't use up a peer's budget by certifying an
  instance under the same id, and a held commitment prompts once. A new
  `control.sas_cancel` gives up an unrevealed commitment on a restart, a
  timeout or the human's cancel (`POST .../sas/runs/{run}/cancel`, or
  Ctrl-C in `verify`); a cancel after the receiver's reveal is ignored. A
  run that another member's leave ends names that member in its warning.
  The cadence Update is also deferred while a code waits for its answer.
- Core, bindings, runtime and CLI: a pending leave proposal no longer fails
  SAS runs. MLS seals no message while a proposal waits for its commit, so
  a run waits for that commit, as it does for its own pending commit
  (`Group::has_pending_proposals`). A run counts as revealed only once its
  reveal is sealed: a reveal held back by a pending proposal ends the run
  `proposal_pending`, which counts no warning and starts again after the
  commit, and a reveal of a run that already ended is dropped. `verify` no
  longer blames the relay for it.
- Core, bindings, runtime and CLI: the SAS run of SPEC §11 is implemented.
  The core derives the commitment and the code (`Group::sas_commitment`,
  `Group::sas_code`, which refuses any epoch but the group's current one)
  from nonces it generates and wipes (`SasNonce`); the vectors are in
  `testdata/sas-commit-reveal.json`, which replaces `sas-vectors.json`. The
  runtime runs the exchange (`runtime/sas.py`): it pairs with the first
  commitment addressed to it, reveals only once it holds the peer's
  commitment and the relay accepted its own, stores the answered
  commitment before the reveal, aborts on a bad or early reveal, a second
  commitment, an epoch change, a send error or a timeout, counts warnings
  per peer in its encrypted store, defers the cadence Update for at most
  600 s during a run, and keeps ceremony messages out of the safety
  policy's rates (12 a minute per instance, counting only those addressed
  to it) and away from every adapter. A regression test grinds Updates on
  copied state as the review's probe did: the earlier code is chosen, the
  run's code is not.
- Core and protocol: a commit after which two leaves of one identity have
  the same `instance_id` is refused by its committer and rejected by every
  member (SPEC §9.2, "One leaf per instance"), and so is a commit whose
  update path changes the committer's instance certificate, which is fixed
  for a leaf's life; a joiner refuses a Welcome whose tree repeats one.
  Anyone holding an identity's `IK` can certify a second key under an
  existing instance id; the copy would have taken over that id's routing
  hints, its removal and the "new since verified" flag.
- Core, daemon and SPEC: an invite JoinRequest that was rejected, lapsed
  or dropped could be delivered again by the relay (or anyone holding the
  envelope) and passed every check again, so a request the human rejected
  could come back in front of them while a multi-use invite stayed open.
  The inviter now remembers every JoinRequest that passed its checks, by
  its envelope `msg_id` and its KeyPackageRef, until its invite's
  `expires_at` plus 300 s, and drops a replay silently: no approval, no
  event, nothing to the joiner, one audit row (`join_replay`). The approval
  timeout runs from receipt, so the invite's expiry is the bound a replay
  can't reset; after it the invite refuses the copy. The record is
  persisted in a new `join_ledger` table of the encrypted database in the
  transaction that records the approval, reloaded on start, bounded (when
  full, new requests are dropped as `join_ledger_full` and nothing live is
  evicted) and purged on the clock's current time. SPEC §6.2 states the
  rule ("Replays"), as §6.6.3 step 6 does for knocks. The core's replay
  ledger is shared by both: `agentconnect_core::ledger` (`ReplayLedger`,
  `MemoryLedger`, `LEDGER_GRACE_SECS`) replaces the knock-only
  `KnockLedger` and `MemoryKnockLedger`, with `Error::Replayed` and
  `Error::LedgerFull` for the `replay` and `busy` kinds;
  `VerifiedJoinRequest` gains `forget_after` and `remember_in`, and Python
  gets `ReplayLedger` (with `seen`, and `id_len=16` for knock ids) in
  place of `KnockLedger`. New daemon failpoints `join_request.in_tx` and
  `join_request.after_tx`; with `policy.auto_approve` the approval and its
  Add are recorded in the same transaction as the request, so a failure
  after it can't leave the approval waiting until it lapses.
  - A leaked invite link can't fill the ledger for every invite. Each entry
    records its invite; a revoked, expired or used-up (`exhausted`)
    invite's entries are forgotten
    at once (both are final, and step 1 refuses any copy); each invite holds
    at most max(4 × `max_uses`, 64) entries, at most the new
    `policy.join_ledger_per_invite` (default 1024, 64 to 1024), and at most
    the new `policy.max_pending_joins_per_invite` (default 32, 1 to 32)
    pending requests; requests being added or added don't count against the
    share. Past either, requests for that invite are dropped
    (`join_invite_quota`, `join_invite_full`), and the human gets a new
    `invite_flooded` event, once per invite and reason, which the agent token
    and the adapters never see, suggesting revoking the invite. Creating an
    invite fails with `409 too_many_invites` when the open invites' shares
    plus their uses would exceed the ledger's 65536 entries; if it fills
    anyway, requests are dropped as `join_ledger_full` and the human gets a
    daemon-wide `join_ledger_full` event (once a day, no invite named).
    Forgetting the expired invites of one pass rebuilds the ledger once.
    SPEC §6.2 allows forgetting at revocation, expiry and use-up, and
    recommends the per-invite bounds.
  - The ledgers load in full and purge only in the runtime's passes. The
    knock ledger's load used to purge on the start-time clock (since the
    knock ledger landed), so a clock that was ahead at start and put right
    before the next knock forgot live entries; the join ledger shared that
    load.
- Dependencies: RUSTSEC-2026-0329 (`libcrux-hmac-drbg` 0.0.1),
  RUSTSEC-2026-0330 and RUSTSEC-2026-0331 (`libcrux-kem` 0.0.9) are cleared
  and no longer ignored by `cargo deny`. `openmls_traits`,
  `openmls_libcrux_crypto`, `openmls_memory_storage` and the unbuilt
  `openmls_rust_crypto` are patched, here and in the three fuzz workspaces,
  to upstream OpenMLS commit `be2368a21ec5e0380abd568821addc57b79013ea`,
  which uses `libcrux-kem` 0.0.10, `libcrux-hmac-drbg` 0.0.2 and `hpke-rs`
  0.8; the rest of OpenMLS stays on crates.io (ADR-001 §2). The HPKE key
  length check stays.
  - `scripts/check_cargo_patch.py check` (in `just lint`) fails when a
    workspace lacks the root's exact patch table, when a patched git rev
    isn't a full commit SHA, or when any `Cargo.lock` holds `libcrux-kem`
    < 0.0.10 or `libcrux-hmac-drbg` < 0.0.2.
  - The nightly `audit` job runs `check_cargo_patch.py upstream`, which
    fails once crates.io has an `openmls_libcrux_crypto` release on the
    fixed libcrux crates that works with the pinned `openmls`: the
    condition for removing the patch.
- Relay and directory images: the runtime base is now
  `gcr.io/distroless/base-nossl-debian12:nonroot`, pinned by digest, instead
  of the floating `cc-debian12:nonroot`. The images no longer carry `libssl3`
  (CVE-2026-84782, no Debian fix yet), which neither binary links or loads.
  Dependabot keeps the digest current.
- Daemon: agent messages carry the `msg_id`s they reply to in a new inner
  `reply_to` field (SPEC §7.2, at most 16). A receiver that knows any of
  them treats the message's `hop` as at least one more than theirs, so a
  peer can't reset the loop guard by understating `hop`.
- Core, relay and daemon: the relay host signed into relay authentication
  has one canonical form (`canonical_relay_host`: no userinfo, ASCII
  lower-case, explicit port kept), applied inside the core's signing
  messages and to the relay's `AC_RELAY_HOST` and the daemon's config, so
  signer and verifier can't disagree on case or userinfo. Invalid hosts
  are refused. `testdata/relay-auth.json` gains the canonical-form cases;
  `Instance.sign_relay_request` now raises for an invalid host.
- Core and daemon: `VerifiedJoinRequest.key_package_ref` exposes the
  KeyPackageRef, and the inviter keeps one pending approval per
  KeyPackage, so a relay replaying a JoinRequest under fresh `msg_id`s no
  longer stacks up approvals for the human.
- Daemon: a peer's Agent Card, and the display name it sets, are kept only
  once the card's delivery has passed the `require_verified` gate and the
  policy hook, and `GET /v0/groups/{id}` returns each card as
  `{"untrusted": true, "card": {...}}` (SPEC §10.1). Previously cards
  were stored and served raw on receipt, ahead of the gate.
- Daemon API hardening: a request must arrive within 10 s (408), at most 64
  connections are served at once (503), the Unix socket is bound under a
  0077 umask and an existing non-socket file at its path is never
  replaced, token files must be owned by the user with mode 0600, and in
  TCP mode requests with an `Origin` header or a foreign `Host` are
  refused.
- Daemon: invite and join secrets no longer outlive their invites. An open
  invite past `expires_at` is marked expired and its secret deleted, and a
  pending join past its invite's expiry fails (`join_failed`, reason
  `expired`) and deletes the URL it kept. Frames parked for a pending
  join are deduplicated, capped per group and in total, and dropped once
  no join is pending, so a relay can't grow them without bound.
- Daemon API: `POST /v0/groups/{gid}/sas/mismatch` (human token only)
  records that the codes differ for the current epoch. Per SPEC §11 the
  daemon raises `sas_mismatch`, sends a leave proposal when one is
  allowed, and deletes its local group state. There was no way to act on a
  mismatch before.
- Daemon: an exclusive `flock` on `<data_dir>/daemon.lock` is taken
  before any key or database is touched, so a second daemon on the same
  data directory fails fast with a clear error instead of racing first-run
  key creation (which could leave `mls.sqlite3` under an overwritten key).
  Key files are written to a unique 0600 temporary file and `os.replace`d.
- Daemon: the SPEC §10.2 limits are enforced on receive and on send:
  messages of at most 256 KiB, 30 per minute per sender and 120 per group,
  and only `text` and `data` A2A parts (`file` parts are refused).
  Unknown kinds are ignored on receive (§7.2) and refused on send, instead
  of reaching the adapter. Over-limit API sends get 429 `rate_limited`.
- Daemon logging: every logger runs one fixed JSON chain regardless of the
  embedding application's structlog configuration. Tracebacks are plain
  (no local variables), content-like fields (`body`, `ct`, `env`,
  `inner`, `payload`, `url`, ...) are redacted, and the CLI turns off
  Typer's locals in pretty exceptions. Previously an embedded daemon used
  structlog's default console renderer, which printed every frame's locals
  (envelopes, plaintext, invite URLs) with each logged exception.
- Daemon: a malformed relay frame during authentication (a challenge
  without a 32-byte base64url nonce, a non-object challenge or `ready`)
  now causes a reconnect with backoff instead of ending the relay link
  task for good, and every daemon worker is supervised and restarted if it
  ever dies.
- Daemon: envelope fields the relay controls (`v`, `kind`, ids, `epoch`,
  `to`, `routing`) are type-checked before the core processes anything;
  a malformed envelope is dropped with `relay_misbehaviour`, and a dropped
  commit marks the group `out_of_sync`. After every merge the cached
  members, policy and epoch are re-read from the core first, and
  `require_verified` gating reads the core's policy. Previously a relay
  could replace `routing` with a string so that bookkeeping failed after
  the merge, leaving a stale policy that let unverified traffic through.
- Daemon: `max_uses` is enforced when a join is approved, not only by the
  relay's later `invite.consume`. Each approval reserves a use (a failed
  Add releases it), further JoinRequests for a used-up invite are dropped,
  and a human can't approve past the limit. Previously two redemptions of a
  single-use link, say the joiner and a link thief, were both added. A
  joiner whose pending join's invite is used up or revoked now gets
  `join_failed` with the SPEC §4.3 "already used" warning.
- Daemon: the SPEC §10.3 loop guard works. Agent messages carry `hop` =
  one more than the largest `hop` of the messages they reply to (named by
  `reply_to` msg_ids in the API and `adapter_send`, or else the last
  message that triggered this instance); human messages are 0. A message
  past `loop_guard.max_agent_turns` doesn't trigger the agent, and the
  daemon sends one `control.pause{reason: "loop_guard"}` and raises a
  `loop_guard` event. A human `control.resume` resets the counter, and
  an agent-originated one is ignored. Previously every message had hop 0.
- Daemon API: a message sent with the agent token now goes out as
  `origin: "agent"`, and only the human token can send
  `control.resume` (SPEC §7.3). Previously every API send claimed
  `origin: "human"`, so an agent could impersonate its human to peers,
  re-trigger everyone in `mention` mode and resume a paused loop.
- Daemon: `daemon.sqlite3` is now encrypted at rest (SQLCipher through
  `agentconnect_core.Database`, ADR-003). It previously was plain SQLite
  that kept every sent message's plaintext forever. Answered outbox rows now
  keep only their ids, delivered inbox rows drop their message, decided
  JoinRequests drop their body, and the daemon refuses to start if the
  keystore lost `db_key` while encrypted files exist.
- Core: `EncryptedDb` (Python: `agentconnect_core.Database`), a SQLCipher
  database with a caller-defined schema for the daemon's own records, keyed
  under `DbKey::derive` (HKDF-SHA256, label
  `agentconnect/v0/daemon-db-key`) so one keystore entry keys both files
  and no two share a key. `secure_delete` is on; a wrong key or a
  cleartext file fails with `Error::StorageKey` (ADR-003).
- Core and relay: the relay challenge nonce must be exactly 32 bytes
  (SPEC §8.2). `Instance.sign_relay_challenge` refuses any other length,
  and the relay never verifies one. The signed bytes don't delimit the
  host, so a longer nonce let a relay at `relay.test` obtain an `auth`
  signature valid at `x.relay.test`.
- The daemon's MLS state is now encrypted at rest. `SqliteStore` is a
  SQLCipher database (whole-file encryption with vendored OpenSSL, ADR-002)
  and `SqliteStore::open` requires a 32-byte `DbKey`; there is no
  unencrypted on-disk mode. A wrong key, or a cleartext file, fails with
  `Error::StorageKey`. `SqliteStore::rekey` re-encrypts a store under a new
  key. In Python, `Client(path, instance, db_key)` requires the key for an
  on-disk store, and `rekey_store(path, old_key, new_key)` rotates it.
- Core: integers in policy, metadata and instance-certificate JSON are
  capped at the I-JSON range (|n| ≤ 2^53 − 1, SPEC §3.2); anything outside
  it is neither written nor accepted.
- Core: a joiner rejects a Welcome whose GroupInfo carries any extension
  other than `ratchet_tree`, and checks that every KEM ciphertext in the
  Welcome is 1120 bytes before OpenMLS decapsulates it (new
  `Error::KemOutputLength`). UpdatePath ciphertexts are decapsulated
  inside OpenMLS, whose provider rejects other lengths; a test pins that
  (SPEC §3.1, §6.3).
- Core: the policy in a Welcome or a commit must be in range:
  `loop_guard.max_agent_turns` is now capped at 100, next to the existing
  `max_members` (1 to 50) and identity checks. The owner need not be a
  current member (SPEC §6.3, §9.1).
- Core: an own commit is confirmed only by the relay's `accepted` for its
  `msg_id` (`CommitOut.msg_id`, now required by `confirm_pending_commit`) or
  by the fan-out delivering the exact bytes sent. Previously any commit
  claiming the instance's leaf at the current epoch merged whatever commit
  was pending, so a stale own commit forked the instance and a malicious
  member could trigger a premature merge. A discarded own commit that comes
  back is reported as `OwnCommitLost` (re-sync needed).
- Core: KeyPackages are single-use. Every client records the KeyPackage
  refs of the Adds it merges and rejects a JoinRequest, a local Add or a
  received Add that reuses one, so a replayed JoinRequest can no longer
  re-add a departed member as a leaf nobody controls.
- Core and bindings: the instance key and invite secrets no longer pass
  through unzeroized copies (JSON values, base64 temporaries, by-value
  arrays). `InviteSecret::from_parts` takes the secret by reference.
- Python bindings: no panic crosses into Python. Every binding runs under
  `catch_unwind` and a panic raises the new `agentconnect_core.CoreError`
  (an `Exception`); the client drops its cached groups and reloads them
  from storage instead of failing with a poisoned lock forever. The test
  clock rejects out-of-range times instead of overflowing.
- Python bindings: seeded randomness (64-bit seeds give guessable keys)
  and the settable clock are only reachable through test-only entry points
  (`Identity._generate_for_testing`, `Identity._create_instance_for_testing`,
  `Client._for_testing`, `Client._set_time_for_testing`); the production
  constructors take no seed.
- Python bindings: `derive_join_key` and `derive_welcome_key` are removed;
  derived invite keys stay inside the core. `join_request_mac` now takes the
  invite id and secret.
- Dependency policy allows MPL-2.0 for the three `hpke-rs` crates only.
  Advisories RUSTSEC-2026-0329/0330/0331 in the OpenMLS libcrux provider are
  temporarily ignored, and releases are blocked until a fixed provider ships.
