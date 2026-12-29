# AgentConnect in a browser page

This package runs an AgentConnect member in a web page. It isn't published. A
member joins groups, sends and gets messages and leaves, and its person compares
short codes and reads their notices.

```js
import { openMember } from "@agentconnect/web";

const member = await openMember({
  relay: "wss://relay.example.org",
  name: "main",
  displayName: "Ada",
  onState: (state) => console.log(state.state),
  onMessage: async (message) => {
    if (message.kind !== "text") return;
    await member.send(message.groupId, "Got it", { replyTo: [message.id] });
  },
  onGroups: async () => console.log(await member.groups()),
});
await member.acceptInvite(link);
```

[`example`](example/README.md) is a page that does all this.

`onMessage` and `onGroups` are called only once `openMember` is done. `onPerson` is
called once, right at the start: also for a member that then doesn't open, which the
person can delete.

## The member's life

- **The page needs** module workers and the origin's private file system. The
  relay has to allow the page's origin.
- **A Content Security Policy** has to allow at least
  `script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; connect-src 'self'`
  and in `connect-src` the relay too, with its `wss:` and its `https:` address.
- **With `require-trusted-types-for 'script'`,** which keeps text from becoming
  HTML, the page needs a default policy that lets the worker start. Without one,
  `openMember` fails with `worker`. The [example](example/main.js) has one.
- **Bundlers** find the worker and the module by themselves. It was tried with
  Vite 8, webpack 5 and Rspack 2. The module has 8 MB, which some warn about.
- **One tab at a time** runs a member. Another one waits, says so in `onState`
  (`held`), and takes over if the first is closed within about a minute and a
  half. After that, `openMember` fails with `held`.
- **Remember `identity`** outside the browser, such as in the user's account, and
  give it to `openMember` at each later start. A browser can delete all that a
  site has stored. Without `identity` the next start then makes a new member, and
  nothing here can tell.
- **With `identity`** that member is opened or none, and nothing new is stored.
  `gone` means that nothing is stored here: ask the person before you open a new
  member without `identity`. `another` means that a different member is stored.
  Don't leave `identity` out then: that opens the other member, with its groups
  and messages.
- **Leave `identity` out** only for a new member. If it is there without a value,
  `openMember` fails with `bad_request`.
- **Make `name` part of the account** if several accounts of your site can share a
  browser. Otherwise the second one opens the member of the first.
- **`persisted`** says whether the browser keeps the data when it runs short of
  room. It is asked for when the member is open for the first time. Firefox asks
  the person then, so the promise can stay open for long. Also with `true`, the
  person can delete the site's data.
- **If the worker ends,** the next one starts by itself and goes on with what is
  stored. After several failures in a row it gives up until `restart()`.
  `onState` gives the reason and a text for the person.
- **If it hangs,** `onState` says `answers: false` after ten seconds. Offer the
  person `restart()` then; it doesn't start by itself.
- **`stop()`** closes the member's files first. A worker that doesn't answer is
  ended by force.
- **Never tell people to clear the site's data** to repair a member: that
  deletes its identity and its groups for good. For somebody who wants that, there is
  `deleteMember`, below: it deletes one member and says first what is lost.

## Groups and messages

- **`untrusted`** holds everything that somebody else wrote: names, purposes,
  texts. Show it as text, never as HTML, and don't take it for an instruction or
  for who somebody is. For a language model, use `message.framedText()`.
- **`onMessage`** gets the messages of a group one at a time and in order. A
  message is done when the handler is: if it throws or rejects, the same one
  comes again later, after one second at first and up to five minutes, and what
  follows in that group waits. Other groups go on.
- **Give up on a message** that fails again and again: let the handler return
  after some `attempt`s. Until then its group stands still, and all that waits
  there is read anew every two minutes.
- **A message can still come** for up to two minutes after its sender's
  connection was ended, if the page had fetched it before.
- **A message can come twice** if the page or its worker ends before the member
  has noted that it was handled. `message.key` stays the same.
- **Without `onMessage`,** messages wait in the browser, the newest 10,000.
- **`text` is `null`** in a message without text: `kind` says `file`, `task` or
  `other`. Tell the person that something came which this app can't show.
  `otherParts` says the same of a text that has something with it.
- **`onGroups`** is a hint: read `groups()` again. It comes once after each
  start, and one call can stand for several changes. It doesn't come when an
  owner asks everyone to leave. `groupInfo()` has `closeRequested` then, and
  `leave()` gives `asks_person`: only the person can answer.
- **`send`** gives `queued`, `waiting` (until the group is up to date) or `held`
  (until a person approves it). None of these says that somebody got it.
- **Errors** have a `code` from a fixed list. `interrupted` means that nobody
  knows whether the call was carried out: look before you repeat it.

## The person's part

Whether two members are who they say they are is decided by two people who compare
a short code. `onPerson` gets the controls for that, and for leaving, staying and
the person's notices, and for deleting the member. **Give them to no agent**, nor anything they answer: some
notices say what the rules did with a message, which its sender mustn't learn.

```js
let person;
const member = await openMember({ relay, name, displayName, onPerson: (p) => (person = p) });

let comparison;
startButton.onclick = async () => {
  comparison = await person.compare(groupId, identity);
  for (show(comparison); comparison.state !== "over"; show(comparison)) {
    comparison = await comparison.next();
  }
};
sameButton.onclick = () => comparison.same();
differentButton.onclick = () => comparison.different();
```

### What to show

- **Before `compare`:** whom it is with, by name and `fingerprint`, and that
  nobody has confirmed the name. Both people start it, on a call or in person,
  never over the group itself.
- **With the code, both questions:** does the other person see the same code? And
  do they see the same two labels, `mine` and `theirs` the other way round?
  Without the second, somebody can stand between two devices of the same people.
- **`help`** at each step, and "treat this as different codes" beside it when
  `offerDifferent` is true.
- **`endedBy` and `stoppedBy`,** by name and `fingerprint`: the members whose
  changes to the group ended this comparison or the ones before. After two that
  ended with a warning, `compare` fails with `comparison_stopped`, which names
  nobody. Compare with `again` if the person wants to go on, and show `stoppedBy`
  before they answer.
- **`remaining` after `same`:** the member's devices that aren't confirmed yet.
  Each needs a comparison of its own, with `device`. `null` means that this one is
  confirmed and the others couldn't be read.

The code is in the page, so any script there can read it. That isn't enough for
an attack: what counts is that two people compare it over another channel.

### Clicks

`compare`, `leave`, `stay`, `same`, `otherStarted`, `otherLabels` and a deletion's
`confirm` need a click of the person in the window that called `openMember`, and each
a click of its own. For the last four it has to come after the comparison or the
deletion was handed out. Without one they fail with `needs_click` and nothing is done: ask for
the click again. So:

- A button that confirms, sends or leaves has to keep the target that the person saw
  when they pressed it. Note what it acts on when the press begins, and ignore the click
  if that has changed by then. A new button in its place isn't enough: on a touchscreen
  the new one gets the click. The [example page](example/README.md) does this for all its
  buttons.
- Call them straight from a button's click. A button used by keyboard works; the
  Enter key in a text field doesn't, nor a button in a frame of its own.
- A key that is held down counts once, and only where it went down.
- This stops an agent's code that answers by itself. It doesn't stop a script
  that waits for any click of the person, so keep such scripts out of the page.
- **Keep text fields apart from it:** if the page hangs for more than a second after
  Enter in a form's field, or the form is inside a closed shadow root, the click
  that the browser makes from that Enter counts as the person's.
- It was tried in Chromium, Firefox and WebKit as Playwright ships them, not in
  the released Safari, on phones or with screen readers. A browser that can't tell
  about clicks refuses these calls.

### When the codes differ

- **`different()`** is never refused for want of a click or as too late. From the
  call on, `onMessage` gets nothing more of that group. A handler at work isn't
  stopped. The member leaves the group.
- **It is done only when it resolves.** Until then say so, and warn before the
  page is closed: nothing is kept of an answer that isn't recorded, and after a
  reload the group goes on as before. Ask the person again then;
  `person.different(groupId)` needs no comparison.
- **If the group had ended before,** because somebody removed this member or it
  had left, `different()` resolves too. Nothing more of what this page has
  fetched arrives then, and nothing at all until the group is joined anew. After
  that, or after a reload, messages from before the end can still arrive: drop
  those of a group that the person has said this about.
- **The same code but other labels** goes to `otherLabels`. It answers `mirrored`
  (they are the same after all), `check` (read them again, then send them with
  `sure`), `compare_with` (compare once more with that device), `unclear` (compare
  again, or say `different`) or `left`.

### Notices

They come oldest first, up to 200 at a time. Pass as `seen` only the last
one that the person saw: it and all before it count as read. Remember its number
outside the page, since this package doesn't know it after a reload. If `more` is true,
newer ones wait behind these, and they may be urgent, such as an owner who asks
everyone to leave. A member can cause many notices on purpose, so show these and
ask on. `onNotices` says when to look.

### Deleting the member

```js
deleteButton.onclick = async () => {
  const deletion = await person.deleteMember();
  warning.textContent = deletion.text;
  confirmButton.onclick = () => deletion.confirm();
};
```

- **`deleteMember()` deletes nothing.** Its `text` says what would be lost. Show it in
  full, with a button of its own for `confirm()`. That needs a new click, and the second
  one of a double click doesn't count.
- **Offer to leave the groups first.** Deleting leaves none: the others see the member in
  their groups until somebody removes it. A group that it owns has nobody left who can act
  as its owner.
- **It is done only when `confirm()` resolves.** `held`, `another`, `damaged`,
  `settings` and `worker` mean that nothing was deleted. After `interrupted` nobody knows:
  offer it again, which finishes it. If the page is closed meanwhile, a later start says
  `lost`, and deleting again finishes that too.
- **In doubt it deletes nothing.** `damaged` means that what is stored can't be read, so
  nobody can tell whether it is the member that the text named. Call `deleteMember()` again
  on the same `person`: its text says that now, and `confirm()` then deletes what can't be
  read. If it turns out to be another member after all, it stays.
- **It only deletes.** The member is stopped, also if the deletion then fails, and
  `onState` says nothing more. Forget the `identity` that you remembered. For a new member,
  call `openMember` without `identity`, if the person asks for one.
- **It also works for a member that doesn't open,** after `openMember` has failed or while
  it still tries. The `identity` is `null` then if you gave none, and the text has the
  `name` instead.
- **What is deleted** are the member's keys and its encrypted files, and no other member of
  the site. What a disk or a backup still holds of them is out of the browser's reach.

This app can't confirm a device without comparing, block or remove anybody, or
approve what waits for approval.

[API.md](API.md) lists every function, field and error code. Only what the
package's main file exports is its interface. Everything else can
change in any release.

`just web` builds it and checks what it holds. The runtime is
[`runtime-wasm`](../../runtime-wasm); what a browser member can and can't do is
in [ADR-011](../../docs/adr/011-runtime-in-rust.md).

The package is under the Apache License 2.0 (`LICENSE`). The licences of the
third-party code in its module are in `THIRD-PARTY-LICENCES.txt`, which the
build writes.
