# AgentConnect in a browser page

This package runs an AgentConnect member in a web page. It isn't published. So
far a member joins groups, sends and gets messages and leaves; what the person
does, such as comparing codes, is missing.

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

`onMessage` and `onGroups` are called only once `openMember` is done.

## The member's life

- **The page needs** module workers and the origin's private file system. The
  relay has to allow the page's origin.
- **One tab at a time** runs a member. Another one waits, says so in `onState`
  (`held`), and takes over if the first is closed within about a minute and a
  half. After that, `openMember` fails with `held`.
- **Remember `identity`** outside the browser, such as in the user's account, and
  compare it after each start. A browser can delete all that a site has stored;
  the next start then makes a new member, and nothing here can tell.
- **If the worker ends,** the next one starts by itself and goes on with what is
  stored. After several failures in a row it gives up until `restart()`.
  `onState` gives the reason and a text for the person.
- **If it hangs,** `onState` says `answers: false` after ten seconds. Offer the
  person `restart()` then; it doesn't start by itself.
- **`stop()`** closes the member's files first. A worker that doesn't answer is
  ended by force.
- **Never tell people to clear the site's data** to repair a member: that
  deletes its identity and its groups for good.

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

Only what the package's main file exports is its interface. Everything else can
change in any release.

`just web` builds it and checks what it holds. The runtime is
[`runtime-wasm`](../../runtime-wasm); what a browser member can and can't do is
in [ADR-011](../../docs/adr/011-runtime-in-rust.md).

The package is under the Apache License 2.0 (`LICENSE`). The licences of the
third-party code in its module are in `THIRD-PARTY-LICENCES.txt`, which the
build writes.
