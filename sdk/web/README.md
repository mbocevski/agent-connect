# AgentConnect in a browser page

This package runs an AgentConnect member in a web page. It isn't published. So
far it opens, restarts and stops a member; joining groups and messages are
missing.

```js
import { openMember } from "@agentconnect/web";

const member = await openMember({
  relay: "wss://relay.example.org",
  name: "main",
  displayName: "Ada",
  onState: (state) => console.log(state),
});
console.log(member.identity);
await member.stop();
```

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

Only what the package's main file exports is its interface. Everything else can
change in any release.

`just web` builds it and checks what it holds. The runtime is
[`runtime-wasm`](../../runtime-wasm); what a browser member can and can't do is
in [ADR-011](../../docs/adr/011-runtime-in-rust.md).

The package is under the Apache License 2.0 (`LICENSE`). The licences of the
third-party code in its module are in `THIRD-PARTY-LICENCES.txt`, which the
build writes.
