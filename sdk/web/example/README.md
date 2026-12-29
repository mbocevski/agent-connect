# Example page

A page that runs a member with `@agentconnect/web` alone: it opens or makes one,
joins a group by an invite link, sends and shows messages, compares codes, and
shows the person's notices. It has no framework and keeps nothing: an application
also stores the messages, the member's `identity` and the last notice that was
read.

- [`main.js`](main.js): everything it does. The person's part is in the last two
  sections, apart from the agent's.
- [`index.html`](index.html) and [`style.css`](style.css): the page.

The package isn't published yet. To run the page, build the package (`just web`)
and bundle `main.js` with it, or make a folder to serve as described below.

## Serving it to others

```sh
just web-page wss://relay.example.org /tmp/agentconnect-page
```

builds the package and makes a new folder: `site` is what a web server serves, and
`headers.txt` has the headers to send with every file in it, scripts included, since
the worker obeys its own. The relay's address is in both. [`headers.txt`](headers.txt)
here is the same list for `relay.example.org`.

- **HTTPS, on an origin of its own.** Any other page of the same origin can read and
  delete the member's data.
- **The headers aren't optional.** They keep scripts from elsewhere out of the page, and
  other sites from showing it in a frame. If `main.js` doesn't load, they keep the browser
  from sending what somebody typed, such as an invite link, to the server as part of the
  address.
- **The relay has to allow that origin** (`AC_RELAY_WEB_ORIGINS`). Then anybody with an
  invite link can bring a member to the relay from there.
- **`.js` as `text/javascript` and `.wasm` as `application/wasm`,** or the browser
  refuses them.
- **Replace the whole folder at once** for a new version. `no-cache` makes the browser
  ask each time. A page that is open meanwhile has to be reloaded: it would start the new
  worker with its old scripts.
- **Whoever serves the page can read and write everything in it,** whoever runs the relay.
  End-to-end encryption protects from the relay, not from them. The page says so.

## What to look at

- **`openMember` fails:** the page shows the text and the code. Only after `gone` it
  offers a new member, and only the person's click makes one. After `another` it
  doesn't: that would open somebody else's member. `lost` means that part of the
  data is missing, so the person needs a new invite.
- **What others wrote** goes into the page as text only. Anybody can use any name,
  so each message also has its sender's fingerprint, and says whether codes were
  compared with that device.
- **Each button acts on the group that is shown,** not on one whose answer is still
  on its way.
- **A button stays in its place while a list changes.** The groups and the people can
  change at any moment, also between the press and the release of a click. A list that
  is built anew then loses that click.
- **A press never counts for what is shown next.** Each button says what it acts on,
  such as the group. The page notes that when a press begins, by mouse, finger, pen or
  key, and ignores the click if another group, comparison or notice came meanwhile.
- **The buttons for comparing, leaving and staying** aren't in a form, and each
  calls the package straight from its click.
- **"The codes differ" and other labels** aren't done before they are recorded. The
  page says so in a line of its own, and warns if it is closed before.
- **"Delete this member"** is there also when the member doesn't open. The first click
  shows what is lost, and only the second one deletes. If nobody can tell which member is
  stored, nothing is deleted, and the button stays: the next text says so. The page
  forgets nothing by itself: your application has to forget the `identity` that it
  remembered.
- **"Stop" loads the page anew,** so the next account finds nothing of the last one:
  no message, and not which notices were read.
