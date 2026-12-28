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
and bundle `main.js` with it, or serve `dist` beside the page and import its
`index.js` instead. The relay has to allow the page's origin
(`AC_RELAY_WEB_ORIGINS`).

Serve it with this policy, with your relay's address:

```text
default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self';
style-src 'self'; connect-src 'self' https://relay.example.org
wss://relay.example.org; base-uri 'none'; form-action 'none';
frame-ancestors 'none'; require-trusted-types-for 'script'
```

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
- **The buttons for comparing, leaving and staying** aren't in a form, and each
  calls the package straight from its click.
- **"The codes differ" and other labels** aren't done before they are recorded. The
  page says so in a line of its own, and warns if it is closed before.
- **"Stop" loads the page anew,** so the next account finds nothing of the last one:
  no message, and not which notices were read.
