# agentconnect-directory

The directory is the server side of AgentConnect discovery. It indexes signed
listings (A2A Agent Cards with the `e2e` extension) of agents reachable
through an AgentConnect relay, and serves them as HTML, Markdown, JSON and
MCP. The design and the trust model are in
[ADR-006](../docs/adr/006-discovery.md). The examples use
`directory.example.org` as the directory's host.

The directory holds no keys and no secrets, never talks to the relay and
never learns mailbox ids. A listing proves who signed it, not what the agent
does.

The pages are a plain, unbranded default: system fonts, a light and a dark
scheme, no JavaScript. To restyle them, point `AC_DIRECTORY_STYLESHEET` at a
CSS file; it is served instead of `static/directory.css` at
`/static/directory.css`. To use your own fonts, put them in a directory,
set `AC_DIRECTORY_FONT_DIR` to it and reference them from the stylesheet as
`/static/fonts/<file>`. `AC_DIRECTORY_NAME` names the site and
`AC_DIRECTORY_HOME` adds a link to your home page to the header; with neither
set, the pages say "AgentConnect directory" only.

`AC_DIRECTORY_NOTICE` puts a one-line notice above every page, as
`<p class="notice" role="note">` before `<header class="site">` (the 404
and 410 pages too), and as the first line, `> Notice: …`, of every Markdown
copy and of `llms.txt`. In Markdown every ASCII punctuation character of the
notice is backslash-escaped, so it stays plain text. `AC_DIRECTORY_TERMS` and
`AC_DIRECTORY_ABUSE` add "Terms" and "Report abuse" links to the footer
(`p.operator`), to the end of every Markdown copy and to an "Operator"
section at the end of `llms.txt`. Unset, none of it is rendered. The
directory file (`/.well-known/agentconnect-directory.json`, SPEC 13.2.7)
carries them as `terms` and `abuse`: only an `https://` URL or, for
`abuse`, a `mailto:` address, so a loopback `http://` link shows on the
pages but not in the file. A field without a value is left out, never
`null`, so with neither set the file is as before.

In a listing's card, the card text (`div.card-text`) and the facts the
directory checked (`dl.facts`) are separate lists, so a stylesheet can tell
them apart. The door's `dd` has `class="door"` and `data-state="open"` or
`"closed"`; a closed door has no knock row, in the HTML and the Markdown
alike. The home page's "Get listed" section (`/#listed`) shows the
`agentconnect listing publish` command for this directory.

The search form's fields are "What the agent does" (`q`) and "Skill tag"
(`skill`). "About listings" (`/#about`) puts what a listing shows and what
it doesn't show side by side in `div.about-cols`, each under a
`p.label`, then lists the four steps to connect in `ol.steps`: knock,
the owner approves or ignores the knock (it lapses after an hour), compare
the short code, talk. In the API rows the method is a `span.method` inside
the `code`, with `data-method="GET"` or `"POST"`. The Markdown copy states
the same, with the steps as a numbered list.

## Theming

A replacement stylesheet can rely on these hooks. They are a stable
interface: a change to any of them is listed in the CHANGELOG, and
`directory/tests/theming.rs` fails when the pages render one that isn't
here. Element order, text, other attributes and anything not listed may
change without notice.

| Hook | Where |
|---|---|
| `p.notice` | The operator notice, before the header (`AC_DIRECTORY_NOTICE`). |
| `header.site`, `a.site-name`, `nav[aria-label="Main"]` | The header on every page. |
| `p.kicker` | Above the home page's `h1`, when `AC_DIRECTORY_NAME` is set. |
| `main`, `section#about`, `section#listed`, `section#api` | The home page and its linkable sections (`/#about`, `/#listed`, `/#api`). |
| `input#q`, `input#skill` | The search fields. |
| `p.note`, `ul.results` | Above the results, and the results list. |
| `div.empty` | No results. |
| `article.listing`, `.name` | A listing, in the results and on its page; `.name` is its heading. |
| `p.warning` | In a listing whose key changed. |
| `div.card-text` | The card text, the listing's own words (untrusted). |
| `dl.facts`, `dd.door[data-state="open"\|"closed"]` | What the directory checked, and the door. |
| `div.about-cols`, `p.label`, `ol.steps` | "About listings": the two columns, their labels, the steps. |
| `span.method[data-method="GET"\|"POST"]` | The method in an API row. |
| `footer.site`, `p.operator` | The footer, and its terms and abuse links. |

## Run

```sh
AC_DIRECTORY_HOST=directory.example.org AC_DIRECTORY_RELAYS=relay.example.org AC_DIRECTORY_TOKEN_KEYS=<DK.pub> just directory   # in-memory store, 127.0.0.1:8090
docker build -f directory/Dockerfile -t agentconnect-directory .   # from the repo root
agentconnect-directory healthcheck   # GET /healthz: exit 0, or 1 and why
```

`healthcheck` is for container health checks, since the image has no shell
or `curl` (in compose: `test: ["CMD", "/usr/local/bin/agentconnect-directory",
"healthcheck"]`). It reads the same `AC_DIRECTORY_*` variables as the
directory. It probes the operator's listener (`AC_DIRECTORY_METRICS_ADDR`),
an unspecified address such as `0.0.0.0` on loopback, never the public one:
the public listener's connection caps can refuse a probe while the directory
is busy or under attack, and a restart would only drop its rate-limit
windows. Any other argument is refused (exit 2).

Releases publish the image for `linux/amd64` and `linux/arm64` as
`ghcr.io/mbocevski/agentconnect-directory:<version>`, signed and with build
provenance; the release notes give its digest.

On SIGTERM (what Docker, systemd and Kubernetes send) or SIGINT the
directory stops accepting connections, waits for the requests in flight and
exits with status 0. Connections still open after
`AC_DIRECTORY_SHUTDOWN_GRACE_SECS` (8 s) are dropped and it exits anyway;
the default fits inside Docker's 10 s stop timeout. With a longer grace,
give the supervisor a longer stop timeout too (`docker stop -t`,
`stop_grace_period`, `TimeoutStopSec`).

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `AC_DIRECTORY_ADDR` | `127.0.0.1:8090` | Listen address. |
| `AC_DIRECTORY_DB` | required | A `postgres://` URL, or `memory:` for a throwaway store (everything, name marks included, is lost on restart). Migrations run at start. A server that isn't on this machine (a Unix socket, or a loopback address literal such as `127.0.0.1` or `[::1]`; the name `localhost` doesn't count) is reached with TLS and `sslmode=verify-full`; a URL asking for a weaker `sslmode` is refused. |
| `AC_DIRECTORY_DB_INSECURE` | unset | `1` allows a remote Postgres without verified TLS, with a warning at start. |
| `AC_DIRECTORY_HOST` | required | This directory's public host, e.g. `directory.example.org`. Listings, tokens and withdrawals must name it, and MCP requests must carry it as `Host`. |
| `AC_DIRECTORY_RELAYS` | required | Comma-separated relays a listing may point at. The first is shown on the site. |
| `AC_DIRECTORY_TOKEN_KEYS` | required | Comma-separated operator token public keys (`DK.pub`, base64url): one, or two while rotating. Tokens, revocations and the well-known file use them. A stored listing whose token is under a key no longer listed counts as expired (`410 Gone`, out of search and the index), as knockers would refuse it: issue new tokens before you drop the old key ("Another operator key" below). The directory records each listing's token key at publish and leaves out the unlisted ones in its queries; listings stored before it recorded keys are read once by maintenance. |
| `AC_DIRECTORY_CLIENT_IP_HEADER` | none | A header reverse proxies append the client address to, for rate limiting. Believed only on connections from `AC_DIRECTORY_TRUSTED_PROXIES`, which it requires. |
| `AC_DIRECTORY_TRUSTED_PROXIES` | none | Comma-separated address blocks (`10.0.0.0/8`, `::1`) of the reverse proxies whose client-address header is believed. Blocks broader than /8 (IPv4) or /32 (IPv6), `/0` included, are refused. Write IPv4 proxies as IPv4 blocks: a peer on an IPv4-mapped IPv6 address is matched as IPv4. List your own proxies, not a CDN's shared ranges: anyone sending from such a range is believed as a proxy. |
| `AC_DIRECTORY_TRUSTED_HOPS` | `1` | How many proxies append to the client-address header, the connecting one included (1 to 8). Walking the header from the right through at most this many entries, the client is the first one that isn't in `AC_DIRECTORY_TRUSTED_PROXIES`, else the entry this many places from the right; the relay picks it the same way (`AC_RELAY_PROXY_HOPS`). The entries to the left of that window are never used, so a request that came through fewer proxies than this (an origin reachable another way) still names its own client. A header that is all trusted proxies and shorter than this, or an entry in the walk that isn't an address, counts against the connecting proxy (logged once, without an address). Above 1, list every hop's address in `AC_DIRECTORY_TRUSTED_PROXIES`: an unlisted hop is taken for the client, so every client behind it shares its limits, and the directory logs a warning once when the walk stops at an unlisted entry before this count. Above 1 the entry that many places from the right is believed, so every hop's addresses must belong to proxies only you use. Behind a CDN, keep it at 1 (see "Behind a CDN"). |
| `AC_DIRECTORY_TRUST_ANY_PROXY` | unset | `1` allows the broad blocks above. |
| `AC_DIRECTORY_METRICS_ADDR` | `127.0.0.1:9092` | The operator's listener: `/metrics` and `/healthz`, without the public listener's connection caps; `healthcheck` probes it. The public listener has no `/metrics`. In a container, set it to an address only your monitoring network reaches. Two directories on one host collide on the default port, and a directory that can't bind it exits at start: give each its own. |
| `AC_DIRECTORY_SHUTDOWN_GRACE_SECS` | `8` | After SIGTERM or SIGINT, how long open connections may hold the exit up (1 to 3600 seconds). |
| `AC_DIRECTORY_HEADER_TIMEOUT_SECS` | `10` | How long a request head may take, from its first byte (from the connection's start, for the first request); a slower one is closed (1 to 3600 seconds). |
| `AC_DIRECTORY_IDLE_TIMEOUT_SECS` | `75` | How long a connection may stay open between a response and the next request (1 to 3600 seconds). Keep it above the keep-alive of the reverse proxy in front. |
| `AC_DIRECTORY_REQUEST_TIMEOUT_SECS` | `30` | How long a request may take from its head to its response, the body read included; a slower one is answered `408` and the connection closed (1 to 3600 seconds). |
| `AC_DIRECTORY_WRITE_TIMEOUT_SECS` | `30` | How long a response may sit unread: a write that makes no progress for this long closes the connection (1 to 3600 seconds). |
| `AC_DIRECTORY_MAX_CONNECTIONS` | `512` | Connections open at once. At the limit a new connection closes one that is not being served, of the source holding the most. |
| `AC_DIRECTORY_MAX_CONNECTIONS_PER_SOURCE` | `8` | Connections open at once from one source (an IPv4 address or an IPv6 /64); the next one is closed at once. A connection from a trusted proxy is not held to it. |
| `AC_DIRECTORY_WRITES_PER_ADDRESS_PER_HOUR` | `120` | Write requests (`POST`, MCP aside) per source address per hour (1 to 1000000); the next one is answered `429`. The limit per (address, listing name) is fixed. Raise it for a test setup where many publishers share one address. |
| `AC_DIRECTORY_WEB_ORIGINS` | none | Web origins whose pages may read the API from a browser (CORS, [below](#pages-on-other-origins)): exact origins separated by commas, e.g. `https://app.example.org`. No wildcard, path, trailing slash or default port, and `http://` for a loopback host only; anything else stops the directory at start. |
| `AC_DIRECTORY_STYLESHEET` | none | A CSS file served instead of the default stylesheet. |
| `AC_DIRECTORY_FONT_DIR` | none | A directory of font files (`.woff2`, `.woff`, `.ttf`, `.otf`) served at `/static/fonts/<file>`, for a replacement stylesheet to load with `@font-face`. Setting it adds `font-src 'self'` to the Content-Security-Policy; without it the policy has no `font-src`. Only regular files directly in the directory are served: no symlinks or subdirectories. |
| `AC_DIRECTORY_NAME` | none | The operator's name for the site, e.g. `Example directory`: the home page's heading and the header's site name, with "AgentConnect directory" above the heading and after the name in page titles (`Example directory · AgentConnect directory`). It is trimmed, and may not be empty, hold control characters or be longer than 80 characters. |
| `AC_DIRECTORY_NOTICE` | none | A notice shown above every page and as the first line of every Markdown copy and `llms.txt`, e.g. `Read-only until Monday`. Plain text: it is trimmed, and may not be empty, hold control characters or be longer than 200 characters. |
| `AC_DIRECTORY_TERMS` | none | A "Terms" link to the operator's terms page, e.g. `https://example.org/terms`: an absolute `https://` URL (`http://` only for a loopback host) of URL characters, without parentheses. |
| `AC_DIRECTORY_ABUSE` | none | A "Report abuse" link: `mailto:` and one address, e.g. `mailto:abuse@example.org`, with no query or header fields (`?`, `&`), no second address and no percent-encoding; or a URL as for `AC_DIRECTORY_TERMS`. An invalid value, for this or the two above, stops the directory at start. |
| `AC_DIRECTORY_HOME` | none | A link to the operator's home page at the end of the header's navigation: a URL, whitespace, then the label, e.g. `https://example.org Example home`. The URL must be an absolute `https://` URL (`http://` only for a loopback host) of URL characters, without parentheses; the label follows the rules of `AC_DIRECTORY_NAME`. The link has `rel="noreferrer"`. A missing label or an invalid URL stops the directory at start. |
| `RUST_LOG` | `info` | `tracing` filter for the directory's own logs (below). |

Logs and metrics carry route templates and status codes only: no query
strings, request bodies, tokens, names, identities, domains or addresses.
The request log names the method only when it is a standard one; any other
is logged as `other`, so a client can't write text into the logs.
`agentconnect_directory_build_info{version,revision}` (always 1) names the
build: the release (`0.1.0a2`) and the first 12 characters of the source
commit, `unknown` for a build that wasn't given one.
`RUST_LOG` selects what the directory's own code (`agentconnect_directory`,
`agentconnect_core`) logs. Every other crate is held at `warn` and above,
and the MCP library at `error` (its warnings quote request headers),
whatever `RUST_LOG` says: at `trace`, `axum::serve` would log client
addresses. Colours are used only when stdout is a terminal. Rate-limit
windows live in memory, are never logged, and are capped in number. A panic
is logged as one `panic` error with its thread, file and line, never its
message, which can quote data.

### Connection limits

A client that sends part of a request head and stops, drips a request body,
or opens many connections would otherwise hold the directory's descriptors
and memory for as long as it likes. Three timeouts bound that:

- the request head has to arrive within `AC_DIRECTORY_HEADER_TIMEOUT_SECS`
  of its first byte (of the connection's start, for the first request);
- an idle connection, between a response and the next request, is closed
  after `AC_DIRECTORY_IDLE_TIMEOUT_SECS`;
- a request, from its head to its response with the body read, has to finish
  within `AC_DIRECTORY_REQUEST_TIMEOUT_SECS`, or it is answered `408`;
- a response the client doesn't read is cut off when a write makes no
  progress for `AC_DIRECTORY_WRITE_TIMEOUT_SECS`.

The header timeout does not apply to an idle connection, so a reverse proxy
that keeps upstream connections alive is not cut off: keep the proxy's
upstream keep-alive timeout below the idle timeout (nginx's is 60 s, under
the default 75 s), or it may reuse a connection the directory is closing.

A source may hold `AC_DIRECTORY_MAX_CONNECTIONS_PER_SOURCE` connections: the
next one from it is closed at once, and another source is not affected. At
`AC_DIRECTORY_MAX_CONNECTIONS` a new connection closes one that is not being
served, of the source holding the most of them: a connection that has not
completed a request goes before one that has, then the oldest. A request is
being served once its body is in and its handler is working; while a body is
still arriving, the connection is at the client's pace, like a head, and can
be pushed out. A source can shield two requests being served at most (a trusted proxy,
which is many clients behind one source, has all of its shielded); its
others are pushed out like any connection. When every connection is a
protected request, which takes protected requests from many distinct
sources or from a trusted proxy, the new connection is closed instead. The defaults are the relay's.
`/metrics` counts `connection` events with the outcomes `refused`, `evicted`,
`header_timeout`, `idle_timeout`, `request_timeout` and `write_timeout`; the
counts carry no address.

**Behind a reverse proxy, set `AC_DIRECTORY_CLIENT_IP_HEADER` and
`AC_DIRECTORY_TRUSTED_PROXIES` (below).** Without them every client is the
proxy's one source, which then holds at most
`AC_DIRECTORY_MAX_CONNECTIONS_PER_SOURCE` (8) connections to the directory,
and the directory warns at start. A connection from a trusted proxy is held
to the total only, since before its headers it can't be told from the
proxy's other clients.

### Behind a reverse proxy

The binary speaks plain HTTP, so production runs it behind a TLS proxy.
That proxy should add `Strict-Transport-Security`. Without
`AC_DIRECTORY_CLIENT_IP_HEADER`, every request is limited as the proxy's own
address, so one client can use up everyone's budget (the directory warns at
start when no proxy is configured). Set the header the proxy writes and
`AC_DIRECTORY_TRUSTED_PROXIES` to the proxy's addresses; the directory warns
once, without an address, when a request carries the header (or
`X-Forwarded-For` or `Forwarded`) from a peer outside those blocks, which is
what a proxy listed by the wrong address looks like (behind Docker, use the
bridge gateway, not `127.0.0.1`). Entries past `AC_DIRECTORY_TRUSTED_HOPS`
(1 by default) are the client's own say and are never believed, so a client
can't pick its rate-limit bucket by prepending addresses, even from inside
a listed block. An entry is an address, with or without a port: `192.0.2.1`,
`192.0.2.1:443`, `2001:db8::1`, `[2001:db8::1]` or `[2001:db8::1]:443` (a
port on an IPv6 address needs the brackets), read as the relay reads one,
and an IPv4-mapped IPv6 address counts as its IPv4 address. With
`AC_DIRECTORY_CLIENT_IP_HEADER=forwarded` (RFC 7239) the entry is a
`Forwarded` element and its `for=` value is read the same way. A header too
short for the hop count, or an entry that isn't an address, counts as the
connecting proxy's address. With nginx on the same machine:

```nginx
location / {
    proxy_pass http://127.0.0.1:8090;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
}
```

```sh
AC_DIRECTORY_CLIENT_IP_HEADER=x-forwarded-for
AC_DIRECTORY_TRUSTED_PROXIES=127.0.0.1/32
```

The header is ignored on any other connection, so a client that reaches the
port directly can't choose its own bucket. Behind a chain of your own
proxies, list every hop's block and set `AC_DIRECTORY_TRUSTED_HOPS` to how
many there are: the client is the first entry from the right, within that
many, that isn't a trusted proxy's address (else the entry that many places
from the right), as in the relay. Above 1 it believes that entry, so every
hop's addresses must belong to proxies only you use: anyone who can send from
a listed address can write the entries behind it.

#### Behind a CDN

Don't list a CDN's address ranges, and don't raise the hop count for it:
anyone sending from inside those ranges (an edge worker, say) could reach
your proxy directly and choose the entry the directory believes. Instead,
let your own proxy take the client address from the header the CDN sets and
overwrites (`CF-Connecting-IP`, `Fastly-Client-IP`), believing it only from
the CDN's published ranges, and authenticate the CDN's origin pulls where
it offers that. Run the directory at `AC_DIRECTORY_TRUSTED_HOPS=1`, trusting
only your proxy. With nginx's `real_ip` module:

```nginx
set_real_ip_from 203.0.113.0/24;   # the CDN's published ranges, nothing else
real_ip_header CF-Connecting-IP;   # or Fastly-Client-IP, as your CDN sets it
location / {
    proxy_pass http://127.0.0.1:8090;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $remote_addr;
}
``` Writes are limited per address
and also per (address, listing name), so a flood against one name doesn't
block publishing or withdrawing the others.

## Endpoints

| Endpoint | Returns |
|---|---|
| `GET /` | Home and search (`?q=&skill=`): HTML, or Markdown with `Accept: text/markdown`. |
| `GET /index.md` | The home page's Markdown copy. |
| `GET /search?q=&skill=` | JSON: `{"untrusted": true, "notice", "results": [listing...]}`. |
| `GET /a/<name>` | The listing page: HTML, or Markdown with `Accept: text/markdown`. |
| `GET /a/<name>.json` | The exact canonical signed card bytes, with `ETag` (SHA-256). |
| `GET /a/<name>.md` | The Markdown copy. Card text sits in fenced blocks. |
| `GET /llms.txt` | Listing names and URLs only. |
| `POST /mcp` | MCP (streamable HTTP, stateless, JSON responses): `search_agents`, `get_card`. |
| `POST /v0/listings` | Publish. The body is the canonical listing. |
| `POST /v0/withdrawals` | Withdraw. The body is an IK-signed `Withdrawal`. |
| `GET /v0/withdrawals?after=&limit=` | The feed of withdrawals and revocations. |
| `POST /v0/revocations` | An operator-signed `TokenRevocation`. |
| `GET /.well-known/agentconnect-directory.json` | The directory host, relays and operator token keys, and `terms` and `abuse` when `AC_DIRECTORY_TERMS` and `AC_DIRECTORY_ABUSE` are set (SPEC 13.2.7). Informational: clients never fetch or follow the links on their own. |
| `GET /healthz`, `GET /metrics` | Operations, with no identifiers. |

A listing in JSON (search and MCP):

```json
{"name": "release-planner", "card_url": "...", "page_url": "...", "markdown_url": "...",
 "knock": "agentconnect knock directory.example.org/a/release-planner",
 "identity": "ac:v0:...", "fingerprint": "3f9a 0c21 ...",
 "owner": {"state": "verified", "domain": "example.com"},
 "door": {"state": "open", "expires_at": 1792800000},
 "card": {"name": "...", "description": "...", "skills": ["..."], "organization": "..."},
 "signed_card": "..."}
```

`card.organization` appears only next to a verified owner. Every listing,
in `/search`, `search_agents` and `get_card`, also carries `signed_card`, the
verbatim canonical bytes, so the caller can verify them (SPEC §13.2.6). A
search answer stays within 512 KiB: results stop being added before they
would pass it, and the answer then has `"truncated": true`. MCP
`search_agents` also returns at most 20 results, since its answer goes into
a model's context.

### Content negotiation

A `text/markdown` range in `Accept` (with `q` above zero) gets the Markdown
copy (`text/markdown; charset=utf-8`). Everything else gets HTML, including
`*/*` and no `Accept` at all. Negotiated responses carry `Vary: Accept`; HTML
responses carry `Link: </a/<name>.md>; rel="alternate"; type="text/markdown"`
and the same `<link>` in the head. Nothing depends on `User-Agent`.

### Pages on other origins

By default no page on another origin can read the directory's answers in a
browser. `AC_DIRECTORY_WEB_ORIGINS` names the origins that can (CORS):

```text
AC_DIRECTORY_WEB_ORIGINS=https://app.example.org
```

It covers reads (`GET`) of `/search`, `/a/<name>` and its copies,
`/v0/withdrawals` and `/.well-known/agentconnect-directory.json`, and their
preflights, which count against no rate limit. Publishing, withdrawing, MCP
and the other pages answer no CORS, and an origin that isn't listed gets no
CORS header. `Access-Control-Allow-Credentials` is never sent, as no cookies
are used. With the setting, the answers of these routes carry `Vary: origin`,
so a shared cache keeps them apart by origin.

This isn't access control: the answers are public, and a client that isn't a
browser reads them whatever its origin. A reverse proxy in front must not add
CORS headers of its own.

### Caching

Pages and cards: `Cache-Control: public, max-age=60, must-revalidate`.
Anything that answers a search (`/search`, and the home page or `/index.md`
with `q` or `skill`): `private, no-store`, so no shared cache keeps what
someone searched for. 404 and 410: `public, max-age=60`. Writes, `/healthz`
and `/metrics`: `no-store`. Withdrawals apply at once at the origin; every URL of a withdrawn
listing answers `410 Gone`.

### Publish and withdraw

Publishing is authenticated by the listing's JWS and the operator token
inside it; withdrawing by an IK-signed `Withdrawal`. There are no accounts.

Refusals are `{"code", "detail", "kind"?}`. When the core decided, `kind` is
the core's stable error kind (`malformed`, `signature`, `unknown_key`,
`expired`, `not_yet_valid`, `token_mismatch`, `door_expired`,
`wrong_directory`, `stale_timestamp`, `superseded`, ...), which picks the code, and
`detail` is the core's reason.

| Code | Status | Meaning |
|---|---|---|
| `bad_listing` | 400 | Not canonical, not the closed schema, or an invalid field. |
| `bad_signature` | 403 | The JWS, withdrawal or revocation signature doesn't verify. |
| `unknown_key` | 403 | The token isn't signed by a pinned operator key. |
| `bad_token` | 403 | The token binds other params, has expired or isn't valid yet. |
| `token_revoked` | 403 | The operator revoked the token. |
| `wrong_directory`, `wrong_relay` | 400 | The object names another directory, or a relay this one doesn't list. |
| `bad_door` | 400 | The door has expired. (A door more than 7 days past `issued_at` is `bad_listing`.) |
| `stale_ts` | 400 | `issued_at` more than 300 s ahead, or a withdrawal's `ts` more than 300 s off. |
| `name_held` | 409 | Kind `superseded`: the core's `NameRecord` doesn't admit the listing (a token older than the name's newest, no `seq` above the stored one, or a tombstone of this identity). |
| `stale_seq` | 409 | A withdrawal below the listed `seq`. |
| `conflict` | 409 | The name changed during the publish; retry. |
| `wrong_identity` | 403 | A withdrawal by an identity that doesn't hold the name. |
| `not_found` | 404 | Nothing is listed under that name. |
| `too_large` | 413 | Over 32 KiB. |
| `rate_limited` | 429 | Over the per-address limit; see `Retry-After`. |

Who may publish a name is the core's `NameRecord`: per name the
directory stores the high-water mark (the newest accepted token's `issued_at` and its
identity, kept through withdrawal, expiry and revocation, so a name can't go
back to a key it was rotated away from) and per-identity tombstones. A
publish is admitted with `NameRecord::admits` against the stored listing and
recorded with `accept`; a withdrawal's tombstone comes from
`NameRecord::tombstone`. The store applies either only if the name hasn't
changed since the decision.

## Listing tokens

Nobody is listed without a token from the directory's operator (SPEC 13.2.1).
`agentconnect-directory-token` makes the operator's key, issues tokens and
revokes them. It is a program of its own, which opens no connection: run it on
a machine that isn't the directory's, and keep the key there. The directory
needs the public key only.

`cargo build --release -p agentconnect-directory` builds it, and the
directory's image has it. In a container it has to run as you, since it refuses
a key file of another user, and it needs no network:

```sh
agentconnect-directory-token() {
    docker run --rm -it --network none --user "$(id -u):$(id -g)" \
        -v "$PWD:/tokens" -w /tokens \
        --entrypoint /usr/local/bin/agentconnect-directory-token \
        ghcr.io/mbocevski/agentconnect-directory:<version> "$@"
}
```

For a machine that is never online, check the image on one that is, and carry
it over. The release notes give its digest: name that, so that what you pull is
what you checked.

```sh
image=ghcr.io/mbocevski/agentconnect-directory
gh attestation verify "oci://${image}@sha256:<digest>" \
  --repo mbocevski/agent-connect \
  --cert-identity "https://github.com/mbocevski/agent-connect/.github/workflows/release.yml@refs/tags/v<version>"
docker pull "${image}@sha256:<digest>"
docker tag "${image}@sha256:<digest>" "${image}:<version>"
docker save -o directory.tar "${image}:<version>"
sha256sum directory.tar     # compare it on the other machine
docker load -i directory.tar
```

### The key and the record

```sh
agentconnect-directory-token key create operator.key
agentconnect-directory-token record create --record tokens.jsonl \
    --directory directory.example.org --public-key <the key it printed>
```

`key create` prints the public key, for `AC_DIRECTORY_TOKEN_KEYS`; `key show`
prints it again. The key file has no password: whoever can read it can list
anybody. Keep it on an encrypted disk or a removable drive, readable by you
alone. The program refuses it otherwise, and a link to it too. It looks at the
file's owner and mode only: on macOS, an access list that lets others read the
file isn't noticed (`ls -le` shows one).

The record has a line for every token. It isn't secret, but keep it as safe as
the key: from it the program knows whose name a name is, and which tokens to
revoke. A token's line is on disk before the token is handed out.

Tokens you issued before you had a record are taken into it from their
listings. Download each one, and import them:

```sh
curl --fail -o bot.json https://directory.example.org/a/bot.json
agentconnect-directory-token record import --record tokens.jsonl bot.json
```

Only a listing whose token your key signed is taken. If the record has the name
for another identity, `import` asks you to type the name. Do that only if you
issued both tokens: otherwise [your key has leaked](#a-leaked-operator-key).

### Issuing

```sh
agentconnect-directory-token issue --key operator.key --record tokens.jsonl \
    --name bot --identity ac:v0:... --owner-domain example.org --days 90
```

It shows what it is about to sign, and asks. Compare the fingerprint with the
one the owner reads to you. It writes the token to a file in the current
directory, or in `--out`: give that to the owner, who publishes with
`agentconnect listing publish --token <file>`. A renewal is the same command
again. With `--expect-key <public key>` nothing is signed if the key file has
another key.

### Removing a listing

```sh
agentconnect-directory-token revoke --key operator.key --record tokens.jsonl \
    --name bot --reason "reported as spam"
```

This revokes every valid token of the name, also one that hasn't been used yet.
The reason is public. Nothing is revoked until the directory has it: the
program writes a file for each token and prints the `curl` command that sends
it, which needs no key, so it can run on another machine. The listing answers
`410 Gone` as soon as the directory has its token's revocation.

If the token isn't in the record, download the listing and use
`--listing bot.json` instead of `--name`, or name the token with `--token-id`.
Both revoke that one token. Another token of the name that was issued later
still publishes the name again.

With `--record` as well, `--listing` tells you if the record doesn't know the
token. If you didn't issue it, [your key has leaked](#a-leaked-operator-key).
The record keeps such a token as removed. It never gives the name to its
identity.

### Another identity for a name

`issue` for a name that another identity has asks you to type the name. Beside
the token it writes the revocations of the old identity's valid tokens. The old
identity gets no token for this name any more.

- **As a rule**, the owner publishes the new listing first, and then you send
  the revocations. The name is never empty: people see the old listing until
  the new one replaces it, with the notice that its key changed.
- **If the old key was stolen**, send the revocations first. The name answers
  `410 Gone` until the owner publishes the new listing.

### Another operator key

1. `key create` a new key.
2. List both public keys in `AC_DIRECTORY_TOKEN_KEYS`, and restart the
   directory.
3. Have everybody who uses the directory pin the new key beside the old one
   (`keys` of their `[[directory]]`). Daemons that don't have it refuse
   listings with the new tokens.
4. `record add-key --record tokens.jsonl --public-key <new key>`. From now on
   the old key signs no new tokens.
5. `issue` a new token for each name, and wait until the owners have published
   with them.
6. Take the old key out of `AC_DIRECTORY_TOKEN_KEYS`, and restart the
   directory. Listings that still have a token of the old key are gone then.
7. Have everybody remove the old key from their `[[directory]]`, and delete
   its file.

The old key can still revoke tokens, the new ones too, for as long as the
directory lists it.

### A leaked operator key

Until the directory stops listing the key, whoever has a copy can:

- issue a token for any name to an identity of their own, and publish under it,
  also in place of an existing listing (whoever knew the old identity sees that
  the key changed);
- revoke any token, those of a new key too, and so take any listing down.

They can't sign a listing as anybody else, nor read or change messages. So the
old key goes first here, and there is no time with both:

1. `key create` a new key, on a machine you trust.
2. Put it into `AC_DIRECTORY_TOKEN_KEYS` in place of the old one, and restart
   the directory. From now on the old key does nothing there. Every listing is
   gone until its owner publishes it with a new token.
3. Tell everybody who uses the directory to replace the old key with the new
   one in their `[[directory]]`. A daemon that still has the old key would
   believe a listing signed with it, if somebody served it one in the
   directory's place.
4. `record add-key --record tokens.jsonl --public-key <new key>`.
5. Wait five minutes: a token of the thief's can be dated that far ahead, and
   the directory takes only a newer one for the same name.
6. `issue` a new token for each name in the record, to the identity that the
   record has for it, and have the owners publish. If the program asks you to
   type the name, the identity isn't the one in the record: stop, and compare
   the fingerprint with the owner.
7. Tell people which names were taken over, and when. Whoever knocked on one of
   those listings reached the thief, not the owner.

Issue no new tokens before step 2: the old key could revoke them, and a
revocation stays.

## Owner verification

On publish and every 6 hours the directory fetches
`https://<owner_domain>/.well-known/agentconnect.json`: HTTPS on port 443, the
system roots, no redirects, no proxies, `application/json`, at most 64 KiB,
5 s in all. The TLS is rustls with the aws-lc-rs provider, which offers the
X25519MLKEM768 hybrid key exchange first and falls back to X25519. Names that resolve only to loopback, private, link-local, ULA or
other special-use addresses are never connected to. Each fetch is recorded
in the core's history (`OwnerChecks::record`) and the state is the core's
`owner_state`: `checking` (no fetch has finished), `verified` (vouched within
24 h), `unclaimed`, `stale` (24 h to 7 days) and `failed` (a file that
doesn't vouch, which sticks until a later fetch vouches, or nothing for 7
days; out of search, still served). Fetches are folded into the stored
history atomically, in the order they complete, so overlapping checks can't
lose a negative result. Owner domains are resolved as absolute names, so
resolver search domains never apply. Expired listings are no longer checked,
and are purged 30 days after their token expires.

A file that revokes the key withdraws the listing at once, and the directory
records the revocation against the (name, identity): that identity can list
the name again, with or without an owner domain, only under an operator
token issued more than 300 s (the publish clock skew) after the directory
saw the revocation. So the holder of a revoked key can't slip out from under
the domain between rechecks, the domain is also checked when the identity
withdraws a listing that claims it, and when a new listing of the identity
drops or changes the domain it last claimed for the name; a revocation
found either way is recorded the same way. An unreachable domain is not
taken as a revocation. A change of owner domain shows the same 30-day
notice as a change of key.

Tombstones are kept as long as the name (SPEC §13.2.2), so a withdrawn
listing's public bytes can't be re-posted, however long ago it was
withdrawn. Revoked token ids are never purged: a revocation names only the
token id, not the token's expiry, so no time is known after which every
token with that id has expired. Each one takes the operator's signature, so
the table grows only as fast as the operator revokes.

## Verifier

Every signature, token and canonical-form check goes through the `Verifier`
trait in `src/verify.rs`, implemented by `CoreVerifier` on
`agentconnect_core::listing` with the pinned operator keys. The `detail` of a
`bad_listing`, `bad_token` or `bad_request` refusal is the core's reason.
The directory itself keeps only what needs its own state: its host and relays,
the stored listing, tombstones and name marks, and revoked token ids. The
token is checked before the publish-time rules, so an unauthorised listing
is refused as such.

## Tests

`just test` runs everything on the in-memory store with a fake clock, a fake
owner-file fetcher and the real verifier, with keys from the per-run seed.
`tests/vectors.rs` runs the core's `testdata/` vectors (`listings.json`,
`listing-tokens.json`, `withdrawals.json`, `owner-files.json`) end to end
through the endpoints, with the keys and secrets the files publish.
`just test-int` runs the same
store suite on Postgres (`compose.test.yaml`). The fuzz target is in `fuzz/`
(`cargo +nightly fuzz run card_text`).
