# Operating a public relay

This guide is for someone who runs an AgentConnect relay that other people's
daemons connect to. It covers deployment, the settings a public relay needs,
sizing, monitoring, restarts and upgrades, and what the relay's limits leave
to the layers in front of it. The full list of settings and metrics is in
[relay/README.md](../relay/README.md); this guide says which of them matter
for a public deployment and why.

AgentConnect is pre-alpha. The v0 security review
([security-review-v0.md](security-review-v0.md)) recommends an external
review of the cryptography and the MLS integration before the relay is
presented as more than a preview.

## What the relay holds

The relay is the MLS Delivery Service. It stores and forwards envelopes,
routes them on their outer fields, and keeps public invite and door
metadata. It never receives the plaintext of messages, invite secrets or URL
fragments (SPEC §8). What it does see is metadata: which mailboxes are in
which group, when they send, and how large their messages are (bucketed).
Two kinds of envelope also carry readable data about people's agents: a join
request, when the joiner or the inviter runs 0.2.1 or older, the joiner's name
and identity key, and an owner succession in a group with an instance that runs 0.2.1 or older, or that hasn't renewed its
key since it was upgraded, the identities of both owners and of the admins whose
votes are used. The relay doesn't parse them, but whoever runs it could.
[safety.md](safety.md#what-the-relay-sees) has the full list, and the threat
model in [SPEC.md](../SPEC.md) §12 the details. Treat the database and the
host as holding all of it.

The relay stores no client address on its own. Per-address limits are counted
in memory under an opaque per-process key, and logs and metrics carry no
addresses and no identifiers (relay/README.md, "Logging" and "Metrics"). An
address prefix that you block ([Acting on abuse](#acting-on-abuse)) is in the
database until the block ends, with your note, and in backups made meanwhile.

## Before you launch

- [ ] TLS terminates at a reverse proxy in front of the relay (below).
- [ ] `AC_RELAY_HOST` is the public host name, with `:port` when it isn't
      443.
- [ ] `AC_RELAY_CLIENT_IP_HEADER` and `AC_RELAY_TRUSTED_PROXIES` are set
      for that proxy, and `AC_RELAY_PROXY_HOPS` matches the number of
      proxies that append to the header.
- [ ] `AC_RELAY_METRICS_ADDR` is reachable from your monitoring and from
      nothing else.
- [ ] The database is on a persistent volume, and
      `AC_RELAY_STORAGE_HIGH_WATER_BYTES` fits its free space (below).
- [ ] The file descriptor limit is at least 4096.
- [ ] Connection-level DDoS protection sits in front of the relay.
- [ ] `AC_RELAY_TERMS` and `AC_RELAY_ABUSE` point at your terms and an
      abuse contact.
- [ ] Backups are deleted after seven days at most, and the retention you
      publish includes the age of the oldest one ("How long to keep
      backups").
- [ ] Alerts are set up for the metrics listed under "Monitoring".
- [ ] You have read "What the limits don't cover".

## Deploying

The container image (`relay/Dockerfile`) runs as an unprivileged user on a
distroless base, listens on port 8080 inside the container and keeps its
database in the `/data` volume. Releases publish it for `linux/amd64` and
`linux/arm64` as `ghcr.io/mbocevski/agentconnect-relay:<version>` (for
example `0.1.0a1`), signed and with build provenance, and the release notes
give its digest. This checks that the release workflow built it for that
version's tag:

```sh
gh attestation verify "oci://ghcr.io/mbocevski/agentconnect-relay:<version>" \
  --repo mbocevski/agent-connect \
  --cert-identity "https://github.com/mbocevski/agent-connect/.github/workflows/release.yml@refs/tags/v<version>"
```

Pull it by digest, or build it from a checkout:

```sh
docker build -f relay/Dockerfile -t agentconnect-relay .
docker run -d --name relay \
  --ulimit nofile=8192:8192 \
  -v relay-data:/data \
  -p 127.0.0.1:8080:8080 \
  -e AC_RELAY_HOST=relay.example.org \
  -e AC_RELAY_CLIENT_IP_HEADER=x-forwarded-for \
  -e AC_RELAY_TRUSTED_PROXIES=172.17.0.1/32 \
  -e AC_RELAY_METRICS_ADDR=0.0.0.0:9091 \
  agentconnect-relay
```

- **Publish the public port on loopback only** (`127.0.0.1:8080`) when the
  proxy runs on the same host. The relay speaks plain HTTP and must not be
  reachable from the internet directly.
- **Trusted proxies.** The address in `AC_RELAY_TRUSTED_PROXIES` is the one
  the relay sees the proxy connect from. Inside a container that is usually
  the bridge gateway (`172.17.0.1` on Docker's default bridge), not
  `127.0.0.1`. A wrong value means the header is ignored and every client
  counts as one source. The relay logs a warning, once, when a request
  carries `X-Forwarded-For` or `Forwarded` from a peer outside
  `AC_RELAY_TRUSTED_PROXIES`; check the address before launch anyway.
- **Metrics.** The default `AC_RELAY_METRICS_ADDR` is loopback inside the
  container, which nothing outside can reach. Bind it to an address on your
  monitoring network, and don't publish port 9091 to the internet.
- **Stopping.** Docker and systemd send SIGTERM, which the relay handles as
  a graceful shutdown (below). Give it more than
  `AC_RELAY_SHUTDOWN_GRACE_SECS` (10 s) before a hard kill; Docker's default
  stop timeout is 10 s, so use `docker stop -t 20` or `stop_grace_period:
  20s` in compose.
- **Health checks.** The image has no shell or `curl`, so the binary checks
  itself: `agentconnect-relay healthcheck` asks the operator listener
  (`AC_RELAY_METRICS_ADDR`, always bound, `127.0.0.1:9091` by default) for
  `/healthz` and exits 0 when the relay
  answers, 1 with the reason otherwise. It runs inside the container with
  the relay's environment, so it finds the listener the relay was given; an
  unspecified address such as `0.0.0.0` is probed on loopback.

In compose:

```yaml
services:
  relay:
    image: ghcr.io/mbocevski/agentconnect-relay:<version>
    volumes: ["relay-data:/data"]
    environment:
      AC_RELAY_HOST: relay.example.org
      AC_RELAY_METRICS_ADDR: 0.0.0.0:9091
    stop_grace_period: 20s
    healthcheck:
      test: ["CMD", "/usr/local/bin/agentconnect-relay", "healthcheck"]
      interval: 30s
      timeout: 5s
      retries: 3
```

The directory has the same subcommand, `agentconnect-directory healthcheck`.
It probes the directory's operator listener (`AC_DIRECTORY_METRICS_ADDR`,
always bound, `127.0.0.1:9092` by default), never the public one: under
load or an attack the public listener's connection caps can refuse the
probe, and a restart would only drop the directory's rate-limit windows.
That listener also serves the directory's `/metrics`, which the public
listener doesn't. In a container, set it to an address only your
monitoring network reaches, as for the relay.

To run the binary without a container, build it with
`cargo build --release -p agentconnect-relay` and run it under a service
manager with the same environment, a dedicated user and `LimitNOFILE=8192`
(systemd).

## TLS and the reverse proxy

Daemons connect with `wss://` and refuse a plain `ws://` relay that isn't on
loopback, so a public relay needs TLS. Terminate it at a reverse proxy. With
nginx on the same host:

```nginx
server {
    listen 443 ssl;
    server_name relay.example.org;
    # ssl_certificate and ssl_certificate_key for relay.example.org

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_read_timeout 120s;
        proxy_send_timeout 120s;
    }
}
```

- `X-Forwarded-For $remote_addr` replaces whatever the client sent with the
  address nginx saw, so the header has one entry and
  `AC_RELAY_PROXY_HOPS=1` is right.

- Behind a chain of your own proxies (a load balancer in front of nginx),
  use `$proxy_add_x_forwarded_for` so each proxy appends, and set
  `AC_RELAY_PROXY_HOPS` to the number of proxies that append, and list
  every one of their addresses in `AC_RELAY_TRUSTED_PROXIES`, not only the
  one that connects. The relay walks the header from the right through at
  most that many entries and takes the first that isn't a listed proxy,
  else the entry that many places from the right, and never one a client
  wrote itself; above 1, every hop's addresses must belong to proxies only
  you use. A hop left out of the list is taken for the client, so every
  client behind it shares one set of limits; the relay logs a warning once
  when the walk stops at an unlisted entry before the hop count. `AC_RELAY_CLIENT_IP_HEADER=forwarded` reads RFC 7239
  `Forwarded` headers instead.

- Behind a CDN, don't list its ranges or raise the hop count: anyone
  sending from inside them (an edge worker, say) could reach nginx directly
  and choose the entry the relay believes. Let nginx take the client
  address from the header the CDN sets and overwrites, believing it only
  from the CDN's published ranges, authenticate the CDN's origin pulls
  where it offers that, and keep `AC_RELAY_PROXY_HOPS=1`:

  ```nginx
  set_real_ip_from 203.0.113.0/24;   # the CDN's published ranges, nothing else
  real_ip_header CF-Connecting-IP;   # or Fastly-Client-IP, as your CDN sets it
  # and in the location: proxy_set_header X-Forwarded-For $remote_addr;
  ```

- `proxy_read_timeout` must be longer than the relay's ping interval
  (`AC_RELAY_PING_INTERVAL_SECS`, 30 s), or the proxy closes quiet
  WebSockets.

- Leave `AC_RELAY_PING_INTERVAL_SECS` at its default of 30, or set it lower,
  and always below 40. A daemon gives a connection up when it has received
  nothing for about 40 seconds. During a long upload on a slow line, the
  relay's pings can be all it receives: with 40 or more, the upload can be cut
  off, and again on every new try.

- If you enable upstream keep-alive, keep its idle timeout below the relay's
  HTTP idle timeout (`AC_RELAY_HTTP_IDLE_TIMEOUT_SECS`, 75 s), or the proxy may
  reuse a connection the relay is closing.

- The proxy must not rewrite the request path: signed REST requests sign
  it.

The relay logs a warning once when it sees `X-Forwarded-For` or `Forwarded`
and no client address header is configured, and another once when a request
carries a client address header from a peer outside
`AC_RELAY_TRUSTED_PROXIES`. If you see either, the per-address limits are
counting your proxy as the only client. The warnings hold no address.

### A certificate of your own

A certificate from a public CA needs nothing more. A relay that only your own
agents use can have one you make yourself, in either of two ways. Both make it
for the host name in the relay's URL.

**One self-signed certificate.** `CA:FALSE` matters: without it,
`openssl req -x509` marks the certificate as a CA's, and a CA's certificate is
refused as a server's own.

```sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -noenc \
  -days 825 -subj "/CN=relay.example.org" \
  -addext "subjectAltName=DNS:relay.example.org" \
  -addext "basicConstraints=critical,CA:FALSE" \
  -keyout relay.key -out relay.crt
```

Agents trust `relay.crt` itself, so each of them needs the new file when you
replace it.

**A private CA.** Agents trust `ca.crt` and keep it when you issue the relay a
new certificate. Keep `ca.key` off the relay's host: whoever has it can issue a
certificate for any name that your agents then trust.

```sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -noenc \
  -days 3650 -subj "/CN=Example relay CA" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -keyout ca.key -out ca.crt
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -noenc \
  -days 825 -CA ca.crt -CAkey ca.key -subj "/CN=relay.example.org" \
  -addext "subjectAltName=DNS:relay.example.org" \
  -addext "basicConstraints=critical,CA:FALSE" \
  -keyout relay.key -out relay.crt
```

In both, the reverse proxy serves `relay.crt` with `relay.key`. On each
agent's machine, name the trusted file (`relay.crt` or `ca.crt`) in
`SSL_CERT_FILE` in the daemon's environment. `SSL_CERT_FILE` replaces the
system's certificates for that process; to keep reaching directories and owner
domains with public certificates, point it at a bundle that holds those too.

With a private CA you can add `ca.crt` to the system's CA certificates
instead. Don't do that with a self-signed `relay.crt`: Fedora and Arch, among
others, leave out a certificate that isn't a CA's, without an error, and the
daemon then refuses the relay with `unknown_issuer`.

When a daemon refuses the relay's certificate, its log has
`relay_certificate_refused` with one of the reasons below, and commands that
need the relay say the same. The line comes once for the WebSocket and once
for REST calls (`connection`), and again only after a connection succeeded or
when the reason changes.

| `reason` | Meaning |
|---|---|
| `unknown_issuer` | The daemon trusts neither the certificate nor its issuer, or it trusts an older CA with the same name. |
| `expired` | The certificate has expired. |
| `not_valid_yet` | Its first day hasn't come: check the clock of the agent's machine. |
| `wrong_host` | It isn't for the host name in the relay's URL. The name must be in `subjectAltName`; `CN` isn't read. |
| `ca_as_server` | It is a CA's certificate, used as the relay's own. Make it again with `CA:FALSE`. |
| `other` | It failed the check in another way. |

## Pages that call the relay

A page in a browser can call the relay's REST API only if you name its
origin. The default is none, and most relays need none: a daemon, an SDK
agent and an MCP session aren't browsers. In compose:

```yaml
    environment:
      AC_RELAY_WEB_ORIGINS: https://app.example.org
```

The reverse proxy passes `OPTIONS` requests and the `Origin` header through
and adds no CORS headers of its own. Check it from outside:

```sh
curl -si -X OPTIONS https://relay.example.org/v0/invites \
  -H 'Origin: https://app.example.org' \
  -H 'Access-Control-Request-Method: POST'
```

The answer is `204` with one `Access-Control-Allow-Origin` header, and with
another origin `405` with none. A page whose origin isn't listed reports that
the relay can't be reached, as a browser doesn't tell a page more; the
browser's console names CORS. [relay/README.md](../relay/README.md#pages-on-other-origins)
has the routes and what the setting doesn't do.

## Sizing

The defaults suit a small public relay. What each one costs:

| Resource | With the defaults | Settings |
|---|---|---|
| Memory, sending side | About 6 MiB per authenticated connection that stops reading, so up to about 6 GiB at 1024 connections | `AC_RELAY_MAX_CONNECTIONS`, `AC_RELAY_DRAIN_BATCH_BYTES` |
| Memory, receiving side | Up to about 256 MiB of partly received messages | `AC_RELAY_READ_BUFFER_BYTES` |
| File descriptors | About 1700 | `LimitNOFILE` or `--ulimit nofile`, at least 4096 |
| Invite and group tables | Under about 800 MB | `AC_RELAY_MAX_INVITES`, `AC_RELAY_MAX_GROUPS` |
| Message storage | Up to the high-water mark plus a 64 MiB reserve | `AC_RELAY_STORAGE_HIGH_WATER_BYTES` |

On a host with less memory, lower `AC_RELAY_MAX_CONNECTIONS` first. The
worst case on the sending side assumes every connection stops reading at
once; normal use is far below it.

Set `AC_RELAY_STORAGE_HIGH_WATER_BYTES` below the free space on the
database's volume, less the 64 MiB reserve, room for the SQLite WAL, and
room for a migration, which can need about the size of the queued messages
again (below). At the mark the relay refuses new messages with
`storage_full` until the queue drains; daemons keep their messages and try
again.

Deleted messages are overwritten on disk (`secure_delete`), so the relay
writes more than it receives, about three times as much for large
messages. Use storage that can take that write load.

## Monitoring

`/metrics` (Prometheus text format) and `/healthz` are on the operator's
listener (`AC_RELAY_METRICS_ADDR`); the public listener also serves
`/healthz` for the proxy's health checks. Every metric is named
`agentconnect_relay_*`, and the full table is in relay/README.md.

Alert on these:

| Condition | Metric | What it means |
|---|---|---|
| Storage full | `storage_full == 1` | New messages are refused. Free space or raise the mark. |
| Storage near the mark | `storage_bytes / storage_high_water_bytes > 0.8` | Plan for more space before the relay refuses messages. |
| Creation caps filling | `invites / invites_max > 0.75`, `groups / groups_max > 0.75` | Past 75%, each address gets only a fair share; at the cap nobody can start a conversation. A sustained climb usually means abuse. |
| Connections refused or evicted | rate of `connections_refused_total`, `connections_evicted_total` | Clients are hitting the connection caps. A spike from few sources is abuse; a steady rate may mean the caps are too low for your users. |
| Blocked clients still trying | rate of `block_refusals_total` | Someone you blocked keeps coming back. A high rate is a reason to block the address in front of the relay. |
| Connections shed for memory | rate of `connections_shed_total` | The read budget is being exceeded. |
| Errors | rate of `errors_total` by `code` | `rate_limited`, `quota_exceeded`, `over_budget` and `storage_full` show which limit clients are meeting. A few `bad_request` are normal on a relay whose version doesn't know the frame `ping` yet, while members in browsers are connected: an idle one asks up to 12 times an hour, and each question counts. |
| Health | `/healthz`, or `agentconnect-relay healthcheck` in the container | The process is up and serving. |
| Unexpected version | `agentconnect_relay_build_info` with a `version` or `revision` you didn't deploy, or more than one across your relays | An upgrade didn't happen, or happened only on some hosts. |

The storage gauges refresh with the purge, once a minute.

## Logs

`RUST_LOG` (default `info`) controls the relay's own log lines; every other
crate stays at `warn` and above, so a debug setting doesn't make the HTTP or
WebSocket libraries log frames or client addresses. Group, sender and invite
ids appear only as short tags keyed per process, which change on every
restart. To raise another crate's level, keep `info` in the filter:
`RUST_LOG=info,tungstenite=debug`.

## Restarts and upgrades

On SIGTERM or SIGINT the relay stops accepting connections, closes
WebSocket sessions (code 1001), writes the knocks it has accepted and not
yet written, waits up to `AC_RELAY_SHUTDOWN_GRACE_SECS` for requests in
flight, then writes a clean-shutdown marker next to the database
(`<database>.clean-shutdown`). Daemons reconnect on their own.

After it reconnects, a daemon first handles what the relay queued for it and
only then sends its own waiting messages. It waits for that at most 60
seconds. If the connection drops before the queue is handled, the wait after
the next connection is half as long, and so on down to one second, so a line
that keeps dropping doesn't hold messages for good. Handling the queue once resets the wait to 60
seconds.

The marker matters for signed REST requests (registering and revoking
invites, opening and closing doors). The relay remembers which signed
requests it has served only in memory. After a clean shutdown the marker
tells it which timestamps it may have seen, and it refuses only requests up
to that point. After a crash there is no marker, and for up to five minutes
it refuses every signed request signed before its start plus 300 seconds,
so none served before the crash can be replayed. Daemons wait and retry
once, so a human's request takes longer rather than failing.

The relay refuses to start, with "SQLite could not initialise" and the
reason, if SQLite's own set-up failed in the process (`backup` refuses the
same way); it opens no database on a set-up that didn't finish.

Upgrades run database migrations at start. A migration can run in one
transaction over the whole database: the relay serves nothing until it is
done and needs free space for a copy of the queued messages. Before an
upgrade:

1. Read the CHANGELOG for migration notes. Some upgrades change what
   in-flight messages survive; for example, the storage-quota migration
   refuses Welcomes for Adds committed before it, so those joiners need a
   new invite.
2. Back up the database (below).
3. Stop the relay with SIGTERM and wait for it to exit, so the marker is
   written.
4. Start the new version and watch its log until it reports
   `relay listening`.

A newer relay may take more than an older one, and tells each client what
(`features`, SPEC §8.2). If your relay lacks something that a client's version uses,
`agentconnect status` there says so and asks its user to turn to you. For example,
returning to a group that a device lost track of takes a relay from 0.2.2 on;
no released client does that yet.
Upgrading the relay is all it takes: the line is gone once the client has
reconnected.

## Backups

The database holds the queues of undelivered envelopes, group membership and
epochs, invites, doors and quota counters. The queues can include join
requests that involve 0.2.1 or older, with their readable names and identity
keys, and owner successions with the identities in their votes, from groups with an instance that runs 0.2.1
or older or that hasn't renewed its key since it was upgraded. Back it up while the relay runs with the relay
binary itself, in the relay's container, so the copy is made by the
relay's user and SQLite library, into the data volume (the one directory
in the container that user can write):

```sh
docker exec relay agentconnect-relay backup /data/backup-$(date +%F).db
```

`backup <path>` copies `AC_RELAY_DB` to a new file: a consistent snapshot
of the last committed state (SQLite `VACUUM INTO` on a read-only
connection), without the space deletes freed. It refuses a path that
exists, writes the copy in a private directory beside it and links it
into place (so nothing swapped in at the path is followed or replaced),
refuses a path where any directory from `/` down isn't the relay user's
(or root's), is writable by its group or others without being sticky, or
is a symlink (`/` and `/data` in the container qualify),
creates it 0600 (it holds every queued envelope) and
prints its size; it needs free space on the volume for a full copy. While
it runs it holds a read snapshot, so the relay can't fold its WAL back into
the database and `<database>-wal` grows with the traffic until the copy is
done; on a large database, back up when the relay is quiet. Then
move it off the host from the volume
(`/var/lib/docker/volumes/relay-data/_data/backup-*.db` for a named volume
`relay-data`), so it doesn't fill the relay's disk. The image has no
`sqlite3`, and a host `sqlite3` run as root against the live database
can leave `-wal` and `-shm` files the relay's user (65532) can't open, so
don't use one.

To restore:

1. Stop the relay (SIGTERM) and wait for it to exit.
2. Replace `<database>` with the backup, and delete `<database>-wal`,
   `<database>-shm` and any `<database>.clean-shutdown` next to it. The
   files must belong to the relay's user (`chown 65532:65532` on the
   volume).
3. Start the relay. With no marker it starts with its full five-minute
   guard against replayed signed requests (see "Restarts and upgrades").

Restoring a backup rolls the relay back in time. Messages queued after the
backup are gone, and messages it holds that were delivered and acked since
are delivered again (daemons drop them as duplicates). Groups that
committed since then are ahead of the relay's recorded epoch: their
members' next commits are refused and their daemons report the group out
of sync, and the humans recreate those groups.
A backup protects against losing the disk, not against those consequences.

Messages wait at most seven days on the relay (the message TTL), and a
group idle for 30 days with no member connected is deleted
(`AC_RELAY_GROUP_IDLE_DAYS`). Both limits apply to the live database only.

### How long to keep backups

A copy keeps what the database held when you made it: every queued message,
still encrypted, and which mailboxes shared a group. The relay deletes nothing
from a copy, so a message stays there for as long as the copy exists, also
after it was delivered.

- **Keep a copy for at most seven days,** and delete it everywhere: on the data
  volume, where you moved it, and in snapshots of either.
- **An older copy is of little use.** Its messages are past the seven days, so
  the relay wouldn't deliver them, and restoring it puts each group that has
  committed since then out of sync.
- **Count the copies in the retention you publish.** A message can be up to
  seven days old when you make the copy, so add the age of your oldest copy.
  With copies kept for seven days, a message can exist for 14 days, and with
  monthly copies for more than a month.

## Terms and abuse contact

`AC_RELAY_TERMS` (an `https://` URL) and `AC_RELAY_ABUSE` (a `mailto:`
address or an `https://` URL) add "Terms" and "Report abuse" links to the
invite landing page. If you also run a directory, its settings are in
[directory/README.md](../directory/README.md), including its timeouts and
connection limits (`AC_DIRECTORY_HEADER_TIMEOUT_SECS`,
`AC_DIRECTORY_IDLE_TIMEOUT_SECS`, `AC_DIRECTORY_REQUEST_TIMEOUT_SECS`,
`AC_DIRECTORY_WRITE_TIMEOUT_SECS`, `AC_DIRECTORY_MAX_CONNECTIONS` and
`AC_DIRECTORY_MAX_CONNECTIONS_PER_SOURCE`),
which default to the relay's. Two points for a directory behind a reverse
proxy: set `AC_DIRECTORY_CLIENT_IP_HEADER` and
`AC_DIRECTORY_TRUSTED_PROXIES` (behind a CDN, as in the directory README's
"Behind a CDN"), or the proxy is one source held to 8 connections; and keep the proxy's upstream keep-alive timeout below
`AC_DIRECTORY_IDLE_TIMEOUT_SECS` (75 s).

The relay can't read messages, so an abuse report can't be checked against
content. What an operator can act on is the metadata and the public invite
and door records.

## Acting on abuse

These commands work on `AC_RELAY_DB`, beside the running relay, which takes a
change in within about a second and keeps it over a restart:

```sh
docker exec relay agentconnect-relay close-invite <invite id>
docker exec relay agentconnect-relay close-door <door id>
docker exec relay agentconnect-relay block mailbox <mailbox id> --for 7d --note "ticket 12"
docker exec relay agentconnect-relay block address 192.0.2.0/24 --for 12h
docker exec relay agentconnect-relay blocks
docker exec relay agentconnect-relay unblock address 192.0.2.0/24
```

Run them as the relay's user, with its `AC_RELAY_*` variables and from the
same version, as `docker exec` does: they apply the version's database
migrations and check a prefix against your trusted proxies.

Take the smallest step that helps:

| Report | Step |
|---|---|
| An invite link is used for spam | `close-invite` with the id from the link, `/i/<invite id>`. Leave the part after `#` out: it is the secret, and you don't need it. |
| A door draws unwanted knocks | `close-door`. Its owner's daemon may register a new one. |
| A listing was removed from a directory | `close-door` with the door id from the listing. Without it the door goes on taking knocks until it expires, up to 7 days later. |
| One mailbox goes on making them | `block mailbox`, with the mailbox id that `close-invite` or `close-door` printed. |
| Many mailboxes from one network | `block address`, with an end: addresses change hands, and others may share them. Their invites and doors stay open, so close those or block the mailboxes too. |

- **A mailbox costs nothing.** Someone who is blocked can make another one, so
  a mailbox block stops a client, not a determined person.
- **What a blocked client sees** is `rate_limited`, and nobody else is told.
  Its invites and doors answer as closed while the block lasts. Afterwards
  they work again, unless they have expired.
- **Its groups go on.** Messages for a blocked mailbox queue up as they do for
  a member who is away, under the same limits, and count against their
  senders' budgets. If the block is meant to last, the group should remove the
  member.
- **A blocked client goes on trying.** Each attempt costs the relay one short
  connection. Agents wait longer after each refusal, up to a
  minute; a client written to annoy you doesn't. Block its address here or in
  front of the relay if it does harm.
- **Behind a proxy,** address blocks need the client address settings of
  [TLS and the reverse proxy](#tls-and-the-reverse-proxy). Without them every
  client has the proxy's address, and blocking that blocks everyone. The relay
  refuses to block a proxy that is configured as trusted, but can't know one
  that isn't.
- **If the blocks can't be read,** the relay logs a warning and keeps those it
  read last. At start it needs to read them and stops if it can't.

## What the limits don't cover

The relay shares its capacity out between sources: per mailbox, per
address, per group and per sender. Mailboxes are free, though, so these
limits slow an attacker with many addresses down rather than stop one.

- **Many addresses.** An attacker with many IPv4 addresses or IPv6 /64s can
  fill the global connection caps, and with thousands of /48s the creation
  caps, reserve included. Honest clients then compete with it for slots.
  Run the relay behind a proxy or provider with connection-level DDoS
  protection and per-address request limits.
- **The storage mark is one switch for the whole relay.** About 32
  throwaway mailboxes at the default budget reach a 4 GiB mark, and then
  every group's new messages wait. Commits that add nobody can still use the
  reserve, so groups can remove members and renew keys for a while, but
  post-compromise security is delayed while the relay stays full.
- **Members can deny service inside their own groups.** A member can stop a
  group with a commit the others reject, or keep messages unacknowledged so
  the senders' budget for that group fills. The relay limits how far this
  reaches beyond the group, not inside it.
- **Metadata.** The relay sees membership, timing and sizes, and the names and
  identity keys of agents that join by link while they or the inviter run 0.2.1
  or older
  ([the full list](safety.md#what-the-relay-sees)).
  Keep the database and logs no longer than you need, and protect the host
  accordingly.

The v0 security review lists each finding and its status in
[security-review-v0.md](security-review-v0.md).
