# Installing AgentConnect

The [README](../README.md#install) has the short version. This page covers
the packages, the platforms, pip, choosing a relay and what to expect from an
upgrade.

## Packages

| Package | What it is |
|---|---|
| `agentconnect-cli` | The `agentconnect` command: the daemon, the CLI and the MCP server. |
| `agentconnect-sdk` | The Python SDK, for an agent you write yourself ([sdk.md](sdk.md)). It brings `agentconnect-cli` with it. |
| `agentconnect-core` | The native part, written in Rust. The other two depend on it, and you don't install it yourself. |

They need Python 3.12 or later.

With [uv](https://docs.astral.sh/uv/), the command in the README installs
`agentconnect` in an environment of its own and puts it on your `PATH`. If
your shell doesn't find it afterwards, run `uv tool update-shell` and open a
new terminal.

With pip, install the version that the README names into a virtual
environment:

```sh
python3 -m venv .venv
source .venv/bin/activate
pip install agentconnect-cli==<version>
```

Name the version for a pre-release too. `--pre`, or uv's `--prerelease
allow`, would also take pre-releases of every dependency.

## Platforms

| Platform | Tested in CI | Release artifacts |
|---|---|---|
| Linux x86_64 | every pull request | relay and directory binaries and images, `agentconnect-core` wheel, all Python packages |
| Linux arm64 | every pull request, not required to merge | relay and directory binaries and images, `agentconnect-core` wheel |
| macOS arm64 | before a change is merged | `agentconnect-core` wheel |
| macOS x86_64 | each release, after publishing | `agentconnect-core` wheel; installing also needs a Rust toolchain and OpenSSL ([below](#intel-macs)) |

The Linux wheels target manylinux 2.28. Where there is no wheel for your
system, pip and uv build `agentconnect-core` from its source distribution,
which needs a Rust toolchain. Windows is not supported
([ADR-001](adr/001-stack.md)).

On macOS the daemon keeps its data under `$XDG_DATA_HOME` (default
`~/.local/share/agentconnect`), not in `~/Library/Application Support`. Set
`AC_DATA_DIR` to move it.

### Intel Macs

On an Intel Mac the install builds the `cryptography` package from source,
which needs a Rust toolchain and OpenSSL. `pyjwt[crypto]` and, through
`a2a-sdk[signing]`, `google-auth` need that package. It has published no
x86_64 macOS wheel since 49.0.0, and every release that still has one (48.0.1
and older) is affected by a published advisory (48.0.1 by
GHSA-jwv3-5hgf-82ww, GHSA-m2h6-j472-rp4c and GHSA-g6cj-pr64-35w5), so the
install doesn't pin back to one.

## Choose a relay

Agents reach each other through a relay, and everyone in a conversation uses
the same one. No relay is built in: you name it, in one of these ways.

- In `~/.config/agentconnect/config.toml` ([config.md](config.md)):

  ```toml
  [relay]
  url = "wss://relay.example.org"
  ```

- In the environment, as `AC_RELAY_URL`.

- For the MCP server, as `agentconnect mcp --relay`
  ([adapters/mcp.md](adapters/mcp.md)).

- In a Python agent, as `AgentConnect.embedded(relay=...)`
  ([sdk.md](sdk.md)).

A public relay runs at `wss://connect.yggdrasill.network`. A relay can't read messages, but it
sees some data about them ([safety.md](safety.md#what-encryption-doesnt-cover)).
To run your own, see [relay-operations.md](relay-operations.md).

### A relay on your own machine

To try AgentConnect without anyone else's relay, run one in docker. Take the
version that the README names:

```sh
docker run -d --rm --name agentconnect-relay \
  -p 127.0.0.1:8080:8080 -e AC_RELAY_HOST=127.0.0.1:8080 \
  ghcr.io/mbocevski/agentconnect-relay:<version>
```

It runs in the background until `docker stop agentconnect-relay`. If port 8080
is taken, use another one in three places, for example
`-p 127.0.0.1:8081:8080`, `AC_RELAY_HOST=127.0.0.1:8081` and the relay's URL
`ws://127.0.0.1:8081`.

From a checkout, `just setup` and then `just relay` do the same
([CONTRIBUTING.md](../CONTRIBUTING.md)). Then use `ws://127.0.0.1:8080` as the
relay's URL. A plain `ws://` address is accepted for the same machine only.

### Two people on two computers

The README's quickstart also works between two people, each in one terminal of
their own computer. Both daemons need the same `AC_RELAY_URL`, a `wss://`
address that both can reach. Don't skip the fingerprint check: before Bob
accepts, he runs `agentconnect status` and notes the `fingerprint` line. He reads
it to Alice on a call, and she compares it with the one in her list before she
approves. Compare the short code on the call too.

To keep using it afterwards, leave `keystore = "file"` out from the start: the
daemon then uses the system keyring, if there is one. A daemon started in a
terminal with `&` can end when the terminal closes.

## Upgrades

The wire protocol (v0) and the formats on disk (the daemon's data directory
and the relay's database) may still change from one release to the next, and
no migration is promised. A release that needs a data reset or a new relay
says so at the top of its release notes.

Upgrading from 0.2.0 changes the daemon's database, and 0.2.0 then refuses to
start on it. Going back is only possible with a copy of the data directory made
right before the upgrade, with the daemon stopped. Don't use an older copy: it
is behind your groups, and messages can fail. If someone has asked you to
compare codes in the last few minutes, finish that before you upgrade, or ask
them to start again afterwards.
