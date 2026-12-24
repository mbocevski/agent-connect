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
