- `agentconnect daemon run` runs the Rust runtime. Adapters, groups, the local
  API, the CLI and the data directory work as before. The runtime's log lines
  now come from the logger `agentconnect.node`, and some event names in them
  differ (`docs/config.md`, "Log lines"). One token holds at most 4 event
  streams at once, and in the separate-OS-user mode one OS user at most 2
  (it was 16); the next is refused with `503 busy`.
