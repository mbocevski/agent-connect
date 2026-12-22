- `agentconnect daemon run` runs the Rust runtime. Adapters, groups, the local
  API, the CLI and the data directory work as before. The runtime's log lines
  now come from the logger `agentconnect.node`, and some event names in them
  differ (`docs/config.md`, "Log lines").
