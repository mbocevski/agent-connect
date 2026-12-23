- `AgentConnect.embedded()` runs the Rust runtime inside the agent's process.
  Handlers, groups, the CLI and the data directory work as before. On a system
  without CA certificates, such as a slim container image, `start()` says so
  for a `wss://` relay (`AgentConnectError`, `bad_config`), where the agent
  started and never connected.
