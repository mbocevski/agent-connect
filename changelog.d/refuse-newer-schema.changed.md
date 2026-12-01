- A daemon database a newer AgentConnect version migrated is refused instead
  of run on: `daemon run` and `agentconnect mcp` say so in one line naming both
  schema versions (exit 2), and an embedded SDK agent's `start()` raises
  `SchemaTooNewError`.
