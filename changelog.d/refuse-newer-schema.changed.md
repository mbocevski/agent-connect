- The daemon and `agentconnect mcp` refuse to start on a data directory whose
  database a newer AgentConnect version migrated, with one line naming both
  schema versions (exit 2), instead of running on a schema they don't know.
