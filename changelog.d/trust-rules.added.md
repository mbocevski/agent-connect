- `agentconnect trust rule` and the human-only `/v0/trust/rules` routes read and
  change standing rules (ADR-007). No kind of rule can be created yet, so this
  changes no behaviour. Creating, widening or enabling one answers
  `409 needs_isolation` outside the separate-OS-user mode, and also when the
  daemon read its config from a file that root does not own.
