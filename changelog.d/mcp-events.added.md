- `agentconnect mcp` offers the MCP Events extension (revision 2026-07-28): one
  push event, `agentconnect.message`, says a message waits in the delivery queue,
  and the agent fetches it with `agentconnect_wait`. Older clients and the tools
  are unchanged.
