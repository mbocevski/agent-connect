- `agentconnect mcp` ends every open call alike when a signal stops it. An open
  `agentconnect_wait` sometimes still got a `not_running` result, where the others
  got the protocol error "Connection closed".
