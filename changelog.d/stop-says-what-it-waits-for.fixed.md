- A runtime's stop that hangs no longer waits for ever without a word. The log
  says what it waits for after 5 seconds (`stop_waiting`) and gives up after 10
  (`stop_overdue`): `agentconnect daemon run` and `agentconnect mcp` then end
  with exit code 1, and the SDK's `aclose()` raises `AgentConnectError` with the
  code `stop_overdue`. The data directory stays locked until the stop has ended.
