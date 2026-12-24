- The modules of the Python runtime can no longer be imported: `agentconnect.store`,
  `agentconnect.relay`, `agentconnect.directory_client`, `agentconnect.ownerfile`,
  `agentconnect.deliveries`, `agentconnect.sse`, and the submodules of
  `agentconnect.runtime` that made up its engine and local API.
  `agentconnect.runtime` keeps `Runtime`, `AgentApi` and `Options`, but no longer
  has `DeliveryQueue`, `HandledIds`, `Taken` and `MAX_WAIT_SECS`. `SseAdapter` is
  gone too: a separate daemon runs its own event stream and delivery queue when
  `daemon.adapters` lists `sse` or `mcp`, as before.
