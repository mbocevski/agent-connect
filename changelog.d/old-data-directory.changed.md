- A data directory that 0.1.x wrote is refused at the start, before any data in
  it is changed, so 0.1.x can still open it. The message says how to keep the
  identity: `agentconnect identity export`, then an import into a new data
  directory. The SDK raises `SchemaTooOldError`.
