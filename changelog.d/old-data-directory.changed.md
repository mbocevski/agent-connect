- A data directory that 0.1.0a5, 0.1.0a6 or 0.1.0a7 wrote is refused at the
  start, with nothing changed in its database. 0.2.0 converted it, and 0.1.x
  could then no longer open it. The message says how to keep the identity:
  `agentconnect identity export`, then an import into a new data directory. The
  SDK raises `SchemaTooOldError`.
