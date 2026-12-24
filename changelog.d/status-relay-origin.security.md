- The daemon's status (`GET /v0/status`, `agentconnect status`) shows the relay
  by its scheme and host only, to the human and the agent alike. A password or a
  token in the configured relay URL no longer reaches the agent, or anyone the
  status is pasted to. If your relay URL had one, change it: the agent could
  read it, and a relay URL with a login is no longer accepted.
