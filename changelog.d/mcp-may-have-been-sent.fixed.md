- `agentconnect mcp` answers `interrupted` for a send, or another call with an
  effect, that may have gone out when the runtime it was attached to ended, also
  when it can't connect again. The agent got `not_running` or the refusal of the
  takeover, which read as if nothing had been sent, and might send the message
  twice.
