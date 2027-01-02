- While a configured local A2A agent's card hasn't loaded yet, `agentconnect
  status` warns (`own_card_unloaded` on `GET /v0/status` with the agent token,
  with no address or reason) and `agentconnect status --human`
  (`own_card_unavailable` with the human token) names the configured
  `scheme://host:port` or socket, why it didn't load (nothing usable answers,
  the token was refused, it timed out, it isn't an Agent Card, or its card names
  another address) and what to do. Asking has the card tried again, and
  `status --human` waits for that, at most a second (`GET /v0/status?wait=1`), so
  the warning goes away once the agent is there. The adapter also tries again
  when a member joins or your client sends through the facade, with 5 seconds
  between tries after a failed one and one log line per change of the reason, and
  logs no warning when the daemon and the agent start together. A card that the
  agent changes while it is being read is read again when you join a group.
