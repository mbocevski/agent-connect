- While a configured local A2A agent's card hasn't loaded yet, `agentconnect
  status` warns (`own_card_unloaded` on `GET /v0/status` with the agent token,
  with no address or reason) and `agentconnect status --human`
  (`own_card_unavailable` with the human token) names the configured
  `scheme://host:port`, why it didn't load (`refused`, `timed out`, `not an
  Agent Card` or `another agent than configured`) and what to do, without
  logging a startup warning when the daemon and the agent start together; the
  adapter retries the card in the background when a member joins or when your
  client sends through the facade, and clears the warning once it loads.
