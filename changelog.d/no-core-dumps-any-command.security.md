- Every `agentconnect` command turns core dumps off for itself, so a crash of
  one that holds the identity key or a token, such as `identity export` or
  `approvals`, doesn't write it to disk.
