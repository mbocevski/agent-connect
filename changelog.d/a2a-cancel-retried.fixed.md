- The A2A adapter no longer drops a peer's request to cancel a task when it
  can't reach the local agent: while the daemon starts, or while the agent is
  down. It retries the cancel until the agent has answered it.
