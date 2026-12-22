- The A2A adapter no longer drops a peer's request to cancel a task when it
  can't reach the local agent: while the daemon starts, or while the agent is
  down. It retries the cancel until the agent has answered it. An agent that is
  up but never settles a cancel no longer holds up its group: the adapter waits
  10 seconds for an answer and gives up after 5 tries, and sends that group's
  next cancels once each until the agent answers one.
