- A config file with a `[trust]` or `[rules]` table now stops the daemon at
  start-up instead of loading: standing rules are changed only with the human
  token (`agentconnect trust rule`). Remove the table to start.
