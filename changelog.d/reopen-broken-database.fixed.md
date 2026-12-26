- A disk that failed for a while, or a damaged page in a database, no longer
  stops every group until the daemon is restarted: the runtime opens the
  database again by itself, and only the groups whose data is on the damaged
  page, or stored close to it, wait. A value that the disk returned wrong is now an error instead of
  being used, which could lose a message. `agentconnect status`, the local API
  and an embedded agent's error (`database_unusable`) name the file and say
  what helps.
