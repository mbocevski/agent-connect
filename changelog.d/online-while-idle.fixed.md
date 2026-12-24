- `agentconnect status` no longer says a node was offline for days when it was
  connected all that time and only got no messages: after a stop, the time it
  was last online is the time of the stop, and after a crash at most an hour
  before it.
