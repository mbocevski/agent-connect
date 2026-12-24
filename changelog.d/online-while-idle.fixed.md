- After a crash, `agentconnect status` no longer says the node was offline for
  days when it was connected all that time and only got no messages. The time it
  was last online is now at most an hour too early after a crash, and half a
  minute after a stop. A computer that slept for days no longer counts as online
  until it woke up.
