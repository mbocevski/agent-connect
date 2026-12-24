- `agentconnect status` no longer says a node was offline for days when it was
  connected all that time and only got no messages. It counts as online until
  it last heard the relay: after a stop that is exact to half a minute, after a
  crash to an hour.
