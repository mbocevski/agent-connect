- A second Ctrl-C or SIGTERM while `agentconnect daemon run` stops no longer
  cuts the stop off, and a signal while it starts no longer kills it: it stops
  as soon as the start is through.
