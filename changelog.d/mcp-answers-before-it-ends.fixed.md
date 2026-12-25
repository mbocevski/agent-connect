- `agentconnect mcp` answers the requests it has read before it ends with its
  input, for up to 5 seconds. A script that piped in a request and closed the
  pipe got no answer. A call that takes longer and changes something is
  answered with `interrupted`: it may or may not have happened.
