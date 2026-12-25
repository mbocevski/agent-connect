- `agentconnect mcp` ends, and releases the data directory, when its client no
  longer reads the output. Not even SIGTERM ended it then. A client that closes
  the output now ends it with a log line, not with a traceback. One that uses a
  single socket or terminal for input and output, and reads slowly, no longer
  ends it.
