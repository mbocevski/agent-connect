- `agentconnect mcp` ends, and releases the data directory, when its client no
  longer reads the output. Not even SIGTERM ended it then. A client that closes
  the output now ends it with a log line, not with a traceback.
