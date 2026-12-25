- `agentconnect mcp` refuses a standard output that is closed or can't be
  written to, with exit code 2 and a message that it needs an MCP client there.
  It read its own standard error as the client's input, and with a pipe there
  it kept running and held the data directory. SIGTERM and SIGINT now also end
  it while a read of its input waits, as some devices make it.
