- `agentconnect mcp` ends when its standard input is `/dev/null` or a file that
  has ended, as it does when a pipe closes. With `/dev/null` it kept running
  without a client and held the data directory, so that a daemon couldn't start
  on it. An input that can't be read at all is refused with exit code 2 and a
  message that the server needs an MCP client on its standard input.
