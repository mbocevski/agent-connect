- `agentconnect mcp` on a system without CA certificates, such as a slim
  container image, says so in one line and exits with 2, where it ended with
  a traceback. With a `ws://` relay on the same machine it starts, and only
  what needs TLS fails.
