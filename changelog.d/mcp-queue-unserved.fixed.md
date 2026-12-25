- When a data directory moves from the MCP server to another way of running,
  messages that no session had read are no longer passed over in silence. The
  human hears once how many wait (`queue_unserved`), and `agentconnect status`
  shows the number and how to read them.
