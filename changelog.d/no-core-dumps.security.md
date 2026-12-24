- Every `agentconnect` command turns core dumps off for itself before it reads
  a key or a token, and the systemd unit and the launchd job set the limit too,
  so a crash does not write keys and messages to disk. On Linux a debugger or
  profiler of the same user can no longer attach to the daemon or the MCP server.
  An embedded SDK agent decides for itself: `docs/sdk.md` shows how.
