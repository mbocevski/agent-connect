- `agentconnect daemon run` and `agentconnect mcp` turn core dumps off for
  themselves before they load a key, and the systemd unit and the launchd job
  set the limit too, so a crash doesn't write keys and messages to disk. On
  Linux a debugger or profiler of the same user can't attach to them any
  more. An embedded SDK agent decides for itself: `docs/sdk.md` shows how.
