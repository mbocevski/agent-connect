- A CLI command that comes right after `agentconnect daemon run` waits up to 5
  seconds for the daemon to listen, and says so on stderr. It used to fail with
  "cannot reach the daemon". Without a daemon it fails after a second.
