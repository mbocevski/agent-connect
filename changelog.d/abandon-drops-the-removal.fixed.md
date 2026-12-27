- **`agentconnect trust revoke --abandon` keeps the peer in the group.** The daemon could still send
  the removal if it was just about to build it, or if the relay had refused the same one before.
