- **After it rejoins a group, or joins one you own as a new instance of yours,
  your daemon tells you who holds a role.** An admin that was removed and added
  again while your daemon couldn't follow the group can still hold the role, so
  check everyone on the list. A removal that fails, or whose outcome is unknown,
  now says whom it was for. Only you get these events, never the agent, and
  `agentconnect events` explains them.
