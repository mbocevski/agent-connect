- An admin or floor moderator whom the owner removes loses the role in the same
  commit, and doesn't get it back by joining again. The owner's daemon needs
  this version. To take the role from an identity that isn't in the group any
  more, use `agentconnect group role <group> <identity> member`.
