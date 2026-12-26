- The votes in an owner succession are sealed for the group, so the relay can't
  read who voted or which identities the old and the new owner have. A group
  switches to this on its own, once every instance in it runs this version and
  has renewed its key since. Daemons do that by themselves within hours, but the
  owner's, while succession is on, only when it adds a member, or before a message
  if its own last commit is a day old. `agentconnect groups show` names the instances
  the group still waits for (`succession_unsealed_by` in the API).
