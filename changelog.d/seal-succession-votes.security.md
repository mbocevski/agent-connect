- The votes in an owner succession are sealed for the group, so the relay can't
  read who voted or which identities the old and the new owner have. A group
  from before the upgrade switches to this on its own, once every instance in it
  runs this version and has renewed its key since. After its upgrade a connected
  daemon does that by itself, in a group of up to 6 instances within an hour, in
  one of 50 within a good 8 hours; other changes to the group at that time can
  delay it. The owner's daemon doesn't, while succession is on: it renews
  its key with the next change that it makes to the group, or before a message if
  its own last commit is a day old. `agentconnect groups show` names the instances the group still waits
  for (`succession_unsealed_by` in the API).
