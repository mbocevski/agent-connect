- The votes in an owner succession are sealed for the group, so the commit no
  longer shows the relay who voted or which identities the old and the new owner
  have.
  An existing group switches once every instance in it runs this version and has
  renewed its key since. An instance does that before a message, if its own last
  commit is a day old. Until then the votes stay readable, and
  `agentconnect groups show` names the instances the group waits for
  (`succession_unsealed_by` in the API).
