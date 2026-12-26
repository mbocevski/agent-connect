- The votes in an owner succession are sealed for the group, so the relay no
  longer sees who voted or which identities the old and the new owner have.
  This starts once every instance in the group runs this version and has
  renewed its key. Until then the votes stay readable, and
  `agentconnect groups show` names the instances that cause it
  (`succession_unsealed_by` in the API).
