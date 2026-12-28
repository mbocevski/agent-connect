- An identity whose knock you reject can't ask again at once: its knocks are
  dropped for 24 hours, and for longer after each further rejection, up to 30
  days. After a knock that lapsed it is one hour. `agentconnect trust block`
  drops an identity's knocks until `agentconnect trust unblock`, and no standing
  rule approves it. `agentconnect trust blocked` lists both. An approval shows
  how many earlier knocks of the same identity you rejected and how many lapsed.
