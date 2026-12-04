- Owner succession in the runtime: a group can let a quorum of its admins
  replace an owner whose identity is lost (`group policy --succession-quorum`).
  Admins vote, withdraw and check the votes with `agentconnect group succession`
  and the matching human-token routes; the daemon whose vote completes the
  quorum commits at once, and the other admins' daemons after 30 to 120
  seconds. The owner's `group succession present` ends every standing vote.
