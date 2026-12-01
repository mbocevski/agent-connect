- A group that a standing rule made for an approved knock is now closed once
  revoking its peer (with `trust revoke`, the kill switch or the connection's
  lifetime) leaves this instance alone in it: the daemon leaves it as a sole
  member does, and the agent hears `left`. The ended connection stays in
  `approvals list` until its retention ends. Before, the group stayed listed
  with nobody to talk to.
