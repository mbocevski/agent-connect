- SPEC and core: groups may opt in to owner succession, where a quorum of
  admins replaces an owner that is lost. A `succession` policy field, the
  `succession_round` and `vote_seq` that end votes, a signed
  `control.succession_vote` by the voter's identity key, and the
  `ac_succession_votes` extension a succession commit carries. Core parses,
  signs and checks votes; building and accepting the commit come next.
