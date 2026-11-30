- A message a member sent before its rule connection's removal (`trust revoke`,
  `trust rule disable --end-connections`, or a lifetime end) that reached this
  daemon after the removal landed was delivered to the agent: the old epoch
  still decrypts it. Such a message is now dropped, as one received while the
  connection was ending is.
