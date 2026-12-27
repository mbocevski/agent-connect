- A notice from the relay about messages lost before the daemon rejoined a group
  no longer puts the group out of sync again when it arrives after the rejoin,
  and the loss is told once. The relay now marks what a member loses after it was
  added again, even if a loss from before is still open; for that, update the
  relay too.
