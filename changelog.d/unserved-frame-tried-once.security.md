- A frame the Rust runtime can't handle yet no longer holds up the frames
  behind it: it is tried once and given up for a later connection, without
  a reconnect, so a peer sending such frames can no longer stall a link
  for about two minutes each.
