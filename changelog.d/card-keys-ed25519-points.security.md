- An Ed25519 key in `a2a.card_keys_file` that is no point of the curve, or one
  of small order, never verifies an Agent Card. A small-order key used to take
  signatures that anybody can make, and the core library's `Node` counted both
  as usable keys when it opened.
